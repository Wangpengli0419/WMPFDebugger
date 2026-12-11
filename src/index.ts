import { promises } from "node:fs";
import { EventEmitter } from "node:events";
import path from "node:path";
import * as frida from "frida";
import WebSocket, { WebSocketServer } from "ws";

import { platform } from "./platform";
import { parse_cli_options, CliOptions } from "./cli";
import { create_logger, Logger } from "./logger";
import { WxRequestNetwork } from "./wx-request-network";
import { RequestDetailsStore } from "./wx-network-details";

const codex = require("./third-party/RemoteDebugCodex.js");
const messageProto = require("./third-party/WARemoteDebugProtobuf.js");

class DebugMessageEmitter extends EventEmitter {}

type StructOffsetConfig = {
    LaunchConfigOffsets: number[];
    RemoteDebugConfigOffsets: number[];
    SceneOffset: number;
    WebSocketURLStringOffset: number;
    RemoteDebugModeOffset: number;
}

type HookConfig = {
    Version: number;
    LoadStartHookOffset: string;
    CDPFilterHookOffset: string;
    CastToJsonHookOffset?: string;
    SceneOffsets?: number[];
    MiniAppConfigStructOffsets?: StructOffsetConfig;
    AppIdStringOffset?: number;
};

type MiniappLoadStartEvent = {
    type: "miniappLoadStart";
    appid: string | null;
    scene?: number;
};

type DebugClientState = {
    appid: string | null;
    messageCount: number;
    probed: boolean;
    ready: boolean;
    // jscontext id -> name, as announced through addJsContext
    jsContexts: Map<string, string>;
    wxNetwork: WxRequestNetwork;
};

const HOOK_MATCH_TIMEOUT_MS = 60 * 1000;

const debugMessageEmitter = new DebugMessageEmitter();
const hookEvents = new EventEmitter();
let pendingHookAppId: { appid: string; at: number } | null = null;

const bufferToHexString = (buffer: ArrayBuffer) => {
    return Array.from(new Uint8Array(buffer))
        .map((byte) => byte.toString(16).padStart(2, "0"))
        .join("");
};

// surface console output of the injected hook script in the terminal
const logCdpConsoleEvent = (
    logger: Logger,
    payload: unknown,
    contextId?: string,
) => {
    if (typeof payload !== "string") {
        return;
    }
    if (
        !payload.includes("consoleAPICalled") &&
        !payload.includes("Log.entryAdded")
    ) {
        return;
    }
    const ctx = contextId ? `[ctx=${contextId}]` : "";
    try {
        const parsed = JSON.parse(payload);
        if (parsed.method === "Runtime.consoleAPICalled") {
            const args = (parsed.params?.args ?? []).map((arg: any) => {
                if (arg.value !== undefined) {
                    return typeof arg.value === "string"
                        ? arg.value
                        : JSON.stringify(arg.value);
                }
                return String(arg.description ?? arg.type ?? "");
            });
            // logger.info(`[miniapp console]${ctx} ${args.join(" ")}`);
        } else if (parsed.method === "Log.entryAdded") {
            const entry = parsed.params?.entry ?? {};
            // logger.info(`[miniapp log]${ctx} ${entry.text ?? ""}`);
        }
    } catch (_) {
        // not a JSON payload, ignore
    }
};

// one line per (jscontext, cdp event) to discover how contexts are exposed
const logCdpEventOnce = (
    seen: Set<string>,
    logger: Logger,
    payload: unknown,
    contextId?: string,
) => {
    if (typeof payload !== "string") {
        return;
    }
    try {
        const parsed = JSON.parse(payload);
        if (typeof parsed.method !== "string") {
            return;
        }
        const ctx = contextId ?? "";
        const key = `${ctx}:${parsed.method}`;
        if (seen.has(key)) {
            return;
        }
        seen.add(key);
        if (parsed.method === "Runtime.executionContextCreated") {
            const context = parsed.params?.context ?? {};
            logger.info(
                `[hook] cdp ${parsed.method} ctx=${ctx} id=${context.id} ` +
                    `name=${context.name} origin=${context.origin} ` +
                    `aux=${JSON.stringify(context.auxData)}`,
            );
        } else if (parsed.method.startsWith("Target.")) {
            logger.info(
                `[hook] cdp event ${parsed.method} ctx=${ctx} ` +
                    `params=${JSON.stringify(parsed.params).slice(0, 400)}`,
            );
        } else {
            // logger.info(`[hook] cdp event ${parsed.method} ctx=${ctx}`);
        }
    } catch (_) {
        // not a JSON payload, ignore
    }
};

// installed with Runtime.addBinding so the injected hook can push events
// back to this process without relying on console forwarding
const HOOK_BINDING_NAME = "__wmpfHookBridge";

const debugServer = (
    options: CliOptions,
    logger: Logger,
    hookScript: string | null,
): WebSocketServer => {
    const wss = new WebSocketServer({ port: options.debugPort });
    logger.info(
        `[server] debug server running on ws://localhost:${options.debugPort}`,
    );
    logger.info(`[server] debug server waiting for miniapp to connect...`);

    let messageCounter = 0;
    let miniappConnectionCounter = 0;
    const clientStates = new Map<WebSocket, DebugClientState>();
    const requestDetails = new RequestDetailsStore();
    let rootNetworkOptions: object | undefined;
    const seenCdpEvents = new Set<string>();

    const sendWrappedDebugMessage = (
        client: WebSocket,
        category: string,
        data: any,
    ) => {
        if (client.readyState !== WebSocket.OPEN) {
            return;
        }
        const wrappedData = codex.wrapDebugMessageData(data, category, 0);
        const outData = {
            seq: ++messageCounter,
            category,
            data: wrappedData.buffer,
            compressAlgo: 0,
            originalSize: wrappedData.originalSize,
        };
        const encodedData =
            messageProto.mmbizwxadevremote.WARemoteDebug_DebugMessage.encode(
                outData,
            ).finish();
        client.send(encodedData, { binary: true });
    };

    const sendChromeDevtoolsMessage = (
        client: WebSocket,
        message: string,
        jscontextId: string,
    ) => {
        // encode CDP and send to miniapp
        // wrapDebugMessageData(data, category, compressAlgo)
        const rawPayload = {
            jscontext_id: jscontextId,
            op_id: Math.round(100 * Math.random()),
            payload: message.toString(),
        };
        logger.main_debug(rawPayload);
        sendWrappedDebugMessage(client, "chromeDevtools", rawPayload);
    };

    // --- hook injection through the CDP proxy ---------------------------
    // `Runtime.enable` re-announces every live JS context, so each context is
    // probed for the target appid and the hook is evaluated in the context
    // that actually carries `wx.request` (the AppService logic layer)
    const PROBE_RETRY_INTERVAL_MS = 300;
    const PROBE_MAX_ATTEMPTS = 30;
    let cdpRequestCounter = 0;
    let hookEvaluationCounter = 100000;

    type PendingEvaluation = {
        contextId: number;
        // when set, the evaluation was routed to a specific jscontext of the
        // miniapp debug connection instead of the default CDP context
        jscontextId?: string;
        // when set, the evaluation was sent to a CDP target session, which is
        // how the minigame logic layer (worker target) is reached
        sessionId?: string;
        kind: "probe" | "inject" | "frame-install" | "frame-drain";
        attempts: number;
    };

    const pendingEvaluations = new Map<number, PendingEvaluation>();
    const injectedContexts = new Set<number>();
    const reprobeCount = new Map<number, number>();
    const probeTimers = new Map<number, NodeJS.Timeout>();

    // jscontext-directed injection (needed for minigame logic layers, which
    // are not reachable through the default CDP context)
    let targetMiniappClient: WebSocket | null = null;
    const injectedJsContexts = new Set<string>();
    const connectedJsContexts = new Set<string>();
    const jsProbeTimers = new Map<string, NodeJS.Timeout>();
    const jsReprobeCount = new Map<string, number>();

    // target/session-directed injection: on PC WMPF a minigame's logic layer
    // runs in a worker target (`blob:https://servicewechat.com/...`) rather
    // than in the default CDP context or a jscontext
    const pendingAttaches = new Map<number, string>();
    const attachedTargets = new Map<string, string>();
    const probedTargets = new Set<string>();
    const attachFailures = new Map<string, number>();
    const injectedSessions = new Set<string>();
    const sessionProbeTimers = new Map<string, NodeJS.Timeout>();
    const sessionReprobeCount = new Map<string, number>();
    const pendingGetTargets = new Set<number>();
    let targetDiscoveryTimer: NodeJS.Timeout | null = null;
    let targetDiscoveryStopTimer: NodeJS.Timeout | null = null;

    const clearProbeTimer = (contextId: number) => {
        const timer = probeTimers.get(contextId);
        if (timer) {
            clearTimeout(timer);
            probeTimers.delete(contextId);
        }
    };

    const clearAllProbeTimers = () => {
        for (const timer of probeTimers.values()) {
            clearTimeout(timer);
        }
        probeTimers.clear();
    };

    const buildProbeExpression = () =>
        "(function () {" +
        "try {" +
        'if (typeof wx === "undefined" || !wx) { return "no-wx"; }' +
        'if (typeof wx.request !== "function") { return "no-api"; }' +
        'var appid = "";' +
        "try {" +
        "if (wx.getAccountInfoSync) {" +
        "appid = wx.getAccountInfoSync().miniProgram.appId;" +
        "}" +
        "} catch (e) {}" +
        'if (!appid && typeof __wxConfig !== "undefined" && __wxConfig.accountInfo) {' +
        "appid = __wxConfig.accountInfo.appId;" +
        "}" +
        'return "ready:" + appid;' +
        '} catch (e) { return "probe-error:" + e; }' +
        "})()";

    // the minigame logic layer exposes a different API surface than the
    // miniapp AppService, so the marker is broader there: `GameGlobal` is
    // unique to it and some builds do not expose `wx.request`
    const buildJsContextProbeExpression = () =>
        "(function () {" +
        "try {" +
        'if (typeof wx === "undefined" || !wx) {' +
        'if (typeof GameGlobal !== "undefined" && GameGlobal) { return "ready:"; }' +
        'return "no-wx";' +
        "}" +
        'if (typeof wx.request !== "function" && typeof GameGlobal === "undefined") {' +
        'return "no-api";' +
        "}" +
        'var appid = "";' +
        "try {" +
        "if (wx.getAccountInfoSync) {" +
        "appid = wx.getAccountInfoSync().miniProgram.appId;" +
        "}" +
        "} catch (e) {}" +
        'if (!appid && typeof __wxConfig !== "undefined" && __wxConfig.accountInfo) {' +
        "appid = __wxConfig.accountInfo.appId;" +
        "}" +
        'return "ready:" + appid;' +
        '} catch (e) { return "probe-error:" + e; }' +
        "})()";

    // built by concatenation so the hook source can contain backticks and
    // `${` without breaking the generated expression
    const buildInjectionExpression = (appid: string, source: string) =>
        "(function () {" +
        'try { var appid = "";' +
        "try {" +
        'if (typeof wx !== "undefined" && wx.getAccountInfoSync) {' +
        "appid = wx.getAccountInfoSync().miniProgram.appId;" +
        "}" +
        "} catch (e) {}" +
        'if (!appid && typeof __wxConfig !== "undefined" && __wxConfig.accountInfo) {' +
        "appid = __wxConfig.accountInfo.appId;" +
        "}" +
        // the minigame logic layer may not expose wx.getAccountInfoSync, so an
        // unknown appid is accepted; a known, different appid is still refused
        "if (appid && appid !== " +
        JSON.stringify(appid) +
        ') { return "appid-mismatch:" + appid; }' +
        "var beforeRequest = null;" +
        'var wxApi = typeof wx !== "undefined" ? wx : null;' +
        "try { if (wxApi) { beforeRequest = wxApi.request || null; } } catch (e) {}" +
        "var __hookEmit = function (payload) {" +
        "var text = typeof payload === 'string' ? payload : JSON.stringify(payload);" +
        "try {" +
        "if (typeof " +
        HOOK_BINDING_NAME +
        " === 'function') { " +
        HOOK_BINDING_NAME +
        "(text); }" +
        "} catch (e) {}" +
        "try { console.log(text); } catch (e) {}" +
        "};" +
        "try {" +
        source +
        '\n} catch (e) { return "hook-error:" + e; }' +
        "try {" +
        // the game logic layer has no wx, its entry point is WeixinJSBridge,
        // so the patch is verified against whichever surface exists
        'var afterRequest = wxApi ? (wxApi.request || null) : null;' +
        'var bridge = typeof WeixinJSBridge !== "undefined" ? WeixinJSBridge : null;' +
        "var bridgePatched = !!(bridge && bridge.invoke && bridge.invoke.__hookWrapped);" +
        "var patched = (wxApi && beforeRequest !== null && " +
        "(afterRequest !== beforeRequest || wxApi.__hooked === true || " +
        "(afterRequest && afterRequest.__hookWrapped === true))) || bridgePatched;" +
        "var frozen = wxApi ? Object.isFrozen(wxApi) : false;" +
        "var diag = \"\";" +
        "try {" +
        "if (wxApi) {" +
        "var own = Object.getOwnPropertyDescriptor(wxApi, 'request');" +
        "diag += \":own=\" + (own ? (own.get ? 'accessor' : 'value') + ',w=' + own.writable + ',c=' + own.configurable : 'none');" +
        "} else { diag += ':layer=game:bridge=' + (bridge ? typeof bridge.invoke : 'none'); }" +
        "} catch (e) { diag += ':own-err'; }" +
        "try {" +
        "if (wxApi) {" +
        "var proto = Object.getPrototypeOf(wxApi);" +
        "var protoDesc = proto ? Object.getOwnPropertyDescriptor(proto, 'request') : null;" +
        "diag += \":proto=\" + (protoDesc ? 'has' : 'none');" +
        "}" +
        "} catch (e) { diag += ':proto-err'; }" +
        'diag += ":type=" + (wxApi ? typeof wxApi.request : "none");' +
        'return "injected:" + appid + ":patched=" + patched + ":frozen=" + frozen + diag;' +
        '} catch (e) { return "injected:" + appid + ":verify-error:" + e; }' +
        '} catch (e) { return "probe-error:" + e; }' +
        "})()";

    const sendEvaluation = (
        contextId: number,
        kind: PendingEvaluation["kind"],
        expression: string,
        attempts: number,
    ) => {
        if (!hookCdpClient || hookCdpClient.readyState !== WebSocket.OPEN) {
            return;
        }
        const id = ++hookEvaluationCounter;
        pendingEvaluations.set(id, { contextId, kind, attempts });
        hookCdpClient.send(
            JSON.stringify({
                id,
                method: "Runtime.evaluate",
                params: { expression, contextId, returnByValue: true },
            }),
        );
    };

    const probeContext = (contextId: number, attempts: number) => {
        if (!options.hookAppId || !hookScript) {
            return;
        }
        if (injectedContexts.has(contextId)) {
            return;
        }
        clearProbeTimer(contextId);
        sendEvaluation(contextId, "probe", buildProbeExpression(), attempts);
    };

    const scheduleProbe = (contextId: number, attempts: number) => {
        if (injectedContexts.has(contextId) || attempts >= PROBE_MAX_ATTEMPTS) {
            return;
        }
        clearProbeTimer(contextId);
        probeTimers.set(
            contextId,
            setTimeout(() => {
                probeTimers.delete(contextId);
                probeContext(contextId, attempts);
            }, PROBE_RETRY_INTERVAL_MS),
        );
    };

    // the runtime may rebuild the API object right after the context appears,
    // so re-check the patch a few times during startup and re-apply it if the
    // hook was lost
    const REPROBE_DELAYS_MS = [1500, 5000, 12000];
    const scheduleReprobe = (contextId: number) => {
        const count = reprobeCount.get(contextId) ?? 0;
        if (count >= REPROBE_DELAYS_MS.length) {
            return;
        }
        reprobeCount.set(contextId, count + 1);
        const delay = REPROBE_DELAYS_MS[count];
        clearProbeTimer(contextId);
        logger.info(
            `[hook] re-checking context ${contextId} in ${delay}ms (pass ${count + 1})`,
        );
        probeTimers.set(
            contextId,
            setTimeout(() => {
                probeTimers.delete(contextId);
                injectedContexts.delete(contextId);
                probeContext(contextId, 1);
            }, delay),
        );
    };

    const injectIntoContext = (contextId: number) => {
        if (!options.hookAppId || !hookScript) {
            return;
        }
        clearProbeTimer(contextId);
        logger.info(`[hook] injecting hook into context ${contextId}`);
        sendEvaluation(
            contextId,
            "inject",
            buildInjectionExpression(options.hookAppId, hookScript),
            1,
        );
    };

    // --- jscontext-directed probing/injection ---------------------------
    // minigame logic does not live in the default CDP context, but the
    // miniapp still announces it through `addJsContext`; CDP messages that
    // carry its `jscontext_id` are routed to that layer
    const clearJsProbeTimer = (jscontextId: string) => {
        const timer = jsProbeTimers.get(jscontextId);
        if (timer) {
            clearTimeout(timer);
            jsProbeTimers.delete(jscontextId);
        }
    };

    const clearAllJsProbeTimers = () => {
        for (const timer of jsProbeTimers.values()) {
            clearTimeout(timer);
        }
        jsProbeTimers.clear();
    };

    const sendJsContextMessage = (jscontextId: string, message: string) => {
        const client = targetMiniappClient;
        if (!client || client.readyState !== WebSocket.OPEN) {
            return;
        }
        sendChromeDevtoolsMessage(client, message, jscontextId);
    };

    const connectJsContext = (jscontextId: string) => {
        if (connectedJsContexts.has(jscontextId)) {
            return;
        }
        const client = targetMiniappClient;
        if (!client || client.readyState !== WebSocket.OPEN) {
            return;
        }
        connectedJsContexts.add(jscontextId);
        sendWrappedDebugMessage(client, "connectJsContext", {
            jscontext_id: jscontextId,
        });
        sendJsContextMessage(
            jscontextId,
            JSON.stringify({
                id: ++cdpRequestCounter,
                method: "Runtime.enable",
            }),
        );
        sendJsContextMessage(
            jscontextId,
            JSON.stringify({
                id: ++cdpRequestCounter,
                method: "Runtime.addBinding",
                params: { name: HOOK_BINDING_NAME },
            }),
        );
    };

    const sendJsContextEvaluation = (
        jscontextId: string,
        kind: PendingEvaluation["kind"],
        expression: string,
        attempts: number,
    ) => {
        const client = targetMiniappClient;
        if (!client || client.readyState !== WebSocket.OPEN) {
            return;
        }
        connectJsContext(jscontextId);
        const id = ++hookEvaluationCounter;
        pendingEvaluations.set(id, {
            contextId: -1,
            jscontextId,
            kind,
            attempts,
        });
        sendJsContextMessage(
            jscontextId,
            JSON.stringify({
                id,
                method: "Runtime.evaluate",
                params: { expression, returnByValue: true },
            }),
        );
    };

    const probeJsContext = (jscontextId: string, attempts: number) => {
        if (!options.hookAppId || !hookScript || !jscontextId) {
            return;
        }
        if (injectedJsContexts.has(jscontextId)) {
            return;
        }
        clearJsProbeTimer(jscontextId);
        sendJsContextEvaluation(
            jscontextId,
            "probe",
            buildJsContextProbeExpression(),
            attempts,
        );
    };

    const scheduleJsProbe = (jscontextId: string, attempts: number) => {
        if (
            injectedJsContexts.has(jscontextId) ||
            attempts >= PROBE_MAX_ATTEMPTS
        ) {
            return;
        }
        clearJsProbeTimer(jscontextId);
        jsProbeTimers.set(
            jscontextId,
            setTimeout(() => {
                jsProbeTimers.delete(jscontextId);
                probeJsContext(jscontextId, attempts);
            }, PROBE_RETRY_INTERVAL_MS),
        );
    };

    const injectIntoJsContext = (jscontextId: string) => {
        if (!options.hookAppId || !hookScript) {
            return;
        }
        clearJsProbeTimer(jscontextId);
        logger.info(`[hook] injecting hook into jscontext ${jscontextId}`);
        sendJsContextEvaluation(
            jscontextId,
            "inject",
            buildInjectionExpression(options.hookAppId, hookScript),
            1,
        );
    };

    const scheduleJsContextReprobe = (jscontextId: string) => {
        const count = jsReprobeCount.get(jscontextId) ?? 0;
        if (count >= REPROBE_DELAYS_MS.length) {
            return;
        }
        jsReprobeCount.set(jscontextId, count + 1);
        const delay = REPROBE_DELAYS_MS[count];
        clearJsProbeTimer(jscontextId);
        logger.info(
            `[hook] re-checking jscontext ${jscontextId} in ${delay}ms (pass ${count + 1})`,
        );
        jsProbeTimers.set(
            jscontextId,
            setTimeout(() => {
                jsProbeTimers.delete(jscontextId);
                injectedJsContexts.delete(jscontextId);
                probeJsContext(jscontextId, 1);
            }, delay),
        );
    };

    // --- CDP target/session-directed probing/injection -------------------
    // on PC WMPF a minigame's logic layer runs inside a dedicated worker
    // target (`blob:https://servicewechat.com/...`). Attaching to that target
    // with flatten mode yields a sessionId, and evaluations sent with that
    // sessionId execute in the game logic
    const clearSessionProbeTimer = (sessionId: string) => {
        const timer = sessionProbeTimers.get(sessionId);
        if (timer) {
            clearTimeout(timer);
            sessionProbeTimers.delete(sessionId);
        }
    };

    const clearAllSessionProbeTimers = () => {
        for (const timer of sessionProbeTimers.values()) {
            clearTimeout(timer);
        }
        sessionProbeTimers.clear();
    };

    const sendSessionMessage = (sessionId: string, message: any) => {
        if (!hookCdpClient || hookCdpClient.readyState !== WebSocket.OPEN) {
            return;
        }
        hookCdpClient.send(JSON.stringify({ ...message, sessionId }));
    };

    // the game logic layer is identified by `__wxConfig.accountInfo.appId`;
    // preloaded workers also expose `__wxConfig` but without account info
    const buildTargetProbeExpression = () =>
        "(function () {" +
        "try {" +
        'if (typeof __wxConfig === "undefined" || !__wxConfig) { return "no-config"; }' +
        'var appid = "";' +
        "try {" +
        "if (__wxConfig.accountInfo) { appid = __wxConfig.accountInfo.appId || \"\"; }" +
        "} catch (e) {}" +
        'if (!appid) {' +
        'return __wxConfig.preload === true ? "preload" : "no-account";' +
        "}" +
        'return "ready:" + appid;' +
        '} catch (e) { return "probe-error:" + e; }' +
        "})()";

    const sendSessionEvaluation = (
        sessionId: string,
        kind: PendingEvaluation["kind"],
        expression: string,
        attempts: number,
    ) => {
        if (!hookCdpClient || hookCdpClient.readyState !== WebSocket.OPEN) {
            return;
        }
        const id = ++hookEvaluationCounter;
        pendingEvaluations.set(id, {
            contextId: -1,
            sessionId,
            kind,
            attempts,
        });
        hookCdpClient.send(
            JSON.stringify({
                id,
                method: "Runtime.evaluate",
                params: { expression, returnByValue: true },
                sessionId,
            }),
        );
    };

    const probeSession = (sessionId: string, attempts: number) => {
        if (!options.hookAppId || !hookScript || !sessionId) {
            return;
        }
        if (injectedSessions.has(sessionId)) {
            return;
        }
        clearSessionProbeTimer(sessionId);
        sendSessionEvaluation(
            sessionId,
            "probe",
            buildTargetProbeExpression(),
            attempts,
        );
    };

    const scheduleSessionProbe = (sessionId: string, attempts: number) => {
        if (
            injectedSessions.has(sessionId) ||
            attempts >= PROBE_MAX_ATTEMPTS
        ) {
            return;
        }
        clearSessionProbeTimer(sessionId);
        sessionProbeTimers.set(
            sessionId,
            setTimeout(() => {
                sessionProbeTimers.delete(sessionId);
                probeSession(sessionId, attempts);
            }, PROBE_RETRY_INTERVAL_MS),
        );
    };

    const injectIntoSession = (sessionId: string) => {
        if (!options.hookAppId || !hookScript) {
            return;
        }
        clearSessionProbeTimer(sessionId);
        logger.info(`[hook] injecting hook into game worker session=${sessionId}`);
        sendSessionEvaluation(
            sessionId,
            "inject",
            buildInjectionExpression(options.hookAppId, hookScript),
            1,
        );
    };

    const scheduleSessionReprobe = (sessionId: string) => {
        const count = sessionReprobeCount.get(sessionId) ?? 0;
        if (count >= REPROBE_DELAYS_MS.length) {
            return;
        }
        sessionReprobeCount.set(sessionId, count + 1);
        const delay = REPROBE_DELAYS_MS[count];
        clearSessionProbeTimer(sessionId);
        logger.info(
            `[hook] re-checking game worker session=${sessionId} in ${delay}ms (pass ${count + 1})`,
        );
        sessionProbeTimers.set(
            sessionId,
            setTimeout(() => {
                sessionProbeTimers.delete(sessionId);
                injectedSessions.delete(sessionId);
                probeSession(sessionId, 1);
            }, delay),
        );
    };

    // --- gameContext iframe injection ------------------------------------
    // browser-engine minigames (Laya, Egret, ...) do not run their business
    // logic in a worker but in `iframe[name="gameContext"]` of
    // `page-frame.html`. That frame window is hardened (no `eval`, shimmed
    // `Function`/`document`), but its game objects are reachable from the
    // page realm, so the hook is evaluated in the page and patches the game
    // objects it finds on the frame window
    const FRAME_CHANNEL_INTERVAL_MS = 1000;
    const FRAME_DRAIN_INTERVAL_MS = 500;
    let frameChannelTimer: NodeJS.Timeout | null = null;
    let frameDrainTimer: NodeJS.Timeout | null = null;
    let frameInstallInFlight = false;
    let frameDrainInFlight = false;
    let frameInstallSentAt = 0;
    let frameDrainSentAt = 0;
    const FRAME_EVALUATION_TIMEOUT_MS = 4000;
    let frameLastStatus: string | null = null;

    const buildFrameInjectionExpression = (appid: string, source: string) =>
        "(function () {" +
        "try {" +
        "var q = window.__wmpfGameHookQueue || (window.__wmpfGameHookQueue = []);" +
        // always re-create the emitter: a stale one would hold an earlier
        // queue reference and the drained lines would be lost
        "var gEmit = window.__wmpfGameHookEmit = function (t) {" +
        // resolve the queue on every call: a page reload may re-create it
        "var queue = window.__wmpfGameHookQueue;" +
        "if (!queue) { queue = window.__wmpfGameHookQueue = []; }" +
        "if (queue.length < 2000) { queue.push(String(t)); }" +
        "};" +
        'if (typeof document === "undefined" || !document.querySelector) { return "no-page"; }' +
        'var f = document.querySelector(\'iframe[name="gameContext"]\');' +
        'if (!f || !f.contentWindow) { return "no-frame"; }' +
        "var w = f.contentWindow;" +
        "var wxApi = null;" +
        "try { wxApi = w.wx || null; } catch (e) {}" +
        'var frameAppid = "";' +
        "try {" +
        "if (wxApi && typeof wxApi.getAccountInfoSync === 'function') {" +
        "frameAppid = wxApi.getAccountInfoSync().miniProgram.appId || '';" +
        "}" +
        "} catch (e) {}" +
        "if (!frameAppid) {" +
        "try {" +
        "frameAppid = (w.__wxConfig && w.__wxConfig.accountInfo && w.__wxConfig.accountInfo.appId) || '';" +
        "} catch (e) {}" +
        "}" +
        "if (frameAppid && frameAppid !== " +
        JSON.stringify(appid) +
        ') { return "appid-mismatch:" + frameAppid; }' +
        "var hasLaya = false;" +
        "try { hasLaya = !!w.Laya; } catch (e) {}" +
        "var already = false;" +
        "try { already = w.__wmpfHookVersion === 'frame'; } catch (e) {}" +
        "try { w.__wmpfHookVersion = 'frame'; } catch (e) {}" +
        "var quiet = already;" +
        // the flag only suppresses the hook's own startup summary (repeated
        // passes), never the events of the API wrappers
        "try { w.__wmpfHookQuiet = quiet; } catch (e) {}" +
        "var __hookEmit = function (payload) {" +
        "var text = typeof payload === 'string' ? payload : String(payload);" +
        // resolve the emitter on every call so wrappers installed by an
        // earlier pass keep reporting through the current queue
        "try {" +
        "if (typeof window.__wmpfGameHookEmit === 'function') { window.__wmpfGameHookEmit(text); }" +
        "} catch (e) {}" +
        "};" +
        "try {" +
        // the frame window is a shimmed realm: give the hook source aliases
        // for the globals it expects instead of evaluating inside the frame
        "(function () {" +
        "var window = w, globalThis = w, self = w;" +
        "var wx = wxApi;" +
        "var GameGlobal = w.GameGlobal;" +
        "var WeixinJSBridge = w.WeixinJSBridge;" +
        "var WXWebAssembly = w.WXWebAssembly, WebAssembly = w.WebAssembly;" +
        "var Laya = w.Laya, XMLHttpRequest = w.XMLHttpRequest;" +
        source +
        "})();" +
        '} catch (e) { return "hook-error:" + e; }' +
        "return 'installed:' + frameAppid + ':laya=' + hasLaya + ':already=' + already;" +
        '} catch (e) { return "install-error:" + e; }' +
        "})()";

    const buildFrameDrainExpression = () =>
        "window.__wmpfGameHookQueue ? window.__wmpfGameHookQueue.splice(0, 200) : []";

    const sendPageEvaluation = (
        kind: PendingEvaluation["kind"],
        expression: string,
    ) => {
        if (!hookCdpClient || hookCdpClient.readyState !== WebSocket.OPEN) {
            return;
        }
        const id = ++hookEvaluationCounter;
        pendingEvaluations.set(id, { contextId: -2, kind, attempts: 1 });
        hookCdpClient.send(
            JSON.stringify({
                id,
                method: "Runtime.evaluate",
                params: { expression, returnByValue: true },
            }),
        );
    };

    const startFrameDrain = () => {
        if (frameDrainTimer) {
            return;
        }
        frameDrainTimer = setInterval(() => {
            if (!hookCdpClient || hookCdpClient.readyState !== WebSocket.OPEN) {
                return;
            }
            if (
                frameDrainInFlight &&
                Date.now() - frameDrainSentAt < FRAME_EVALUATION_TIMEOUT_MS
            ) {
                return;
            }
            frameDrainInFlight = true;
            frameDrainSentAt = Date.now();
            sendPageEvaluation("frame-drain", buildFrameDrainExpression());
        }, FRAME_DRAIN_INTERVAL_MS);
    };

    const stopFrameChannel = () => {
        if (frameChannelTimer) {
            clearInterval(frameChannelTimer);
            frameChannelTimer = null;
        }
        if (frameDrainTimer) {
            clearInterval(frameDrainTimer);
            frameDrainTimer = null;
        }
        frameInstallInFlight = false;
        frameDrainInFlight = false;
        frameLastStatus = null;
    };

    const startFrameChannel = () => {
        if (frameChannelTimer || !options.hookAppId || !hookScript) {
            return;
        }
        frameChannelTimer = setInterval(() => {
            if (
                !options.hookAppId ||
                !hookScript ||
                !hookCdpClient ||
                hookCdpClient.readyState !== WebSocket.OPEN
            ) {
                return;
            }
            if (
                frameInstallInFlight &&
                Date.now() - frameInstallSentAt < FRAME_EVALUATION_TIMEOUT_MS
            ) {
                return;
            }
            frameInstallInFlight = true;
            frameInstallSentAt = Date.now();
            sendPageEvaluation(
                "frame-install",
                buildFrameInjectionExpression(options.hookAppId, hookScript),
            );
        }, FRAME_CHANNEL_INTERVAL_MS);
    };

    const handleFrameEvaluationResult = (
        parsed: any,
        pending: PendingEvaluation,
    ) => {
        const details = parsed.result ?? {};
        if (details.exceptionDetails || parsed.error) {
            frameInstallInFlight = false;
            logger.info(
                `[hook] gameContext frame evaluation failed: ` +
                    `${details.exceptionDetails?.text ?? parsed.error?.message ?? ""}`,
            );
            return;
        }
        const value = details.result?.value;
        if (pending.kind === "frame-drain") {
            frameDrainInFlight = false;
            if (Array.isArray(value)) {
                for (const line of value) {
                    logger.info(`[hook game] ${line}`);
                }
            }
            return;
        }
        frameInstallInFlight = false;
        if (typeof value !== "string") {
            return;
        }
        if (value.startsWith("installed:")) {
            // the game context is ready and the hook is in place: inject only
            // once, stop the install polling and keep the drain running
            if (frameChannelTimer) {
                clearInterval(frameChannelTimer);
                frameChannelTimer = null;
            }
            startFrameDrain();
            if (value !== frameLastStatus) {
                frameLastStatus = value;
                logger.info(
                    `[hook] hook injected into gameContext frame (${value})`,
                );
            }
            return;
        }
        if (value.startsWith("appid-mismatch:")) {
            if (value !== frameLastStatus) {
                frameLastStatus = value;
                logger.info(
                    `[hook] not injecting, gameContext frame belongs to appid ` +
                        `${value.slice("appid-mismatch:".length)}`,
                );
            }
            return;
        }
        if (
            value.startsWith("hook-error:") ||
            value.startsWith("install-error:")
        ) {
            if (value !== frameLastStatus) {
                frameLastStatus = value;
                logger.info(
                    `[hook] gameContext frame injection failed: ${value}`,
                );
            }
            return;
        }
        // "no-page" / "no-frame": the game frame is not there yet, retry
    };

    const attachToTarget = (targetId: string, url: string) => {
        if (!hookCdpClient || hookCdpClient.readyState !== WebSocket.OPEN) {
            return;
        }
        if (probedTargets.has(targetId)) {
            return;
        }
        if ((attachFailures.get(targetId) ?? 0) >= 3) {
            return;
        }
        probedTargets.add(targetId);
        const id = ++cdpRequestCounter;
        pendingAttaches.set(id, targetId);
        logger.info(`[hook] game worker target found, attaching url=${url}`);
        hookCdpClient.send(
            JSON.stringify({
                id,
                method: "Target.attachToTarget",
                params: { targetId, flatten: true },
            }),
        );
    };

    const maybeProbeTarget = (targetInfo: any) => {
        if (!options.hookAppId || !hookScript || !targetInfo) {
            return;
        }
        const type = String(targetInfo.type ?? "");
        const url = String(targetInfo.url ?? "");
        const targetId = String(targetInfo.targetId ?? "");
        // the minigame logic always runs in a blob worker of servicewechat
        if (type !== "worker" || !targetId) {
            return;
        }
        if (!url.startsWith("blob:https://servicewechat.com/")) {
            return;
        }
        attachToTarget(targetId, url);
    };

    const stopTargetDiscovery = () => {
        if (targetDiscoveryTimer) {
            clearInterval(targetDiscoveryTimer);
            targetDiscoveryTimer = null;
        }
        if (targetDiscoveryStopTimer) {
            clearTimeout(targetDiscoveryStopTimer);
            targetDiscoveryStopTimer = null;
        }
    };

    const startTargetDiscovery = () => {
        if (targetDiscoveryTimer) {
            return;
        }
        if (!hookCdpClient || hookCdpClient.readyState !== WebSocket.OPEN) {
            return;
        }
        // a game may start long after the debug connection appears, so the
        // discovery window follows the game's lifetime rather than the socket
        targetDiscoveryTimer = setInterval(() => {
            if (!hookCdpClient || hookCdpClient.readyState !== WebSocket.OPEN) {
                stopTargetDiscovery();
                return;
            }
            const id = ++cdpRequestCounter;
            pendingGetTargets.add(id);
            hookCdpClient.send(
                JSON.stringify({ id, method: "Target.getTargets" }),
            );
        }, 2000);
    };

    const handleProbeResult = (value: string, pending: PendingEvaluation) => {
        const jscontextId = pending.jscontextId;
        const sessionId = pending.sessionId;
        const tag =
            sessionId !== undefined
                ? `game worker session ${sessionId}`
                : jscontextId !== undefined
                  ? `jscontext ${jscontextId}`
                  : `context ${pending.contextId}`;
        if (value === `ready:${options.hookAppId}`) {
            if (sessionId !== undefined) {
                injectIntoSession(sessionId);
            } else if (jscontextId !== undefined) {
                injectIntoJsContext(jscontextId);
            } else {
                injectIntoContext(pending.contextId);
            }
            return;
        }
        // minigame logic contexts often do not expose the account info even
        // though the API surface is there, so inject without an appid match
        if (jscontextId !== undefined && value.startsWith("ready:")) {
            injectIntoJsContext(jscontextId);
            return;
        }
        if (value === "preload") {
            // preloaded worker, not the running game
            return;
        }
        if (
            value === "no-wx" ||
            value === "no-api" ||
            value === "ready:" ||
            value === "no-config" ||
            value === "no-account"
        ) {
            if (sessionId !== undefined) {
                scheduleSessionProbe(sessionId, pending.attempts + 1);
            } else if (jscontextId !== undefined) {
                scheduleJsProbe(jscontextId, pending.attempts + 1);
            } else {
                scheduleProbe(pending.contextId, pending.attempts + 1);
            }
            return;
        }
        if (value.startsWith("probe-error:")) {
            logger.info(`[hook] probe failed in ${tag}: ${value}`);
        }
    };

    const handleInjectionResult = (value: string, pending: PendingEvaluation) => {
        const jscontextId = pending.jscontextId;
        const sessionId = pending.sessionId;
        const tag =
            sessionId !== undefined
                ? `game worker session ${sessionId}`
                : jscontextId !== undefined
                  ? `jscontext ${jscontextId}`
                  : `context ${pending.contextId}`;
        if (value.startsWith("injected:")) {
            if (sessionId !== undefined) {
                injectedSessions.add(sessionId);
                scheduleSessionReprobe(sessionId);
            } else if (jscontextId !== undefined) {
                injectedJsContexts.add(jscontextId);
                scheduleJsContextReprobe(jscontextId);
            } else {
                injectedContexts.add(pending.contextId);
                scheduleReprobe(pending.contextId);
            }
            logger.info(`[hook] hook injected into ${tag} (${value})`);
            if (sessionId === undefined && !value.includes(":patched=true")) {
                logger.info(
                    "[hook] warning: wx.request was not replaced by the hook " +
                        "(the API object may be frozen or the hook source does not patch it)",
                );
            }
            return;
        }
        if (value.startsWith("appid-mismatch:")) {
            const appid = value.slice("appid-mismatch:".length);
            if (appid === "") {
                // the context exists but the miniapp has not exposed its
                // account info yet; probe again shortly
                if (sessionId !== undefined) {
                    scheduleSessionProbe(sessionId, 1);
                } else if (jscontextId !== undefined) {
                    scheduleJsProbe(jscontextId, 1);
                } else {
                    scheduleProbe(pending.contextId, 1);
                }
                return;
            }
            logger.info(
                `[hook] not injecting, ${tag} belongs to appid ${appid}`,
            );
            return;
        }
        logger.info(`[hook] injection result in ${tag}: ${value}`);
    };

    const handleEvaluationResult = (
        parsed: any,
        pending: PendingEvaluation,
    ) => {
        const tag =
            pending.sessionId !== undefined
                ? `game worker session ${pending.sessionId}`
                : pending.jscontextId !== undefined
                  ? `jscontext ${pending.jscontextId}`
                  : `context ${pending.contextId}`;
        const details = parsed.result ?? {};
        if (details.exceptionDetails || parsed.error) {
            logger.info(
                `[hook] evaluation failed in ${tag}: ` +
                    `${details.exceptionDetails?.text ?? parsed.error?.message ?? ""}`,
            );
            return;
        }
        const value = details.result?.value;
        if (typeof value !== "string") {
            logger.info(
                `[hook] unexpected result in ${tag}: ` +
                    `${JSON.stringify(details.result ?? null)}`,
            );
            return;
        }
        if (pending.kind === "probe") {
            handleProbeResult(value, pending);
            return;
        }
        handleInjectionResult(value, pending);
    };

    const handleHookCdpMessage = (payload: string, fromJsContext = false) => {
        let parsed: any = null;
        try {
            parsed = JSON.parse(payload);
        } catch (_) {
            return;
        }
        if (parsed.method === "Runtime.consoleAPICalled") {
            // console output of the injected hook is mirrored here; only the
            // sessions this process attached itself are shown, otherwise every
            // attached debugger (IDE included) would duplicate the same line
            const args = (parsed.params?.args ?? []).map((arg: any) => {
                if (arg.value !== undefined) {
                    return typeof arg.value === "string"
                        ? arg.value
                        : JSON.stringify(arg.value);
                }
                return String(arg.description ?? arg.type ?? "");
            });
            if (
                typeof parsed.sessionId === "string" &&
                attachedTargets.has(parsed.sessionId)
            ) {
                const text = args.join(" ");
                // the game logs a lot on its own, only hook output is mirrored
                if (text.startsWith("[hook")) {
                    logger.info(`[hook game] ${text}`);
                }
            }
            return;
        }
        if (parsed.method === "Runtime.bindingCalled") {
            const params = parsed.params ?? {};
            if (params.name === HOOK_BINDING_NAME) {
                logger.info(`[hook appservice] ${params.payload ?? ""}`);
            }
            return;
        }
        if (parsed.method === "Runtime.executionContextCreated") {
            if (fromJsContext) {
                const context = parsed.params?.context ?? {};
                logger.info(
                    `[hook] jscontext executionContextCreated id=${context.id} ` +
                        `name=${context.name} origin=${context.origin}`,
                );
                return;
            }
            if (typeof parsed.sessionId === "string") {
                // context ids of a worker session are not valid in the
                // default target, so it must not be probed through it
                return;
            }
            const contextId = parsed.params?.context?.id;
            if (typeof contextId === "number") {
                probeContext(contextId, 1);
            }
            return;
        }
        if (parsed.method === "Runtime.executionContextDestroyed") {
            if (typeof parsed.sessionId === "string") {
                return;
            }
            const contextId = parsed.params?.executionContextId;
            if (typeof contextId === "number") {
                clearProbeTimer(contextId);
                injectedContexts.delete(contextId);
                reprobeCount.delete(contextId);
            }
            return;
        }
        if (parsed.method === "Debugger.scriptParsed") {
            if (typeof parsed.sessionId === "string") {
                return;
            }
            const params = parsed.params ?? {};
            const url = String(params.url ?? "");
            const contextId = params.executionContextId;
            if (
                typeof contextId === "number" &&
                /(^|\/)appservice\.app\.js$/.test(url)
            ) {
                // the service entry script is a strong hint, probe right away
                // instead of waiting for the next retry
                probeContext(contextId, 1);
            }
            return;
        }
        if (parsed.method === "Target.targetCreated") {
            maybeProbeTarget(parsed.params?.targetInfo);
            return;
        }
        if (parsed.method === "Target.targetInfoChanged") {
            maybeProbeTarget(parsed.params?.targetInfo);
            return;
        }
        if (parsed.method === "Target.detachedFromTarget") {
            const sessionId = parsed.params?.sessionId;
            if (typeof sessionId === "string") {
                attachedTargets.delete(sessionId);
                injectedSessions.delete(sessionId);
                sessionReprobeCount.delete(sessionId);
                clearSessionProbeTimer(sessionId);
            }
            return;
        }
        if (typeof parsed.id === "number") {
            const attachTargetId = pendingAttaches.get(parsed.id);
            if (attachTargetId !== undefined) {
                pendingAttaches.delete(parsed.id);
                const sessionId = parsed.result?.sessionId;
                if (parsed.error || typeof sessionId !== "string") {
                    attachFailures.set(
                        attachTargetId,
                        (attachFailures.get(attachTargetId) ?? 0) + 1,
                    );
                    logger.info(
                        `[hook] attach to target ${attachTargetId} failed: ` +
                            `${parsed.error?.message ?? "no session id"}`,
                    );
                    // allow a later discovery pass to retry the target
                    probedTargets.delete(attachTargetId);
                    return;
                }
                attachedTargets.set(sessionId, attachTargetId);
                logger.info(
                    `[hook] attached game target ${attachTargetId} session=${sessionId}`,
                );
                sendSessionMessage(sessionId, {
                    id: ++cdpRequestCounter,
                    method: "Runtime.enable",
                });
                sendSessionMessage(sessionId, {
                    id: ++cdpRequestCounter,
                    method: "Runtime.addBinding",
                    params: { name: HOOK_BINDING_NAME },
                });
                probeSession(sessionId, 1);
                return;
            }
            if (pendingGetTargets.delete(parsed.id)) {
                const infos = parsed.result?.targetInfos;
                if (Array.isArray(infos)) {
                    for (const info of infos) {
                        maybeProbeTarget(info);
                    }
                }
                return;
            }
            const pending = pendingEvaluations.get(parsed.id);
            if (pending) {
                pendingEvaluations.delete(parsed.id);
                if (
                    pending.kind === "frame-install" ||
                    pending.kind === "frame-drain"
                ) {
                    handleFrameEvaluationResult(parsed, pending);
                    return;
                }
                handleEvaluationResult(parsed, pending);
                return;
            }
            // surface failures of the plumbing requests (Runtime.addBinding etc.)
            if (
                parsed.error &&
                typeof parsed.sessionId === "string" &&
                attachedTargets.has(parsed.sessionId)
            ) {
                logger.info(
                    `[hook] session request failed: ` +
                        `${parsed.error.message ?? JSON.stringify(parsed.error)}`,
                );
            }
        }
    };

    // the runtime closes the debug socket when no IDE is attached, so hook a
    // lightweight CDP client to the proxy as soon as the target miniapp shows
    // up; the same client probes and evaluates the hook in every JS context
    let hookCdpClient: WebSocket | null = null;
    const armHookCdpClient = () => {
        if (!hookCdpClient || hookCdpClient.readyState !== WebSocket.OPEN) {
            return;
        }
        // a new debug session (or a restarted miniapp) re-announces its
        // contexts; drop in-flight work and probe them again
        pendingEvaluations.clear();
        clearAllProbeTimers();
        clearAllJsProbeTimers();
        clearAllSessionProbeTimers();
        injectedContexts.clear();
        reprobeCount.clear();
        injectedJsContexts.clear();
        jsReprobeCount.clear();
        connectedJsContexts.clear();
        pendingAttaches.clear();
        attachedTargets.clear();
        probedTargets.clear();
        injectedSessions.clear();
        sessionReprobeCount.clear();
        pendingGetTargets.clear();
        hookCdpClient.send(
            JSON.stringify({ id: ++cdpRequestCounter, method: "Runtime.enable" }),
        );
        hookCdpClient.send(
            JSON.stringify({
                id: ++cdpRequestCounter,
                method: "Runtime.addBinding",
                params: { name: HOOK_BINDING_NAME },
            }),
        );
        hookCdpClient.send(
            JSON.stringify({ id: ++cdpRequestCounter, method: "Debugger.enable" }),
        );
        startTargetDiscovery();
        stopFrameChannel();
        startFrameChannel();
    };

    const startHookCdpClient = () => {
        if (hookCdpClient) {
            armHookCdpClient();
            return;
        }
        const client = new WebSocket(`ws://127.0.0.1:${options.cdpPort}`);
        hookCdpClient = client;
        client.on("open", () => {
            logger.info("[hook] cdp probe client connected");
            armHookCdpClient();
        });
        client.on("message", (data: Buffer) => {
            handleHookCdpMessage(data.toString());
        });
        client.on("error", (e) => {
            logger.error(`[hook] cdp probe client error: ${e}`);
        });
        client.on("close", () => {
            hookCdpClient = null;
            stopTargetDiscovery();
            stopFrameChannel();
            clearAllSessionProbeTimers();
            pendingAttaches.clear();
            attachedTargets.clear();
            probedTargets.clear();
            injectedSessions.clear();
            sessionReprobeCount.clear();
            pendingGetTargets.clear();
        });
    };

    const maybeProbe = (client: WebSocket) => {
        const state = clientStates.get(client);
        if (!state || state.probed) {
            return;
        }
        state.probed = true;
        targetMiniappClient = client;
        startHookCdpClient();
        // jscontexts announced before the client was matched as the target
        // still need to be probed
        for (const [jscontextId, name] of state.jsContexts) {
            logger.info(
                `[hook] probing known jscontext id=${jscontextId} name=${name}`,
            );
            probeJsContext(jscontextId, 1);
        }
    };

    const onMessage = (ws: WebSocket, message: ArrayBuffer) => {
        const clientState = clientStates.get(ws);
        if (clientState) {
            clientState.messageCount += 1;
        }
        if (options.debugMain) {
            logger.main_debug(
                `[miniapp] client received raw message (hex): ${bufferToHexString(message)}`,
            );
        }
        let unwrappedData: any = null;
        try {
            const decodedData =
                messageProto.mmbizwxadevremote.WARemoteDebug_DebugMessage.decode(
                    message,
                );
            unwrappedData = codex.unwrapDebugMessageData(decodedData);
            logger.main_debug(`[miniapp] [DEBUG] decoded data:`);
            logger.main_debug(unwrappedData);
        } catch (e) {
            // logger.error(`[miniapp] miniapp client err: ${e}`);
        }

        if (unwrappedData === null) {
            return;
        }

        if (clientState && !clientState.ready) {
            clientState.ready = true;
            if (rootNetworkOptions) {
                clientState.wxNetwork.replayEnable(rootNetworkOptions);
            }
        }

        if (clientState && clientState.messageCount === 1) {
            logger.info(
                `[hook] miniapp first message category=${unwrappedData.category} ` +
                    `data=${JSON.stringify(unwrappedData.data).slice(0, 200)}`,
            );
        }

        const state = clientStates.get(ws);
        const isTargetClient =
            state !== undefined &&
            options.hookAppId !== undefined &&
            state.appid === options.hookAppId;
        if (isTargetClient) {
            // the client talks as soon as it is ready, probe then
            maybeProbe(ws);
        }

        if (
            unwrappedData.category === "chromeDevtoolsResult" ||
            unwrappedData.category === "chromeDevtools"
        ) {
            const payload = unwrappedData.data.payload;
            const jscontextId = unwrappedData.data.jscontext_id;
            if (isTargetClient) {
                logCdpConsoleEvent(logger, payload, jscontextId);
                logCdpEventOnce(seenCdpEvents, logger, payload, jscontextId);
            }
            if (unwrappedData.category === "chromeDevtoolsResult") {
                const routedJsContextId =
                    typeof jscontextId === "string" ? jscontextId : "";
                if (
                    routedJsContextId !== "" &&
                    connectedJsContexts.has(routedJsContextId)
                ) {
                    // response/event of a jscontext we attached to directly:
                    // keep it in the hook channel instead of forwarding it to
                    // the IDE (which never issued the request)
                    handleHookCdpMessage(payload, true);
                } else {
                    // need to proxy to CDP client
                    if (!state?.wxNetwork.onEvent(payload)) {
                        debugMessageEmitter.emit("cdpmessage", payload);
                    }
                }
            }
            return;
        }

        if (!state) {
            return;
        }

        if (unwrappedData.category === "addJsContext") {
            // the miniapp connects right after OnLoadStart; fall back to the
            // pending appid in case the connection was established before the
            // frida event reached us
            if (
                state.appid === null &&
                pendingHookAppId &&
                Date.now() - pendingHookAppId.at <= HOOK_MATCH_TIMEOUT_MS
            ) {
                state.appid = pendingHookAppId.appid;
                logger.info(
                    `[hook] miniapp client matched appid ${state.appid}`,
                );
                maybeProbe(ws);
            }
            const contextId = String(unwrappedData.data.jscontext_id ?? "");
            const contextName = String(unwrappedData.data.jscontext_name ?? "");
            if (contextId) {
                state.jsContexts.set(contextId, contextName);
            }
            if (options.hookAppId) {
                logger.info(
                    `[hook] js context added: id=${contextId} name=${contextName}`,
                );
            } else {
                logger.main_debug(
                    `[miniapp] js context added: id=${contextId} name=${contextName}`,
                );
            }
            if (
                contextId &&
                options.hookAppId &&
                hookScript &&
                state.appid === options.hookAppId
            ) {
                probeJsContext(contextId, 1);
            }
        }

        if (unwrappedData.category === "removeJsContext") {
            const contextId = String(unwrappedData.data.jscontext_id ?? "");
            if (contextId) {
                state.jsContexts.delete(contextId);
                clearJsProbeTimer(contextId);
                injectedJsContexts.delete(contextId);
                connectedJsContexts.delete(contextId);
                jsReprobeCount.delete(contextId);
            }
        }
    };

    wss.on("connection", (ws: WebSocket, request: any) => {
        const clientId = ++miniappConnectionCounter;
        // logger.info(
        //     `[miniapp] miniapp client #${clientId} connected url=${JSON.stringify(request?.url ?? "")} ` +
        //         `headers=${JSON.stringify(request?.headers ?? {})}`,
        // );
        const state: DebugClientState = {
            appid: null,
            messageCount: 0,
            probed: false,
            ready: false,
            jsContexts: new Map<string, string>(),
            wxNetwork: new WxRequestNetwork(
                (message) => sendChromeDevtoolsMessage(ws, message, ""),
                (message) => debugMessageEmitter.emit("cdpmessage", message),
                requestDetails,
            ),
        };
        clientStates.set(ws, state);
        if (
            options.hookAppId &&
            pendingHookAppId &&
            pendingHookAppId.appid === options.hookAppId &&
            Date.now() - pendingHookAppId.at <= HOOK_MATCH_TIMEOUT_MS
        ) {
            state.appid = pendingHookAppId.appid;
            logger.info(
                `[hook] miniapp client matched appid ${state.appid}`,
            );
        }
        ws.on("message", (message: ArrayBuffer) => onMessage(ws, message));
        ws.on("error", (err) => {
            logger.error("[miniapp] miniapp client err:", err);
        });
        ws.on("close", (code: number, reason: Buffer) => {
            state.wxNetwork.close();
            clientStates.delete(ws);
            if (targetMiniappClient === ws) {
                // the debug connection is gone, so every jscontext it exposed
                // is gone as well
                targetMiniappClient = null;
                clearAllJsProbeTimers();
                clearAllSessionProbeTimers();
                injectedJsContexts.clear();
                connectedJsContexts.clear();
                jsReprobeCount.clear();
                pendingAttaches.clear();
                attachedTargets.clear();
                probedTargets.clear();
                injectedSessions.clear();
                sessionReprobeCount.clear();
                pendingGetTargets.clear();
                for (const [id, pending] of pendingEvaluations) {
                    if (
                        pending.jscontextId !== undefined ||
                        pending.sessionId !== undefined
                    ) {
                        pendingEvaluations.delete(id);
                    }
                }
            }
            logger.info(
                `[miniapp] miniapp client #${clientId} disconnected code=${code} ` +
                    `reason=${JSON.stringify(reason?.toString() ?? "")} ` +
                    `messages=${state.messageCount}`,
            );
        });
    });

    // Harness state across the OnLoadStart hook and the debug connection.
    hookEvents.on("loadStart", (event: MiniappLoadStartEvent) => {
        if (!options.hookAppId) {
            return;
        }
        if (!event.appid) {
            logger.info(
                `[hook] OnLoadStart without appid (scene: ${event.scene}), ignored`,
            );
            return;
        }
        logger.info(
            `[hook] OnLoadStart: appid=${event.appid}, scene=${event.scene}`,
        );
        if (event.appid !== options.hookAppId) {
            logger.info(
                `[hook] appid mismatch: got ${event.appid}, target ${options.hookAppId}`,
            );
            return;
        }

        pendingHookAppId = { appid: event.appid, at: Date.now() };
    });

    debugMessageEmitter.on(
        "proxymessage",
        (data: { message: string | Buffer; jscontext_id?: string; reply?: (response: string) => void }) => {
            const message = data.message.toString();
            if (!data.jscontext_id) {
                try {
                    const command = JSON.parse(message);
                    const details = requestDetails.reply(command);
                    const reply = data.reply;
                    if (details && reply) {
                        if (details instanceof Promise) {
                            void details.then(response => reply(JSON.stringify(response)));
                        } else {
                            reply(JSON.stringify(details));
                        }
                        return;
                    }
                    if (!command?.sessionId && command?.method === "Network.enable") {
                        rootNetworkOptions = command.params ?? {};
                    } else if (!command?.sessionId && command?.method === "Network.disable") {
                        rootNetworkOptions = undefined;
                    }
                } catch {
                    // Preserve the proxy's existing handling of non-CDP input.
                }
            }
            wss.clients.forEach((client) => {
                sendChromeDevtoolsMessage(
                    client,
                    message,
                    data.jscontext_id ?? "",
                );
                const state = clientStates.get(client);
                if (!data.jscontext_id && state?.ready) {
                    state.wxNetwork.onCommand(message);
                }
            });
        },
    );
    debugMessageEmitter.on("cdpidle", () => {
        rootNetworkOptions = undefined;
        for (const state of clientStates.values()) {
            state.wxNetwork.stopRecording();
        }
    });
    return wss;
};

const proxyServer = (options: CliOptions, logger: Logger): WebSocketServer => {
    const wss = new WebSocketServer({ port: options.cdpPort });
    logger.info(
        `[server] proxy server running on ws://localhost:${options.cdpPort}`,
    );
    logger.info(
        `[server] link: devtools://devtools/bundled/inspector.html?ws=127.0.0.1:${options.cdpPort}`,
    );

    wss.on("connection", (ws: WebSocket) => {
        logger.info("[cdp] CDP client connected");
        ws.on("message", (message) => {
            debugMessageEmitter.emit("proxymessage", {
                message,
                reply: (response: string) => {
                    if (ws.readyState === WebSocket.OPEN) {
                        ws.send(response);
                    }
                },
            });
        });
        ws.on("error", (err) => {
            logger.error("[cdp] CDP client err:", err);
        });
        ws.on("close", () => {
            logger.info("[cdp] CDP client disconnected");
            if (wss.clients.size === 0) {
                debugMessageEmitter.emit("cdpidle");
            }
        });
    });

    debugMessageEmitter.on("cdpmessage", (message: string) => {
        wss &&
            wss.clients.forEach((client) => {
                if (client.readyState === WebSocket.OPEN) {
                    // send CDP message to devtools
                    client.send(message);
                }
            });
    });
    return wss;
};

const autoDetectConfig = async (
    session: frida.Session,
    projectRoot: string,
    wmpfVersion: number,
): Promise<HookConfig> => {
    let detectorContent: string;
    try {
        detectorContent = (
            await promises.readFile(
                path.join(
                    projectRoot,
                    "frida/autodetect",
                    `${process.platform}.js`,
                ),
            )
        ).toString();
    } catch (e) {
        throw new Error("[frida] auto-detect script not found");
    }

    const detector = await session.createScript(detectorContent);
    const detectedConfig = new Promise<Omit<HookConfig, "Version">>(
        (resolve, reject) => {
            detector.message.connect((message: frida.Message) => {
                if (message.type === "error") {
                    reject(
                        new Error(
                            `[frida] auto-detect failed: ${message.description}`,
                        ),
                    );
                    return;
                }

                const payload = message.payload as {
                    type?: string;
                    config?: Omit<HookConfig, "Version">;
                    error?: string;
                };
                if (payload.type === "wmpf-offsets" && payload.config) {
                    resolve(payload.config);
                } else if (payload.type === "wmpf-offsets-error") {
                    reject(
                        new Error(
                            `[frida] auto-detect failed: ${payload.error ?? "unknown error"}`,
                        ),
                    );
                }
            });
        },
    );

    try {
        await detector.load();
        return { Version: wmpfVersion, ...(await detectedConfig) };
    } finally {
        await detector.unload();
    }
};

const fridaServer = async (
    options: CliOptions,
    logger: Logger,
): Promise<frida.Session> => {
    const localDevice = await frida.getLocalDevice();
    const { pid: wmpfPid, version: wmpfVersion } = await platform.findWmpfProcess()

    // attach to process
    const session = await localDevice.attach(wmpfPid);

    // find hook script
    const projectRoot = path.join(
        path.dirname(
            (require.main && require.main.filename) ||
                (process.mainModule && process.mainModule.filename) ||
                process.cwd(),
        ),
        "..",
    );
    let scriptContent: string | null = null;
    try {
        scriptContent = (
            await promises.readFile(path.join(projectRoot, "frida/hook.js"))
        ).toString();
    } catch (e) {
        throw new Error("[frida] hook script not found");
    }

    let configContent: string | null = null;
    if (options.autoDetect) {
        logger.info(`[frida] auto-detecting hook offsets...`);
        const config = await autoDetectConfig(session, projectRoot, wmpfVersion);
        configContent = JSON.stringify(config);
        logger.info(`[frida] detected hook offsets: ${configContent}`);
    } else {
        try {
            configContent = (
                await promises.readFile(
                    path.join(
                        projectRoot,
                        `frida/config/${process.platform}`,
                        `addresses.${wmpfVersion}.json`,
                    ),
                )
            ).toString();
            configContent = JSON.stringify(JSON.parse(configContent));
        } catch (e) {
            throw new Error(`[frida] version config not found: ${wmpfVersion}`);
        }
    }

    if (scriptContent === null || configContent === null) {
        throw new Error("[frida] unable to find hook script");
    }
    const fridaSource = scriptContent;

    const configObject = JSON.parse(configContent) as Record<string, unknown>;

    // frida/hook.js keeps the config inside a template literal, so the JSON
    // has to be escaped for that context: every `\n` produced by stringify
    // would otherwise turn into a real newline and break JSON.parse
    const buildScript = (config: Record<string, unknown>) => {
        const escapedConfig = JSON.stringify(config)
            .replace(/\\/g, "\\\\")
            .replace(/`/g, "\\`")
            .replace(/\$\{/g, "\\${");
        // use a replacer function so `$` in the config is literal
        return fridaSource.replace("@@CONFIG@@", () => escapedConfig);
    };

    const bindMessages = (script: frida.Script) => {
        script.message.connect((message: frida.Message) => {
            if (message.type === "error") {
                logger.error("[frida client]", message);
                return;
            }

            const payload = message.payload as any;
            if (payload && payload.type === "miniappLoadStart") {
                hookEvents.emit("loadStart", payload as MiniappLoadStartEvent);
                return;
            }

            logger.frida_debug("[frida client]", message.payload);
        });
    };

    const script = await session.createScript(buildScript(configObject));
    bindMessages(script);
    await script.load();
    logger.info(
        `[frida] script loaded, WMPF version: ${wmpfVersion}, pid: ${wmpfPid}`,
    );
    logger.info(`[frida] you can now open any miniapps`);
    return session;
};

const main = async () => {
    const options = parse_cli_options();
    const logger = create_logger(options);

    let hookScript: string | null = null;
    if (options.hookScript) {
        try {
            hookScript = await promises.readFile(
                path.resolve(options.hookScript),
                "utf8",
            );
        } catch (e) {
            throw new Error(`[main] unable to read hook script: ${e}`);
        }
        if (hookScript.trim().length === 0) {
            throw new Error("[main] hook script is empty");
        }
        logger.info(
            `[hook] will inject ${options.hookScript} into appid ${options.hookAppId}`,
        );
    }

    const debugWss = debugServer(options, logger, hookScript);
    const proxyWss = proxyServer(options, logger);
    const fridaSession = await fridaServer(options, logger);

    process.on("SIGINT", async () => {
        logger.info("[server] shutting down...");
        debugWss.close();
        proxyWss.close();
        await fridaSession.detach();
        process.exit(0);
    });
};

(async () => {
    await main();
})();
