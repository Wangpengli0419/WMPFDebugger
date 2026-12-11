import { STATUS_CODES } from "node:http";
import { uptime } from "node:os";
import {
    getPreviewResourceInfo,
    makeInitiator,
    makeResourceTiming,
    RequestDetailsStore,
    ResponseContent,
    SYNTHETIC_ID,
} from "./wx-network-details";

const MAX_NATIVE_REQUESTS = 1024;
const POLL_INTERVAL_MS = 500;
const COMMAND_TIMEOUT_MS = 4000;
const MAX_PREVIEW_BYTES = 8 * 1024 * 1024;
const PREVIEW_CHUNK_CHARACTERS = 256 * 1024;
const PREVIEW_TIMEOUT_MS = 15000;
const OBSERVER_STATE = "wmpfdebugger.wx-network-preview";
const GAME_FRAMES = 'iframe[name="gameContext"], iframe[name="mainContext"]';
let commandId = 2_000_000_000;
let requestId = 0;

type Headers = Record<string, string>;
type WxNetworkApi = "request" | "downloadFile";
type PreviewBodyRef = { key: string; characters: number };
type PreviewBodyState = { previewBodies: Map<string, string> };

type RequestReport = {
    api?: WxNetworkApi;
    url: string;
    method: string;
    started: number;
    finished: number;
    requestHeaders: Headers;
    stack?: string;
    headersAt?: number;
    profile?: Record<string, number>;
    postData?: string;
    responseBody?: ResponseContent;
    previewBody?: PreviewBodyRef;
    status?: number;
    responseHeaders?: Headers;
    error?: string;
};

type RequestOptions = {
    url?: string;
    method?: string;
    header?: unknown;
    data?: unknown;
    filePath?: string;
    success?: (...args: any[]) => unknown;
    fail?: (...args: any[]) => unknown;
};

type WxRequest = (options: RequestOptions, ...args: unknown[]) => unknown;
type HeaderListener = (event: { header?: unknown }) => void;
type NetworkTask = {
    onHeadersReceived?: (listener: HeaderListener) => void;
    offHeadersReceived?: (listener: HeaderListener) => void;
};
type RuntimeScope = {
    wx?: object;
    document?: {
        querySelectorAll(selector: string): ArrayLike<{ contentWindow?: RuntimeScope }>;
    };
    [key: string | symbol]: unknown;
};

// Serialized and evaluated in the target. Keep this function self-contained.
function readWxRequests(drain: boolean, stateName: string, frameSelector: string, maxPreviewBytes: number) {
    const root = globalThis as unknown as RuntimeScope;
    const stateKey = Symbol.for(stateName);
    const callKey = Symbol.for("wmpfdebugger.observed-wx-call");
    const maxBodySize = 256 * 1024;
    const maxQueuedCharacters = 1024 * 1024;
    type ObserverState = PreviewBodyState & {
        wrapped: WeakMap<WxRequest, WxRequest>;
        downloadWrapped?: WeakMap<WxRequest, WxRequest>;
        aliases: WeakMap<object, object>;
        reports: RequestReport[];
        activeUntil: number;
        queuedCharacters: number;
        previewCharacters: number;
    };
    const state = (root[stateKey] ??= {
        wrapped: new WeakMap(),
        aliases: new WeakMap(),
        reports: [],
        activeUntil: 0,
        queuedCharacters: 0,
        previewBodies: new Map(),
        previewCharacters: 0,
    }) as ObserverState;
    state.activeUntil = Date.now() + 3000;
    const aliases = state.aliases;
    const downloadWrapped = (state.downloadWrapped ??= new WeakMap());

    const detailCharacters = (report: RequestReport) =>
        (report.responseBody?.body.length ?? 0) + (report.postData?.length ?? 0);

    // The last PNG signature byte allows four Base64 values when image data follows it.
    const hasPngSignature = (body?: ResponseContent): body is ResponseContent =>
        body?.base64Encoded === true && /^iVBORw0KGg[opqr]/.test(body.body);

    const fromFileBase64 = (data: unknown, bytes: number): ResponseContent | undefined => {
        if (typeof data !== "string" || data.length !== Math.ceil(bytes / 3) * 4) {
            return undefined;
        }
        const padding = data.endsWith("==") ? 2 : data.endsWith("=") ? 1 : 0;
        return data.length * 3 / 4 - padding === bytes ? { body: data, base64Encoded: true } : undefined;
    };

    const stagePreview = (report: RequestReport) => {
        const body = report.responseBody;
        if (!hasPngSignature(body)) {
            return;
        }
        const characters = body.body.length;
        const budget = maxPreviewBytes * 2;
        while (state.previewBodies.size >= 128 || state.previewCharacters + characters > budget) {
            const oldest = state.previewBodies.entries().next().value;
            if (!oldest) {
                return;
            }
            state.previewBodies.delete(oldest[0]);
            state.previewCharacters -= oldest[1].length;
        }
        const key = `${Date.now()}-${Math.random().toString(36).slice(2)}`;
        state.previewBodies.set(key, body.body);
        state.previewCharacters += characters;
        report.previewBody = { key, characters };
        delete report.responseBody;
    };

    const enqueue = (report: RequestReport) => {
        try {
            if (state.reports.length >= 256) {
                state.queuedCharacters -= detailCharacters(state.reports.shift()!);
            }
            const body = report.responseBody;
            if ((body?.base64Encoded && body.body.length > Math.ceil(maxBodySize / 3) * 4) ||
                state.queuedCharacters + detailCharacters(report) > maxQueuedCharacters) {
                stagePreview(report);
                delete report.responseBody;
            }
            if (state.queuedCharacters + detailCharacters(report) > maxQueuedCharacters) {
                delete report.responseBody;
                delete report.postData;
            }
            state.reports.push(report);
            state.queuedCharacters += detailCharacters(report);
        } catch {
            // Capture must not change the request outcome.
        }
    };

    const base64 = (bytes: Uint8Array) => {
        const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        const parts: string[] = [];
        let text = "";
        for (let offset = 0; offset < bytes.length; offset += 3) {
            const value = (bytes[offset] << 16) | ((bytes[offset + 1] ?? 0) << 8) | (bytes[offset + 2] ?? 0);
            text += alphabet[value >>> 18] + alphabet[(value >>> 12) & 63];
            text += offset + 1 < bytes.length ? alphabet[(value >>> 6) & 63] : "=";
            text += offset + 2 < bytes.length ? alphabet[value & 63] : "=";
            if (text.length >= 8192) {
                parts.push(text);
                text = "";
            }
        }
        return parts.length ? parts.join("") + text : text;
    };

    const responseBody = (data: unknown): ResponseContent | undefined => {
        if (typeof data === "string") {
            return data.length <= maxBodySize ? { body: data, base64Encoded: false } : undefined;
        }
        if (ArrayBuffer.isView(data) || Object.prototype.toString.call(data) === "[object ArrayBuffer]") {
            const view = ArrayBuffer.isView(data)
                ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
                : new Uint8Array(data as ArrayBuffer);
            const png = view[0] === 137 && view[1] === 80 && view[2] === 78 && view[3] === 71 &&
                view[4] === 13 && view[5] === 10 && view[6] === 26 && view[7] === 10;
            return view.byteLength <= (png ? maxPreviewBytes : maxBodySize)
                ? { body: base64(view), base64Encoded: true } : undefined;
        }
        if (data !== undefined) {
            const text = JSON.stringify(data);
            if (typeof text === "string" && text.length <= maxBodySize) {
                return { body: text, base64Encoded: false };
            }
        }
        return undefined;
    };

    const readDownload = (wx: object, path: unknown, report: RequestReport) => {
        if (typeof path !== "string" || !path) {
            enqueue(report);
            return;
        }
        let done = false;
        let timeout: ReturnType<typeof setTimeout> | undefined;
        const finish = (body?: ResponseContent) => {
            if (!done) {
                done = true;
                if (timeout !== undefined) {
                    clearTimeout(timeout);
                }
                enqueue({ ...report, responseBody: body });
            }
        };
        try {
            const fs = Reflect.get(wx, "getFileSystemManager").call(wx);
            const size = fs.statSync(path).size;
            const mimeType = Object.entries(report.responseHeaders ?? {}).find(
                ([name]) => name.toLowerCase() === "content-type",
            )?.[1].split(";", 1)[0].trim().toLowerCase();
            const possiblePng = mimeType === "image/png" || /\.png$/i.test(report.url.split(/[?#]/, 1)[0]);
            if (!Number.isInteger(size) || size < 0 || size > maxPreviewBytes) {
                finish();
                return;
            }
            if (size === 0) {
                finish({ body: "", base64Encoded: true });
                return;
            }
            if (typeof setTimeout === "function") {
                timeout = setTimeout(() => finish(), size > maxBodySize ? 4000 : 1500);
            }
            const read = (length: number, onRead: (body?: ResponseContent) => void) => {
                try {
                    fs.readFile({
                        filePath: path,
                        encoding: "base64",
                        length,
                        success(result: { data?: unknown }) {
                            if (!done) {
                                onRead(fromFileBase64(result?.data, length));
                            }
                        },
                        fail: () => finish(),
                    });
                } catch {
                    finish();
                }
            };
            const readBody = () => read(size, body =>
                finish(size <= maxBodySize || hasPngSignature(body) ? body : undefined));
            if (size <= maxBodySize || possiblePng) {
                readBody();
            } else {
                // A CDN may return a PNG at a URL without a file extension.
                read(8, body => hasPngSignature(body) ? readBody() : finish());
            }
        } catch {
            finish();
        }
    };

    const readProfile = (input: unknown) => {
        if (!input || typeof input !== "object") {
            return undefined;
        }
        const result: Record<string, number> = {};
        for (const key of ["domainLookUpStart", "domainLookUpEnd", "connectStart", "connectEnd",
            "SSLconnectionStart", "SSLconnectionEnd", "requestStart", "responseStart"]) {
            const value = Reflect.get(input, key);
            if (typeof value === "number" && Number.isFinite(value)) {
                result[key] = value;
            }
        }
        return result;
    };

    const headers = (source: unknown): Headers => {
        const result: Headers = Object.create(null);
        if (source && typeof source === "object") {
            try {
                for (const [key, value] of Object.entries(source)) {
                    if (typeof value === "string" || typeof value === "number") {
                        result[key] = String(value);
                    } else if (Array.isArray(value) && value.every(item => typeof item === "string")) {
                        result[key] = value.join("\n");
                    }
                }
            } catch {
                // A host object's headers can be unavailable in its callback realm.
            }
        }
        return result;
    };

    const isObserved = (value: unknown, api: WxNetworkApi): boolean => {
        if (typeof value !== "function") {
            return false;
        }
        const marker = Object.getOwnPropertyDescriptor(value, stateKey)?.value;
        return marker === api || (api === "request" && marker === true);
    };

    const wrap = (original: WxRequest, api: WxNetworkApi, owner: object): WxRequest => {
        if (isObserved(original, api)) {
            return original;
        }
        const wrapped = api === "downloadFile" ? downloadWrapped : state.wrapped;
        const installed = wrapped.get(original);
        if (installed) {
            return installed;
        }
        const observed: WxRequest = function (this: unknown, options, ...args) {
            const receiver = this && typeof this === "object" ? aliases.get(this) ?? this : this;
            if (!options || typeof options !== "object" || Date.now() > state.activeUntil) {
                return Reflect.apply(original, receiver, [options, ...args]);
            }

            let forwarded: RequestOptions;
            let report: RequestReport | undefined;
            try {
                const alreadyObserved = Object.getOwnPropertyDescriptor(options, callKey)?.value === true;
                forwarded = alreadyObserved ? options : { ...options };
                if (!alreadyObserved && typeof forwarded.url === "string" && /^https?:\/\//i.test(forwarded.url)) {
                    let stack: string | undefined;
                    try {
                        const trace = new Error().stack;
                        stack = typeof trace === "string" ? trace.slice(0, 6000) : undefined;
                    } catch {
                        // A game may override Error stack formatting.
                    }
                    const method = api === "downloadFile" ? "GET" : (forwarded.method || "GET").toUpperCase();
                    const requestHeaders = headers(forwarded.header);
                    report = {
                        api,
                        url: forwarded.url,
                        method,
                        requestHeaders,
                        stack,
                        postData: method !== "GET" && method !== "HEAD" &&
                            typeof forwarded.data === "string" && forwarded.data.length <= maxBodySize
                            ? forwarded.data : undefined,
                        started: Date.now(),
                        finished: 0,
                    };
                    Object.defineProperty(forwarded, callKey, { value: true });
                }
            } catch {
                return Reflect.apply(original, receiver, [options, ...args]);
            }
            if (!report) {
                return Reflect.apply(original, receiver, [options, ...args]);
            }

            let reported = false;
            let headersAt: number | undefined;
            let receivedHeaders: Headers | undefined;
            let removeHeadersListener: (() => void) | undefined;
            const finish = (outcome: Partial<RequestReport>, path?: unknown) => {
                if (reported) {
                    return;
                }
                reported = true;
                const finished = Date.now();
                try {
                    removeHeadersListener?.();
                } catch {
                    // The native task may already have released its listeners.
                }
                const result = { ...report!, headersAt, finished, ...outcome };
                if (api === "downloadFile" && typeof path === "string") {
                    readDownload(owner, path, result);
                } else {
                    enqueue(result);
                }
            };

            const { success, fail } = forwarded;
            forwarded.success = function (this: unknown, ...values: any[]) {
                try {
                    const finished = Date.now();
                    const response = values[0];
                    const status = response?.statusCode;
                    const outcome: Partial<RequestReport> = { status, finished };
                    let path: unknown;
                    try {
                        outcome.responseHeaders = { ...receivedHeaders, ...headers(response?.header) };
                    } catch {
                        outcome.responseHeaders = receivedHeaders;
                    }
                    try {
                        outcome.profile = readProfile(response?.profile);
                    } catch {
                        // The runtime may not expose a performance profile.
                    }
                    try {
                        if (api === "downloadFile") {
                            path = response?.tempFilePath || response?.filePath || forwarded.filePath;
                        } else {
                            outcome.responseBody = responseBody(response?.data);
                        }
                    } catch {
                        // Still report the status if the response body is unavailable.
                    }
                    finish(outcome, path);
                } catch {
                    // Let the original callback run even if its result cannot be read.
                }
                return typeof success === "function" ? success.apply(this, values) : undefined;
            };
            forwarded.fail = function (this: unknown, ...values: any[]) {
                try {
                    finish({ error: String(values[0]?.errMsg || "wx." + api + " failed") });
                } catch {
                    // Let the original callback handle the failure.
                }
                return typeof fail === "function" ? fail.apply(this, values) : undefined;
            };
            try {
                const task = Reflect.apply(original, receiver, [forwarded, ...args]) as NetworkTask | undefined;
                if (!reported && task) {
                    try {
                        const off = task.offHeadersReceived;
                        if (typeof task.onHeadersReceived === "function" && typeof off === "function") {
                            const listener: HeaderListener = (event) => {
                                try {
                                    headersAt ??= Date.now();
                                    receivedHeaders = headers(event?.header);
                                } catch {
                                    // The response status is still available from success.
                                }
                            };
                            removeHeadersListener = () => off.call(task, listener);
                            task.onHeadersReceived(listener);
                        }
                    } catch {
                        // Headers are optional. Keep the original download task.
                    }
                }
                return task;
            } catch (error) {
                finish({ error: "wx." + api + " threw before completion" });
                throw error;
            }
        };
        Object.defineProperty(observed, stateKey, { value: api });
        wrapped.set(original, observed);
        return observed;
    };

    const installMethod = (wx: object, api: WxNetworkApi): boolean => {
        const original = Reflect.get(wx, api);
        if (typeof original !== "function" || isObserved(original, api)) {
            return true;
        }
        const descriptor = Object.getOwnPropertyDescriptor(wx, api);
        if (!descriptor) {
            return false;
        }
        const get = descriptor.get;
        if (descriptor.value === original && (descriptor.writable || descriptor.configurable)) {
            Object.defineProperty(wx, api, { ...descriptor, value: wrap(original, api, wx) });
        } else if (descriptor.configurable && get) {
            Object.defineProperty(wx, api, {
                ...descriptor,
                get(this: unknown) {
                    const value = Reflect.apply(get, this, []);
                    return typeof value === "function" ? wrap(value, api, wx) : value;
                },
            });
        } else {
            return false;
        }
        if (isObserved(Reflect.get(wx, api), api)) {
            return true;
        }
        Object.defineProperty(wx, api, descriptor);
        return false;
    };

    const install = (scope: RuntimeScope): boolean => {
        try {
            const wx = scope.wx;
            if (!wx) {
                return false;
            }
            const apis: WxNetworkApi[] = ["request", "downloadFile"];
            const remaining = apis.filter(api => !installMethod(wx, api));
            if (!remaining.length) {
                return true;
            }

            // Some game runtimes expose wx through a Proxy whose get trap
            // generates functions without reading the descriptor.
            const globalDescriptor = Object.getOwnPropertyDescriptor(scope, "wx");
            if (globalDescriptor?.value === wx && (globalDescriptor.writable || globalDescriptor.configurable)) {
                const proxy = new Proxy(wx, {
                    get(target, key) {
                        const value = Reflect.get(target, key, target);
                        if ((key !== "request" && key !== "downloadFile") || typeof value !== "function") {
                            return value;
                        }
                        const own = Object.getOwnPropertyDescriptor(target, key);
                        if (own?.configurable === false && own.writable === false) {
                            return value;
                        }
                        return wrap(value, key, target);
                    },
                });
                aliases.set(proxy, aliases.get(wx) ?? wx);
                Object.defineProperty(scope, "wx", { ...globalDescriptor, value: proxy });
                let installed = false;
                try {
                    installed = scope.wx === proxy &&
                        remaining.some(api => isObserved(Reflect.get(proxy, api), api));
                    return installed;
                } finally {
                    if (!installed && scope.wx === proxy) {
                        Object.defineProperty(scope, "wx", globalDescriptor);
                    }
                }
            }
        } catch {
            // The frame can still be loading or belong to a different origin.
        }
        return false;
    };

    const scopes = [root];
    try {
        const frames = root.document?.querySelectorAll(frameSelector);
        for (const frame of Array.from(frames ?? [])) {
            if (frame.contentWindow) {
                scopes.push(frame.contentWindow);
            }
        }
    } catch {
        // The game realm may expose a restricted document object.
    }
    const reports: RequestReport[] = [];
    let batchCharacters = 0;
    for (const scope of scopes) {
        try {
            install(scope);
            const observer = scope[stateKey] as ObserverState | undefined;
            if (observer) {
                observer.activeUntil = state.activeUntil;
                if (drain) {
                    while (observer.reports.length > 0 && reports.length < 32) {
                        const cost = detailCharacters(observer.reports[0]);
                        if (reports.length && batchCharacters + cost > 768 * 1024) {
                            break;
                        }
                        reports.push(observer.reports.shift()!);
                        observer.queuedCharacters -= cost;
                        batchCharacters += cost;
                    }
                }
            }
        } catch {
            // A frame can navigate or change origin between discovery and access.
        }
    }
    return reports;
}

const observerSource = (drain: boolean) =>
    "(" + readWxRequests.toString() + ")(..." +
    JSON.stringify([drain, OBSERVER_STATE, GAME_FRAMES, MAX_PREVIEW_BYTES]) + ");\n"
    + "//# sourceURL=wmpf-wx-request-network.js";
const drainSource = observerSource(true);
const preloadSource = observerSource(false);

// Read a slice from the same game realm used by the corresponding drain.
function readPreviewChunk(stateName: string, frameSelector: string, key: string, offset: number, length: number) {
    const root = globalThis as unknown as RuntimeScope;
    const stateKey = Symbol.for(stateName);
    const read = (scope?: RuntimeScope) => {
        try {
            return (scope?.[stateKey] as PreviewBodyState | undefined)?.previewBodies?.get(key)?.slice(offset, offset + length);
        } catch {
            return undefined;
        }
    };
    const local = read(root);
    if (local !== undefined) {
        return local;
    }
    for (const frame of Array.from(root.document?.querySelectorAll(frameSelector) ?? [])) {
        const chunk = read(frame.contentWindow);
        if (chunk !== undefined) {
            return chunk;
        }
    }
    return undefined;
}

type CdpMessage = {
    id?: number;
    method?: string;
    sessionId?: string;
    params?: Record<string, any>;
    result?: { result?: { value?: unknown } };
};

type NativeRequest = { url: string; method: string; start: number; matched: boolean };
type Stream = {
    enabled: boolean;
    paused: boolean;
    recordingSince: number;
    preloaded: boolean;
    contexts: Set<number>;
    scripts: Map<string, string>;
    nativeRequests: NativeRequest[];
};
type PendingCommand = {
    sessionId?: string;
    contextId?: number;
    drain: boolean;
    sentAt: number;
    onValue?: (value: unknown) => void;
};

const normalizeUrl = (value: string): string => {
    const parsed = new URL(value);
    parsed.hash = "";
    return parsed.href;
};

export class WxRequestNetwork {
    private readonly streams = new Map<string | undefined, Stream>();
    private readonly pendingCommands = new Map<number, PendingCommand>();
    private clock = { wall: Date.now(), ticks: uptime() };
    private timer?: NodeJS.Timeout;
    private closed = false;

    constructor(
        private readonly sendToTarget: (message: string) => void,
        private readonly sendToFrontend: (message: string) => void,
        private readonly details = new RequestDetailsStore(),
    ) {}

    private stream(sessionId?: string): Stream {
        let stream = this.streams.get(sessionId);
        if (!stream) {
            stream = {
                enabled: false,
                paused: false,
                recordingSince: 0,
                preloaded: false,
                contexts: new Set(),
                scripts: new Map(),
                nativeRequests: [],
            };
            this.streams.set(sessionId, stream);
        }
        return stream;
    }

    private send(
        sessionId: string | undefined,
        method: string,
        params: object,
        observation?: Pick<PendingCommand, "contextId" | "drain" | "onValue">,
    ) {
        const id = --commandId;
        this.pendingCommands.set(id, {
            sessionId, drain: false, sentAt: Date.now(), ...observation,
        });
        this.sendToTarget(JSON.stringify({ id, sessionId, method, params }));
        return id;
    }

    private poll() {
        const now = Date.now();
        for (const [id, pending] of this.pendingCommands) {
            if (now - pending.sentAt >= COMMAND_TIMEOUT_MS) {
                this.pendingCommands.delete(id);
            }
        }
        let enabled = false;
        for (const [sessionId, stream] of this.streams) {
            if (!stream.enabled) {
                continue;
            }
            enabled = true;
            if (stream.paused) {
                continue;
            }
            const waiting = new Set(
                Array.from(this.pendingCommands.values())
                    .filter(request => request.drain && request.sessionId === sessionId)
                    .map(request => request.contextId),
            );
            for (const contextId of [undefined, ...stream.contexts]) {
                if (!waiting.has(contextId)) {
                    this.send(sessionId, "Runtime.evaluate", {
                        expression: drainSource,
                        contextId,
                        silent: true,
                        returnByValue: true,
                    }, { contextId, drain: true });
                }
            }
        }
        if (!enabled) {
            this.stopPolling();
        }
    }

    private enable(sessionId?: string) {
        const stream = this.stream(sessionId);
        if (!stream.enabled) {
            stream.enabled = true;
            stream.recordingSince = Date.now();
        }
        if (!stream.preloaded) {
            stream.preloaded = true;
            this.send(sessionId, "Runtime.enable", {});
            this.send(sessionId, "Page.addScriptToEvaluateOnNewDocument", {
                source: preloadSource,
                runImmediately: true,
            });
        }
        this.timer ??= setInterval(() => this.poll(), POLL_INTERVAL_MS);
        this.poll();
    }

    replayEnable(params: object) {
        this.send(undefined, "Network.enable", params);
        this.enable();
    }

    private stopPolling() {
        clearInterval(this.timer);
        this.timer = undefined;
    }

    stopRecording() {
        for (const stream of this.streams.values()) {
            stream.enabled = false;
        }
        this.stopPolling();
    }

    close() {
        this.closed = true;
        this.stopPolling();
        this.streams.clear();
        for (const pending of this.pendingCommands.values()) {
            pending.onValue?.(undefined);
        }
        this.pendingCommands.clear();
    }

    onCommand(message: string) {
        let command: CdpMessage;
        try {
            command = JSON.parse(message);
        } catch {
            return;
        }
        const method = command?.method;
        const sessionId = command?.sessionId || undefined;
        if (method === "Network.enable") {
            this.enable(sessionId);
        } else if (method === "Network.disable") {
            this.stream(sessionId).enabled = false;
            if (![...this.streams.values()].some(stream => stream.enabled)) {
                this.stopPolling();
            }
        }
    }

    // True means this message belongs to the observer and should not reach DevTools.
    onEvent(message: string): boolean {
        // Ignore large screenshots, console logs and other unrelated messages.
        if (typeof message !== "string" ||
            !/"id"\s*:|"method"\s*:\s*"(?:Network\.|Runtime\.(?:executionContext|consoleAPICalled)|Target\.detachedFromTarget|Debugger\.(?:paused|resumed|scriptParsed))/.test(message.slice(0, 256))) {
            return false;
        }

        let event: CdpMessage;
        try {
            event = JSON.parse(message);
        } catch {
            return false;
        }
        const pending = typeof event?.id === "number" ? this.pendingCommands.get(event.id) : undefined;
        if (pending) {
            this.pendingCommands.delete(event.id!);
            const reports = event.result?.result?.value;
            pending.onValue?.(reports);
            if (pending.drain && Array.isArray(reports)) {
                for (const report of reports) {
                    this.onReport(pending.sessionId, pending.contextId, report);
                }
            }
            return true;
        }

        const { method, params } = event ?? {};
        const sessionId = event?.sessionId || undefined;
        if (method === "Debugger.paused" || method === "Debugger.resumed") {
            this.stream(sessionId).paused = method === "Debugger.paused";
            if (method === "Debugger.resumed" && this.timer) {
                this.poll();
            }
            return false;
        }
        if (!params) {
            return false;
        }
        if (method === "Target.detachedFromTarget") {
            this.streams.delete(params.sessionId);
        } else if (method === "Debugger.scriptParsed" && typeof params.url === "string" &&
            params.url && typeof params.scriptId === "string") {
            this.stream(sessionId).scripts.set(params.url, params.scriptId);
        } else if (method === "Runtime.executionContextCreated") {
            const context = params.context;
            // Runtime creates additional isolated contexts for DevTools itself.
            if (typeof context?.id === "number" && context.auxData?.isDefault !== false) {
                this.stream(sessionId).contexts.add(context.id);
            }
        } else if (method === "Runtime.consoleAPICalled" && typeof params.executionContextId === "number") {
            // A late DevTools connection may not receive existing WMPF contexts.
            this.stream(sessionId).contexts.add(params.executionContextId);
        } else if (method === "Runtime.executionContextDestroyed") {
            this.stream(sessionId).contexts.delete(params.executionContextId);
        } else if (method === "Runtime.executionContextsCleared") {
            const stream = this.stream(sessionId);
            stream.contexts.clear();
            stream.scripts.clear();
        } else if (method?.startsWith("Network.")) {
            if (typeof params.timestamp === "number") {
                this.clock = { wall: Date.now(), ticks: params.timestamp };
            }
            if (method === "Network.requestWillBeSent" &&
                typeof params.wallTime === "number" &&
                !String(params.requestId).startsWith(SYNTHETIC_ID) &&
                typeof params.request?.url === "string" &&
                typeof params.request?.method === "string") {
                const requests = this.stream(sessionId).nativeRequests;
                requests.push({
                    url: params.request.url,
                    method: params.request.method,
                    start: params.wallTime * 1000,
                    matched: false,
                });
                if (requests.length > MAX_NATIVE_REQUESTS) {
                    requests.shift();
                }
            }
        }
        return false;
    }

    private onReport(sessionId: string | undefined, contextId: number | undefined, report: RequestReport) {
        const stream = this.streams.get(sessionId);
        if (!stream?.enabled) {
            return;
        }

        let url: string;
        try {
            if (!report || typeof report.url !== "string" || !/^https?:\/\//i.test(report.url) ||
                typeof report.method !== "string" || !/^[A-Z]+$/.test(report.method) ||
                !Number.isFinite(report.started) || !Number.isFinite(report.finished) ||
                report.finished < report.started || report.finished < stream.recordingSince ||
                !(Number.isInteger(report.status) || typeof report.error === "string")) {
                return;
            }
            url = normalizeUrl(report.url);
        } catch {
            return;
        }

        // Match native starts once so concurrent identical calls count separately.
        let native: NativeRequest | undefined;
        let nearest = Infinity;
        for (const item of stream.nativeRequests) {
            const distance = Math.abs(item.start - report.started);
            if (!item.matched && item.url === url && item.method === report.method &&
                distance <= 100 && item.start <= report.finished + 10 && distance < nearest) {
                nearest = distance;
                native = item;
            }
        }
        if (native) {
            native.matched = true;
            return;
        }
        this.emitReport(sessionId, contextId, stream, { ...report, url });
    }

    private async getPreviewBody(sessionId: string | undefined, contextId: number | undefined, ref: PreviewBodyRef) {
        const chunks: string[] = [];
        const deadline = Date.now() + PREVIEW_TIMEOUT_MS;
        for (let offset = 0; offset < ref.characters; offset += PREVIEW_CHUNK_CHARACTERS) {
            const wait = Math.min(deadline - Date.now(), COMMAND_TIMEOUT_MS);
            if (this.closed || !this.streams.has(sessionId) || wait <= 0) {
                return undefined;
            }
            const length = Math.min(PREVIEW_CHUNK_CHARACTERS, ref.characters - offset);
            const expression = "(" + readPreviewChunk.toString() + ")(..." +
                JSON.stringify([OBSERVER_STATE, GAME_FRAMES, ref.key, offset, length]) + ");\n" +
                "//# sourceURL=wmpf-wx-network-preview.js";
            const chunk = await new Promise<unknown>(resolve => {
                let timeout: NodeJS.Timeout | undefined;
                const id = this.send(sessionId, "Runtime.evaluate", {
                    expression, contextId, silent: true, returnByValue: true,
                }, {
                    contextId, drain: false,
                    onValue(value) {
                        clearTimeout(timeout);
                        resolve(value);
                    },
                });
                if (this.pendingCommands.has(id)) {
                    timeout = setTimeout(() => {
                        this.pendingCommands.delete(id);
                        resolve(undefined);
                    }, wait);
                }
            });
            if (typeof chunk !== "string" || chunk.length !== length) {
                return undefined;
            }
            chunks.push(chunk);
        }
        return { body: chunks.join(""), base64Encoded: true };
    }

    private emitReport(sessionId: string | undefined, contextId: number | undefined, stream: Stream, report: RequestReport) {
        const id = SYNTHETIC_ID + ++requestId;
        const ref = report.previewBody;
        const hasPreview = typeof ref?.key === "string" && /^\d+-[a-z0-9]*$/.test(ref.key) &&
            Number.isInteger(ref.characters) && ref.characters > 0 && ref.characters % 4 === 0 &&
            ref.characters <= Math.ceil(MAX_PREVIEW_BYTES / 3) * 4;
        const responseHeaders = report.responseHeaders ?? {};
        const contentType = Object.entries(responseHeaders).find(
            ([key, value]) => key.toLowerCase() === "content-type" && typeof value === "string",
        )?.[1];
        const { type, mimeType } = getPreviewResourceInfo(report.api, contentType, report.responseBody, hasPreview);
        const toTicks = (wall: number) =>
            Math.max(0, this.clock.ticks + (wall - this.clock.wall) / 1000);
        const started = toTicks(report.started);
        const finished = Math.max(started, toTicks(report.finished));
        const { timing, responseAt } = makeResourceTiming(
            report.started, report.finished, report.headersAt, report.profile, toTicks,
        );
        this.details.remember(id, {
            responseBody: report.responseBody,
            postData: report.postData,
            readResponseBody: hasPreview ? () => this.getPreviewBody(sessionId, contextId, ref) : undefined,
        });
        const emit = (method: string, params: object) => {
            this.sendToFrontend(JSON.stringify({ sessionId, method, params }));
        };
        emit("Network.requestWillBeSent", {
            requestId: id,
            loaderId: "",
            documentURL: "",
            request: {
                url: report.url,
                method: report.method,
                headers: report.requestHeaders ?? {},
                hasPostData: typeof report.postData === "string",
                initialPriority: "Medium",
                referrerPolicy: "no-referrer",
            },
            timestamp: started,
            wallTime: report.started / 1000,
            initiator: makeInitiator(typeof report.stack === "string" ? report.stack : undefined, stream.scripts),
            redirectHasExtraInfo: false,
            type,
        });
        if (typeof report.status !== "number") {
            emit("Network.loadingFailed", {
                requestId: id, timestamp: finished, type, errorText: report.error,
            });
            return;
        }
        emit("Network.responseReceived", {
            requestId: id,
            loaderId: "",
            timestamp: toTicks(responseAt),
            type,
            hasExtraInfo: false,
            response: {
                url: report.url,
                status: report.status,
                statusText: STATUS_CODES[report.status] ?? "",
                headers: responseHeaders,
                mimeType,
                charset: "",
                connectionReused: false,
                connectionId: 0,
                encodedDataLength: 0,
                timing,
                securityState: "unknown",
            },
        });
        emit("Network.loadingFinished", { requestId: id, timestamp: finished, encodedDataLength: 0 });
    }
}
