/**
 * WMPF 小游戏逻辑层注入脚本（ES6）
 *
 * 同一个脚本会被投放到不同的运行层，需要同时兼容：
 *   1. gameContext iframe —— Laya / Cocos 等浏览器引擎小游戏的本体逻辑
 *   2. wxlib worker       —— worker 形态的小游戏运行时
 *   3. AppService 逻辑层   —— 兜底
 *
 * 二次开发：
 *   - emit(text)：回传一行日志到调试进程
 *   - patch(owner, name, label)：包裹目标函数，调用时自动回传一行日志
 *   - 注入器会周期性重跑本脚本，新增的副作用请自行做幂等判断
 */
(() => {
    const g =
        typeof globalThis !== "undefined"
            ? globalThis
            : typeof self !== "undefined"
                ? self
                : this;

    if (!g.__wmpfHookStarted) {
        g.__wmpfHookStarted = true;
        console.log("[user script] start");
    }

    // ---------- 基础工具 ----------

    /** 安全读取属性，避免 getter 抛错中断注入 */
    const read = (owner, key) => {
        try {
            return owner ? owner[key] : null;
        } catch (e) {
            return null;
        }
    };

    /**
     * 回传一行日志：优先走注入器提供的通道（frame 注入时是 __hookEmit），
     * 否则退化为 console.log
     */
    const emit =
        typeof __hookEmit === "function"
            ? __hookEmit
            : (text) => {
                try {
                    console.log(text);
                } catch (e) { }
            };

    /** 把任意值截断成可读字符串 */
    const truncate = (value, max = 180) => {
        let text;
        try {
            text = typeof value === "string" ? value : JSON.stringify(value);
        } catch (e) {
            text = String(value);
        }
        if (typeof text !== "string") {
            text = String(text);
        }
        return text.length > max ? `${text.slice(0, max)}...` : text;
    };

    /**
     * 包裹目标函数：调用时先回传一行日志，再执行原逻辑。
     * 运行时可能冻结这些对象，因此依次尝试：
     * 直接赋值 -> defineProperty(实例) -> defineProperty(原型链)
     */
    const patch = (owner, name, label) => {
        if (!owner) {
            return false;
        }
        const raw = read(owner, name);
        if (typeof raw !== "function") {
            return false;
        }
        if (raw.__hookWrapped) {
            // 之前的注入 pass 已经包裹过
            return true;
        }

        const wrapped = function (...args) {
            try {
                const first = args[0];
                emit(
                    `[hook] ${label} ${typeof first === "string" ? first : truncate(first)
                    }`,
                );
            } catch (e) { }
            return raw.apply(this, args);
        };
        wrapped.__hookWrapped = true;

        try {
            owner[name] = wrapped;
        } catch (e) { }
        if (owner[name] !== wrapped) {
            try {
                Object.defineProperty(owner, name, {
                    value: wrapped,
                    configurable: true,
                    writable: true,
                    enumerable: true,
                });
            } catch (e) { }
        }
        if (owner[name] !== wrapped) {
            let proto = Object.getPrototypeOf(owner);
            for (let i = 0; i < 3 && proto; i += 1) {
                try {
                    const desc = Object.getOwnPropertyDescriptor(proto, name);
                    if (desc && !desc.configurable) {
                        break;
                    }
                    Object.defineProperty(proto, name, {
                        value: wrapped,
                        configurable: true,
                        writable: true,
                        enumerable: true,
                    });
                } catch (e) { }
                if (owner[name] === wrapped) {
                    break;
                }
                proto = Object.getPrototypeOf(proto);
            }
        }
        return owner[name] === wrapped;
    };

    /** 取构造函数的 prototype */
    const protoOf = (ctor) => read(ctor, "prototype");

    // ---------- 运行层识别 ----------

    const wxApi = typeof wx !== "undefined" ? wx : read(g, "wx");
    // 小游戏逻辑层没有 wx：原生能力统一走 WeixinJSBridge
    const bridge =
        typeof WeixinJSBridge !== "undefined"
            ? WeixinJSBridge
            : read(g, "WeixinJSBridge");
    const gameGlobal = read(g, "GameGlobal");
    const laya = read(g, "Laya");
    // Cocos Creator（2.x/3.x）把引擎挂在全局 cc 上
    const cc = read(g, "cc") || read(gameGlobal, "cc");


    const detectLayer = () => {
        if (cc) {
            return "cocos";
        }
        if (laya) {
            return "laya";
        }
        return "unknown";
    };
    const layer = detectLayer();

    // ---------- WeixinJSBridge / worker 通道 / wx ----------

    let patchedBridge = false;
    let patchedWorker = false;
    let patchedWx = false;

    if (bridge) {
        // patchedBridge = patch(bridge, "invoke", "WeixinJSBridge.invoke");
        // patch(bridge, "call", "WeixinJSBridge.call");
    }
    // bridge 之下 worker -> native 的原始通道
    if (typeof g.workerInvokeJsApi === "function") {
        // patchedWorker = patch(g, "workerInvokeJsApi", "workerInvokeJsApi");
    }
    // AppService 逻辑层兜底
    if (wxApi && typeof wxApi.request === "function") {
        // patchedWx = patch(wxApi, "request", "wx.request");
    }

    // ---------- WebAssembly（Unity 等把业务逻辑编译进 wasm 的引擎） ----------
    // 唯一可见的接缝是 import/export 边界：包裹 import 表（C# -> JS 回调），
    // 并保留实例 exports 供后续查询




    // ---------- Laya ----------
    // Laya 的业务逻辑是 JS，引擎 API 就是接缝：
    // 网络、场景切换、资源加载都会经过下面这些方法

    const hookLaya = () => {
        if (!laya) {
            return false;
        }
        const targets = [
            [protoOf(read(laya, "HttpRequest")), "send", "Laya.HttpRequest.send"],
            [protoOf(read(laya, "Socket")), "connect", "Laya.Socket.connect"],
            [protoOf(read(laya, "Loader")), "load", "Laya.Loader.load"],
            [
                protoOf(read(laya, "ResourceLoader")),
                "load",
                "Laya.ResourceLoader.load",
            ],
            [read(laya, "Scene"), "open", "Laya.Scene.open"],
        ];
        let count = 0;
        targets.forEach(([owner, name, label]) => {
            if (patch(owner, name, label)) {
                count += 1;
            }
        });
        return count;
    };

    // ---------- XMLHttpRequest ----------
    // 浏览器引擎构建的网络请求同样会走 XHR

    const hookXhr = () => {
        const xhr = read(g, "XMLHttpRequest");
        if (!xhr || !xhr.prototype) {
            return false;
        }
        return patch(xhr.prototype, "open", "XMLHttpRequest.open");
    };

    // ---------- Cocos Creator ----------
    // 引擎挂在全局 cc 上，内置 profiler 可以绘制性能/节点统计面板；
    // release 构建会裁掉 profiler，因此这里只返回状态供摘要行展示

    const hookCocos = () => {
        if (!cc) {
            return "none";
        }
   
        const profiler = read(cc, "profiler");
        const game = read(cc, "game");

        if (!profiler || typeof profiler.showStats !== "function") {
            return "no-profiler";
        }
        if (!game || typeof game.setFrameRate !== "function") {
            return "no-game";
        }
        if (g.__wmpfCocosStats) {
            return "on";
        }
        try {
            // 引擎尚未完成初始化时 showStats 会抛错，此时不置标记，留给下一轮注入重试
            profiler.showStats();
            profiler.setBackgroundColor();
            game.setFrameRate(10)
            g.__wmpfCocosStats = true;
            emit("[hook] cc.profiler.showStats()");
            emit("[hook] cc.game.setFrameRate(10)()");
            return "on";
        } catch (e) {
            return `error:${e}`;
        }
    };

    // ---------- 安装 ----------

    const patchedLaya = hookLaya();
    const patchedXhr = hookXhr();
    const cocosStats = hookCocos();

    // 注入器会周期性重跑本脚本：仅在首次或补丁结果变化时上报摘要
    const signature = [
        layer,
        patchedBridge,
        patchedWorker,
        patchedWx,
        patchedWasm,
        patchedLaya,
        patchedXhr,
        cocosStats,
    ].join(",");

    if (!g.__wmpfHookQuiet || signature !== g.__wmpfHookSignature) {
        g.__wmpfHookSignature = signature;
        emit(
            `[hook] installed layer=${layer}` +
            ` bridge=${patchedBridge}` +
            ` workerInvoke=${patchedWorker}` +
            ` wxRequest=${patchedWx}` +
            ` wasm=${patchedWasm}` +
            ` laya=${patchedLaya}` +
            ` xhr=${patchedXhr}` +
            ` cocos=${cocosStats}` +
            ` gameGlobal=${typeof g.GameGlobal !== "undefined"}`,
        );
    }

    if (!g.__wmpfHookEnded) {
        g.__wmpfHookEnded = true;
        console.log("[user script] end");
    }
})();

"hooked";
