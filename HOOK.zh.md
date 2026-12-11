# Hook 机制说明

本文梳理 WMPFDebugger 当前的自定义 hook 链路：`--hook-appid` + `--hook-script` 指定的 JS 如何被送进微信小程序的各个运行层，以及脚本如何把日志传回终端。

- 调试服务与注入逻辑：[src/index.ts](src/index.ts)
- 原生层 hook：[frida/hook.js](frida/hook.js)
- 注入脚本示例：[hooks/test.js](hooks/test.js)

## 1. 总览

```
┌──────────────┐   frida attach    ┌───────────────────────────┐
│ WeChatAppEx  │◄──────────────────│ frida/hook.js             │
│ (WMPF)       │  OnLoadStart       │ 取 appid / scene，改 scene │
└──────┬───────┘                   └─────────────┬─────────────┘
       │ miniapp 调试连接 ws://127.0.0.1:9421    │ miniappLoadStart
       ▼                                         ▼
┌───────────────────────────────────────────────────────────────┐
│ src/index.ts · debugServer(9421)                              │
│   ├─ 匹配 appid（pendingHookAppId，60s 窗口）                  │
│   ├─ hookCdpClient 连到自己的代理 62000                        │
│   ├─ 四条注入通道：默认 context / jscontext / worker / frame   │
│   └─ 回传日志 → logger.info("[hook ...]")                      │
└──────────────┬────────────────────────────────────────────────┘
               │
               ▼
        proxyServer(62000)  ← IDE / DevTools
```

两条链路各司其职：

1. **原生层（frida）**：`hook.js` 挂 `OnLoadStart`，拿到本次启动的 `appid` 与 `scene`，把 scene 改写为 1101 并回传 `miniappLoadStart`。Node 侧把它记入 `pendingHookAppId`（有效期 60s，`HOOK_MATCH_TIMEOUT_MS`）。
2. **调试层（CDP）**：小程序启动后会主动连 `9421`。当某个连接的 appid 与目标一致（连接时匹配，或首条 `addJsContext` 时回退匹配），立即启动 `hookCdpClient` 连到自己的 `62000` 代理，发送 `Runtime.enable`、`Runtime.addBinding`、`Debugger.enable`，然后开始四通道探测与注入。

> 为什么必须自己连一个 CDP 客户端：WMPF 在没有任何调试器连接时会关闭调试 socket，hook 需要常驻。

调试协议是微信私有的 `WARemoteDebug_DebugMessage`（protobuf），`chromeDevtools` / `chromeDevtoolsResult` 类别里的 `data.payload` 才是标准 CDP JSON，`data.jscontext_id` 指定该消息属于哪个 JS 上下文。

### 1.1 运行模型与注入点的对应

参考「微信小游戏运行机制」（我阿郑）：移动端由 Native 启动双线程 —— 逻辑层是独立 JS VM（iOS JSCore / Android V8），注入 `wx` 与 `WeixinJSBridge`；视图层是 WebView + 全屏 Canvas；`wx` 调用最终经 `WeixinJSBridge` 落到 Native。加载顺序为：CDN 下载主包 → 引擎适配器/引擎库 → 业务代码 → 引擎初始化（`wx.createCanvas()`）→ `Game.js` 的 `onLaunch/onShow` → 主循环。

PC 微信（WMPF 25799）用 Chromium 实现，形态不同但分层一一对应：

| 文章中的层 | PC 上的观测形态 | 本项目的 hook 手段 |
|---|---|---|
| 逻辑层 JS VM（跑业务代码） | `blob:https://servicewechat.com/...` worker | worker target/session 通道 |
| 引擎 + 渲染（Canvas/WebGL） | `iframe[name="gameContext"]`（`context.html`，加固窗口） | gameContext frame 通道（跨对象 patch） |
| `wx` API | AppService context / gameContext 内的 `wx` | `wx.request` |
| `WeixinJSBridge` | 小游戏层的 bridge 对象（部分层没有） | `invoke` / `call` / `workerInvokeJsApi` |
| 引擎适配层（Cocos / Laya） | 全局 `cc` / `Laya` | `cc.profiler`、`Laya.*` |
| Unity WASM + 胶水代码 | `WXWebAssembly` import/export 边界 | `WebAssembly.instantiate` + import 表 |
| 资源下载（分包 / 远程资源） | `Laya.Loader` / XHR / `wx.request` | 对应 hook 点 |

两个直接指导实现的事实：

- worker 先于 gameContext 出现，两条通道是先后命中而非互斥；谁先就绪谁先注入。
- gameContext 出现时引擎通常还在初始化，因此 frame 通道以“iframe 存在 + appid 匹配”为就绪条件，而不是等某个具体全局变量。

## 2. 四条注入通道

| 通道 | 目标层 | 发现方式 | 注入方式 | 回传方式 |
|---|---|---|---|---|
| 默认 context | AppService 逻辑层 | `Runtime.executionContextCreated`、`Debugger.scriptParsed`（`appservice.app.js`） | `Runtime.evaluate { contextId }` | `Runtime.addBinding` → `Runtime.bindingCalled` |
| jscontext 定向 | 小程序 `addJsContext` 公告的层 | `addJsContext` 消息 | `connectJsContext` + `Runtime.evaluate`（带 `jscontext_id`） | 同上 |
| worker target/session | 小游戏逻辑层（wxlib worker） | `Target.getTargets`（2s）+ `Target.targetCreated/targetInfoChanged` | `Target.attachToTarget { flatten: true }` → `Runtime.evaluate { sessionId }` | `Runtime.addBinding` + 镜像 `Runtime.consoleAPICalled` |
| gameContext frame | 浏览器引擎小游戏的业务层（Laya / Cocos 等） | 页面 realm 里查 `iframe[name="gameContext"]` | 页面 `Runtime.evaluate`（不带 contextId）跨对象 patch | 页面内队列 `__wmpfGameHookQueue`，500ms drain |

### 2.1 默认 CDP context

- probe 表达式：`wx` 存在、`wx.request` 是函数、`wx.getAccountInfoSync()`（或 `__wxConfig.accountInfo`）能取到 appid → 返回 `ready:<appid>`。
- 只有 `ready:<目标 appid>` 才注入；不满足时每 300ms 重试，最多 30 次（`PROBE_RETRY_INTERVAL_MS` / `PROBE_MAX_ATTEMPTS`）。
- 注入成功后记录 `injectedContexts`，并在 1.5s / 5s / 12s 各复检一次（运行时可能重建 API 对象）。复检就是“清标记 → 重新 probe → 重新执行一遍 hook”。

### 2.2 jscontext 定向

- 小游戏的逻辑层不在默认 context，但会通过 `addJsContext` 公告；按 `jscontext_id` 发 `connectJsContext`，再对该 id 发 `Runtime.enable` + `Runtime.addBinding`。
- probe 比默认通道宽松：没有 `wx` 但存在 `GameGlobal` 也算就绪；返回 `ready:`（空 appid）时也会注入，因为小游戏层经常拿不到账号信息。
- 这类连接的响应不会转发给 IDE（`connectedJsContexts` 分流），避免 IDE 收到自己没发过的请求结果。

### 2.3 worker target/session

- PC WMPF 的小游戏逻辑跑在 `blob:https://servicewechat.com/...` 的 worker 里。只对 `type === "worker"` 且 URL 前缀匹配的 target 尝试 attach。
- attach 成功后得到 `sessionId`，之后的 `Runtime.evaluate` 都带这个 `sessionId`；会话内的 context id 与默认 target 不通用，所以 `executionContextCreated` 里带 `sessionId` 的事件会被忽略。
- probe 看 `__wxConfig.accountInfo.appId`；`preload === true` 的预热 worker 直接跳过；attach 失败 3 次后放弃该 target。
- 该层的 `console` 输出很多，只有以 `[hook` 开头的才镜像到终端。

### 2.4 gameContext frame

浏览引擎小游戏（Laya、Egret、Cocos 等）的业务逻辑在 `page-frame.html` 的 `iframe[name="gameContext"]` 里。这个窗口被 WMPF 加固过：`eval` 为 `undefined`、`Function`/`setTimeout`/`document` 都是 shim，**无法在 frame 内执行代码**；但它的对象可以从页面主世界直接访问和修改。

因此该通道：

1. 页面 `Runtime.evaluate`（不带 contextId，走页面默认上下文）执行安装表达式；
2. 取 `iframe[name="gameContext"].contentWindow`，用 `wx.getAccountInfoSync()` / `__wxConfig` 校验 appid；
3. 在页面 realm 里构造 hook 所需的全局别名（`window/globalThis/self = w`、`wx`、`GameGlobal`、`WeixinJSBridge`、`Laya`、`XMLHttpRequest`、`WebAssembly`），直接执行 `hooks/test.js`；
4. 首次每 1s 重试（返回 `no-page` / `no-frame` 表示游戏还没起来）；拿到 `installed:` 后**停止轮询，不再重复注入**，只保留 500ms 一次的日志 drain；
5. 日志：`window.__wmpfGameHookEmit` 写入 `window.__wmpfGameHookQueue`（上限 2000 行），drain 每次 `splice(0, 200)` 取回并打印为 `[hook game] ...`。

> 页面 target 的 `Runtime.enable` 不会回放 `executionContextCreated`，所以这里不依赖 context 列表，也不使用 `Page.getFrameTree`。

## 3. hook 脚本设计（hooks/test.js）

脚本会被投放到多个 realm，必须自己适配环境并保证可重复执行。

### 3.1 幂等

| 标记 | 作用 |
|---|---|
| `__wmpfHookStarted` / `__wmpfHookEnded` | 首尾 `console.log` 只打一次 |
| `函数.__hookWrapped` | 已包裹的目标不重复包裹，`patch` 直接返回 true |
| `__wmpfHookSignature` + `__wmpfHookQuiet` | 摘要行只在首次或补丁结果变化时输出 |
| `__wmpfCocosStats` | profiler 面板只打开一次 |

### 3.2 patch 策略

运行时可能冻结 API 对象，`patch` 依次尝试：

1. `owner[name] = wrapped`；
2. `Object.defineProperty(owner, name, {...})`；
3. 沿原型链最多 3 层 `defineProperty`。

wrapper 用普通函数保留 `this`，通过 `(...args)` 透传参数，调用时先 `emit` 一行 `[hook] <label> <首个参数>` 再执行原逻辑。

### 3.3 日志回传

- context / jscontext / worker：注入器在源码前定义 `__hookEmit`，内部调用 `Runtime.addBinding` 注册的 `__wmpfHookBridge`，同时 `console.log` 兜底。
- frame：`__hookEmit` 动态解析 `window.__wmpfGameHookEmit`，写入页面队列，由 Node 侧 drain。每次注入都重建 emitter、每次调用都重新取队列，避免闭包指向被替换掉的旧数组。

### 3.4 当前 hook 点

| 层 | 目标 |
|---|---|
| bridge | `WeixinJSBridge.invoke` / `WeixinJSBridge.call` |
| worker | `workerInvokeJsApi`（worker → native 原始通道） |
| AppService | `wx.request` |
| WebAssembly | `WXWebAssembly/WebAssembly.instantiate` 及 import 表（Unity 等 wasm 引擎，实例存入 `GameGlobal.__wmpfWasm`） |
| Laya | `HttpRequest.send`、`Socket.connect`、`Loader.load`、`ResourceLoader.load`、`Scene.open` |
| 浏览器网络 | `XMLHttpRequest.prototype.open` |
| Cocos | 识别 `cc`，可用 `cc.profiler.showStats()` 打开统计面板（release 包会裁掉 profiler，返回 `no-profiler`；示例中该调用默认注释，按需打开） |

## 4. 结果协议

注入表达式通过字符串返回值与 Node 侧通信。

probe：

| 返回值 | 含义 |
|---|---|
| `ready:<appid>` | 就绪；空 appid 表示该层拿不到账号信息 |
| `no-wx` / `no-api` / `no-config` / `no-account` | 该层还没就绪，继续重试 |
| `preload` | 预热 worker，跳过 |
| `probe-error:<e>` | probe 本身抛错 |

inject（context / jscontext / worker）：

```
injected:<appid>:patched=<bool>:frozen=<bool>:own=...:proto=...:type=...
```

frame（页面通道）：

| 返回值 | 含义 |
|---|---|
| `installed:<appid>:laya=<bool>:already=<bool>` | 安装成功，停止轮询 |
| `no-page` / `no-frame` | 页面或 gameContext iframe 还没出现，1s 后重试 |
| `appid-mismatch:<appid>` | 当前 gameContext 属于其他小程序，不注入，继续轮询 |
| `hook-error:<e>` / `install-error:<e>` | 脚本或安装表达式抛错，继续重试 |

## 5. 时序（以 Laya 小游戏为例）

```
frida: OnLoadStart appid=wx... scene=1256
debugServer: miniapp client matched appid wx...
hook: cdp probe client connected
hook: js context added: id=... name=...
hook: game worker target found, attaching url=blob:https://servicewechat.com/...
hook: attached game target ... session=...
hook: hook injected into game worker session ... (injected:...:patched=...)
hook: hook injected into gameContext frame (installed:wx...:laya=true:already=false)
[hook game] [hook] installed layer=laya bridge=false ... laya=5 xhr=true
[hook game] [hook] Laya.HttpRequest.send ...
```

`layer` 由脚本自行判定：`cocos`（有 `cc`）→ `laya`（有 `Laya`）→ `game`（有 `GameGlobal`）→ `appservice`（有 `wx`）→ `unknown`。

## 6. 二次开发

在 `hooks/test.js` 对应分节里加一行即可：

```js
// 例：hook Laya 的音频播放
patch(read(laya, "SoundManager") && laya.SoundManager.prototype, "playMusic", "Laya.SoundManager.playMusic");
```

注意事项：

- 注入器会周期性重跑脚本：新逻辑必须幂等，优先复用 `patch` 的 `__hookWrapped` 机制；
- 需要“只做一次”的副作用（如打开统计面板）要自己加标记；
- frame 内不要尝试 `eval` / `Function` / `setTimeout(字符串)`，这些原语被加固；
- 不要依赖执行顺序：四条通道互相独立，谁先命中谁的日志先出现；
- 脚本在进程启动时读取一次，改完需要重启 `启动.sh`。

## 7. 落地报错与排查

### 7.1 启动 / 参数

| 现象 | 原因 | 处理 |
|---|---|---|
| `[main] --hook-appid and --hook-script must be used together` | 只给了一个参数 | 两个参数必须成对出现 |
| `[main] invalid --hook-appid` | appid 格式不对 | 必须是 `wx` + 16 位小写十六进制 |
| `[main] unable to read hook script` / `hook script is empty` | 路径错或文件为空 | 检查 `--hook-script` 路径 |
| `[frida] version config not found: <version>` | 当前 WMPF 版本没有地址表 | 加 `--auto-detect` 自动探测偏移 |
| `[hook] OnLoadStart without appid (scene: 1000), ignored` | frida 在该场景拿不到 appid（常见于开发者工具入口） | 正常现象，换正常入口重开小程序 |
| `[hook] appid mismatch: got ..., target ...` | 打开的不是目标小程序 | 打开 `--hook-appid` 指定的小程序 |

### 7.2 注入 / 探测

| 现象 | 原因 | 处理 |
|---|---|---|
| `[hook] hook injected into ... (injected:...:patched=false...)` + `warning: wx.request was not replaced` | 该层没有 `wx.request`（小游戏层）或对象被冻结 | 看 `frozen`/`own`/`proto` 诊断字段；小游戏层以 bridge/wasm/引擎 hook 为准 |
| `[hook] not injecting, context ... belongs to appid ...` | 上下文属于其他小程序 | 正常防护，关闭其他小程序 |
| `[hook] probe failed in ...: probe-error:...` | probe 表达式在目标层抛错 | 检查该层是否有异常 getter（`read` 已做保护，probe 仍是裸访问） |
| `[hook] evaluation failed in ...` | CDP 拒绝执行（上下文已销毁、worker 已退出） | 通常可忽略；持续出现则重启小程序 |
| `[hook] unexpected result in ...` | 返回值不是字符串（表达式被改写或返回了对象） | 检查注入表达式是否被截断 |
| `[hook] attach to target ... failed` | worker target 已销毁或不允许 attach | 最多重试 3 次，游戏重启后会重新发现 |

### 7.3 worker 会话上的协议噪声（无害）

```
[hook] session request failed: Violations are not supported for this target
[hook] session request failed: Operation is only supported for pages, not workers
[hook] session request failed: 'Network.configureDurableMessages' wasn't found
[hook] session request failed: Not supported
```

这些是挂在同一个 worker session 上的其他调试客户端（通常是 IDE）发出的页面域命令（DOM / Network / Emulation 等），被 worker 拒绝。hook 只是把 session 上的错误响应打印出来，不影响注入与回传。

### 7.4 gameContext 加固相关（历史踩坑）

| 现象 | 原因 | 处理 |
|---|---|---|
| `TypeError: (intermediate value) is not a function`（对 `w.eval`） | frame 的 `eval` 被置为 `undefined` | 放弃在 frame 内 eval，改为页面 realm 跨对象 patch |
| `w.Function("return 1+1")()` 报 `is not a function` | `Function` 被替换成 shim | 同上 |
| `setTimeout expects a function` | `setTimeout` 只接受函数 | 不要在 frame 内用字符串定时器 |
| `d.documentElement.appendChild is not a function` | frame 的 `document` 是假对象 | 不要依赖 frame 的 DOM |
| 队列一直是空 | emitter/queue 引用过期：脚本重跑时重建了队列或复用了旧 emitter | 每次注入重建 emitter；`__hookEmit` 每次调用重新解析 `window.__wmpfGameHookEmit`；`quiet` 只抑制摘要，不抑制 wrapper 事件 |
| `utils` 里出现 `Could not compute box model.` | IDE 侧 `DOM.*` 噪声 | 与本通道无关，忽略 |

### 7.5 其他

- **注入脚本改动不生效**：脚本在启动时读入一次，必须重启 `启动.sh`。
- **frame 通道只注入一次**：游戏中途重载 iframe 不会自动补注入；重新打开游戏（或重连调试）才会再走一轮。
- **只处理第一个 gameContext iframe**：安装表达式用 `document.querySelector('iframe[name="gameContext"]')`。
- **队列溢出保护**：超过 2000 行后丢弃新日志；drain 每 500ms 取 200 行。
- **早期探测残留**：曾手工给 `Laya.EventDispatcher.prototype.event` 加过 wrapper，无法在线撤销，重启游戏即清除。

## 8. 已知限制

- 各层 hook 只包裹一次，运行期新增/重建的 API 对象不会被自动补包（frame 通道已改为装好即停）。
- worker 会话内的 context id 不能拿到默认 target 上使用，反之亦然。
- `Runtime.enable` 在页面 target 上不回放 context 列表，因此 frame 通道不依赖 context。
- 注入只针对 `--hook-appid` 指定的小程序；其余连接的 appid 不匹配即跳过。
- 本文的通道与形态均基于 PC 微信（WMPF 25799）：移动端是 JSCore/V8 + WKWebView/XWeb，层结构与调试协议不同，未在此验证。
