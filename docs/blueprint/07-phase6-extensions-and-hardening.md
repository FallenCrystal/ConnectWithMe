# 07 - Phase 6 扩展能力、插件人机工程、配置热重载与结构化日志规范

> **目标读者**：实现 Phase 6 Wave 1（纯 Go KCP、STUN/UDP 打洞、动态探测/LAN 信标/TUN、外部进程与 WASM Bridge）、Wave 2（`core-reload-author`、`logging-author`）及集成验收的 Agent 与工程师。
> **权威地位**：本分册在完全遵守 `AGENTS.md` 与 [总纲](../BLUEPRINT.md) 五大铁律、且**不破坏 01–06 分册任何既有接口或线级协议**的前提下，增补 Phase 6 所需的全部可选契约、配置项、默认值、热重载语义、日志规范与并行开发所有权边界。
> **版本**：v1（2026-12-18，基于 `main@af16c8f` 与实验分支 `backup/experimental-l4p@37bd842` 实机复盘）。

---

## 0. Phase 6 新增默认值总表（增补 05 §0.1）

| 配置路径 | 默认值 | 取值约束 | 说明 |
| :--- | :--- | :--- | :--- |
| `runtime.reload.watch` | `false` | boolean | 是否启用纯 Go 轮询式配置文件变更监听 |
| `runtime.reload.watch_interval` | `2s` | `≥ 200ms` | 配置文件及引用资产的轮询检查间隔 |
| `runtime.reload.debounce` | `500ms` | `≥ 50ms` | 检测到变更后的防抖等待窗口 |

> **协议/行为常量（增补 05 §0.2）**：
> - 热重载吊销会话前发送 `going_away{"reason":"revoked"}` 的最大等待时长：`500ms`（尽力发送，绝不阻塞踢出）。
> - `SharedPacketSocket` / 热路径高频告警日志的默认限频窗口：`10s`（聚合被抑制计数后输出）。
> - Admin IPC `POST /v1/reload` 默认请求超时：`15s`。

---

## 1. 插件人机工程与外部扩展痛点复盘（`backup/experimental-l4p` 实证分析）

通过对实验分支 `backup/experimental-l4p`（18 个变更文件，构建外部游戏专服模块 `ext/cwm-l4p`）的逐文件审计，识别出外部插件作者在真实集成中遇到的 **5 类具体痛点**，并给出严格遵守**铁律一（微内核纯洁性）**与**铁律二（`LinkMeta` 不可篡改）**的最小修正方案。

### 1.1 `backup/experimental-l4p` 变更清单与痛点定位

| 变更文件（`backup/experimental-l4p`） | 作者意图 | 暴露的真实工程痛点 |
| :--- | :--- | :--- |
| `plugins/standard/standard.go`、`cmd/cwm/plugins.go`、`ext/cwm-l4p/cmd/cwm-l4p/main.go` | 16 行代码构建“全标准插件 + 自定义插件”的扩展 CLI 二进制 | `main` 分支将 20 个插件的匿名 import 写死在 `cmd/cwm/plugins.go`（`package main`），外部模块无法复用，必须手动抄写全部 import，且每当核心新增标准插件就会静默漏注册。 |
| `cmd/cwm/commands/root.go` | 修复 Windows 发行包被杀毒软件误报 | `github.com/spf13/cobra` 默认通过 `inconshreveable/mousetrap` 在 Windows 上调用 `CreateToolhelp32Snapshot` 枚举系统全部进程，无签名 Go 单文件极易触发 Windows Defender / 杀软启发式拦截。 |
| `ext/cwm-l4p/cmd/cwm-l4p-client/main.go`（737 行） | 为普通玩家打包极简、无多余依赖、双击即用的 Windows 客户端 | (1) `cmd/cwm/commands/up.go` 中的 `rotatingFileWriter`、`fanoutSlogHandler`、`parseSlogLevel`、`formatSessionState`、`formatLinkState` 均为非导出私有实现，导致外部极简嵌入方被迫复制粘贴 ~350 行日志/状态格式化样板代码；(2) `commands.Execute()` 硬编码 `Use: "cwm"` 且不支持注入自定义子命令或品牌标题。 |
| `ext/cwm-l4p/plugins/outbound/udpproxyproto/` + `ext/cwm-l4p/plugins/decorator/udpproxyproto/` | 兼容 SakuraFrp / HAProxy 对每个入站 UDP 数据报前置 PROXY Protocol v2 头的转发线路 | `transport.udp` 依赖 `SharedPacketSocket` 在进入 `LinkDecoratorPlugin` **之前**按第 0–4 字节分类并分用 `LinkToken`。因此逐包 PROXY v2 头必须在 `PacketSocket.ReadFrom` 阶段剥离；作者被迫用 `outbound.udp_proxy_protocol` 包装 `PacketSocket`，再把源 IP 塞进 `ImmediateRemote.Attributes["outbound.udp_proxy_protocol.src"]`，最后再挂一个 `decorator.udp_proxy_protocol` 重复配置一遍 `trusted_cidrs`/`untrusted_action`/`require_header` 才能写入 `Verified` 观测！ |
| `ext/cwm-l4p/plugins/service/l4d2/{config,export,import}.go` | 按服务端 `Metadata["local_bind"]` 动态监听并在变更/关闭时重建本地 UDP 端口 | (1) `NetworkHost` 只有 `AnnounceLocalEndpoint` 没有撤销接口，动态服务变更或关闭后旧监听端口永久残留在 `cwm status`；(2) `boundNetworkHost` 未覆写 `Logger()`，插件调用 `host.Logger()` 丢失 `plugin_type` 与 `plugin_id` 属性。 |

### 1.2 最小化架构改进方案（严格遵守五大铁律）

#### 改进 A：标准插件聚合包 `plugins/standard`
- 新增 `plugins/standard/standard.go`（`package standard`），集中匿名导入所有官方内置标准插件（Phase 1–5 既有 20 包 + Phase 6 新增的 `discovery/{stun,udppunch}`、`service/{dynprobe,lanbeacon,tun}`、`bridge/{process,wasm}`）。
  - 注：`service.tun` 虽声明 `RequiresPrivilege: true`，但 Stage 7 仅在 profile **实际启用**该插件时才要求特权（退出码 3），匿名注册本身不影响普通免提权 profile。
- `cmd/cwm/plugins.go` 精简为单行 `_ "ConnectWithMe/plugins/standard"`。
- 需要极简客户端二进制的外部作者（如 Windows 双击发行包）仍可按需选择性匿名导入所需子包（如仅导入 `auth/noise`、`mux/multipath`、`outbound/direct`、`path/hysteresis`、`transport/udp`），避免引入未用依赖。
- **铁律一校验**：`plugins/standard` 位于 `plugins/` 目录，`core/*` 零引用、零硬编码。

#### 改进 B：禁用 Cobra Windows `mousetrap` 进程枚举
- 在 `cmd/cwm/commands/root.go` 增加 `init()`：
  ```go
  func init() {
  	// Disable Cobra's Windows explorer-launch check (inconshreveable/mousetrap),
  	// which enumerates all OS processes via CreateToolhelp32Snapshot on every run
  	// and frequently triggers antivirus behavioral heuristics.
  	cobra.MousetrapHelpText = ""
  }
  ```
- 配合 Wave 1 移除 `github.com/xtaci/kcp-go/v5`（连带移除 `tjfoc/gmsm`、`klauspost/reedsolomon`、`pkg/errors`），显著降低 Windows 单文件体积与启发式误报率。

#### 改进 C：导出可复用日志基础设施与可扩展 CLI 入口
1. 在 `core/events` 导出纯标准库日志组件（无网络调用，符合铁律一）：
   - `DynamicLevel`、`ParseLevel`、`NewFanoutHandler`、`RotatingFileWriter`、`RedactingHandler`、`WithComponent`、`WithPlugin`、`RateLimiter`（详见 §3.2）。
   - `cmd/cwm/commands/up.go` 复用上述组件，外部嵌入方（如极简客户端）无需再复制 300+ 行日志轮转与分流代码。
2. 在 `core/contract` 为 `SessionState` 与 `LinkState` 增加标准 `String() string` 方法（`"establishing" | "active" | "orphaned" | "closed"`；`"warming_up" | "active" | "suspect" | "draining" | "dead"`）。
3. 在 `cmd/cwm/commands/root.go` 导出可扩展 CLI 构造入口（完全向后兼容 `Execute()` / `ExecuteArgs()` / `ExecuteArgsContext()`）：
   ```go
   // AppOptions customizes branding and extra subcommands for external CLI binaries built on ConnectWithMe.
   type AppOptions struct {
   	Use           string           // Default "cwm"
   	Short         string           // Default ConnectWithMe summary
   	Version       string           // Default commands.Version
   	ExtraCommands []*cobra.Command // Optional additional subcommands
   }

   func NewRootCommand(app AppOptions, stdin io.Reader, stdout, stderr io.Writer) *cobra.Command
   func ExecuteWithOptions(app AppOptions, args []string, stdin io.Reader, stdout, stderr io.Writer) int
   ```

#### 改进 D：UDP 逐包协议包装与可信来源观测传递（`contract.ObservedPacketAddr`）
- 保持 `outbound` 包装 `PacketSocket` 作为逐数据报封装/剥离（如 SOCKS5 UDP ASSOCIATE、UDP PROXY Protocol v2）的标准机制（Stage 7 的 `OutboundRefProvider` 与深度 ≤ 4 防环检查已原生支持）。
- 在 `core/contract/link.go` 新增**可选**接口，消除“重复配置 + 滥用 `ImmediateRemote.Attributes` 偷渡来源”的痛点：
  ```go
  // ObservedPacketAddr is optionally implemented by PacketAddr values produced by
  // PacketSocket-wrapping outbound plugins (e.g., UDP PROXY Protocol v2) that have verified
  // an upstream source hop against trusted_cidrs while preserving Endpoint() as the raw immediate hop.
  type ObservedPacketAddr interface {
  	PacketAddr
  	Observations() []model.ObservedEndpoint
  }
  ```
- **铁律二约束**：
  1. `PacketAddr.Endpoint()` **必须**保持为原始底层跳点地址（如 FRP 转发节点 `127.0.0.1:54321`），从而保证 `LinkMeta.ImmediateRemote()` 永不被代理头覆写（01 §3.1 不变量 1）。
  2. 仅当包装插件已核验底层跳点命中自身 `trusted_cidrs` 时，`Observations()` 才可返回 `Verified: true` 的 `model.ObservedEndpoint`。
  3. `plugins/transport/udp` 在构造入站 `LinkMeta` 时检测 `from.(interface{ Observations() []model.ObservedEndpoint })`（与 `contract.ObservedPacketAddr` 结构等价），将其观测追加到 `meta.AppendObservation(...)`；并在 AEAD 验签后的 `CommitOrigin(origin)` 漂移提交时，若新地址携带新的 `Verified` 观测且与当前 `EffectiveRemote()` 不同，同步追加新观测以支持经 PROXY v2 的地址漂移。

#### 改进 E：`NetworkHost` / `SharedPacketSocket` 扩展便利契约（零破坏性可选接口）
全部采用 Go **可选接口（Optional Capability Interface）** 设计（与既有 `CandidateSpecProvider`、`TargetEndpointProvider`、`PublicKeyProvider` 风格完全一致），保证既有外部 mock `NetworkHost` **零破坏**：

1. **`contract.JSONConnectorDialer`**（`core/contract/host.go`）——解决跨插件无耦合拨号：
   ```go
   // JSONConnectorDialer is optionally implemented by NetworkHost so plugins (e.g. discovery.udp_punch)
   // can dial another plugin's CandidateConnector via JSON spec/local_options without importing
   // that plugin's Go package or referencing registry.Default().
   type JSONConnectorDialer interface {
   	DialConnectorJSON(
   		ctx context.Context,
   		handlerType string,
   		target model.NodeID,
   		specJSON json.RawMessage,
   		localOptionsJSON json.RawMessage,
   	) (RawLink, error)
   }
   ```
   `core/runtime` 的 `networkHost` 直接复用 `rt.DecodeDialSpec` / `rt.DecodeLocalOptions`（绑定当前 `EngineRuntime.Registry`，遵守 `DisallowUnknownFields()` 与 `Validator.Validate()`）后调用 `Connector.Connect`，彻底打通 `discovery.udp_punch -> transport.udp` 跨插件隔离调用！
2. **`contract.LocalEndpointRevoker`**（`core/contract/host.go`）——动态服务/热重载端点清理：
   ```go
   // LocalEndpointRevoker is optionally implemented by NetworkHost to remove a previously
   // announced local endpoint when a dynamic listener stops or rebinds.
   type LocalEndpointRevoker interface {
   	RevokeLocalEndpoint(name string)
   }
   ```
3. **`contract.PacketSocketWriter`**（`core/contract/link.go`）——免哑订阅发送数据报（如 `PRIME` 预热包）：
   ```go
   // PacketSocketWriter is optionally implemented by SharedPacketSocket to allow direct
   // concurrent datagram transmission without registering a dummy receive subscription.
   type PacketSocketWriter interface {
   	WriteTo(p []byte, to PacketAddr) (int, error)
   }
   ```
4. **修复 `boundNetworkHost.Logger()`**（`core/runtime/host.go`）：`boundNetworkHost` 保存 `pluginType` 与 `pluginID`，覆写 `Logger() *slog.Logger` 返回绑定了 `network_id` + `plugin_type` + `plugin_id` 的子 Logger（详见 §3.2）。

---

## 2. 配置热重载架构（Hot-Reload）

### 2.1 设计目标与核心不变量

1. **校验先行、原子提交**：任何热重载触发后，必须先完整执行 **七阶段配置加载管线**（`core/config.Load`）+ **变更组件预装配（Provision）**；任意阶段失败一律**拒绝并保持当前运行态 100% 不变**，绝不产生半生效/损坏状态。
2. **串行执行、无竞态**：`EngineRuntime` 通过独立互斥锁 `reloadMu` 串行化全部重载请求（`SIGHUP` / 文件监听 / IPC / API 并发到达时不互相踩踏）。
3. **无损优先**：未变更的网络、健康且仍被授权的会话、未变更的入站/出站/服务/发现插件保持原实例与既有连接**零中断**。
4. **吊销即时生效（铁律五）**：一旦 `auth` 授权列表删除某对端或将其标记 `disabled: true`，对应活跃/孤儿会话必须在同一次重载事务内**立即踢出并清理目录**。

### 2.2 三种触发入口与收敛路径

```mermaid
flowchart LR
    T1["1. POSIX SIGHUP\n(reload_signal_unix.go)"] --> Coord["CLI Reloader\n(串行协调器)"]
    T2["2. 纯 Go 文件监听\n(runtime.reload.watch)"] --> Coord
    T3["3. Admin IPC\nPOST /v1/reload\n(cwm reload)"] --> Coord

    Coord --> V1["Stage 1-7 config.Load\n(原 params/env/Registry)"]
    V1 -- 失败 --> R1["拒绝重载\n保留旧态 + 诊断日志/HTTP 422"]
    V1 -- 成功 --> E1["EngineRuntime.Reload(ctx, newLoadRes, reason)\n(reloadMu 串行)"]
    E1 -- 预装配/校验失败 --> R2["原子回滚\n保留旧态 + EventConfigReloadFailed"]
    E1 -- 成功 --> Apply["更新 slog.LevelVar + 更新 Watcher 文件集\n发出 EventConfigReloaded"]
```

#### 入口 1：POSIX `SIGHUP`
- 在 `cmd/cwm/commands/` 拆分平台文件：
  - `reload_signal_unix.go`（`//go:build !windows`）：监听 `syscall.SIGHUP`，投递至带缓冲 1 的触发通道（合并风暴信号）。
  - `reload_signal_windows.go`（`//go:build windows`）：返回永不触发的 `nil` 通道，保证 6 平台 `CGO_ENABLED=0` 交叉编译无条件通过。
- `SIGHUP` 触发的重载在独立 goroutine 或事件循环非阻塞派发，绝不阻塞 `SIGINT`/`SIGTERM` 优雅退出。

#### 入口 2：可选纯 Go 文件变更监听器（`runtime.reload`）
- 在 `core/config/types.go` 的 `RuntimeConfig` 新增 `Reload` 结构（全 `snake_case`，Draft 2020-12 Schema 自动导出）：
  ```go
  Reload struct {
  	Watch         bool            `json:"watch,omitempty" jsonschema:"default=false,description=是否自动监听配置文件及引用文件变更并热重载"`
  	WatchInterval schema.Duration `json:"watch_interval,omitempty" jsonschema:"description=配置文件变更轮询间隔（默认 2s，最小 200ms）"`
  	Debounce      schema.Duration `json:"debounce,omitempty" jsonschema:"description=检测到文件变更后的防抖等待时间（默认 500ms）"`
  } `json:"reload,omitempty" jsonschema:"description=配置热重载配置"`
  ```
- **零外部依赖实现**（位于 `core/runtime/watcher.go`）：
  - **为什么采用内容哈希轮询而非 `fsnotify`**：无新增第三方依赖、严格 `CGO_ENABLED=0`、天然免疫 `vim`/VSCode/原子 `rename` 替换导致的 inode 丢失、跨 Linux/macOS/Windows/Docker 挂载盘行为完全一致。
  - **跟踪文件集合**：在 `core/config.LoadResult` 新增 `LoadedFiles []string`（记录 Stage 1–2 读取的顶层 profile、所有本地 `extends` 模板、以及 `ParamFile`），并提供方法：
    ```go
    // WatchFiles returns the sorted, deduplicated list of local filesystem paths whose
    // modification should trigger a config reload (LoadedFiles ∪ CollectFilePaths, excluding log_file.path).
    func (r *LoadResult) WatchFiles() []string
    ```
    自动覆盖顶层 profile、本地 template、`authorized_peers_file`、`key_file`、TLS `cert_file`/`key_file`、WASM 文件等全部外部资产！
  - **变更判定与防抖**：每次轮询对跟踪文件计算 `(exists, size, mtime, sha256)` 摘要；仅当 SHA-256 指纹集合相对上次快照发生变化时启动 `debounce` 计时器（期间再次变化则重置计时器），防抖期满且内容稳定后触发一次重载。重载成功后原子更新监听文件集合与 `watch_interval`/`debounce` 参数。

#### 入口 3：认证 Admin IPC `POST /v1/reload` 与 `cwm reload` CLI
1. **Admin IPC 协议扩展（`cmd/cwm/adminipc`）**：
   - 保持 `127.0.0.1:0` 回环绑定 + 32 字节 Bearer 令牌恒定时间校验。
   - 将 `authMiddleware` 中写死的 `if r.Method != http.MethodGet` 下沉到各路由：
     - `GET /v1/health`、`GET /v1/status`：仅允许 `GET`（其余返回 HTTP `405`）。
     - `POST /v1/reload`：仅允许 `POST`（其余返回 HTTP `405`）。
   - 接口签名（向后兼容 `adminipc.Start(provider, profilePath)`）：
     ```go
     // ReloadProvider triggers a validated live configuration reload.
     type ReloadProvider interface {
     	Reload(ctx context.Context, reason string) (contract.ConfigReloadedEvent, error)
     }

     // ReloadResponse is the JSON payload returned by POST /v1/reload on HTTP 200.
     type ReloadResponse struct {
     	ReloadedAt time.Time                    `json:"reloaded_at"`
     	Summary    contract.ConfigReloadedEvent `json:"summary"`
     }

     // ReloadErrorResponse is returned on HTTP 422 / 409 / 500 / 501.
     type ReloadErrorResponse struct {
     	Error       string              `json:"error"`
     	Diagnostics []config.Diagnostic `json:"diagnostics,omitempty"`
     }

     type ServerOption func(*Server)
     func WithReloadProvider(rp ReloadProvider) ServerOption
     func WithLogger(l *slog.Logger) ServerOption

     func StartWithOptions(provider SnapshotProvider, profilePath string, opts ...ServerOption) (*Server, error)
     func TriggerReload(ctx context.Context, inst InstanceRecord) (*ReloadResponse, []byte, error)
     ```
   - HTTP 状态码约定：
     - `200 OK`：重载成功，返回 `ReloadResponse`。
     - `422 Unprocessable Entity`：配置七阶段校验失败（`config.ConfigError` / `Provision` 预检失败），返回 `ReloadErrorResponse`（含精确行列号 `diagnostics`），运行态未受任何影响。
     - `409 Conflict`：实例正在关闭或无法接受重载。
     - `500 Internal Server Error`：非配置类的运行时应用错误。
     - `501 Not Implemented`：未挂载 `ReloadProvider`。
2. **CLI 子命令 `cwm reload [--pid <pid>]`（`cmd/cwm/commands/reload.go`）**：
   - 实例发现与 `--pid` 选择逻辑与 `cwm status` 完全一致（复用同一套辅助函数）。
   - 退出码：重载成功 `0`；远端返回 `422` 配置校验失败打印精确行列号诊断并以退出码 `2` 退出；多实例未指定 `--pid` 退出码 `2`；无运行实例或通信/内部错误退出码 `1`。
   - 支持 `--format text`（打印简洁变更摘要：更新网络、踢出对端数、日志级别是否变化）与 `--format json`（直接输出 `ReloadResponse` 或错误 JSON）。

### 2.3 插件热重载契约（`core/contract`）

在 `core/contract/plugin.go` 与 `core/contract/errors.go` 新增：

```go
// ErrReloadRequiresRestart may be returned by Reloadable.Reload when a specific configuration
// change (e.g. local identity key change or immutable listener socket change) cannot be applied
// in-place and requires restarting the plugin instance or enclosing NetworkRuntime.
var ErrReloadRequiresRestart = errors.New("cwm: reload requires plugin or network restart")

// Reloadable is optionally implemented by plugins supporting atomic live configuration updates
// without stopping the plugin instance. Implementations MUST validate and load all external
// resources before mutating internal state; returning a non-nil error MUST leave prior state intact.
type Reloadable interface {
	Reload(ctx ProvisionContext, cfg any) error
}
```

在 `core/contract/host.go` 新增运行时事件类型与载荷 DTO：

```go
const (
	EventConfigReloaded     EventType = "config.reloaded"      // Data: ConfigReloadedEvent
	EventConfigReloadFailed EventType = "config.reload_failed" // Data: ConfigReloadFailedEvent
)

type ConfigReloadedEvent struct {
	Generation        uint64   `json:"generation"`
	Reason            string   `json:"reason"` // "sighup" | "watch" | "ipc" | "api"
	NetworksAdded     []string `json:"networks_added,omitempty"`
	NetworksRemoved   []string `json:"networks_removed,omitempty"`
	NetworksRestarted []string `json:"networks_restarted,omitempty"`
	NetworksUpdated   []string `json:"networks_updated,omitempty"`
	RevokedPeers      []string `json:"revoked_peers,omitempty"`
	LogLevelChanged   bool     `json:"log_level_changed,omitempty"`
}

type ConfigReloadFailedEvent struct {
	Reason string `json:"reason"`
	Error  string `json:"error"`
}
```

### 2.4 引擎与网络实时对账算法（`core/runtime/reload.go`）

`EngineRuntime` 暴露核心 API：

```go
func (e *EngineRuntime) Reload(ctx context.Context, newLoad *config.LoadResult, reason string) (contract.ConfigReloadedEvent, error)
```

执行流程严格分为 **3 个原子阶段**：

#### 阶段 1：全局预检与隔离预装配（零副作用）
1. 获取 `e.reloadMu.Lock()`，记录 `oldLoad := e.currentLoad`。
2. 校验 `newLoad != nil`；检查进程级特权需求（由调用方 Stage 7 已检）。
3. 按 `NetworkID` 计算网络集合差异：`added`、`removed`、`kept`。
4. 对每个 `added` 网络：完整执行 `e.provisionNetwork(dn, resolvePath)`（此时不打开任何端口）。任一失败立即中止，直接返回错误。
5. 对每个 `kept` 网络：对比旧/新 `DecodedNetwork`：
   - 若 `auth.Envelope.Type` 改变，或预试 `auth.Reload` / 预检发现本节点 `NodeID` 改变：标记该网络进入 `restarted` 集合，并提前执行 `e.provisionNetwork` 预装配新 `NetworkRuntime`。
   - 对非重启网络中所有**新增或需替换的非 `Reloadable`** 插件（`outbound`、`inbound`、`service`+`codecs`、`discovery`、`upstream.decorators`、`dial_profiles.decorators`），提前构造并完成 `Provision`（不打开端口/不调用 `Start`）。
   - **关键点**：若上述任意预装配失败（例如新增 TLS 证书 unreadable、密钥文件损坏），立即丢弃所有暂存实例，发出 `EventConfigReloadFailed`，返回错误，运行态**零改动**！

#### 阶段 2：按依赖顺序安全应用变更（零中断健康会话）
1. **全局运行参数**：
   - 更新 `e.shutdownTimeout`、`e.Profile`。
   - **日志级别实时生效**：CLI 层（`up.go`）持有 `consoleLevelVar *slog.LevelVar` 与 `fileLevelVar *slog.LevelVar`；若用户启动时未通过 `--log-level` 强制覆写，则在 `Reload` 成功后调用 `consoleLevelVar.Set(...)`；同时更新 `fileLevelVar.Set(...)`。
2. **移除网络（`removed`）**：逆序调用 `oldRT.Stop(stopCtx)` 并从 `e.Networks` / `e.networkList` 删除。
3. **重启网络（`restarted`，例如本地密钥变更）**：`oldRT.Stop(stopCtx)` → 替换为新 `NetworkRuntime` → `newRT.Start(runCtx)`；若 `newRT.Start` 失败，尽力恢复或返回明确错误。
4. **原地更新网络（`kept` 且未重启）**，按严格顺序执行：
   - **Step 2.1 — `auth` 原地热重载与即时吊销踢出**：
     - 无论 `profile.jsonc` 中的 `auth.config` JSON 是否变化，**始终**调用 `auth.(contract.Reloadable).Reload(pctx, newAuthCfg)`（确保外部文件 `authorized_peers_file` 编辑必然生效！）。
     - 若返回 `contract.ErrReloadRequiresRestart`，升级为该网络的完整重启。
     - 若返回其他错误（如外部 peers 文件语法错），终止该网络重载并回滚（此时尚未修改该网络任何其他状态）。
     - `auth.Reload` 成功后，立即执行 `rt.reconcileSessionsAfterAuthReload(ctx)`：
       1. 遍历 `rt.sessions` 中所有非 `Closed` 会话 `s`：
          - 调用 `updatedIdent, authorized := rt.Auth.LookupPeer(s.Peer.NodeID)`（**铁律一**：完全通过通用 `AuthenticatorPlugin.LookupPeer` 判定，零硬编码 `auth.noise`！）。
          - **若 `!authorized`**（已被删除或 `disabled: true`）：
            - 尽力向 `s.Control` 发送 `going_away{"reason":"revoked"}`（500ms 超时）；
            - 立即调用 `rt.closeAndRemoveSession(s, contract.ErrUnauthorized)`（关闭 `Mux`、断开全部物理链路、重置全部业务通道、从 `CandidateStore` 与 `ServiceCatalog` 清除该对端来源条目、发出 `EventSessionDown`）；
            - 将 `string(s.Peer.NodeID)` 记入 `report.RevokedPeers`。
          - **若 `authorized`**：
            - 在 `s.mu.Lock()` 下刷新 `s.Peer = updatedIdent`（同步最新 `DisplayName` 与 `Grants`）；
            - 审计 `rt.Catalog` 中由 `s.Peer.NodeID` 发布的远端服务：若 `!updatedIdent.Grants.IsAnchor` 且不再匹配 `updatedIdent.Grants.PublishServices`，立即从 `Catalog` 移除并广播 `service_sync` withdraw！
       2. 对 `auth.noise`：若 `ShareRoster` 为真且授权列表变化，递增 `localRosterV` 并向所有**仍存活**的授权对端推送最新名册（确保其他客户端也立即从内存名册中移除被吊销者！）。
   - **Step 2.2 — `outbounds` 与 `packet_sockets` 对账**：
     - 未变更的 `outbound` 与 `packet_socket` 保持不动。
     - 新增 `outbound`：`BindNetworkHost` → `Start`。
     - 变更 `outbound`：若实现 `Reloadable` 且同类，原地 `Reload`；否则停止旧实例并替换为已预装配的新实例。
     - 新增 `packet_socket`：`ListenPacket` → `AddPacketSocket`。
     - 变更或移除的 `packet_socket`：先临时关闭引用它的 `inbounds`（按 `SocketRefProvider` 判定），关闭旧 `SharedPacketSocket`，创建新 `SharedPacketSocket`（若为变更），在 Step 2.4 重建对应 `inbounds`。
   - **Step 2.3 — `mux` / `path_policy` 对账**：
     - 更新 `rt.MuxSpec` / `rt.MuxCfg` / `rt.PathSpec` / `rt.PathCfg` 供后续新建会话使用。
     - 对现有活跃会话：若 `PathSpec.Type` 未变且会话的 `s.Policy` 实现 `Reloadable`，原地调用 `s.Policy.Reload(pctx, newPathCfg)`，使选路滞回参数即时生效而**不断开会话**。
   - **Step 2.4 — `inbounds` 与 `inbounds[].decorators` 对账**：
     - 按 `InboundMount.ID` 匹配：
       - **移除**：关闭 `listener.Close()`，若装饰器实现 `Stopper` 则调用 `Stop(ctx)`。
       - **保留且 `transport` 配置未变**：**绝不关闭监听器、绝不中断既有链接**！对其 `decorators[]` 逐一处理：
         - 若数量、顺序、类型均未变且每个装饰器实现 `Reloadable`（如 `decorator.ip_acl`、`proxy_protocol`、`http_forwarded`、`tls`）：逐个调用 `Reload(pctx, newDecCfg)`（其中 `decorator.tls` 每次必重读 `cert_file`/`key_file`）；
         - 否则：用阶段 1 预装配好的新装饰器链（并调用新链中实现 `Starter` 的插件）原子替换 `inb.decorators`（`AcceptInbound` 在 `rt.mu.RLock()` 下读取当前链），随后对被替换的旧装饰器调用 `Stopper.Stop(ctx)`；同步更新 `inb.tags`。
       - **保留但 `transport` 配置改变**（如修改监听端口或引用的 socket 重建）：关闭旧 `listener` → 绑定并启动预装配的新 `listener`（保留既有已认证会话不断开）。
       - **新增**：`BindNetworkHost` → 启动装饰器 `Starter` → `listener.Listen(...)`。
   - **Step 2.5 — `discovery` 对账**：
     - 按实例 ID 匹配：
       - **未变**：保持不动。
       - **变更且同类实现 `Reloadable`**（如 `discovery.static`）：原地 `Reload`，内部精确差量调用 `WithdrawCandidate` / `PublishCandidate`（通过 `ControlChannel #0` 增量同步给所有对端）。
       - **变更但非 `Reloadable`**：`old.Stop(ctx)`（撤回旧候选/处理器）→ 注销旧连接器 → 注册新连接器 → `new.Start(runCtx)`。
       - **移除**：`old.Stop(ctx)` → 注销其提供的连接器（若有）。
       - **新增**：`BindNetworkHost` → 注册连接器 → `Start(runCtx)`。
   - **Step 2.6 — `services` 与 `codecs` 对账**：
     - 按 `ServiceMount.ID` 匹配（比较 `(service.type, canonicalJSON(service.config), codecs...)`）：
       - **未变**：保持不动，本地监听与活跃转发零中断！
       - **移除**：`old.service.Stop(ctx)` → `old.codecs` 调用 `Stopper.Stop(ctx)` → 清理该 `pluginID` 在 `rt.LocalEndpoints` 中的残留条目。
       - **变更且同 service 类型、codecs 未变且实现 `Reloadable`**：原地 `Reload`。
       - **变更（其他情况）**：`old.service.Stop(ctx)` → `old.codecs` Stop → 清理旧 `LocalEndpoints` → `new.codecs` Start → `new.service` `BindNetworkHost` + `Start(runCtx)`。
       - **新增**：`new.codecs` Start → `new.service` `BindNetworkHost` + `Start(runCtx)`。
   - **Step 2.7 — `upstreams`、`connection` 与 `dial_profiles` 对账**：
     - 更新 `rt.SessionIdleGrace`、`rt.ConnectionCfg`、`rt.Upstreams`、`rt.DialProfiles`。
     - 调用 `rt.Conn.UpdateConfig(rt.ConnectionCfg, rt.Upstreams, rt.DialProfiles)`：
       - 同步 `maxConcurrentDials`、`dialStagger`、`recheckInterval`、`peerIdleTimeout`、`dnsCache`；
       - 按 `UpstreamMount.ID` 合并 `cm.upstreams`：保留同 ID 上游已解析的 `targetNode`（不断开既有健康会话！），复位 `consecutiveUnauthorized = 0` 与 `fatalAuthTriggered = false`；清除新增或变更候选的冷却时间；停止已移除的 `dial_profile`/bootstrap 装饰器（若实现 `Stopper`）；
       - 触发 `cm.NotifyWakeup()`，立刻拨号新增的引导候选或启用新 `dial_profiles`。
5. **新增网络（`added`）**：加入 `e.Networks`/`e.networkList` 并调用 `rt.Start(runCtx)`。

#### 阶段 3：提交与通知
- 更新 `e.currentLoad = newLoad`，递增 `e.reloadGen`。
- 向 `e.Events` 发布 `EventConfigReloaded`，并以 `Info` 级别记录结构化审计日志。

### 2.5 配置差异判定规则（Canonical Equality）
- 使用 `json.Marshal` 对解码后的配置结构体（或 `PluginEnvelope` 规范化 JSON）序列化做字节相等比较。
- **外部文件例外**：任何实现 `Reloadable` 且配置结构体包含非空 `schema.FilePath` 字段的插件（如 `auth.noise` 的 `authorized_peers_file` / `key_file`、`decorator.tls` 的 `cert_file` / `key_file`），**跳过 JSON 相等短路，每次重载必须调用 `Reload`**，确保只修改外部文件而不修改主 `profile.jsonc` 时变更也能生效！

### 2.6 标准插件 `Reloadable` 实现清单

| 插件 | `Reload` 行为 | 原子性保障 |
| :--- | :--- | :--- |
| `auth.noise` | 重读 `key_file`、`authorized_peers`、`authorized_peers_file`、`trusted_hosts`、`share_roster`、`accept_roster`、`handshake_timeout`。若派生的 `localNodeID` 变更则返回 `contract.ErrReloadRequiresRestart`。否则原子替换对端表、递增 `localRosterV`、启停名册订阅并向留存授权对端广播新名册。 | 先完整读取校验全部文件并构建新 map，无误后单次 `p.mu.Lock()` 切换。 |
| `decorator.ip_acl` | 校验并原子替换 `allow_cidrs`、`deny_cidrs`、`non_ip_policy`。 | 先 `cfg.Validate()`，后 `p.mu.Lock()` 切换。 |
| `decorator.proxy_protocol` | 校验并原子替换 `trusted_cidrs`、`untrusted_action`、`require_header`、`read_timeout`。 | 同上。 |
| `decorator.http_forwarded` | 校验并原子替换 `trusted_cidrs`、`header_priority`、`untrusted_action`。 | 同上。 |
| `decorator.tls` | 重读 PEM `cert_file`/`key_file` 或重建 `PinnedCertSHA256` 客户端 `tls.Config` 并原子替换 `p.tlsCfg`。 | 先构造完整 `*tls.Config`，无误后再锁内切换。 |
| `discovery.static` | 计算新旧候选 ID 差集：对移除或变更的旧 ID 调用 `WithdrawCandidate`，对新增或变更的新候选调用 `PublishCandidate`，未变候选不动。 | 先校验全部新候选再执行差量发布/撤销。 |
| `path.quality_hysteresis` | 校验并原子替换选路权重与滞回参数（活跃会话下次 `Evaluate` 即刻生效）。 | 加 `p.mu.Lock()` 切换。 |
| `outbound.direct` / `outbound.socks5` | 校验并原子替换配置（作用于后续新拨号与新套接字）。 | 先校验后锁内切换。 |

---

## 3. 结构化日志（`slog`）规范与全仓库审计

### 3.1 现状实证审计（基于 `main@af16c8f` 扫描）

对 `core/`、`plugins/`、`cmd/` 全部非测试 Go 源码执行 `slog` 调用点扫描，结果如下：

| 模块 | 当前日志调用数 | 级别分布 (`D/I/W/E`) | 发现的静默/缺失路径与缺陷 |
| :--- | :---: | :---: | :--- |
| `core/events` | `0` | `0/0/0/0` | 仅有 `NetworkLogger`/`PluginLogger` 两个 8 行函数；缺少 `DynamicLevel`、`RotatingFileWriter`、`FanoutHandler`、`RedactingHandler`、`WithComponent`/`WithPlugin`、`RateLimiter`。 |
| `core/runtime` | `8` | `6/0/2/0` | **重大缺陷**：(1) `boundNetworkHost` 未覆写 `Logger()`，导致插件调用 `host.Logger()` 缺失 `plugin_type` 与 `plugin_id`；(2) `network.go:995,1009` 传 `rt.Logger` 给 `events.PluginLogger` 产生重复的 `network_id` 字段；(3) `packet_socket.go` 读循环异常退出、未匹配/队列溢出丢包 **0 日志**；(4) `engine.go`/`network.go`/`connmgr.go` 启停、建连成功/失败、会话 Orphaned/Recovered/Closed、入站通道拒绝、空闲会话回收、致命认证失败 **几乎全静默**。 |
| `core/control` | `10` | `10/0/0/0` | 仅有 `Debug` 级拒绝日志；收到 `going_away`、未授权服务/伪造信令拒绝应升至 `Warn`，会话初始同步失败与发送错误完全丢弃（`_ = ch.SendEnvelope`）。 |
| `plugins/auth/noise` | `1` | `0/0/1/0` | 仅记录 `.cwmkey` 权限过宽；握手成功/失败、`unauthorized` 拒绝、重放丢弃、名册下发/采纳/拒绝、热重载吊销 **全静默**。 |
| `plugins/mux/multipath` | `0` | `0/0/0/0` | 已保存 `m.logger` 但 **0 次调用**！链路增删、状态跃迁（`WarmingUp/Active/Suspect/Draining/Dead`）、主链路切换、通道上限拒绝、链路载波错误均无日志。 |
| `plugins/discovery/hostrelay` | `0` | `0/0/0/0` | 已保存 `p.logger` 但 **0 次调用**！`relay_open` 拒绝原因（`allow_relay`/MTU/无会话）、电路创建与超时拆除、限速丢包均无日志。 |
| `plugins/discovery/static` | `0` | `0/0/0/0` | 候选发布、撤回、热重载差量均无日志。 |
| `plugins/discovery/reflexive` | `3` | `3/0/0/0` | 缺少反射候选成功发布/变更/撤回的 `Info`/`Debug` 日志。 |
| `plugins/transport/{tcp,udp,ws,loopback}` | `0` | `0/0/0/0` | **全部 4 个传输插件 0 日志**！监听绑定地址、Accept 错误、UDP 进入/退出 Cookie 抗 DoS 模式、待握手表溢出清理、拨号/WS 升级失败均不可观测。 |
| `plugins/decorator/{ipacl,proxyproto,httpforwarded,tls}` | `0` | `0/0/0/0` | **全部 4 个装饰器 0 日志**！ACL 拒绝、非可信代理头拒收/忽略、TLS 证书钉扎校验失败均静默断连，排障极其困难。 |
| `plugins/outbound/socks5` | `0` | `0/0/0/0` | CONNECT / UDP ASSOCIATE 失败、控制连接断开导致 UDP 套接字关闭均无日志。 |
| `plugins/outbound/direct` | `2` | `0/0/2/0` | 仅记录缓冲区设置失败；拨号/监听失败缺 `Debug` 日志。 |
| `plugins/path/hysteresis` | `0` | `0/0/0/0` | 缺切主时的评分明细 `Debug` 日志。 |
| `plugins/codec/framedelimiter` | `0` | `0/0/0/0` | 超大帧/半截残帧触发 `chan_reset` 缺 `Warn`/`Debug` 日志。 |
| `plugins/service/{tcpforward,udpforward}` | `11` | `5/2/2/2` | 基础较完整；补齐 `export` 启动/停止/发布日志、`import` 停止与本地端点撤回日志。 |
| `cmd/cwm/adminipc` | `0` | `0/0/0/0` | IPC 监听地址、未授权访问尝试、`/v1/reload` 请求结果均无日志。 |

### 3.2 `slog` 传播机制与 `core/events` 公共基础设施

1. **导出 API（`core/events`）**：
   ```go
   package events

   // ParseLevel parses "debug"|"info"|"warn"|"error" (case-insensitive).
   func ParseLevel(s string) (slog.Level, error)
   func ParseLevelOrDefault(s string, fallback slog.Level) slog.Level

   // DynamicLevel wraps *slog.LevelVar for lock-free runtime log level hot-reload.
   type DynamicLevel struct { /* wraps slog.LevelVar */ }
   func NewDynamicLevel(initial slog.Level) *DynamicLevel
   func (d *DynamicLevel) Level() slog.Level // implements slog.Leveler
   func (d *DynamicLevel) Set(l slog.Level)
   func (d *DynamicLevel) SetString(s string) error

   // Contextual logger builders (avoiding duplicate network_id attrs).
   func ComponentLogger(base *slog.Logger, component string) *slog.Logger
   func NetworkLogger(base *slog.Logger, netID model.NetworkID) *slog.Logger
   func PluginLogger(base *slog.Logger, netID model.NetworkID, pluginType, pluginID string) *slog.Logger
   func WithPlugin(base *slog.Logger, pluginType, pluginID string) *slog.Logger // appends only plugin_type + plugin_id

   // RedactingHandler wraps next and scrubs sensitive attribute keys & SecretString values.
   func NewRedactingHandler(next slog.Handler) slog.Handler

   // NewFanoutHandler dispatches records to multiple slog.Handlers (e.g. console + rotating file).
   func NewFanoutHandler(handlers ...slog.Handler) slog.Handler

   // RotatingFileWriter provides size-based log rotation with bounded history files.
   type RotatingFileWriter struct { /* ... */ }
   func NewRotatingFileWriter(path string, maxSize int64, maxFiles int) (*RotatingFileWriter, error)
   func (w *RotatingFileWriter) Write(p []byte) (int, error)
   func (w *RotatingFileWriter) Close() error

   // RateLimiter throttles repetitive hot-path logs (e.g. packet drops / replay floods).
   type RateLimiter struct { /* atomic.Int64 lastNano + suppressed counter */ }
   func NewRateLimiter(interval time.Duration) *RateLimiter
   // Allow reports whether a log should be emitted now, returning how many events were suppressed since last emit.
   func (r *RateLimiter) Allow(now time.Time) (emit bool, suppressed uint64)
   ```
2. **传播链路**：
   - `EngineRuntime.Logger` 绑定 `component="engine"`；
   - `NetworkRuntime.Logger` 由 `e.Logger` 派生，绑定 `network_id=<id>`；
   - `ConnectionManager`、`Control.Controller`、`SharedPacketSocket` 由 `rt.Logger` 派生，分别绑定 `component="connmgr"`、`component="control"`、`component="packetsock"` + `socket_id=<id>`；
   - 插件在 `Provision(ctx, cfg)` 拿到 `ctx.Logger`（绑定 `network_id`, `plugin_type`, `plugin_id`）；
   - **`boundNetworkHost.Logger()`** 同步返回绑定了 `network_id`, `plugin_type`, `plugin_id` 的子 Logger（修复当前丢失插件属性的 bug，且使跳过 `Provision` 的 transport `CandidateConnector` 实例天然拿到带完整标签的 Logger！）。
   - `newPeerSessionLocked` 为每会话 `mux` / `path` 构造 `ProvisionContext.Logger` 时改用 `events.WithPlugin(rt.Logger, spec.Type, instID)`，消除重复 `network_id`。

### 3.3 日志级别规范与标准属性键名

#### 标准级别准则
| 级别 | 语义定位 | 必须记录的典型事件 |
| :--- | :--- | :--- |
| **`Error`** | 影响可用性或需人工介入的失败 | 引擎/网络/插件启停失败；入站监听绑定失败；热重载应用失败或回滚；致命认证被拒（退出码 4）；`SharedPacketSocket` 读循环非预期终止。 |
| **`Warn`** | 安全拒绝、降级状态或可恢复异常 | `auth.noise` `unauthorized` 拒绝与 `.cwmkey` 权限过宽；`ip_acl` 拦截；`proxy_protocol`/`http_forwarded` 拒绝非可信代理头；`tls` 证书/钉扎校验失败；会话进入 `Orphaned` 或宽限期满关闭；UDP 进入 Cookie 抗 DoS 模式；`SharedPacketSocket` 队列溢出（限频 10s）；热重载静态校验拒绝；`host_relay` 拒绝 `relay_open`；非锚点多服务提供方冲突；`control` 拒绝伪造信令/越权 `service_sync`。 |
| **`Info`** | 低频关键生命周期与运营可观测事件 | 引擎/网络启动与停止；配置热重载成功（含变更摘要与被踢对端）；入站监听就绪（实际地址）；服务发布/撤回与本地 import 监听就绪；会话 `Up`（新建/恢复）与 `Down`（原因）；主链路切换（`StreamPrimary`/`DatagramPrimary` + `rtt_ms` + `loss_rate`）；节点被吊销踢出；`auth.noise` 名册版本变更；反射候选发布/变更。 |
| **`Debug`** | 高频诊断与协议细节（默认关闭，日志文件开启） | 单个候选拨号尝试/失败/冷却；候选策略跳过或拒绝；握手重试与重放包丢弃；单条链路 `WarmingUp`/`Suspect`/`Draining`/`Dead` 变化；`ControlChannel #0` 消息同步与解析异常；中继电路建拆与空闲回收；通道开关与 `chan_reset`；codec 帧截断复位；STUN/打洞轮询；未匹配 UDP 包丢弃（限频 10s）。 |

#### 规范 `snake_case` 属性键名（跨核心与插件统一）
- 上下文固定键：`component`、`network_id`、`plugin_type`、`plugin_id`
- 实体与诊断键：`peer`（`NodeID`）、`peer_name`、`session_id`、`link_id`、`channel_id`、`service_id`、`candidate_id`、`handler_type`、`socket_id`、`inbound_id`、`upstream_id`、`circuit_id`、`remote`（`EffectiveRemote().String()`）、`immediate_remote`、`local`、`direction`、`state`、`reason`、`code`、`rtt_ms`、`jitter_ms`、`loss_rate`、`score`、`suppressed`、`err`。

### 3.4 铁律五脱敏红线（严禁私钥与敏感凭据入日志）

1. **绝对禁止输出到任何日志级别、stdout、IPC 或事件载荷**：
   - X25519 私钥字节/base64（`KeyFile.PrivateKey`、`localPriv`）；
   - Noise 握手临时私钥、加密密钥、chaining key；
   - `schema.SecretString.Raw()` 明文（包括 `outbound.socks5` 密码、未来外部插件密钥）；
   - TLS PEM 私钥内容；
   - Admin IPC Bearer 令牌（`InstanceRecord.Token`）与 HTTP `Authorization` 请求头；
   - 标记 `secret: true` 的 `params` 值。
2. **允许且鼓励输出**：`NodeID`（`n_...`）、公钥（`base64:...`，供 `authorize` 排障）、文件路径（`key_file` 路径而非内容）。
3. **纵深防御**：
   - `schema.SecretString` 已实现 `slog.LogValuer` 返回 `"[REDACTED]"`；所有插件传参必须保持 `schema.SecretString` 类型而非转成 `string`。
   - `events.NewRedactingHandler` 在日志输出管线最外层拦截属性键名（不区分大小写匹配 `private_key`、`priv_key`、`password`、`passwd`、`secret`、`token`、`authorization`、`bearer`、`api_key`、`credential`），强制将值替换为 `"[REDACTED]"`（排除显式白名单键如 `public_key`、`key_file`、`key_path`）。
   - `logging-author` 必须编写单元测试断言：在 `Debug` 级别运行包含私钥、SOCKS5 密码、Bearer token 的场景，日志缓冲区中**零出现**任何明文凭据！

---

## 4. Wave 1 跨组接口核查（零阻塞确认与关键修复）

逐一核查正在并行的 4 位 Wave 1 插件作者对 `core/contract` 与 `core/runtime` 的依赖：

| Wave 1 成员 | 负责插件 | 契约现状与发现的缺口 | 结论与精确处理方案 |
| :--- | :--- | :--- | :--- |
| **`kcp-author`** | `plugins/mux/multipath/internal/kcp` | `SessionMuxPlugin`、`FrameCarrier`、`model.Buffer`、`ActiveChannelCounter`、`PathDecisionProvider`、`MinProbeSamplesProvider` 均已完备。 | **零 core 变更需求**。仅需注意：Wave 2 `logging-author` 对 `plugins/mux/multipath` 的日志插桩须在 Wave 1 合并后进行，避免与 KCP 替换冲突。 |
| **`discovery-author`** | `discovery.stun`、`discovery.udp_punch` | (1) `SharedPacketSocket.Subscribe`/`ResolveAddr`、`PublishCandidate`/`WithdrawCandidate`、`SendSignal`/`RegisterSignalHandler`、`AttachDynamicOutbound` 均已就绪；Stage 7 已对 `discovery[]` 调用 `SocketRefProvider`（`core/config/semantic.go:1324`），两插件配置应实现 `ReferencedSockets() []string`。<br>(2) **重要发现**：`plugins/transport/udp/udp.go:348` 的 `Connect()` 仅接受 `*udp.DialSpec` 与 `*udp.LocalOptions`；而 `03 §0` / `05 §2.3` 严禁 `discovery.udp_punch` 导入 `plugins/transport/udp`。<br>(3) `SharedPacketSocket` 目前仅经 `PacketSubscription.WriteTo` 写包（发 `PRIME` 包时需建一个 `return false` 的轻量订阅，或使用可选 `PacketSocketWriter`）。 | Wave 1 阶段 `discovery.udp_punch` 可先通过 `registry.Default().Connector("transport.udp")` 反序列化 `NewDialSpec`/`NewLocalOptions`（或对 `host` 断言 `JSONConnectorDialer` 并回退），不阻塞交付；**Wave 2 `core-reload-author` 在 `core/contract/host.go` 与 `core/runtime/host.go` 落地 `contract.JSONConnectorDialer` 与 `contract.PacketSocketWriter`**，集成阶段优先切换至 `JSONConnectorDialer` 以保证多 Registry 隔离测试纯洁性。 |
| **`service-author`** | `service.dynamic_probe`、`service.lan_beacon`、`service.tun` | (1) `PublishService`（含 `unpublish`）、`WatchServices`、`OpenServiceChannel`（含 `DeliveryUnreliableMessage`）、`PluginSpec.RequiresPrivilege: true`（Stage 7 返回 `ErrPrivilegeRequired` → CLI 退出码 3）均已完备。<br>(2) `service.lan_beacon` 撤销动态本地监听端口时，需清理 `cwm status` 中的 `LocalEndpoints`。<br>(3) **MTU 提示**：`04 §3.4` 规定单条 `DATAGRAM` 最多 4 片（上限 4 KiB），默认 1232B UDP 单片净荷上限 1192B；`service.tun` 默认 MTU 推荐设为 `1280`（兼容 IPv6 最小 MTU，2 片分片）或可配 `1180`（单片零分片），单包校验不超过 `4096` 字节。 | **零阻塞**。Wave 2 新增 `contract.LocalEndpointRevoker`（`RevokeLocalEndpoint`），`service.lan_beacon` 可选断言调用并在集成后获得状态视图自动清理。 |
| **`bridge-author`** | `plugins/bridge/{protocol,process,wasm}` | (1) `ProtocolCodecPlugin`、`LinkDecoratorPlugin`、`ServicePlugin`、`schema.FilePath`（`CollectFilePaths` 已覆盖 `services`、`codecs`、`decorators`）均已完备。<br>(2) **关键生命周期缺口**：审计 `core/runtime/network.go:1393-1536` 发现 `NetworkRuntime.Start()` 与 `Stop()` **未对 `codecs` 和 `decorators` 调用 `Starter.Start` / `Stopper.Stop`**！若 `codec.external_process` / `decorator.external_process` / `*.wasm` 持有子进程或 `wazero.Runtime`，停机或热重载时将发生资源泄漏！ | **Wave 2 `core-reload-author` 必须修复 `core/runtime/network.go`**：`Start()` 在启动 `services`/`inbounds`/`Conn` 之前启动所有实现 `contract.Starter` 的 `codecs` 与 `decorators`；`Stop()` 及热重载替换时对所有实现 `contract.Stopper` 的 `codecs`、`decorators`（含 `inbounds`、`upstreams.bootstrap`、`dial_profiles`）及 `transportConns` 调用 `Stop(ctx)`！同时 Wave 1 `bridge-author` 应在 `Provision` 时仅预检而不拉起常驻进程（或在首次调用惰性启动并实现 `Stopper`），两者完美衔接。 |

---

## 5. Wave 2 精确 Go 接口签名汇总

供 Wave 2 两位作者直接按字面签名实现（所有新增接口均为**可选扩展**，零破坏既有调用方）：

### 5.1 `core/contract` 新增签名（归属 `core-reload-author`）
- `core/contract/errors.go`:
  ```go
  var ErrReloadRequiresRestart = errors.New("cwm: reload requires plugin or network restart")
  ```
- `core/contract/plugin.go`:
  ```go
  type Reloadable interface {
  	Reload(ctx ProvisionContext, cfg any) error
  }
  ```
- `core/contract/link.go`:
  ```go
  type ObservedPacketAddr interface {
  	PacketAddr
  	Observations() []model.ObservedEndpoint
  }

  type PacketSocketWriter interface {
  	WriteTo(p []byte, to PacketAddr) (int, error)
  }
  ```
- `core/contract/host.go`:
  ```go
  type JSONConnectorDialer interface {
  	DialConnectorJSON(ctx context.Context, handlerType string, target model.NodeID, specJSON, localOptionsJSON json.RawMessage) (RawLink, error)
  }

  type LocalEndpointRevoker interface {
  	RevokeLocalEndpoint(name string)
  }

  func (s SessionState) String() string

  const (
  	EventConfigReloaded     EventType = "config.reloaded"
  	EventConfigReloadFailed EventType = "config.reload_failed"
  )

  type ConfigReloadedEvent struct {
  	Generation        uint64   `json:"generation"`
  	Reason            string   `json:"reason"`
  	NetworksAdded     []string `json:"networks_added,omitempty"`
  	NetworksRemoved   []string `json:"networks_removed,omitempty"`
  	NetworksRestarted []string `json:"networks_restarted,omitempty"`
  	NetworksUpdated   []string `json:"networks_updated,omitempty"`
  	RevokedPeers      []string `json:"revoked_peers,omitempty"`
  	LogLevelChanged   bool     `json:"log_level_changed,omitempty"`
  }

  type ConfigReloadFailedEvent struct {
  	Reason string `json:"reason"`
  	Error  string `json:"error"`
  }
  ```
- `core/contract/slots.go`:
  ```go
  func (s LinkState) String() string
  ```

### 5.2 `core/config` 与 `core/runtime` 新增签名（归属 `core-reload-author`）
- `core/config/types.go`: `RuntimeConfig.Reload`（`watch`, `watch_interval`, `debounce`），同步更新 `DefaultRuntimeConfig()` 与 Stage 7 最小值校验（`watch_interval >= 200ms`、`debounce >= 50ms`）。
- `core/config/semantic.go` / `loader.go`: `LoadResult.LoadedFiles []string` 与 `func (r *LoadResult) WatchFiles() []string`。
- `core/runtime/reload.go`: `func (e *EngineRuntime) Reload(ctx context.Context, newLoad *config.LoadResult, reason string) (contract.ConfigReloadedEvent, error)`。
- `core/runtime/watcher.go`:
  ```go
  type ConfigWatcher struct { /* pure-Go SHA-256 polling + debounce */ }
  func NewConfigWatcher(files []string, interval, debounce time.Duration, logger *slog.Logger, onChange func()) *ConfigWatcher
  func (w *ConfigWatcher) Update(files []string, interval, debounce time.Duration)
  func (w *ConfigWatcher) Start(ctx context.Context)
  func (w *ConfigWatcher) Stop()
  ```
- `core/runtime/connmgr.go`:
  ```go
  func (cm *ConnectionManager) UpdateConfig(cfg config.ConnectionConfig, upstreams []provisionedUpstream, dialProfiles []provisionedDialProfile)
  ```

### 5.3 `core/events` 新增签名（归属 `logging-author`）
见 §3.2 完整签名列表（`ParseLevel`、`ParseLevelOrDefault`、`DynamicLevel`、`ComponentLogger`、`WithPlugin`、`NewRedactingHandler`、`NewFanoutHandler`、`RotatingFileWriter`、`RateLimiter`）。

---

## 6. Wave 2 并行文件所有权矩阵（严格零冲突）

Wave 2 由 `core-reload-author` 与 `logging-author` 在各自共享工作区并行执行。两者的文件所有权集合**严格互斥（交集为空 `∅`）**：

| Worker | 独占文件范围 | 交付内容与并行编译约定 |
| :--- | :--- | :--- |
| **`core-reload-author`** | `core/contract/*`<br>`core/config/*`<br>`core/runtime/*`<br>`cmd/cwm/adminipc/*`<br>`cmd/cwm/commands/*`<br>`cmd/cwm/plugins.go`<br>`plugins/standard/standard.go`<br>`plugins/auth/noise/*`<br>`plugins/decorator/ipacl/*`<br>`plugins/discovery/static/*` | 1. 落地 §5.1–§5.2 全部契约、配置、热重载引擎、文件监听器、codec/decorator 生命周期修复、Admin IPC `POST /v1/reload`、`cwm reload`、`SIGHUP`、`AppOptions`、Cobra mousetrap 修复、`plugins/standard`。<br>2. 在 `plugins/auth/noise`、`plugins/decorator/ipacl`、`plugins/discovery/static` 实现 `Reloadable` **并按 §3 补全其结构化 `slog` 日志**；同时按 §3 补全 `core/runtime/*` 与 `cmd/cwm/adminipc/*` 的结构化 `slog` 日志。<br>3. 日志级别热重载在 `cmd/cwm/commands/up.go` 中直接使用标准库 `*slog.LevelVar`，**不得修改 `core/events/*`**，确保与 `logging-author` 零编译依赖、零合并冲突。 |
| **`logging-author`** | `core/events/*`<br>`core/control/*`<br>`plugins/transport/{tcp,udp,ws,loopback}/*`<br>`plugins/decorator/{proxyproto,httpforwarded,tls}/*`<br>`plugins/outbound/{direct,socks5}/*`<br>`plugins/discovery/{hostrelay,reflexive}/*`<br>`plugins/path/hysteresis/*`<br>`plugins/codec/framedelimiter/*`<br>`plugins/service/{tcpforward,udpforward}/*`<br>*(注：`plugins/mux/multipath/*` 待 Wave 1 `kcp-author` 合并后再插桩，或作为其最后独立子任务)* | 1. 在 `core/events/*` 实现 §3.2 全部公共日志组件与防泄漏单元测试。<br>2. 补齐 `core/control` 及上述全部静默/欠日志插件的结构化 `slog` 日志（严格遵循 §3.3 级别与属性规范、§3.4 脱敏红线、热路径限频）。<br>3. 利用 Go **结构化隐式接口**特性（无需修改 `core/contract/*`）：<br>   - 在 `proxyproto`、`httpforwarded`、`tls`、`direct`、`socks5`、`hysteresis` 上实现 `Reload(ctx contract.ProvisionContext, cfg any) error`（合并后自动满足 `contract.Reloadable`）；<br>   - 在 `plugins/transport/udp/udp.go` 中对 `from` 断言 `interface{ Observations() []model.ObservedEndpoint }` 并传播观测（合并后自动对接 `contract.ObservedPacketAddr`）；<br>   - 在 `tcpforward`/`udpforward` 停机时对 `host` 断言 `interface{ RevokeLocalEndpoint(string) }` 清理本地端点。 |

### 6.1 合并后轻量收口清单（Integration Pass）
Wave 1（4 个插件分支）与 Wave 2（2 个核心/日志分支）全部合并至主干后，执行一次轻量的收口集成：
1. 在 `plugins/standard/standard.go` 补充匿名导入 Wave 1 新插件（`discovery/{stun,udppunch}`、`service/{dynprobe,lanbeacon,tun}`、`bridge/{process,wasm}`）。
2. 将 `cmd/cwm/commands/up.go` 中的私有 `rotatingFileWriter`/`fanoutSlogHandler` 替换为调用 `events.NewRotatingFileWriter`、`events.NewFanoutHandler`、`events.NewRedactingHandler`、`events.NewDynamicLevel`。
3. 将 `core/runtime/host.go` 与 `network.go` 中的插件 logger 派生统一切换为 `events.WithPlugin` / `events.ComponentLogger`。
4. 若 `plugins/discovery/udppunch` 使用了 `registry.Default()` 临时回退，切换为优先使用 `host.(contract.JSONConnectorDialer)`。
5. 若 `plugins/mux/multipath` 在 Wave 2 期间因等待 Wave 1 尚未插桩，补齐其 `slog` 日志。
6. 重新运行 `CGO_ENABLED=0 go test -race ./...` 及 6 目标交叉编译门禁。

---

## 7. Phase 6 验收测试门禁（增补 06 §5）

在既有 Suite 1–10 全部保持通过的前提下，Phase 6 新增以下强制验收套件（`CGO_ENABLED=0 go test -race ./...` 全绿）：

### Suite 11：配置热重载与即时吊销
1. **校验失败零污染**：修改运行中 profile 写入非法 JSONC / 未知字段 / 悬空 `socket` 引用，通过 `EngineRuntime.Reload` 与 `POST /v1/reload` 触发重载 → 返回 `422` 含精确行列号诊断，现有会话、监听端口、数据转发全程不断开。
2. **授权吊销即时踢出**：客户端与房主建立活跃会话并持续转发数据；将客户端从 `authorized_peers`（含外部 `authorized_peers_file`）标记 `disabled: true` 后触发重载 → 房主立即踢出该会话（< 1s），客户端新握手返回 `unauthorized`，同时另一个未被吊销的客户端会话与 TCP 转发连接**全程不断开、零丢字节**。
3. **规则与日志级别热更新**：热更新 `decorator.ip_acl` 规则后新入站链接立即受新规则约束；热更新 `runtime.console.level` 为 `debug` 后 `DynamicLevel` 即刻生效；热更新 `services`（新增/修改/删除）与 `discovery.static`（增删候选）在不中断既有会话的情况下即时同步至对端。
4. **文件监听与 `cwm reload` 端到端**：启用 `runtime.reload.watch = true`，编辑 profile 或其 `extends` 模板 / `authorized_peers_file`，验证防抖后自动重载生效；验证 `cwm reload --pid <pid> --format json` 返回 HTTP 200 与准确 `summary`。

### Suite 12：结构化日志与凭据防泄漏
1. 在 `Debug` 级别运行完整端到端握手、SOCKS5 认证代理、Admin IPC、热重载、ACL 拒绝场景，捕获全部 JSON 日志行。
2. **断言 1（结构完整）**：所有核心与插件日志均携带 `network_id`，插件日志携带 `plugin_type` 与 `plugin_id`，无重复 `network_id` 键。
3. **断言 2（零凭据泄漏）**：全局扫描日志文本与 `EngineSnapshot` / IPC 输出，确认**零出现** X25519 私钥 base64、SOCKS5 密码明文、Admin IPC Bearer 令牌或 `secret: true` 参数值；所有被拦截的敏感属性值为 `"[REDACTED]"`。

### Suite 13：Phase 6 插件与 6 目标交叉编译
1. 纯 Go KCP（`go.mod` / `go.sum` 零 `kcp-go/v5`、`klauspost/reedsolomon`、`tjfoc/gmsm`）完整通过 Suite 3、Suite 4、Suite 5、Suite 9 及跨进程 E2E。
2. `discovery.stun`（直连 + SOCKS5 UDP ASSOCIATE）、`discovery.udp_punch`（含 NAT 针孔仿真 + `PRIME` + `bind_session` 升级）、`service.dynamic_probe`、`service.lan_beacon`、`service.tun`（内存 TUN 双向 L3 转发 + 源 IP 防伪造）、`plugins/bridge/{process,wasm}`（外部子进程 + `wazero` WASM，含停机无进程/运行时泄漏验证）全部通过 `-race` 测试。
3. `cwm schema dump` 导出的 Draft 2020-12 Schema 通过元规范校验并覆盖全部新增插件与 `runtime.reload` 字段；`CGO_ENABLED=0` 交叉编译 `linux/darwin/windows × amd64/arm64` 全部 6 目标成功。
