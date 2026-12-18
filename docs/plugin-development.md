# 插件开发与测试指南

ConnectWithMe 同时支持两种插件扩展路径：
1. **源码级编译期 Go 插件**：位于 `plugins/<category>/<name>`（或外部 Go 仓库），在各自包的 `init()` 中调用 `registry.Register` 完成静态注册，经由 `ConnectWithMe/plugins/standard` 聚合包和 `commands.AppOptions` 一键编译进单文件二进制。
2. **外部进程与 WebAssembly 沙箱 Bridge 插件**：利用内置的 `{codec,decorator,service}.external_process`（stdio 长度前缀 JSON-RPC）与 `{codec,decorator,service}.wasm`（纯 Go `wazero` 运行时），无需重新编译主程序即可使用任意语言扩展编解码、装饰器与服务能力。

开发前请务必阅读 [AGENTS.md](../AGENTS.md)、[03 - 九大插件接口契约与微内核生命周期规范](blueprint/03-plugin-contracts-and-lifecycle.md) 以及 [07 - Phase 6 扩展能力、插件人机工程、配置热重载与结构化日志规范](blueprint/07-phase6-extensions-and-hardening.md)。

---

## 1. 架构红线与依赖规则

编写 Go 插件时必须遵守以下约束（违反将在 `registry.Register` 阶段 panic 或无法通过单测）：

1. **严格依赖边界**：
   - 插件仅允许 import `ConnectWithMe/core/contract`、`ConnectWithMe/core/model`、`ConnectWithMe/core/schema`、`ConnectWithMe/core/registry`、`ConnectWithMe/core/events`（公共日志与限频原语）、Go 标准库与纯 Go 第三方库。
   - **禁止**插件之间互相 import 具体实现包（如打洞插件不得 import `plugins/transport/udp`，而应通过 `NetworkHost.PacketSocket` 与 `contract.JSONConnectorDialer` / `NetworkHost.Connector("transport.udp")` 协作）。
   - **禁止**插件 import `core/runtime` 或 `core/config`（且受 Go `internal` 规则约束，无法访问 `core/internal/metaaccess`）。
2. **禁止跨 Runtime 的包级可变全局状态**：
   - 需要跨同一套接字多实例共享状态时（如 UDP 分用表），使用 `SharedPacketSocket.Attachment(key, create)`。
   - 需要跨同一进程多个 Network 共享状态时（如内存传输端点表），使用 `NetworkHost.EngineAttachment(key, create)`。
3. **强制纯 Go 免 CGO**：保持 `CGO_ENABLED=0` 可交叉编译至全部 6 个目标平台；非必要不声明 `RequiresPrivilege: true`。
4. **出站网络隔离**：`transport` 插件禁止直接调用 `net.Dial*` 或 `net.ListenUDP`，必须经由 `NetworkHost.Outbound(id)` 发起拨号或创建数据报套接字（`service` 插件连接/监听本地边缘地址除外）。

---

## 2. 开发一个新插件的完整步骤

下面以新增一个 `discovery` 插件为例展示标准结构。

### 步骤 1：定义配置结构体与校验逻辑

所有配置结构体必须遵守 `02 §1` 与 `§5.3` 的 Tag 规范：
- 所有 JSON 字段严格 `snake_case`（匹配 `^[a-z][a-z0-9_]*$`）。
- 复用 `core/schema` 公共类型：`schema.Duration`、`schema.ByteSize`、`schema.CIDR`、`schema.CIDRList`、`schema.SecretString`、`schema.FilePath`。
- 每个字段必须带有 `jsonschema:"...,description=..."`；`NewConfig()` 返回的 Go 默认值必须与 `jsonschema:"default=..."` 保持一致。
- **重要细节**：`invopop/jsonschema` 以未转义的逗号 `,` 分隔 Tag 指令，因此正则中的量词 `{m,n}` 必须转义为 `\\,`（例如 `pattern=^[a-zA-Z0-9._-]{1\\,64}$`）。

```go
package mydiscovery

import (
	"fmt"
	"time"

	"ConnectWithMe/core/schema"
)

type Config struct {
	Interval schema.Duration `json:"interval,omitempty" jsonschema:"description=轮询或探测间隔（默认 30s）"`
	Priority int             `json:"priority,omitempty" jsonschema:"default=60,description=发布候选的优先级"`
}

func DefaultConfig() *Config {
	return &Config{
		Interval: schema.Duration(30 * time.Second),
		Priority: 60,
	}
}

// 实现 contract.Validator 执行跨字段语义校验（可选）。
func (c *Config) Validate() error {
	if c.Interval.AsDuration() < time.Second {
		return fmt.Errorf("interval must be >= 1s")
	}
	return nil
}
```

### 步骤 2：实现插件接口与生命周期方法

根据所属类别实现对应槽位接口，并按需实现生命周期钩子：
- `contract.Plugin`（必填）：`Type() string`
- `contract.Provisioner`：接收已反序列化并校验的配置，执行文件读取或预检；**严禁在此阶段打开端口或启动常驻 goroutine**。相对文件路径必须通过 `ctx.ResolvePath(p)` 解析。
- `contract.HostBinder`：接收 `contract.NetworkHost` 宿主引用（在 `Provision` 之后、`Start` 之前调用）。
- `contract.Starter`：非阻塞启动后台协程（微内核在 `NetworkRuntime.Start()` 期间也会自动调用实现了 `Starter` 的 `codecs` 与 `decorators`）。
- `contract.Stopper`：幂等、遵守 `ctx` 截止时间的优雅关停（微内核在 `NetworkRuntime.Stop()` 及热重载替换时会自动调用实现了 `Stopper` 的 `codecs`、`decorators` 与其他插件，避免子进程或运行时泄漏）。
- `contract.Reloadable`（可选）：支持配置热重载时的原子原地更新（详见 §3.2）。

```go
package mydiscovery

import (
	"context"
	"sync"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/registry"
)

const PluginType = "discovery.my_custom"

func init() {
	registry.Register(contract.PluginSpec{
		Type:      PluginType,
		Category:  contract.CategoryDiscovery,
		Summary:   "Custom endpoint discovery plugin",
		NewConfig: func() any { return DefaultConfig() },
		NewPlugin: func() contract.Plugin { return &Plugin{} },
		// 如需提供自定义连接器、扩展数据报或离线 CLI 工具，在此静态声明：
		// Connectors: []contract.ConnectorSpec{...},
		// ExtFrames:  []contract.ExtFrameDecl{{Name: "my.v1", ID: 0x0100}},
		// Tools:      []contract.ToolSpec{...},
	})
}

type Plugin struct {
	mu     sync.Mutex
	cfg    Config
	host   contract.NetworkHost
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func (p *Plugin) Type() string { return PluginType }

func (p *Plugin) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	cfg := rawCfg.(*Config)
	p.cfg = *cfg
	return nil
}

func (p *Plugin) BindNetworkHost(h contract.NetworkHost) {
	p.host = h
}

func (p *Plugin) Start(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	p.cancel = cancel
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		<-runCtx.Done()
	}()
	return nil
}

func (p *Plugin) Stop(ctx context.Context) error {
	if p.cancel != nil {
		p.cancel()
	}
	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
```

### 步骤 3：注册到官方聚合包或外部自定义二进制

- **向本仓库新增官方标准插件**：在 `plugins/standard/standard.go` 中追加一行匿名 import（`cmd/cwm/plugins.go` 通过单行 `_ "ConnectWithMe/plugins/standard"` 引入全部 33 个标准插件）：

```go
_ "ConnectWithMe/plugins/discovery/mydiscovery"
```

- **在外部 Go 模块中基于 ConnectWithMe 构建定制二进制**：直接匿名导入 `ConnectWithMe/plugins/standard` 与你自己的插件包，并调用 `commands.ExecuteWithOptions` 或 `commands.NewRootCommand` 定制命令名、版本号与额外子命令（`cmd/cwm/commands` 已自动禁用 Cobra 在 Windows 上基于 `CreateToolhelp32Snapshot` 的 `mousetrap` 进程枚举以降低杀软误报）：

```go
package main

import (
	"os"

	"ConnectWithMe/cmd/cwm/commands"
	_ "ConnectWithMe/plugins/standard" // 一行注册全部 33 个官方标准插件（或按需仅导入所需子包以减小体积）
	_ "example.com/myorg/cwm-ext/plugins/discovery/mydiscovery"
	"github.com/spf13/cobra"
)

func main() {
	app := commands.AppOptions{
		Use:     "my-cwm",
		Short:   "MyOrg Custom ConnectWithMe Distribution",
		Version: "1.0.0",
		ExtraCommands: []*cobra.Command{
			// 可选：追加自定义子命令
		},
	}
	os.Exit(commands.ExecuteWithOptions(app, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
```

> 如需在外部程序中进一步定制 Cobra 根命令（例如自定义 Flag 或 `ExecuteContext`），可调用 `commands.NewRootCommand(app, stdin, stdout, stderr)` 获取 `*cobra.Command`。

### 步骤 4：验证注册期规则与 Schema 导出

`registry.Register` 会在启动瞬间校验命名正则、槽位约束、Connector 唯一性、ExtFrameID 唯一性（第三方插件使用 `0x0100–0xFFFF`）以及全部结构体的 `snake_case` Tag：

```bash
go run ./cmd/cwm plugins list --category discovery
go run ./cmd/cwm schema dump --plugin discovery.my_custom
```

---

## 3. 核心宿主能力（`NetworkHost`）速查

通过 `HostBinder` 获得的 `contract.NetworkHost` 提供了编写复杂插件（如 STUN 发现、协调打洞、动态服务公告、L3 虚拟网卡）所需的全部原语，无需修改微内核：

| 能力领域 | 关键方法 | 典型用途 |
| :--- | :--- | :--- |
| **出站与共享套接字** | `Outbound(id)`、`PacketSocket(id)`、`Connector(handlerType)` | 订阅共享 UDP 套接字（按分类器优先级与 `transport.udp` 共存）、调用已有连接器拨号 |
| **候选管理** | `PublishCandidate`、`WithdrawCandidate`、`RemoteCandidates` | 发布本机静态/反射/打洞候选，通过控制通道按 `Scope` 自动同步 |
| **动态链路注入** | `AcceptDynamicInbound`、`AttachDynamicOutbound` | 将打洞或自定义中继建立好的 `RawLink` 接入标准“装饰器 → 前导 → 认证 → 会话”管线 |
| **跨节点信令** | `RegisterSignalHandler`、`SendSignal` | 经由直连会话或锚点自动转发控制信令（发送方 `From` 由已认证会话强制填写，不可伪造） |
| **会话级扩展数据报** | `RegisterExtDatagramHandler`、`SendExtDatagram` | 在现有会话上承载不可靠扩展帧（须在 `PluginSpec.ExtFrames` 声明 ID） |
| **服务目录与通道** | `PublishService`、`WatchServices`、`OpenServiceChannel`、`AnnounceLocalEndpoint` | 动态发布本地服务、订阅远端服务目录变更、打开带 codec 管线的逻辑通道、上报实际监听端口 |
| **事件与隔离存储** | `SubscribeEvents`、`Sessions`、`EnsureSession`、`EngineAttachment` | 监听会话/链路/观测事件、触发按需建连、安全存储进程级共享状态 |

### 3.1 基础静态检查与状态能力接口（`core/contract/plugin.go`）
- `contract.TargetEndpointProvider`：自定义传输或打洞连接器的 `DialSpec` 实现 `TargetEndpoints() []model.EndpointDesc` 后，`ConnectionManager` 无需硬编码插件名即可对其执行 `candidate_policy.deny_remote_cidrs` 安全校验。
- `contract.CandidateSpecProvider`：内嵌候选列表的插件配置（如 `discovery.static`）实现该接口后，配置阶段 7 可自动校验各候选的 `spec`。
- `contract.SocketRefProvider` / `contract.OutboundRefProvider`：引用 `packet_sockets[]` 或 `outbounds[]` 的配置/本地选项实现后，Stage 7 自动校验引用存在性与环路深度。
- `contract.DirectionConstraint`：装饰器配置实现 `AllowedDirections() (inbound, outbound bool)` 后，Stage 7 自动校验入站/出站挂载方向合法性。
- `contract.MinProbeSamplesProvider`：自定义 `path` 策略插件实现后，`mux` 可读取其预热样本数门槛。
- `contract.ActiveChannelCounter`：自定义 `mux` 插件实现后，`ConnectionManager` 可精确判断按需会话的空闲超时。

### 3.2 Phase 6 可选扩展契约（零破坏性可选接口）

Phase 6 在 `core/contract` 中新增以下全部采用**可选能力接口（Optional Capability Interface）**设计的契约，既有插件与 mock `NetworkHost` 零破坏：

| 接口 / 符号 | 所在文件 | 签名与用途 |
| :--- | :--- | :--- |
| **`contract.Reloadable`** | `core/contract/plugin.go` / `errors.go` | `Reload(ctx ProvisionContext, cfg any) error`：支持配置热重载时的原子原地更新。实现必须在修改内部状态前完成全部校验与外部文件读取，返回非 `nil` 错误必须保持旧状态完全不变；若特定变更（如本机身份密钥变化）无法原地生效，返回 `contract.ErrReloadRequiresRestart` 通知微内核自动升级为实例或网络重启。 |
| **`contract.ObservedPacketAddr`** | `core/contract/link.go` | 嵌入 `PacketAddr` 并新增 `Observations() []model.ObservedEndpoint`：供包装 `PacketSocket` 的出站插件（如逐包 UDP PROXY Protocol v2）在保持 `Endpoint()` 为原始底层跳点地址（不破坏 `ImmediateRemote` 不可变铁律）的同时，将经自身 `trusted_cidrs` 核验的 `Verified: true` 观测无损传递给 `transport.udp`（含 AEAD 验签后 `CommitOrigin` 漂移提交时的同步更新）。 |
| **`contract.JSONConnectorDialer`** | `core/contract/host.go` | `DialConnectorJSON(ctx context.Context, handlerType string, target model.NodeID, specJSON, localOptionsJSON json.RawMessage) (RawLink, error)`：由 `NetworkHost` 可选实现，允许插件（如 `discovery.udp_punch`）经 JSON 跨插件调用 `transport.udp` 等连接器，同时复用当前 `EngineRuntime.Registry` 的严格反序列化与 `Validate()`，彻底避免插件间 Go 包耦合或依赖 `registry.Default()`。 |
| **`contract.LocalEndpointRevoker`** | `core/contract/host.go` | `RevokeLocalEndpoint(name string)`：由 `NetworkHost` 可选实现，允许动态监听服务（如 `service.lan_beacon`、`service.tun`、`service.tcp_import`、`service.udp_import`）在停止或重绑端口时清理 `cwm status` 中的 `LocalEndpoints` 残留条目。 |
| **`contract.PacketSocketWriter`** | `core/contract/link.go` | `WriteTo(p []byte, to PacketAddr) (int, error)`：由 `SharedPacketSocket` 可选实现，支持在不注册哑接收订阅的前提下直接并发发送数据报（例如 `discovery.udp_punch` 发送 `PRIME` 预热包）。 |

此外，`contract.SessionState` 与 `contract.LinkState` 已提供规范 `snake_case` 的 `String() string` 方法（`"establishing"|"active"|"orphaned"|"closed"`；`"warming_up"|"active"|"suspect"|"draining"|"dead"`），并新增 `EventConfigReloaded`（`ConfigReloadedEvent`）与 `EventConfigReloadFailed`（`ConfigReloadFailedEvent`）运行时事件。

---

## 4. `core/events` 公共结构化日志与限频原语

`core/events` 导出了一组纯标准库、零网络依赖的 `slog` 基础设施，供插件与外部嵌入程序直接复用（不再需要复制日志轮转或分流样板代码）：

- **上下文传播与规范键**：
  - `boundNetworkHost.Logger()` 自动返回已绑定 `network_id`、`plugin_type`、`plugin_id` 的子 Logger（与 `ProvisionContext.Logger` 一致，且消除重复 `network_id`）。
  - 辅助构造函数：`events.ComponentLogger(base, component)`（别名 `WithComponent`）、`events.NetworkLogger(base, netID)`、`events.PluginLogger(base, netID, pluginType, pluginID)`、`events.WithPlugin(base, pluginType, pluginID)`。
- **动态日志级别（热重载无锁生效）**：
  - `events.ParseLevel(s)` / `events.ParseLevelOrDefault(s, fallback)`
  - `events.NewDynamicLevel(initial)`（实现 `slog.Leveler`，提供原子 `Level()`、`Set(slog.Level)`、`SetString(string)`）
- **纵深防御脱敏、分流与轮转**：
  - `events.NewRedactingHandler(next)`：在 Handler 最外层递归清洗敏感键名、嵌套分组、map 与 `http.Header` 为 `events.RedactedValue`（`"[REDACTED]"`），并保留 `public_key`/`key_file`/`cert_file` 等安全白名单键。
  - `events.NewFanoutHandler(handlers...)`：向多个 `slog.Handler`（如控制台 + 轮转文件）并行分发日志。
  - `events.NewRotatingFileWriter(path, maxSize, maxFiles)`：线程安全纯 Go 按大小轮转文件写入器（默认 `DefaultLogMaxSize = 10MiB`、`DefaultLogMaxFiles = 5`，提供 `Write` / `Sync` / `Close`）。
- **热路径无锁限频**：
  - `events.NewRateLimiter(interval)`（默认窗口 `events.DefaultRateLimitInterval = 10s`）：在丢包、重放洪水等高频路径调用 `emit, suppressed := rl.Allow(time.Now())`，聚合被抑制条数后再以 `suppressed` 字段记录。

---

## 5. 编写外部进程与 WASM Bridge 插件

当需要用 Rust / Python / C / TinyGo / Node.js 等任意语言扩展 `codec`、`decorator` 或 `service` 时，可基于 `plugins/bridge/protocol` 定义的统一 **JSON-RPC v1** 协议编写外部可执行程序或 WebAssembly 模块，无需改动主程序。

### 5.1 传输承载与 WASM Guest ABI

#### A. 外部进程传输（`*.external_process`）
- **帧格式**（经由子进程 `stdin` / `stdout`）：
  ```text
  [4 字节大端 uint32 PayloadLen][UTF-8 JSON Request 或 Response]
  ```
  `PayloadLen` 必须满足 `1 <= PayloadLen <= max_payload_bytes`（默认 `4 MiB`，可配范围 `4 KiB–16 MiB`）。
- **日志与环境安全**：子进程的 `stderr` 按行转发至宿主 `slog`（切勿向 `stdout` 输出非 RPC 帧数据）；子进程直接由 `os/exec` 启动（无 Shell 注入），宿主在继承环境变量时自动剥离全部 `CWM_PARAM_*` 及敏感键名（`SECRET`/`TOKEN`/`PASSWORD`/`PRIVATE_KEY` 等）。
- **生命周期与监控**：启动后宿主发起 `bridge.init`；进程异常崩溃时按指数退避自动重启（上限 `max_restarts`）；停止时发送 `bridge.shutdown` 并在 `shutdown_timeout` 后强制回收。

#### B. WebAssembly 沙箱 Guest ABI（`*.wasm`，基于纯 Go `wazero`）
编译目标为 WASI Preview1（Reactor 模式）或标准 WASM32，使用与外部进程完全一致的 UTF-8 JSON Request/Response 字节流，**Guest 必须导出以下符号**：

| 导出符号 | WASM 签名 | 语义说明 |
| :--- | :--- | :--- |
| `memory` | Linear Memory | Guest 线性内存 |
| `cwm_alloc` | `(i32) -> i32` | 分配指定字节数的缓冲区并返回 Guest 内存指针（`0` 表示 OOM） |
| `cwm_free` | `(i32, i32) -> ()` 或 `(i32) -> ()` | 释放由 `cwm_alloc` 或 `cwm_call` 返回的缓冲区（同时兼容单参和双参签名） |
| `cwm_call` | `(i32, i32) -> i64` | 入参 `(req_ptr, req_len)`；执行单次 JSON-RPC 并返回打包的 `uint64(resp_ptr)<<32 \| uint64(resp_len)`，宿主读取响应后调用 `cwm_free` 释放 |
| `_initialize` *(可选)* | `() -> ()` | 若存在（WASI Reactor 入口），宿主实例化后自动调用一次，再执行 `bridge.init` |

**Host 提供给 Guest 的导入环境**：
- `wasi_snapshot_preview1`：启用加密随机源（`rand.Reader`）、`walltime` / `nanotime` / `nanosleep`，并将 `stdout`/`stderr` 按行重定向至宿主 `slog`（**不授予任何本地文件系统或网络访问权限**）。
- `cwm.cwm_log(level: i32, ptr: i32, len: i32)`：Guest 直接写结构化宿主日志（`level <= 0`: `Debug`，`1`: `Info`，`2`: `Warn`，`>= 3`: `Error`，单条上限 `8192` 字节）。
- **沙箱隔离与自愈**：受 `memory_limit_pages`（默认 `256` 页 = `16 MiB`）与 `call_timeout`（基于 `WithCloseOnContextDone` 中断死循环）强制约束；任一调用发生 trap 或超时，宿主立即销毁受污染实例，下次调用自动从编译缓存重建干净实例。

### 5.2 JSON-RPC v1 信封、方法与错误码

**请求与响应信封**（协议版本固定 `"v": 1`）：

```json
// Request（id == 0 表示单向通知，如 bridge.cancel）
{
  "v": 1,
  "id": 1,
  "method": "codec.encode",
  "deadline_ms": 5000,
  "params": { /* 方法专属参数 */ }
}

// Response
{
  "v": 1,
  "id": 1,
  "result": { /* 方法专属结果 */ },
  "error": { "code": "denied", "message": "human readable", "details": "optional" }
}
```

**全部 RPC 方法一览**：

| 类别 | 方法名 | 关键 Params / Result 字段 |
| :--- | :--- | :--- |
| **生命周期** | `bridge.init` | Params: `slot` (`"codec"\|"decorator"\|"service"`), `plugin_type`, `instance_id`, `network_id`, `config` (`config_json`) → Result: `protocol_version` (`1`), `plugin_name`, `plugin_version`, `capabilities`, 可选 `codec_descriptor` / `service_descriptor` |
| | `bridge.ping` | Result: `{"ok": true}` |
| | `bridge.cancel` | 单向通知（`id: 0`），Params: `{"target_id": <uint64>}` |
| | `bridge.shutdown` | Params: `{"reason": "stop"}` → Result: `{"ok": true}` |
| **Codec 槽位** | `codec.descriptor` | Result: `{"external_proto", "internal_proto", "required_delivery"}` |
| | `codec.open` | Params: `handle`, `channel_id`, `side` (`"consumer"\|"provider"`), `spec`, `peer` → Result: `{"ok": true}` |
| | `codec.encode` / `codec.decode` | Params: `handle`, `channel_id`, `side`, `proto`, `headers`, `data`（JSON base64 字节）→ Result: `frames[]` (`proto`, `headers`, `data`), `reset_code` |
| | `codec.close` | Params: `handle`, `channel_id`, `reset_code` → Result: `{"ok": true}` |
| **Decorator 槽位** | `decorator.decorate` | Params: `meta`（脱敏后的 `LinkMetaDTO`）, `link_kind` (`"stream"\|"packet"`), `preamble`（流式预读字节）→ Result: `allow`, `deny_reason`, `deny_code`, `consume_preamble`, `prepend_inbound`, `write_preamble`, `observation` (`endpoint`, `request_verified`, `note`), `set_claims` |
| **Service 槽位** | `service.open` | Params: `handle`, `channel_id`, `spec`, `peer` → Result: `accept`, `reset_code`, `initial_writes[]`, `has_more`, `close_write`, `close` |
| | `service.write` | Params: `handle`, `proto`, `headers`, `data`, `eof` → Result: `writes[]`, `has_more`, `close_write`, `close`, `reset_code` |
| | `service.read` | 当 `has_more: true` 时由宿主轮询拉取，Params: `handle`, `max_bytes` → Result: `writes[]`, `has_more`, `eof`, `close`, `reset_code` |
| | `service.close` | Params: `handle`, `reset_code`, `reason` → Result: `{"ok": true}` |

**标准错误码（`error.code`）与内核哨兵映射**：
- 映射到 `core/contract` / `context`：`not_supported` → `ErrNotSupported`、`frame_too_large` / `payload_too_large` → `ErrFrameTooLarge`、`stream_not_supported` → `ErrStreamNotSupported`、`untrusted_proxy_source` → `ErrUntrustedProxySource`、`closed` → `ErrClosed`、`timeout` → `context.DeadlineExceeded`、`cancelled` → `context.Canceled`。
- 其他标准错误码：`invalid_request`、`version_unsupported`、`method_not_found`、`denied`、`internal`。

---

## 6. 确定性仿真器与验收测试体系

### 6.1 确定性网络仿真器（`internal/testsim`）

测试复杂网络损伤场景时，优先使用 `internal/testsim` 提供的纯内存确定性组件，避免脆弱的 `time.Sleep` 与真实网络抖动：
- `PacketProfile`：模拟数据报链路的时延、抖动、随机丢包、乱序、重复、MTU 黑洞、限速队列溢出、黑洞与 NAT 源地址重绑定（`RebindSource`）。
- `StreamProfile`：模拟流式链路的时延、抖动、队头阻塞停顿（`StallProb`/`StallFor`）、限速与静默断连（绝不凭空丢帧）。
- 内置可控时钟、测试用 `OutboundPlugin` / `PacketSocket` 以及支持 `UDP ASSOCIATE` 的进程内 SOCKS5 测试服务器。

### 6.2 强制验收门禁

提交任何代码变更前，必须确保以下全部测试与交叉编译通过：

```bash
# 全量单元测试 + 13 组验收套件（开启竞态检测）
go test -race ./...

# 仅运行验收测试（包含跨进程真实 OS Socket 测试）
go test -race -v ./tests/acceptance/...

# 验证免 CGO 静态构建
CGO_ENABLED=0 go build ./...
```

13 组验收测试套件覆盖范围（`tests/acceptance/`）：
1. **Suite 1**：Draft 2020-12 元规范、JSONC/extends 源码位置溯源、参数强类型插值、槽位物化、语义与拼写诊断
2. **Suite 2**：PROXY Protocol v1/v2 正负向防伪造、WebSocket `X-Forwarded-For` 自右向左回溯防伪造
3. **Suite 3**：异构多链路热切换（高延迟卡顿流式链路 ↔ 低延迟丢包 UDP + 纯 Go KCP 链路，黑洞 3s 内恢复，16 MiB SHA-256 零丢失）
4. **Suite 4**：UDP NAT 地址漂移防劫持与 Cookie 抗 DoS 模式
5. **Suite 5**：三节点经锚点中继建连并无缝升级至直连（含同进程 Loopback 与独立实例两种拓扑）
6. **Suite 6**：`codec.frame_delimiter` 跨协议分帧翻译（`line_lf` ↔ `u32be_len`）
7. **Suite 7**：单进程多网络完全隔离 + 六平台 `CGO_ENABLED=0` 交叉编译
8. **Suite 8**：身份即密钥防冒充、`unauthorized` 退出码 4、`publish_services` 越权拦截、`revoke` 吊销与 `HS_INIT` 回放防护
9. **Suite 9**：全链路中断 `Orphaned` 宽限期内无损恢复与超时重置重建
10. **Suite 10**：SOCKS5 TCP `CONNECT` / `UDP ASSOCIATE` 代理出站、共享套接字 STUN 共存与 `PRIME` 包丢弃
11. **Suite 11**：配置热重载与即时吊销（非法配置 HTTP `422` 零污染、吊销对端 `< 1s` 踢出且健康对端零丢字节、ACL/日志级别/服务/静态候选热更新、`runtime.reload.watch` 文件监听与 `cwm reload` 端到端）
12. **Suite 12**：结构化 `slog` 上下文完整性（无重复 `network_id`）与 `Debug` 级别零凭据泄漏断言（私钥、SOCKS5 密码、IPC Bearer Token、`secret: true` 参数均为 `"[REDACTED]"`）
13. **Suite 13**：Phase 6 扩展插件综合验收（验证 `go.mod`/`go.sum` 零 `kcp-go/v5`/`reedsolomon`/`gmsm`、33 插件 + `runtime.reload` Draft 2020-12 元规范、`discovery.{stun,udp_punch}`、`service.{dynamic_probe,lan_beacon,tun}`、`plugins/bridge/{process,wasm}` 零泄漏停机与 6 目标交叉编译）
