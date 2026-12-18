# 插件开发与测试指南

ConnectWithMe 采用**源码级编译期插件模型**：所有插件位于 `plugins/<category>/<name>`，在各自包的 `init()` 中调用 `registry.Register` 完成静态注册，并在 `cmd/cwm/plugins.go` 中通过匿名 import 汇总编译进单文件二进制。

开发前请务必阅读 [AGENTS.md](../AGENTS.md) 与 [03 - 九大插件接口契约与微内核生命周期规范](blueprint/03-plugin-contracts-and-lifecycle.md)。

---

## 1. 架构红线与依赖规则

编写插件时必须遵守以下约束（违反将在 `registry.Register` 阶段 panic 或无法通过单测）：

1. **严格依赖边界**：
   - 插件仅允许 import `ConnectWithMe/core/contract`、`ConnectWithMe/core/model`、`ConnectWithMe/core/schema`、`ConnectWithMe/core/registry`、Go 标准库与纯 Go 第三方库。
   - **禁止**插件之间互相 import 具体实现包（如打洞插件不得 import `plugins/transport/udp`，而应通过 `NetworkHost.PacketSocket` 与 `NetworkHost.Connector("transport.udp")` 协作）。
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
- `contract.Starter`：非阻塞启动后台协程。
- `contract.Stopper`：幂等、遵守 `ctx` 截止时间的优雅关停。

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

### 步骤 3：在 `cmd/cwm/plugins.go` 中引入注册

在 `cmd/cwm/plugins.go` 中追加一行匿名 import：

```go
_ "ConnectWithMe/plugins/discovery/mydiscovery"
```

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

### 可选零硬编码能力接口（`core/contract/plugin.go`）
- `contract.TargetEndpointProvider`：自定义传输的 `DialSpec` 实现 `TargetEndpoints() []model.EndpointDesc` 后，`ConnectionManager` 无需硬编码插件名即可对其执行 `candidate_policy.deny_remote_cidrs` 安全校验。
- `contract.CandidateSpecProvider`：内嵌候选列表的插件配置（如 `discovery.static`）实现该接口后，配置阶段 7 可自动校验各候选的 `spec`。
- `contract.MinProbeSamplesProvider`：自定义 `path` 策略插件实现后，`mux` 可读取其预热样本数门槛。
- `contract.ActiveChannelCounter`：自定义 `mux` 插件实现后，`ConnectionManager` 可精确判断按需会话的空闲超时。

---

## 4. 确定性仿真器与验收测试体系

### 4.1 确定性网络仿真器（`internal/testsim`）

测试复杂网络损伤场景时，优先使用 `internal/testsim` 提供的纯内存确定性组件，避免脆弱的 `time.Sleep` 与真实网络抖动：
- `PacketProfile`：模拟数据报链路的时延、抖动、随机丢包、乱序、重复、MTU 黑洞、限速队列溢出、黑洞与 NAT 源地址重绑定（`RebindSource`）。
- `StreamProfile`：模拟流式链路的时延、抖动、队头阻塞停顿（`StallProb`/`StallFor`）、限速与静默断连（绝不凭空丢帧）。
- 内置可控时钟、测试用 `OutboundPlugin` / `PacketSocket` 以及支持 `UDP ASSOCIATE` 的进程内 SOCKS5 测试服务器。

### 4.2 强制验收门禁

提交任何代码变更前，必须确保以下全部测试与交叉编译通过：

```bash
# 全量单元测试 + 10 组验收套件（开启竞态检测）
go test -race ./...

# 仅运行验收测试（包含跨进程真实 OS Socket 测试）
go test -race -v ./tests/acceptance/...

# 验证免 CGO 静态构建
CGO_ENABLED=0 go build ./...
```

10 组验收测试套件覆盖范围（`tests/acceptance/`）：
1. **Suite 1**：Draft 2020-12 元规范、JSONC/extends 源码位置溯源、参数强类型插值、槽位物化、语义与拼写诊断
2. **Suite 2**：PROXY Protocol v1/v2 正负向防伪造、WebSocket `X-Forwarded-For` 自右向左回溯防伪造
3. **Suite 3**：异构多链路热切换（高延迟卡顿流式链路 ↔ 低延迟丢包 UDP + KCP 链路，黑洞 3s 内恢复，16 MiB SHA-256 零丢失）
4. **Suite 4**：UDP NAT 地址漂移防劫持与 Cookie 抗 DoS 模式
5. **Suite 5**：三节点经锚点中继建连并无缝升级至直连（含同进程 Loopback 与独立实例两种拓扑）
6. **Suite 6**：`codec.frame_delimiter` 跨协议分帧翻译（`line_lf` ↔ `u32be_len`）
7. **Suite 7**：单进程多网络完全隔离 + 六平台 `CGO_ENABLED=0` 交叉编译
8. **Suite 8**：身份即密钥防冒充、`unauthorized` 退出码 4、`publish_services` 越权拦截、`revoke` 吊销与 `HS_INIT` 回放防护
9. **Suite 9**：全链路中断 `Orphaned` 宽限期内无损恢复与超时重置重建
10. **Suite 10**：SOCKS5 TCP `CONNECT` / `UDP ASSOCIATE` 代理出站、共享套接字 STUN 共存与 `PRIME` 包丢弃
