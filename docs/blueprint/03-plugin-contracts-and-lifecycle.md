# 03 - 九大插件接口契约与微内核生命周期规范 (`core/contract`, `core/registry`, `core/runtime`)

> **目标读者**：实现微内核运行时与所有扩展插件的 Agent。
> **核心原则**：`base` 与 `plugins` 之间**仅通过 `core/contract`、`core/model` 与 `core/schema`（公共配置类型）通信**。插件之间严禁互相 `import` 实现包；所有跨插件协作必须经由本分册定义的契约与 `NetworkHost` 宿主接口完成。
> **本分册是 Go 接口签名的唯一权威来源**；其他分册引用的接口若与此处不一致，以此处为准。

---

## 1. 插件注册中心与通用生命周期契约

### 1.1 插件类别（九大扩展槽位）

```go
package contract

type PluginCategory string

const (
	CategoryOutbound   PluginCategory = "outbound"   // 1. 出站路径：直连 / 经代理拨出（TCP 流与 UDP 数据报）
	CategoryTransport  PluginCategory = "transport"  // 2. 原始承载：TCP / UDP / WebSocket / Loopback
	CategoryDecorator  PluginCategory = "decorator"  // 3. 链路包装与来源元数据提取：ACL / PROXY / XFF / TLS
	CategoryAuth       PluginCategory = "auth"       // 4. 身份认证、授权与每链路加密
	CategoryDiscovery  PluginCategory = "discovery"  // 5. 候选发现、信令协调、动态链路注入
	CategoryMux        PluginCategory = "mux"        // 6. 多链路会话复用与无缝迁移
	CategoryPathPolicy PluginCategory = "path"       // 7. 链路质量评估与选路策略
	CategoryCodec      PluginCategory = "codec"      // 8. 协议编解码与跨协议翻译
	CategoryService    PluginCategory = "service"    // 9. 业务服务发布与本地接入
)
```

> 新增类别**需要修改 core**（每个类别都需要 core 提供对应的挂载点与调度逻辑），这是有意为之。插件类型 ID 正则见 02 §1。

### 1.2 注册描述符（`PluginSpec`）

```go
package contract

import (
	"io"
	"ConnectWithMe/core/model"
)

type PluginSpec struct {
	Type              string         // "<category>.<snake_name>"，如 "transport.tcp"
	Category          PluginCategory
	Summary           string         // 单行摘要（写入 Schema description 与 `cwm plugins list`）
	RequiresPrivilege bool           // 需要 OS 特权（如虚拟网卡）时为 true，默认 false
	// SlotDefault: 声明本插件为所属槽位的默认实现。仅允许 outbound / mux / path 三个类别使用，
	// 且同一二进制内每个类别至多一个。配置省略该槽位时，加载器自动物化为默认实现（见 02 §4 阶段 4）。
	SlotDefault bool

	// LinkKinds: 静态声明，供配置阶段 7 校验使用（此时尚未创建插件实例）。
	//   transport: 该传输产出的 RawLink 类型（tcp=Stream，udp/ws/loopback=Packet）；
	//   decorator: 支持装饰的 RawLink 类型；其他类别为 0。
	LinkKinds LinkKinds
	// OutboundCaps: outbound 类别必填，声明是否支持流式拨号 / 数据报套接字；其他类别为零值。
	OutboundCaps OutboundCaps

	NewConfig func() any    // 返回已填好 Go 默认值的配置结构体指针；无配置项返回 &EmptyConfig{}
	NewPlugin func() Plugin // 返回全新未初始化实例

	// Connectors: 本插件能够消费的候选 HandlerType 及其参数结构（静态声明，供 Schema 生成与校验）。
	// transport 插件的 HandlerType 必须等于自身 Type（如 "transport.tcp"）。
	Connectors []ConnectorSpec
	// ExtFrames: 本插件使用的会话级扩展数据报 ID（见 04 §3.5）。
	ExtFrames []ExtFrameDecl
	// Tools: 本插件贡献给 `cwm tool <type> <name>` 的离线工具子命令（如密钥生成）。
	Tools []ToolSpec
}

// EmptyConfig 是无配置项插件使用的空配置（Schema: {"type":"object","additionalProperties":false}）。
type EmptyConfig struct{}

type ConnectorSpec struct {
	HandlerType     string
	NewDialSpec     func() any // 远端可提供参数（Candidate.Spec / bootstrap_candidates[].spec）
	NewLocalOptions func() any // 仅本地可配置参数（bootstrap_candidates[].local_options / dial_profiles[].local_options）
}

type ExtFrameDecl struct {
	Name string           // 如 "relay.v1"
	ID   model.ExtFrameID // 标准插件使用 0x0001-0x00FF
}

type ToolSpec struct {
	Name    string // 如 "keygen"
	Summary string
	Usage   string
	Run     func(tc ToolContext, args []string) (exitCode int)
}

// ToolContext 由 cmd/cwm 提供给离线工具。
type ToolContext struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	JSON           bool   // --format json
	WorkDir        string
	// PatchJSONC 以保留注释与格式的方式对 JSONC 文件应用 RFC 6902 JSON Patch（基于 hujson）。
	PatchJSONC func(path string, patchJSON []byte) error
}
```

**registry 注册期强制校验**（违反即 panic，确保在开发期暴露）：
1. `Type` 匹配 02 §1 正则，且前缀与 `Category` 一致；`Type` 全局唯一。
2. `SlotDefault` 仅用于 outbound / mux / path，且每类至多一个。
3. 所有 `ConnectorSpec.HandlerType` 全局唯一；transport 的 HandlerType 等于其 `Type`。
4. 所有 `ExtFrameDecl.ID` 全局唯一且非 0。
5. 对 `NewConfig()`、`NewDialSpec()`、`NewLocalOptions()` 返回的结构体执行 02 §1 的 JSON Tag 风格检查。
6. transport 与 decorator 的 `LinkKinds` 非 0（transport 恰好声明一种）；outbound 的 `OutboundCaps` 至少声明一项能力。

### 1.3 实例生命周期接口

```go
package contract

import (
	"context"
	"log/slog"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
)

type Plugin interface {
	Type() string
}

// Validator 由 Config 结构体可选实现：JSON Schema 通过后执行跨字段语义校验。
type Validator interface {
	Validate() error
}

type ProvisionContext struct {
	Context    context.Context
	NetworkID  model.NetworkID
	InstanceID string       // 信封 "id"；未指定时自动生成如 "transport.tcp#0"；每会话的 mux/path 实例为 "<类型>@<对端NodeID>"
	// MountID: 若插件位于挂载对象内（inbounds[]/services[]），为该挂载对象的 id；否则为空。
	MountID string
	// Codecs: 仅对 service 插件非空——其所在 ServiceMount.codecs 对应的、已 Provision 的 codec 实例（按配置顺序）。
	// service 插件在调用 PublishService / OpenServiceChannel 时原样传入。
	Codecs []ProtocolCodecPlugin
	Logger     *slog.Logger // 已绑定 network_id / plugin_type / plugin_id
	// ResolvePath 将 schema.FilePath 解析为绝对路径：相对路径以【--profile 指定的顶层文件所在目录】为基准。
	ResolvePath func(p schema.FilePath) string
}

// Provisioner: 接收已反序列化并校验的配置，执行资源预检（读取密钥文件、校验证书等）。
// 严禁在此阶段打开网络端口或启动常驻 goroutine。
type Provisioner interface {
	Provision(ctx ProvisionContext, cfg any) error
}

// HostBinder: 需要访问运行时能力的插件实现此接口；core 在 Provision 之后、Start 之前调用。
type HostBinder interface {
	BindNetworkHost(h NetworkHost)
}

// Starter: 启动后台活动，必须非阻塞返回。
type Starter interface {
	Start(ctx context.Context) error
}

// Stopper: 优雅停止，必须幂等，并遵守 ctx 截止时间。
type Stopper interface {
	Stop(ctx context.Context) error
}
```

> **[v2.1 / Phase-4 实机验证修订（`§1.3` `core/contract/plugin.go` 可选能力接口）]**：
> 在不破坏原有槽位签名的前提下，`core/contract/plugin.go` 定义以下可选检测接口供配置阶段与连接管理器在零硬编码条件下按需探测：
> - **`CandidateSpecProvider`**：`CandidateSpecs() []CandidateSpecEntry`（其中 `CandidateSpecEntry{HandlerType string; Spec json.RawMessage}`）。由 `discovery.static.Config` 等内嵌静态候选的插件配置实现，使 `core/config` 阶段 7 可校验每个候选的 `spec` 而无需插件 import `core/registry`。
> - **`TargetEndpointProvider`**：`TargetEndpoints() []model.EndpointDesc`。由各传输插件 `DialSpec`（如 `transport.tcp` / `transport.udp` / `transport.ws`）实现，使 `ConnectionManager` 在不硬编码传输类型名的情况下提取目标端点并执行 `candidate_policy.deny_remote_cidrs` 检查。
> - **`ActiveChannelCounter`**：`ActiveChannelCount() int`。由 `SessionMuxPlugin`（如 `mux.multipath`）可选实现，返回当前活跃业务通道数（不含 `ControlChannel #0`），供 `ConnectionManager` 精确判定按需会话的 `peer_session_idle_timeout` 空闲超时。

---

## 2. 链路层抽象（`core/contract/link.go`）

### 2.1 原始连接与统一帧承载

```go
package contract

import (
	"context"
	"io"
	"time"
	"ConnectWithMe/core/model"
)

// RawStream 面向字节流的底层连接（TCP / TLS / Loopback 流）。
type RawStream interface {
	io.ReadWriteCloser
	SetDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

// FrameCarrier 面向离散帧的统一承载接口。auth、mux、探测只操作此接口。
type FrameCarrier interface {
	// SendFrame 发送一个完整帧；无论成功与否，frame 的所有权都转移给 carrier（carrier 负责 Release）。
	// 帧长度超过 MaxFrameBytes() 时返回 ErrFrameTooLarge。
	SendFrame(ctx context.Context, frame *model.Buffer) error
	// MaxFrameBytes 返回单次 SendFrame 可承载的最大字节数。原始 carrier 返回传输容量；
	// auth 产出的安全 carrier 返回扣除加密开销后的明文容量（计算方法见 04 §1.1）。
	MaxFrameBytes() int
	// RecvFrame 阻塞读取下一帧；返回的 Buffer 所有权归调用方。
	RecvFrame(ctx context.Context) (*model.Buffer, error)
	SetDeadline(t time.Time) error
	Close() error
}

// RawLink 是 transport → decorator → auth 之间流转的原始连接容器。
// 约束: Stream() 与 Packet() 恰好一个非 nil。
type RawLink interface {
	Meta() *model.LinkMeta
	Stream() RawStream
	Packet() FrameCarrier
	Close() error
}
```

**归一化规则**：RawLink 走完装饰器管线后，core 调用 `NormalizeToFrameCarrier(raw)`：
- `Packet() != nil`：直接使用。
- `Stream() != nil`：包装为 `StreamFrameCarrier`：每帧前置 2 字节大端 `uint16` 长度，单帧最大 65535 字节；读取时按长度直接 `AcquireBuffer` 读入，禁止中间临时切片。

### 2.2 数据报套接字与共享（`PacketSocket` / `SharedPacketSocket`）

打洞要求"查询反射地址、发送打洞包、承载后续数据"使用**同一个本地 UDP 套接字**。因此数据报套接字是一等运行时资源：由 `outbound` 插件创建，由 core 包装为可共享对象，供多个插件按分类器分流使用。

```go
package contract

import (
	"time"
	"ConnectWithMe/core/model"
)

// PacketAddr 是数据报对端地址的不透明表示。实现必须是可比较的值类型（可作 map 键）。
// 直连 UDP 的实现通常包装 netip.AddrPort；经代理时可能是域名或代理私有形式。
type PacketAddr interface {
	String() string
	Endpoint() model.EndpointDesc
}

// PacketSocket 由 OutboundPlugin.ListenPacket 返回。
type PacketSocket interface {
	ReadFrom(p []byte) (n int, from PacketAddr, err error)
	WriteTo(p []byte, to PacketAddr) (n int, err error)
	// ResolveAddr 将端点（ip / hostport）解析为可用于 WriteTo 的地址（经代理时可能延迟解析）。
	ResolveAddr(ep model.EndpointDesc) (PacketAddr, error)
	LocalEndpoint() model.EndpointDesc // 本地绑定端点（经代理时为代理分配的中继端点）
	SetReadDeadline(t time.Time) error
	Close() error
}

// PacketClassifier 判断一个入站数据报是否属于某消费者。必须是无副作用的快速函数。
type PacketClassifier func(pkt []byte, from PacketAddr) bool

// SharedPacketSocket 由 core 实现：单读 goroutine 读取底层 PacketSocket，
// 按订阅优先级（大者优先）依次调用分类器，交付给第一个匹配的订阅；无匹配则丢弃并计数。
type SharedPacketSocket interface {
	ID() string
	LocalEndpoint() model.EndpointDesc
	ResolveAddr(ep model.EndpointDesc) (PacketAddr, error)
	Subscribe(name string, priority int, match PacketClassifier) (PacketSubscription, error)
	// Attachment 返回按 key 存放在本套接字上的共享状态；不存在时调用 create 创建（并发安全，只创建一次）。
	// 用于同一插件类型的多个实例共享每套接字状态（如 transport.udp 的 token 分用表），禁止改用包级全局变量。
	Attachment(key string, create func() any) any
}

type PacketSubscription interface {
	// ReadFrom 读取交付给本订阅的数据报（内部有界队列，深度见 05 §0.2，满则丢弃最旧并计数）。
	ReadFrom(p []byte) (n int, from PacketAddr, err error)
	WriteTo(p []byte, to PacketAddr) (n int, err error) // 直接写底层套接字（并发安全）
	Close() error
}
```

### 2.3 地址漂移提交（`RoamingCarrier`）

支持漂移的 transport carrier（如 UDP）在 `RecvFrame` 返回的 Buffer 上通过 `SetOrigin` 附加源地址。**只有 auth 的安全 carrier 在该帧通过 AEAD 校验与防重放检查后**，才回调提交：

```go
// RoamingCarrier 由支持地址漂移的原始 carrier 实现。
type RoamingCarrier interface {
	// CommitOrigin 将回包目标原子更新为 origin（来自已认证帧的 Buffer.Origin()）。
	CommitOrigin(origin any)
}
```

auth 插件的安全 carrier 必须：对每个通过认证的入站帧，若底层 carrier 实现了 `RoamingCarrier` 且 `buf.Origin() != nil`，则调用 `CommitOrigin`。未通过认证的帧绝不触发提交。

---

## 3. 宿主接口（`NetworkHost`）

core 为每个 `NetworkRuntime` 实现一个 `NetworkHost`，注入给所有实现了 `HostBinder` 的插件。**一个接口覆盖全部运行时能力**，插件只使用自己需要的部分。

```go
package contract

import (
	"context"
	"log/slog"
	"time"
	"ConnectWithMe/core/model"
)

type NetworkHost interface {
	// —— 基本信息 ——
	NetworkID() model.NetworkID
	Local() model.PeerIdentity // 本节点身份（来自 auth.LocalIdentity）
	Logger() *slog.Logger

	// —— 运行时资源 ——
	Outbound(id string) (OutboundPlugin, bool)
	PacketSocket(id string) (SharedPacketSocket, bool)
	Connector(handlerType string) (CandidateConnector, bool)
	// EngineAttachment 返回进程级（EngineRuntime 范围）按 key 共享的状态，不存在时调用 create 创建。
	// 用于跨 Network 共享的插件状态（如 transport.loopback 的命名端点表），禁止改用包级全局变量。
	EngineAttachment(key string, create func() any) any

	// —— 事件 ——
	SubscribeEvents(types ...EventType) (ch <-chan RuntimeEvent, unsubscribe func())
	// AnnounceLocalEndpoint 上报本插件在本机实际监听的端点（见 §4.9）；同一 name 重复上报则覆盖。
	AnnounceLocalEndpoint(name string, ep model.EndpointDesc)

	// —— 候选 ——（通过 ControlChannel 按 Scope 增量同步，见 04 §5）
	PublishCandidate(c model.Candidate)
	WithdrawCandidate(candidateID string)
	RemoteCandidates(target model.NodeID) []model.Candidate

	// —— 动态链路注入 ——
	// AcceptDynamicInbound: 把插件捕获的入站链路送入"装饰器 → 前导 → auth.Respond → 会话"标准流程。
	AcceptDynamicInbound(ctx context.Context, link RawLink, decorators []LinkDecoratorPlugin) error
	// AttachDynamicOutbound: 把插件主动建立的出站链路送入"前导 → auth.Initiate → 会话"标准流程，
	// 目标会话存在则 bind_session，否则 new_session。
	AttachDynamicOutbound(ctx context.Context, target model.NodeID, candidateID string, link RawLink) error

	// —— 跨节点信令 ——（无直连会话时经锚点转发，见 04 §5.3）
	RegisterSignalHandler(namespace string, h SignalHandler) (unregister func())
	SendSignal(ctx context.Context, target model.NodeID, namespace string, payload []byte) error

	// —— 会话级扩展数据报 ——（不可靠；ID 必须已在 PluginSpec.ExtFrames 声明）
	RegisterExtDatagramHandler(id model.ExtFrameID, h ExtDatagramHandler) (unregister func())
	SendExtDatagram(target model.NodeID, id model.ExtFrameID, payload *model.Buffer) error // 所有权转移

	// —— 会话视图 ——
	Sessions() []SessionInfo
	// EnsureSession: 若与 target 无会话，触发 ConnectionManager 按其候选建立会话并等待至 Active 或 ctx 结束。
	EnsureSession(ctx context.Context, target model.NodeID) error

	// —— 服务目录 ——（见 §4.9）
	PublishService(desc model.ServiceDescriptor, codecs []ProtocolCodecPlugin, handler InboundServiceHandler) (unpublish func(), err error)
	WatchServices(filter ServiceFilter) (ch <-chan ServiceCatalogEvent, unsubscribe func())
	OpenServiceChannel(ctx context.Context, req OpenServiceRequest) (Channel, error)
}

type SignalMessage struct {
	From      model.NodeID // 由 core 依据已认证会话填写，不可伪造
	To        model.NodeID
	Namespace string       // 插件自定义，如 "relay.v1"、"punch.v1"
	Payload   []byte
}

type SignalHandler func(ctx context.Context, msg SignalMessage)

type ExtDatagramHandler func(from model.NodeID, payload *model.Buffer) // handler 负责 Release

type SessionInfo struct {
	Peer      model.PeerIdentity
	SessionID model.SessionID
	State     SessionState
	Links     []LinkMetricsSnapshot
}

type SessionState uint8

const (
	SessionEstablishing SessionState = 1
	SessionActive       SessionState = 2
	SessionOrphaned     SessionState = 3
	SessionClosed       SessionState = 4
)

// —— 事件 ——
type EventType string

const (
	EventSessionUp        EventType = "session.up"
	EventSessionOrphaned  EventType = "session.orphaned"
	EventSessionDown      EventType = "session.down"
	EventLinkUp           EventType = "link.up"
	EventLinkState        EventType = "link.state"
	EventLinkDown         EventType = "link.down"
	EventPrimaryChanged   EventType = "path.primary_changed"
	EventObservedEndpoint EventType = "endpoint.observed" // Data: ObservedEndpointEvent
	EventCandidates       EventType = "candidates.updated"
	EventServiceCatalog   EventType = "services.updated"
	EventAuthRejected     EventType = "auth.rejected"     // Data: AuthRejectedEvent
)

type RuntimeEvent struct {
	Type    EventType
	Time    time.Time
	Network model.NetworkID
	Peer    model.NodeID // 可空
	LinkID  model.LinkID // 可空
	Data    any
}

// ObservedEndpointEvent: 某对端告知"它看到的本机来源端点"（来自握手响应载荷，见 04 §2.3）。
// 注意：该端点只对【同一条链路所用的本地套接字与传输协议】有意义。
// 经 TCP 链路得到的观测不能直接用于 UDP 打洞；只有经某个共享 UDP 套接字上的链路得到的观测，
// 才能作为该套接字的反射地址使用（SocketID 字段即用于区分）。
type ObservedEndpointEvent struct {
	Reporter  model.NodeID
	Endpoint  model.EndpointDesc
	Transport string // "tcp" | "udp" | ...
	SocketID  string // 链路所用的共享套接字 ID（非共享套接字为空）
	LinkID    model.LinkID
}

type AuthRejectedEvent struct {
	Direction model.LinkDirection
	Code      string // 见 §4.4 错误码
	Remote    model.EndpointDesc
}
```

> **[v2.1 / Phase-4 实机验证修订（`§3` `EventObservedEndpoint` 触发时机）]**：
> `EstablishOutbound` 必须在 **`attachLinkToSession` 成功将链路与会话激活并挂载进 `rt.sessions` 之后**（与 `EventLinkUp` / `EventSessionUp` 同阶段）才发出 `EventObservedEndpoint`，确保订阅方（如 `discovery.peer_reflexive`）在事件回调内调用 `host.Sessions()` 时能够可靠查到该会话及其锚点授权状态（`Peer.Grants.IsAnchor`）。

---

## 4. 九大槽位接口契约

### 4.1 `outbound`（出站路径）

所有"拨出去"的动作（TCP 拨号、创建 UDP 套接字）都必须经由某个 outbound 实例完成，从而让"直连 / 经 SOCKS5 / 经 HTTP CONNECT"成为可插拔选项。**transport 插件严禁直接调用 `net.Dial` / `net.ListenUDP`**（入站 TCP 监听 `net.Listen` 例外，见 §4.2）。

```go
type OutboundCaps struct {
	Stream bool // 支持 DialStream
	Packet bool // 支持 ListenPacket
}

type OutboundPlugin interface {
	Plugin
	// 能力由 PluginSpec.OutboundCaps 静态声明；调用未声明的能力返回 ErrNotSupported。
	// DialStream 建立到 target（Kind 为 ip 或 hostport）的字节流。
	// 返回 local 与 immediateRemote 端点，供 transport 构造 LinkMeta；
	// 经代理时 immediateRemote 为 target 本身，并在 Attributes["via_outbound"] 记录 outbound id。
	DialStream(ctx context.Context, target model.EndpointDesc) (s RawStream, local, immediateRemote model.EndpointDesc, err error)
	// ListenPacket 创建数据报套接字。bind 为本地绑定地址（如 "0.0.0.0:17002"，空表示任意）。
	// 经 SOCKS5 时内部完成 UDP ASSOCIATE，LocalEndpoint 返回代理分配的中继端点。
	ListenPacket(ctx context.Context, bind string) (PacketSocket, error)
}
```

### 4.2 `transport`（原始承载）

```go
type InboundRawLinkHandler func(ctx context.Context, link RawLink)

// TransportListener 用于 networks[].inbounds[].transport。
// 流式 transport（tcp/ws）直接 net.Listen 本地地址；
// 数据报 transport（udp）不自行创建套接字，而是通过 NetworkHost.PacketSocket(cfg.Socket) 订阅共享套接字。
type TransportListener interface {
	Plugin
	Listen(ctx context.Context, handler InboundRawLinkHandler) error // 非阻塞
	Close() error
}

// CandidateConnector 根据候选参数拨号产出 RawLink（未经装饰、未经认证）。
type CandidateConnector interface {
	// spec 为 NewDialSpec() 结构（远端参数），local 为 NewLocalOptions() 结构（本地参数），均已校验。
	Connect(ctx context.Context, target model.NodeID, spec any, local any) (RawLink, error)
}

// ConnectorProvider 由声明了 Connectors 的插件实例实现。
type ConnectorProvider interface {
	Connector(handlerType string) (CandidateConnector, bool)
}
```

**连接器实例的创建规则**：
- **transport**：core 为每个 Network、每个声明了 Connectors 的 transport 类型创建**一个专用实例**，跳过 `Provision`（无监听配置），只调用 `BindNetworkHost` 后使用其 `Connector()`。监听用的实例与连接器实例互相独立。
- **discovery 等其他插件**：只有在配置中实际挂载了该插件实例时，其连接器才可用；同一 HandlerType 只能由一个实例提供（配置了多个时校验报错）。

**所有 transport 共同的本地选项**（每个 transport 的 `NewLocalOptions` 结构都必须内嵌）：
```go
type CommonLocalOptions struct {
	Outbound string `json:"outbound,omitempty" jsonschema:"description=使用哪个 outbound 实例拨出（默认为该 Network 的默认 outbound）"`
}
```

### 4.3 `decorator`（链路包装与来源提取）

```go
type LinkKinds uint8

const (
	LinkKindStream LinkKinds = 1 << 0
	LinkKindPacket LinkKinds = 1 << 1
)

// LinkDecoratorPlugin 在认证之前对 RawLink 做包装或元数据核验/增强。
// 执行顺序: 按配置数组索引 0..N-1 依次调用。返回 error 时 core 关闭原链路并丢弃。
// 同一插件可用于入站（inbounds[].decorators）或出站（bootstrap_candidates[].decorators / dial_profiles[].decorators），
// 由 link.Meta().Direction() 区分行为；不支持的方向应返回明确错误。
type LinkDecoratorPlugin interface {
	Plugin
	// 支持的链路类型由 PluginSpec.LinkKinds 静态声明，配置阶段 7 据此校验挂载位置。
	Decorate(ctx context.Context, link RawLink) (RawLink, error)
}
```

### 4.4 `auth`（身份认证、授权与每链路加密）

会话模式（新建 / 绑定）、SessionID、mux 协商等**会话语义由 core 负责**，通过不透明的"握手载荷"在 auth 握手中加密传输；auth 插件只负责"证明对端是谁、是否被授权、并产出加密 carrier"。

```go
type InitiatorRequest struct {
	// ExpectedPeer: 期望的对端 NodeID。可为空：由 auth 插件按自身规则解析
	// （例如 auth.noise 在只配置了唯一 trusted host 时自动选用它），无法解析则返回 ErrUnknownPeer。
	ExpectedPeer model.NodeID
	Payload      []byte // core 握手载荷（04 §2.3），在握手中加密并认证
}

type ResponderPolicy struct {
	// Respond 在对端身份已认证、授权已通过后被调用，返回响应载荷；返回 error 表示 core 拒绝该链路。
	Respond func(peer model.PeerIdentity, initiatorPayload []byte) (responderPayload []byte, err error)
}

type HandshakeResult struct {
	Peer        model.PeerIdentity
	PeerPayload []byte       // 对端的 core 握手载荷
	Secured     FrameCarrier // 加密后的 carrier；其 MaxFrameBytes 已扣除 auth 开销
}

type AuthenticatorPlugin interface {
	Plugin
	// LocalIdentity 在 Provision 成功后可用（如从密钥文件派生 NodeID）。
	LocalIdentity() model.PeerIdentity
	Initiate(ctx context.Context, raw FrameCarrier, meta *model.LinkMeta, req InitiatorRequest) (*HandshakeResult, error)
	Respond(ctx context.Context, raw FrameCarrier, meta *model.LinkMeta, policy ResponderPolicy) (*HandshakeResult, error)
	// LookupPeer 返回当前授权视图中的对端身份（含动态名册），供 core 做服务发布与中继授权。
	LookupPeer(id model.NodeID) (model.PeerIdentity, bool)
}

// 【响应方链路确认】Respond 返回后，core 先在 Secured 上自行调用一次 RecvFrame（超时 handshake_timeout）：
// 安全 carrier 只会返回通过认证的帧，因此收到第一帧即证明发起方持有会话密钥（重放的握手首包无法做到）。
// 随后 core 把 Secured 包装为"先吐出已读的这一帧、再直通"的 carrier 交给 mux.AddLink。core 不解析该帧内容。
// 发起方一侧由 mux 在 AddLink 后立即发送探测帧，从而触发上述确认（04 §4.4）。

// 标准错误码（error 需实现 interface{ AuthCode() string }，AuthRejectedEvent.Code 取自此表）：
//   "unauthorized"      对端凭据有效但不在授权列表中
//   "unknown_peer"      发起方不知道目标的凭据（无法发起认证）
//   "bad_credentials"   本地凭据缺失或损坏（在 Provision 阶段报出，进程以退出码 2 退出）
//   "auth_mismatch"     两端 auth 插件类型不同（由 core 的链路前导检测，04 §2.1）
//   "handshake_timeout" 握手或链路确认超时
//   "protocol_error"    报文格式错误
```

**安全 carrier 强制要求**：
1. 每条链路独立派生收发密钥；同一会话的多条链路之间**不共享**任何 nonce 计数器或防重放窗口。
2. 帧携带显式 64 位单调递增序号；接收端维护防重放窗口（大小见 05 §0），支持数据报链路的乱序到达。
3. 支持数据报 carrier 上的握手重传（握手消息可能丢失），细节见 04 §2。
4. 对通过认证的帧执行 §2.3 的漂移提交。

### 4.5 `discovery`（候选发现、信令协调、动态链路注入）

```go
// DiscoveryPlugin 通过 HostBinder 获取 NetworkHost；可选实现 ConnectorProvider 提供自定义拨号器
// （例如中继连接器、协调打洞连接器）。
type DiscoveryPlugin interface {
	Plugin
}
```

discovery 插件能做的所有事情都通过 `NetworkHost` 完成：发布/撤销候选、订阅事件、收发信令、订阅共享套接字、注入动态链路、收发扩展数据报。**core 不内置任何具体的发现或打洞逻辑。**

### 4.6 `mux`（会话复用与无缝迁移）

**每个 `PeerSession` 拥有独立的 mux 实例**：core 在会话建立时调用 `NewPlugin()` + `Provision(network 的 mux 配置)`。

```go
type MuxLinkHandle struct {
	ID      model.LinkID
	Meta    *model.LinkMeta
	Carrier FrameCarrier // 已加密
}

type SessionBinding struct {
	IsInitiator     bool // 决定 ChannelID 奇偶分配
	Peer            model.PeerIdentity
	Policy          PathPolicyPlugin
	OnAcceptChannel func(ch Channel)                                    // 对端打开的业务通道
	OnExtDatagram   func(id model.ExtFrameID, payload *model.Buffer)    // 收到扩展数据报
	OnLinkState     func(id model.LinkID, st LinkState)                 // 链路状态变化
	OnLinkPrune     func(id model.LinkID)                               // 链路已排空，可由 core 关闭
	OnEmpty         func()                                              // LinkSet 变空 → 会话进入 Orphaned
}

type SessionMuxPlugin interface {
	Plugin
	// Protocol 返回线级协议标识（如 "mux.multipath/1"），用于握手协商：两端必须完全一致。
	Protocol() string
	// BindSession 在会话建立时调用一次，返回 ControlChannel（ChannelID 0，reliable_message 语义）。
	BindSession(b SessionBinding) (control Channel, err error)
	// AddLink / RemoveLink 线程安全；任何链路增减都不得中断已有 Channel。
	AddLink(link MuxLinkHandle) error
	RemoveLink(id model.LinkID, reason error)
	SnapshotLinks() []LinkMetricsSnapshot
	OpenChannel(ctx context.Context, spec ChannelOpenSpec) (Channel, error)
	SendExtDatagram(id model.ExtFrameID, payload *model.Buffer) error // 所有权转移
	Close(reason error) error
}
```

> **[v2.1 / Phase-3 实机验证修订（`§4.6`）]**：
> - `SessionBinding.OnAcceptChannel(ch Channel)` 保持无 `error` 返回值的权威签名：因此，服务匹配与协议检查失败等**服务层拒绝**（对应 `no_such_service`、`proto_unsupported`）由接收方在回调内调用 `ch.Reset(...)` 终止通道；而**复用器层拒绝**（如超过 `max_concurrent_channels` 触发 `"busy"`，或 `ChannelID == 0` / 奇偶性错误 / 重复 ID / 非法 `Delivery` 触发 `"protocol_error"`）在发送 `chan_open_ack{ok:false, code:...}` 时完成。
> - `mux` 必须在将 `ch` 注册进本地通道表**并**把 `chan_open_ack{ok:true}` 入队/发出之后，以**异步 goroutine** 调用 `OnAcceptChannel(ch)`，防止慢速或阻塞的接收回调卡死 `ChannelID 0` 与链路读循环。

### 4.7 `path`（选路策略）

**每个 `PeerSession` 拥有独立的策略实例**（与 mux 相同的创建方式）。策略是纯决策逻辑：不做 I/O，不启动 goroutine。

```go
type LinkState uint8

const (
	LinkWarmingUp LinkState = 1 // 积累探测样本中（除非无其他可用链路，否则不承载业务）
	LinkActive    LinkState = 2 // 可用
	LinkSuspect   LinkState = 3 // 超过 link_suspect_timeout 未收到任何帧
	LinkDraining  LinkState = 4 // 已被策略裁剪：不再发送新数据，等待其上未确认帧被确认或迁移
	LinkDead      LinkState = 5 // 超过 link_dead_timeout 或底层已关闭，待清理
)

type LinkMetricsSnapshot struct {
	LinkID         model.LinkID
	Meta           *model.LinkMeta
	State          LinkState
	ConnectedAt    time.Time
	LastRecvAt     time.Time
	ProbeSamples   uint32
	SmoothedRTT    time.Duration
	RTTJitter      time.Duration
	LossRate       float64 // [0,1]，计算方法见 04 §4.4
	InFlightFrames int     // 已在该链路发送、尚未被确认的迁移层帧数
	Score          float64 // 最近一次 PathDecision.Scores 中该链路的得分（无则为 0），仅用于展示
}

type PathDecision struct {
	StreamPrimary   model.LinkID   // 可靠流与控制流量使用的链路（0 = 无可用链路）
	DatagramPrimary model.LinkID   // 不可靠数据报使用的链路（可与 StreamPrimary 不同）
	Standby         []model.LinkID // 保留为热备（继续探测）
	Prune           []model.LinkID // 建议裁剪（进入 Draining）。mux 只对本端 Direction()==Outbound 的链路执行裁剪，见 04 §4.5
	Scores          map[model.LinkID]float64 // 各链路得分（可选，供状态展示）
}

type PathPolicyPlugin interface {
	Plugin
	// Evaluate 由 mux 在以下时机调用：链路增减、链路状态变化、每次探测结果更新，
	// 且至少每 250ms 调用一次。current 为上一次决策。
	Evaluate(now time.Time, links []LinkMetricsSnapshot, current PathDecision) PathDecision
}
```

> **[v2.1 / Phase-3 实机验证修订（`§4.7`）]**：
> - **`MinProbeSamplesProvider`（`core/contract/plugin.go`）**：为在不硬编码具体路径插件的前提下向 `mux` 暴露 `min_probe_samples` 配置，定义可选能力接口 `MinProbeSamplesProvider`（`MinProbeSamples() int`）；`path` 插件可实现该接口，`mux` 在 `BindSession` 时探测该接口并在未实现时回退默认值 `5`。
> - **Hold-Down 与异常分数约束**：首次选主（`0 -> Primary`）以及 `LinkWarmingUp -> LinkActive` 升级均不属于健康主链路的切换，**不触发/不启动 `hold_down_duration` 冷却计时**；此外，计算结果包含非有限值（`NaN` / `+Inf`）的候选链路不得在选主比较中胜出或劫持当前主链路。

### 4.8 `codec`（协议编解码与翻译）

```go
type CodecSide uint8

const (
	CodecSideConsumer CodecSide = 1 // 服务消费侧（靠近本地客户端应用）
	CodecSideProvider CodecSide = 2 // 服务提供侧（靠近目标服务）
)

type CodecDescriptor struct {
	ExternalProto    string                 // 面向应用侧的协议，如 "raw/bytes"
	InternalProto    string                 // 面向通道侧的协议，如 "codec/delimited-frame-v1"
	RequiredDelivery model.DeliverySemantic // 通道侧要求的传输语义
}

type ProtocolCodecPlugin interface {
	Plugin
	Descriptor() CodecDescriptor
	WrapChannel(ctx context.Context, inner Channel, side CodecSide) (Channel, error)
}
```

**管线约定**：`codecs` 数组中索引 0 最靠近本地应用，最后一个最靠近虚拟通道。打开通道时：
- 通道的 `Delivery` 取最后一个 codec 的 `RequiredDelivery`（无 codec 时取服务描述符的 `Delivery`）。
- `ChannelOpenSpec.PayloadProto` 取最后一个 codec 的 `InternalProto`（无 codec 时取 `raw/bytes` 或 `raw/datagram`）。
- 提供方检查 `PayloadProto ∈ AcceptedProtos`，否则以 `chan_open_ack{ok:false, code:"proto_unsupported"}` 拒绝。

> **[v2.1 / Phase-3 实机验证修订（`§4.8`）]**：结合 `§4.6` 中 `SessionBinding.OnAcceptChannel(ch Channel)` 无 `error` 返回值的契约，提供方在收到 `ch` 后若发现服务不存在或 `PayloadProto` 不被接受（`no_such_service` / `proto_unsupported`），实际通过 `ch.Reset(...)` 拒绝通道；`chan_open_ack{ok:false}` 仅用于 mux 层的 `busy` / `protocol_error` 拒绝。

### 4.9 `service`（服务发布与本地接入）

```go
type ServicePlugin interface {
	Plugin
}

type InboundServiceHandler func(ctx context.Context, ch Channel)

type ServiceFilter struct {
	ServiceID model.ServiceID // 空 = 不过滤
	Kind      string
	Owner     model.NodeID
}

type ServiceCatalogEvent struct {
	Type    string // "up" | "update" | "down"
	Service model.ServiceDescriptor
}

type OpenServiceRequest struct {
	ServiceID      model.ServiceID
	PreferredOwner model.NodeID // 可空
	Codecs         []ProtocolCodecPlugin
	Metadata       map[string]string
}
```

**`NetworkHost` 服务相关方法的语义**：
- `PublishService`：`desc.OwnerNode` 由 core 强制设为本节点。若 `codecs` 非空，core 用最后一个 codec 覆盖 `desc.Delivery = RequiredDelivery`、`desc.AcceptedProtos = [InternalProto]`。提供方侧 codec 管线由 core 在接受通道时自动套上。
- `AnnounceLocalEndpoint`：插件上报自己在本机实际监听的端点（如端口为 0 时分配到的端口），仅用于 `cwm status` 与控制台展示。
- `WatchServices`：订阅后先推送当前全量快照（逐条 `up`），然后推送增量。
- `OpenServiceChannel` 选择提供方：若指定了 `PreferredOwner` 就用它；否则若只有一个提供方就用它；否则优先选择锚点节点；再否则选 NodeID 字典序最小者并输出 warn 日志。若与提供方没有会话，先调用 `EnsureSession`。
- **授权**：core 只接受满足以下条件的服务目录条目：由锚点经 `service_sync` 下发，或由提供方本人直接下发且 `ServiceID` 匹配该提供方 `Grants.PublishServices`。Host 在向其他节点转发 `service_sync` 前，按发布者的 `PublishServices` 授权过滤。

> **[v2.1 / Phase-4 实机验证修订（`§4.9` `OpenServiceChannel` 与 `EnsureSession`）]**：
> - `OpenServiceChannel` 即使在显式指定 `PreferredOwner != ""` 时，也会先在 `ServiceCatalog` 中按 `(PreferredOwner, ServiceID)` 查找服务描述符 `desc`。
> - 当 `len(req.Codecs) > 0` 时，打开通道的 `Delivery` 与 `PayloadProto` 取最后一个 codec 的 `RequiredDelivery` / `InternalProto`；当 `req.Codecs` 为空时，从 `desc` 推导（`Delivery = desc.Delivery`，`PayloadProto = desc.AcceptedProtos[0]`；仅当 `desc` 缺失或 `AcceptedProtos` 为空时才按 `DeliveryUnreliableMessage -> raw/datagram`、其余 `-> raw/bytes` 回退）。
> - 若与目标提供方尚无会话或会话状态不为 `SessionActive`，`OpenServiceChannel` 先调用 `EnsureSession(ctx, target)` 等待会话就绪。此外，入站 `OnAcceptChannel` 对本地已注册服务同时核验 `spec.Delivery == desc.Delivery` 与 `slices.Contains(desc.AcceptedProtos, spec.PayloadProto)`，不匹配时以 `ch.Reset(2)`（`protocol_error`）拒绝。

---

## 5. 连接管理器（`core/runtime/connmgr.go`）

`ConnectionManager` 是 core 中唯一负责"决定拨哪些候选、何时拨"的组件（机制层，不含任何具体协议）。discovery 插件只负责**产出候选和连接器**，不自行发起候选拨号（插件内部自行建立并通过 `AttachDynamicOutbound` 注入的链路除外，例如打洞插件协调成功后注入）。

### 5.1 拨号对象
1. **锚点目标**：每个 `upstreams[]` 条目对应一个目标（`target_node`，可为空，由 auth 解析）。始终保持会话。
2. **按需对端**：当本地调用 `EnsureSession(target)`（如服务消费方要访问非锚点节点发布的服务）时，按该节点的远端候选建立会话。按需会话在无任何业务通道持续 `peer_session_idle_timeout` 后关闭。

### 5.2 候选来源与过滤
- 锚点目标：首先使用 `bootstrap_candidates`（本地配置，自带 `local_options` 与 `decorators`）；会话建立后再合并该锚点下发的候选。
- 远端候选：先经 `candidate_policy` 过滤（HandlerType 白名单、目标地址网段黑名单等，见 02 §3.4），再按 `dial_profiles` 首个匹配项附加本地选项与出站装饰器；无匹配项时使用空本地选项、无装饰器。
- 本机没有对应连接器的候选直接跳过（日志 debug 级）。

### 5.3 调度规则
1. 会话不存在：生成新的 `session_nonce`（01 §7.2），按 `priority` 降序、以 `max_concurrent_dials` 的并发度并发拨号，所有链路都以 `new_session` + 同一个 `session_nonce` 握手。响应方会把它们归入同一个会话；本端按响应中的 `session_id` 把链路挂到对应会话上。
2. 会话 `Active`：继续按优先级尝试尚未尝试过的候选，直到全部尝试一遍（Happy Eyeballs 式错峰：相邻两次拨号间隔 `dial_stagger`）。
3. 会话 `Orphaned`：立即以 `bind_session` 重拨全部候选，失败后按 `reconnect_backoff_min..max` 指数退避；超过 `session_idle_grace` 后会话关闭，转为情形 1。
4. 被策略 `Prune` 的链路、拨号失败的候选：在 `candidate_recheck_interval` 后重新尝试（失败则对该候选指数退避，上限 10 倍间隔），以便发现线路质量的长期变化。
5. 同一候选同时最多只有一个拨号或活跃链路。

> **[v2.1 / Phase-4 实机验证修订（`§5.3` 并发建连奇偶性与退避分层）]**：
> - **同时互拨（`session_exists`）奇偶性对齐**：当出站 `new_session` 收到响应方返回的 `HandshakeError{Code: "session_exists", SessionID: sid}` 时（响应方已关闭该被拒链路），`ConnectionManager` 通过 `Connector.Connect` 重新拨出一条**全新的 `RawLink`** 并以 `bind_session(sid)` 重试；若本地尚无对应会话（响应方胜出情形），挂载新会话时必须设置 `IsInitiator = false`（`bindIsInitiator = false`），使双方 `ChannelID` 奇偶分配严格匹配。在响应方侧，若本地出站 `bind_session` 已先于入站 L1 链路确认完成挂载，则 `commitInboundSession` 识别匹配 `stagedSID` 的已有从属会话并直接并入，不因 `session_nonce` 差异误杀。
> - **无会话 / `Orphaned` 轮次退避 vs `Active` 候选冷却**：无会话（`new_session`）与 `SessionOrphaned`（`bind_session`）的整轮失败统一按 `reconnect_backoff_min..reconnect_backoff_max`（`500ms..15s`）指数退避，并在收到候选、名册或会话事件时立即唤醒重拨（若 `Orphaned` 收到 `session_not_found`，立即 `CloseSession` 并切回 `new_session`）；而仅 `SessionActive` 状态下被 `Prune`、`Dead` 或拨号失败的补充候选才进入每候选独立的 `candidate_recheck_interval`（`60s`，指数退避上限 `10 × candidate_recheck_interval`）冷却调度。

### 5.4 链路建立管线（唯一权威流程）

```mermaid
flowchart LR
    subgraph Out["出站"]
        C1["Candidate + 本地选项"] --> C2["Connector.Connect"] --> C3["出站装饰器链"] --> C4["归一化为 FrameCarrier"] --> C5["发送链路前导"] --> C6["auth.Initiate"]
    end
    subgraph In["入站"]
        I1["Listener / AcceptDynamicInbound"] --> I2["入站装饰器链"] --> I3["归一化为 FrameCarrier"] --> I4["读取并校验链路前导"] --> I5["auth.Respond"] --> I6["等待首个认证帧 (链路确认)"]
    end
    C6 --> S["会话挂载: new_session 或 bind_session"]
    I6 --> S
```

链路前导（Link Preface）与握手载荷的字节格式见 04 §2。

---

## 6. 微内核生命周期（`core/runtime/engine.go`）

### 6.1 启动顺序（每个 `NetworkRuntime`）
1. **Provision**（任何失败即中止，此时尚未打开任何端口）：`outbounds` → `auth` → `codecs` → `decorators` → `discovery` → `services` → `inbounds[].transport`。mux 与 path 配置通过创建一个临时实例执行 `Provision` 来提前校验，校验后丢弃该实例。
2. **核心总线就绪**：EventBus、ServiceCatalog、CandidateStore。
3. **BindNetworkHost**：对全部实现 `HostBinder` 的插件调用（包括 outbound、auth 与连接器实例）。插件对其他实例的引用（如 `outbound.socks5` 的 `upstream`）一律在**首次使用时**通过 NetworkHost 解析，不依赖启动顺序；outbound 之间的引用链深度超过 4 时返回错误（防止环路）。
4. **启动 outbounds**，随后按 `packet_sockets` 配置调用 `outbound.ListenPacket` 创建共享套接字。
5. **Start**：`auth` → `services` → `discovery` → `inbounds` 监听器（此时 auth、服务目录、候选存储均已就绪）。
6. **启动 ConnectionManager**（后台异步拨号，不阻塞进程信号处理）。

任一步骤失败：按逆序停止已启动的部分，进程以退出码 1 退出。例外：权限不足为 3；Provision 阶段的配置类错误（如密钥文件缺失或损坏 `bad_credentials`、证书文件无法读取）为 2。退出码定义见 06 §1.1。

### 6.2 关停顺序（总超时 `shutdown_timeout`）
1. 停止 ConnectionManager，关闭所有入站监听器；
2. 向所有 `Active` 会话的 ControlChannel 发送 `going_away`；
3. 停止 discovery 与 service 插件（关闭本地监听端口，排空活跃通道）；
4. 关闭所有会话、mux 实例与链路；关闭共享套接字；停止 outbounds 与 auth；
5. 关闭 EventBus。

---

## 7. 标准哨兵错误（`core/contract/errors.go`）

插件与 core 必须使用以下错误值（用 `errors.Is` 判断），不得各自另行定义同义错误：

```go
package contract

import "errors"

var (
	ErrNotSupported         = errors.New("cwm: operation not supported")          // 调用了未声明的能力
	ErrFrameTooLarge        = errors.New("cwm: frame exceeds carrier capacity")   // SendFrame 超出 MaxFrameBytes
	ErrStreamNotSupported   = errors.New("cwm: channel has no stream view")       // unreliable_message 通道调用 AsStream
	ErrUnknownPeer          = errors.New("cwm: unknown peer credentials")         // AuthCode() == "unknown_peer"
	ErrUnauthorized         = errors.New("cwm: peer not authorized")              // AuthCode() == "unauthorized"
	ErrNoSession            = errors.New("cwm: no session with target node")      // SendSignal / SendExtDatagram 无可用路径
	ErrUntrustedProxySource = errors.New("cwm: proxy header from untrusted hop")  // 装饰器拒绝不受信任前跳
	ErrServiceNotFound      = errors.New("cwm: service not found in catalog")     // OpenServiceChannel 找不到提供方
	ErrClosed               = errors.New("cwm: closed")
)
```

配置阶段的错误（`ErrCircularExtends`、`ErrNoSlotDefault`、`ErrMissingParam`、`ErrUnknownPluginType`、`ErrDanglingReference`）定义在 `core/config/errors.go`，见 02 §4。
