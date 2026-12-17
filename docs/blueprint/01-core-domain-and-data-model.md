# 01 - 核心领域模型与数据结构规范 (`core/model`)

> **目标读者**：实现 `core/model`、`core/runtime` 及任何扩展插件的 Agent。
> **核心原则**：本分册定义的数据结构是微内核与插件之间的通用语言。字段语义不得擅自删减；**严禁在这些基础类型中引入"地址必为 IP"、"节点必有虚拟 IP"、"载荷必为裸字节"或"对端自报身份可信"的隐式假设**。
> **权威性**：本分册中出现的所有数值默认值仅为说明，**唯一权威默认值表见 [05 分册 §0](./05-standard-foundational-plugins.md#0-默认值总表唯一权威来源)**。

---

## 1. 核心标识符体系（Identifiers）

定义于 `core/model/ids.go`：

```go
package model

// NetworkID 标识单进程内的一个隔离组网实例（仅本地命名，不上线、不要求两端一致）。
// 格式: ^[a-zA-Z0-9_-]{1,64}$
type NetworkID string

// NodeID 标识组网内的唯一逻辑节点。
// 来源: 【只能】由 auth 插件从经过密码学认证的凭据（如静态公钥）派生；严禁由配置手写或由对端自报。
// core 视其为不透明字符串，绝不解析其内部结构。
// 格式（core 层约束）: ^[a-zA-Z0-9._:-]{1,128}$
// 标准插件 auth.noise 的派生规则见 04 分册 §2.2（形如 "n_" + 24 位 base32）。
type NodeID string

// SessionID 标识两个 NodeID 之间一次逻辑多路径会话。
// 16 字节 crypto/rand 随机数，由会话响应方生成；文本序列化为 32 位小写 hex。
type SessionID [16]byte

// LinkID 标识本进程内一条物理/虚拟承载链路（进程内原子递增，从 1 开始；不上线）。
type LinkID uint64

// ChannelID 标识单个 PeerSession 内复用的逻辑通道。
//   - 0: 系统保留控制通道（ControlChannel），会话建立即存在。
//   - 奇数: 由会话发起方（发出 new_session 握手的一方）分配。
//   - 偶数(>0): 由会话响应方分配。
type ChannelID uint32

// ServiceID 标识一个逻辑服务名。注意：服务目录的唯一键是 (OwnerNode, ServiceID)，
// 不同节点可以发布同名 ServiceID，消费方按 03 §4.9 规定的规则选择提供方。
// 格式: ^[a-zA-Z0-9._/-]{1,128}$
type ServiceID string

// ExtFrameID 标识会话级扩展数据报的命名空间（见 03 §1.2 与 04 §3.5）。
// 0x0000 保留；0x0001-0x00FF 保留给标准插件；0x0100-0xFFFF 供第三方插件。
// 由插件在 PluginSpec 中静态声明，registry 在启动时校验同一二进制内不冲突。
type ExtFrameID uint16
```

---

## 2. 非 IP 假设的抽象端点模型（`EndpointDesc`）

系统严禁在核心层使用 `net.Addr` / `netip.AddrPort` 作为端点的唯一表达。定义于 `core/model/endpoint.go`：

```go
package model

import "net/netip"

const (
	EndpointKindIP       = "ip"       // Value: "203.0.113.10:17000" / "[2001:db8::1]:17000" / 纯 IP "203.0.113.10"
	EndpointKindHostPort = "hostport" // Value: "line1.example.com:7001"（未解析的域名端点）
	EndpointKindURL      = "url"      // Value: "wss://cdn.example.com/tunnel"
	EndpointKindLoopback = "loopback" // Value: "inproc://host-main"
	EndpointKindUnix     = "unix"     // Value: "/run/user/1000/cwm.sock"
	EndpointKindRelay    = "relay"    // Value: "relay://<via_node>/<target_node>"
	EndpointKindOpaque   = "opaque"   // 插件私有，core 不做任何解释
)

// EndpointDesc 是对网络位置或接入点的协议无关描述。
type EndpointDesc struct {
	Kind       string            `json:"kind"`
	Value      string            `json:"value"`
	Transport  string            `json:"transport,omitempty"`  // "tcp" | "udp" | "ws" | "loopback" | 插件自定义
	Attributes map[string]string `json:"attributes,omitempty"` // 例如 "sni", "path", "socket_id", "via_outbound"
}

// TryAddrPort 仅当 Kind == "ip" 且 Value 含端口且合法时返回 (ap, true)；其他一律 (_, false)。
func (e EndpointDesc) TryAddrPort() (netip.AddrPort, bool)

// TryAddr 仅当 Kind == "ip" 时尝试提取纯 IP（兼容带/不带端口）。
func (e EndpointDesc) TryAddr() (netip.Addr, bool)

// String 返回用于日志的人类可读形式（如 "tcp:203.0.113.10:17000"）。
func (e EndpointDesc) String() string
```

---

## 3. 链路溯源与元数据模型（`LinkMeta`）

连接在抵达鉴权层之前可能经过多层反向代理、端口转发、PROXY Protocol 或 HTTP 转发头。**绝不允许把底层 Socket 对端地址当作真实来源，更不允许信任未经白名单核验的转发头**。

定义于 `core/model/link_meta.go`。**所有字段均为非导出字段**，只能经构造函数与方法访问——这是"`ImmediateRemote` 不可篡改"能够被单测验证的前提。

```go
package model

import "time"

type LinkDirection uint8

const (
	DirectionInbound  LinkDirection = 1
	DirectionOutbound LinkDirection = 2
)

type ReliabilityKind uint8

const (
	// ReliabilityOrderedStream: 链路自身保证帧可靠有序（TCP、WebSocket、Loopback）。
	ReliabilityOrderedStream ReliabilityKind = 1
	// ReliabilityUnreliablePacket: 链路可能丢包/乱序（UDP、经代理的 UDP、RelayLink）。
	// 这类链路上的可靠流量由 mux 插件的"每链路可靠化适配器"承载（见 04 §4）。
	ReliabilityUnreliablePacket ReliabilityKind = 2
)

// LinkCapabilities 描述单条链路的承载特性，由 transport（或产生虚拟链路的插件）在创建时填写。
type LinkCapabilities struct {
	NativeReliability ReliabilityKind `json:"native_reliability"`
	// MaxFrameBytes: 原始 carrier 单次可承载的最大帧字节数（transport 层容量，未扣除 auth 开销）。
	// UDP 默认 1227，流式链路 65535；计算方法见 04 §1.1。运行时以 FrameCarrier.MaxFrameBytes() 为准。
	MaxFrameBytes   int  `json:"max_frame_bytes"`
	SupportsRoaming bool `json:"supports_roaming"` // 是否支持对端地址漂移（UDP LinkToken）
	IsRelay         bool `json:"is_relay"`         // 是否经由第三方节点转发
	CostWeight      int  `json:"cost_weight"`      // 成本权重（基准 100；中继/计费线路调高）
}

// ObservedEndpoint 是某个装饰器插件对"更上游真实来源"的一次观测声明。
type ObservedEndpoint struct {
	Endpoint       EndpointDesc `json:"endpoint"`
	Verified       bool         `json:"verified"`        // 仅当装饰器核验了"当前有效前跳"命中其 trusted_cidrs 时才可为 true
	VerifierPlugin string       `json:"verifier_plugin"` // 例如 "decorator.proxy_protocol"
	ObservedAt     time.Time    `json:"observed_at"`
	Note           string       `json:"note,omitempty"`
}

// LinkMeta 伴随一条链路整个生命周期的线程安全元数据容器（内部 RWMutex 保护）。
type LinkMeta struct {
	// 非导出字段（示意）：
	// linkID          LinkID
	// direction       LinkDirection
	// sourceID        string            // 产生该链路的 inbound.id / upstream.id / 插件实例 id
	// candidateID     string            // 若由 Candidate 拨号产生
	// local           EndpointDesc
	// immediateRemote EndpointDesc      // 构造时写入，之后永不改变
	// observations    []ObservedEndpoint // 只追加，不可删除/修改
	// caps            LinkCapabilities
	// tags            []string
	// claims          map[string]any
}

// NewLinkMeta 由 transport 插件（或 core 为虚拟链路）在链路创建时调用。
// LinkID 由 core 在 RawLink 进入运行时时分配（插件传 0）。
func NewLinkMeta(dir LinkDirection, sourceID string, local, immediateRemote EndpointDesc, caps LinkCapabilities) *LinkMeta

// —— 只读访问器 ——
func (m *LinkMeta) LinkID() LinkID
func (m *LinkMeta) Direction() LinkDirection
func (m *LinkMeta) SourceID() string
func (m *LinkMeta) CandidateID() string
func (m *LinkMeta) Local() EndpointDesc
func (m *LinkMeta) ImmediateRemote() EndpointDesc
func (m *LinkMeta) Observations() []ObservedEndpoint // 返回副本
func (m *LinkMeta) Capabilities() LinkCapabilities
func (m *LinkMeta) Tags() []string

// EffectiveRemote 返回当前可信的对端端点：
// 从 observations 末尾向前查找第一个 Verified==true 的观测并返回其 Endpoint；
// 若不存在，返回 ImmediateRemote。未验证观测永远不会影响返回值。
func (m *LinkMeta) EffectiveRemote() EndpointDesc

// —— 受限写入 ——
// AppendObservation 只追加观测记录（装饰器使用）。
func (m *LinkMeta) AppendObservation(o ObservedEndpoint)
// SetClaim / Claim 存取扩展键值。键必须以写入方插件类型为前缀，如 "transport.ws.http_headers"。
// 同一键重复写入时后写覆盖；core 不解释 claim 内容。
func (m *LinkMeta) SetClaim(key string, value any)
func (m *LinkMeta) Claim(key string) (any, bool)
// 以下写入操作只对 core 开放，不出现在 model 的导出 API 中：
//   SetLinkID / SetCandidateID / AddTags
// 实现方式：在 core/internal/metaaccess 包中声明函数变量（如 `var SetLinkID func(*model.LinkMeta, model.LinkID)`），
// 由 model 包的 init() 赋值；core/runtime 通过 import core/internal/metaaccess 调用。
// 按 Go 的 internal 规则，core 之外的插件无法 import 该包，因此无法调用这些写入操作。
```

### 3.1 `LinkMeta` 安全不变量（Phase 0 强制单测）
1. `ImmediateRemote` 只能经 `NewLinkMeta` 写入，不存在任何修改方法。
2. `EffectiveRemote()` 只受 `Verified == true` 的观测影响。
3. 装饰器在解析外部来源头之前，**必须**校验"当前有效前跳"（即调用时刻的 `EffectiveRemote()`）是否命中其 `trusted_cidrs`：
   - 命中：追加 `Verified: true` 的观测；
   - 未命中：按插件 `untrusted_action` 处理（`reject` 断开；`ignore` 不解析头部，且绝不追加 `Verified: true` 的观测）。
4. 多层受信任代理串联时，后一层装饰器以前一层产生的 `EffectiveRemote()` 作为前跳进行核验，从而形成可审计的信任链。

---

## 4. 零拷贝引用计数缓冲池（`Buffer`）

一条业务帧在发送路径上依次经过 codec → mux 帧头 → auth AEAD 头尾 → carrier 分帧头；可靠流帧在跨链路迁移期间会同时驻留在发送队列与"未确认迁移缓存"中。`core/model/buffer.go` 必须实现带头尾预留与原子引用计数的缓冲：

```go
package model

const DefaultHeadroom = 128 // 足够容纳所有层头部
const DefaultTailroom = 32  // 足够容纳 AEAD Tag

type Buffer struct {
	// 非导出: raw []byte; start, end int; refCount atomic.Int32; origin any; class uint8
}

// AcquireBuffer 获取有效长度为 size 的 Buffer，保证至少 DefaultHeadroom/DefaultTailroom。
// 分级: 按 headroom+size+tailroom 选择 ≥ 所需容量的最小级别（2 KiB / 32 KiB / 128 KiB），更大则直接分配不入池。
func AcquireBuffer(size int) *Buffer

func (b *Buffer) Bytes() []byte           // raw[start:end]
func (b *Buffer) Len() int
func (b *Buffer) Prepend(n int) []byte    // 头部空间不足时重分配并复制（罕见路径）
func (b *Buffer) Append(n int) []byte
func (b *Buffer) TrimHead(n int) error
func (b *Buffer) TrimTail(n int) error
func (b *Buffer) Retain() *Buffer         // 引用计数 +1
func (b *Buffer) Release()                // 引用计数 -1；归零归还池；重复 Release 必须 panic
func (b *Buffer) Clone() *Buffer          // 深拷贝（用于需要独立修改的场景）

// Origin / SetOrigin: 由 transport 在接收时附加的不透明来源标记（如 UDP 源地址），
// 供 auth 在 AEAD 校验通过后回调 transport 提交地址漂移（见 03 §2.3）。core 不解释其内容。
func (b *Buffer) Origin() any
func (b *Buffer) SetOrigin(o any)
```

---

## 5. 候选可达性模型（`Candidate`）

```go
package model

import (
	"encoding/json"
	"time"
)

type CandidateScope string

const (
	ScopeNetwork     CandidateScope = "network"      // 对同一 Network 内所有已认证且已获准的节点可见
	ScopeHostOnly    CandidateScope = "host_only"    // 仅汇报给与本节点直接建立会话的锚点（trusted host）
	ScopeDirectPeers CandidateScope = "direct_peers" // 仅分发给与本节点有直接会话的非锚点对端（见 04 §5.4）
)

// Candidate 描述一条通往 TargetNode 的潜在建连方式。
type Candidate struct {
	ID           string          `json:"id"`            // 建议 hex(sha256(TargetNode|HandlerType|Spec))[:16]
	TargetNode   NodeID          `json:"target_node"`   // 该候选最终通往的节点
	SourcePlugin string          `json:"source_plugin"` // 产出者插件实例 id（仅诊断用）
	HandlerType  string          `json:"handler_type"`  // 消费方用哪个 Connector 拨号，如 "transport.tcp"、"discovery.host_relay"
	Spec         json.RawMessage `json:"spec"`          // 【远端可提供参数】，由对应 ConnectorSpec.NewDialSpec 的结构解析
	Priority     int             `json:"priority"`      // 越大越先尝试
	IsRelay      bool            `json:"is_relay"`
	CostWeight   int             `json:"cost_weight,omitempty"` // 0 表示使用默认 100
	Tags         []string        `json:"tags,omitempty"`        // 线路标签，用于本地 dial_profiles 匹配
	Scope        CandidateScope  `json:"scope"`
	TTLMs        int64           `json:"ttl_ms"`                // 0 = 会话存活期内有效
	IssuedAt     time.Time       `json:"issued_at"`
}
```

> **设计关键点**
> - `Spec` 只能包含**远端可以安全提供**的参数（地址、URL、路径等）。所有"只应由本机决定"的拨号选项（本地绑定地址、走哪个 outbound、用哪个共享 UDP 套接字、出站装饰器如 TLS 钉扎）一律放在**本地** `local_options` / `dial_profiles` 中（见 02 §3.4），远端无法注入。
> - 客户端若未编译某 `HandlerType` 对应的 Connector，只跳过该候选，绝不报错崩溃。
> - 远端下发的候选在拨号前必须经过本地 `candidate_policy` 过滤（默认拒绝指向回环、链路本地、组播、未指定地址的候选，见 02 §3.4）。

---

## 6. 身份、授权与逻辑服务模型

### 6.1 对端身份与授权（`PeerIdentity` / `PeerGrants`）

由 auth 插件在握手成功后产出，core 只依据其中的通用字段做授权判断，不关心凭据形态。

```go
package model

// PeerGrants 是 core 可理解的通用授权集合。
type PeerGrants struct {
	// PublishServices: 允许该对端发布的 ServiceID 通配模式（path.Match 语法，如 "room-*"）。空 = 不允许发布。
	PublishServices []string `json:"publish_services,omitempty"`
	// AllowRelay: 是否允许本节点为该对端充当中继，或接受该对端发起的中继电路。
	AllowRelay bool `json:"allow_relay"`
	// IsAnchor: 该对端是否为本节点配置中显式信任的锚点（trusted host）。
	// 锚点可以转发第三方的 service_sync / candidate_sync / roster；非锚点只能发布与自己有关的条目
	// （服务目录条目还须匹配其 PublishServices，见 03 §4.9；候选规则见 04 §5.4）。
	IsAnchor bool `json:"is_anchor"`
	// Tags: 任意分组标签（供日志/策略插件使用）。
	Tags []string `json:"tags,omitempty"`
}

type PeerIdentity struct {
	NodeID      NodeID     `json:"node_id"`
	DisplayName string     `json:"display_name,omitempty"` // 如 "玩家B"，仅用于展示与日志
	Grants      PeerGrants `json:"grants"`
}
```

### 6.2 服务目录描述符（`ServiceDescriptor`）

```go
package model

type DeliverySemantic string

const (
	DeliveryReliableOrdered   DeliverySemantic = "reliable_ordered"   // 可靠有序字节流
	DeliveryReliableMessage   DeliverySemantic = "reliable_message"   // 可靠有序离散消息（保留边界与 Envelope 头）
	DeliveryUnreliableMessage DeliverySemantic = "unreliable_message" // 不可靠、无队头阻塞的离散消息
)

const (
	ProtoRawBytes    = "raw/bytes"
	ProtoRawDatagram = "raw/datagram"
)

// ServiceDescriptor 由提供方发布，唯一键为 (OwnerNode, ServiceID)。
type ServiceDescriptor struct {
	ServiceID      ServiceID        `json:"service_id"`
	OwnerNode      NodeID           `json:"owner_node"`
	Kind           string           `json:"kind"`             // 语义分类，如 "tcp.forward"、"udp.forward" 或自定义
	Delivery       DeliverySemantic `json:"delivery"`
	AcceptedProtos []string         `json:"accepted_protos"`  // 默认 ["raw/bytes"] 或 ["raw/datagram"]
	Metadata       map[string]any   `json:"metadata,omitempty"` // 任意结构化业务元数据（展示名、广播附加信息等）
	Version        uint64           `json:"version"`          // 每次更新递增，用于增量同步去重
}
```

### 6.3 消息信封（`Envelope`）与双模逻辑通道（`Channel`）

```go
package contract

import (
	"context"
	"io"
	"ConnectWithMe/core/model"
)

// Envelope 是在 codec 管线与消息模式通道间传递的结构化载荷单元。
type Envelope struct {
	Proto   string            // 载荷协议标识，如 "raw/datagram"、"app/custom-frame-v1"
	Headers map[string]string // 可选帧级元数据（nil 表示无）
	Payload *model.Buffer     // 所有权随 Envelope 转移；接收方消费后必须 Release()
}

type ChannelOpenSpec struct {
	TargetNode   model.NodeID           `json:"target_node"`
	ServiceID    model.ServiceID        `json:"service_id"`
	Delivery     model.DeliverySemantic `json:"delivery"`
	PayloadProto string                 `json:"payload_proto"` // 发起方经本地 codec 管线后实际输出的协议
	Metadata     map[string]string      `json:"metadata,omitempty"`
}

type HalfClosableStream interface {
	io.ReadWriteCloser
	CloseWrite() error // 半关闭写方向（对端读到 io.EOF）
}

// Channel 是所有 service / codec 插件操作的统一双向逻辑通道。
type Channel interface {
	ID() model.ChannelID
	Spec() ChannelOpenSpec
	Peer() model.PeerIdentity

	// 模式 A：离散消息
	SendEnvelope(ctx context.Context, env Envelope) error // 所有权转移
	RecvEnvelope(ctx context.Context) (Envelope, error)   // 调用方负责 Release

	// 模式 B：字节流视图。reliable_ordered 下零额外开销；
	// reliable_message 下按消息流式拼接读取、按块封装写入；unreliable_message 下返回 contract.ErrStreamNotSupported（03 §7）。
	AsStream() (HalfClosableStream, error)

	// Reset 以错误码异常终止通道（对端收到 chan_reset，错误码表见 04 §5.2）。Close 等价于双向优雅关闭。
	Reset(code uint32) error
	Close() error
}
```

---

## 7. 运行时实体层级与并发所有权

**禁止任何跨 Runtime 的包级可变全局变量**（registry 的只读注册表除外）。

```mermaid
classDiagram
    class EngineRuntime {
        +Registry *Registry
        +Networks map[NetworkID]*NetworkRuntime
        +Events *EventBus
        +Start(ctx)
        +Stop(ctx)
        +Snapshot() EngineSnapshot
    }

    class NetworkRuntime {
        +ID NetworkID
        +Local PeerIdentity
        +Auth AuthenticatorPlugin
        +Outbounds map[string]OutboundPlugin
        +Sockets map[string]SharedPacketSocket
        +Conn *ConnectionManager
        +Sessions map[NodeID]*PeerSession
        +Candidates *CandidateStore
        +Catalog *ServiceCatalog
        +Plugins []PluginInstance
    }

    class ConnectionManager {
        +Upstreams []UpstreamMount
        +Policy CandidatePolicy
        +DialQueue
        +RecheckTimer
    }

    class PeerSession {
        +SessionID SessionID
        +Peer PeerIdentity
        +IsInitiator bool
        +State SessionState
        +Links *LinkSet
        +Mux SessionMuxPlugin
        +Policy PathPolicyPlugin
        +Control Channel
        +OrphanedSince time.Time
    }

    class LinkSet {
        +Links map[LinkID]*PhysicalLink
        +Add(PhysicalLink)
        +Remove(LinkID)
    }

    class PhysicalLink {
        +ID LinkID
        +Meta *LinkMeta
        +Carrier FrameCarrier
        +State LinkState
    }

    EngineRuntime "1" *-- "1..*" NetworkRuntime
    NetworkRuntime "1" *-- "1" ConnectionManager
    NetworkRuntime "1" *-- "0..*" PeerSession : 按对端 NodeID 索引
    PeerSession "1" *-- "1" LinkSet
    LinkSet "1" *-- "0..*" PhysicalLink
```

**类型说明**（以上类图中出现的全部类型均在此给出归属，不存在未定义类型）：
- `PhysicalLink`（`core/runtime`）：一条已完成鉴权、已绑定到某个 `PeerSession` 的链路，持有经 auth 加密的 `FrameCarrier`。`LinkState` 定义见 03 §4.7。
- `SharedPacketSocket`：接口定义在 `core/contract`（03 §2.2），由 `core/runtime` 实现；可被多个消费者按分类器共享的数据报套接字。
- `Registry`（`core/registry`）：插件注册表，提供 `Lookup(type) (PluginSpec, bool)`、`ByCategory(cat) []PluginSpec`、`SlotDefault(cat) (PluginSpec, bool)`。
- `EventBus`（`core/events`）：进程级事件总线，按 `NetworkID` 区分事件；`NetworkHost.SubscribeEvents` 是它按网络过滤后的视图。
- `EngineSnapshot`（`core/runtime`）：`cwm status` 与 IPC `GET /v1/status` 返回的数据结构，定义见下方 §7.3。
- `ConnectionManager`（`core/runtime`）：统一负责引导候选与远端候选的拨号调度，见 03 §5。
- `CandidateStore` / `ServiceCatalog`（`core/runtime`）：分别为候选与服务目录的线程安全存储，提供快照与增量订阅。
- `UpstreamMount` / `CandidatePolicy`：配置结构，见 02 §3。
- `PluginInstance`：registry 产出的 `{Spec, InstanceID, Plugin, Config}` 四元组。

### 7.1 会话状态机（`SessionState`，常量定义见 03 §3）

```mermaid
stateDiagram-v2
    [*] --> Establishing : 首条链路握手成功
    Establishing --> Active : ControlChannel 就绪
    Active --> Orphaned : LinkSet 变为空
    Orphaned --> Active : 任一链路 bind_session 成功
    Orphaned --> Closed : 超过 session_idle_grace
    Active --> Closed : 收到 going_away / 本地关闭 / 致命错误
    Closed --> [*]
```

- **Orphaned（孤儿态）**：所有链路暂时断开时，会话、全部 `Channel` 与未确认的迁移缓存**完整保留**；本地应用对 `Channel` 的写入在缓冲区满后阻塞（而不是报错）。`ConnectionManager` 立即以 `bind_session` 模式重拨所有可用候选。两端各自独立计时，超过 `session_idle_grace` 后关闭会话并重置所有通道。
- 节点重启后 `SessionID` 必然变化，旧会话无法恢复（这是预期行为）。

### 7.2 `new_session` 与既有会话的冲突消解（唯一权威规则）

**会话意图标识 `session_nonce`**：发起方每次"打算建立一个新会话"时生成 16 字节随机数。为同一意图并发拨出的所有链路（例如 ConnectionManager 同时拨 4 条引导候选）都携带**同一个** `session_nonce`（握手载荷格式见 04 §2.3）。

响应方收到来自已认证节点 X 的 `new_session` 握手时，按以下顺序判定：
1. **与 X 没有会话**：创建新会话，记录 X 的 `session_nonce`。
2. **已有会话 S，且 S 由 X 发起、`session_nonce` 相同**：这是同一意图的并发链路。直接并入 S，在响应中返回 S 的 `session_id`（效果等同于 bind_session）。
3. **已有会话 S，且 S 由 X 发起、`session_nonce` 不同**：说明 X 已经放弃了 S（例如重启，或宽限期已过）。关闭 S 并重置其所有通道，然后创建新会话。
4. **已有会话 S，且 S 由本节点发起**（即双方同时互拨）：**`NodeID` 字典序较小一方发起的会话胜出**。由于 `NodeID` 由认证公钥派生，这一比较无法被伪造。
   - 若胜出方是本节点：在响应中返回 `status:"error", code:"session_exists"` 与 S 的 `session_id`，X 随后对 S 执行 `bind_session`；
   - 若胜出方是 X：接受新会话，并把 S 上的链路由本节点以 `bind_session` 重新并入新会话（重新握手），然后关闭 S。

无论哪种情况，任意两个 `NodeID` 在单个 `NetworkRuntime` 内最终只保留**唯一一个**会话。

### 7.3 状态快照（`EngineSnapshot`）

由 `EngineRuntime.Snapshot()` 返回，也是 IPC `GET /v1/status` 的 JSON 结构。快照中**不得**包含任何密钥材料。

```go
package runtime

type EngineSnapshot struct {
	Version   string            `json:"version"`
	StartedAt time.Time         `json:"started_at"`
	Profile   string            `json:"profile"` // profile 文件的绝对路径
	Networks  []NetworkSnapshot `json:"networks"`
}

type NetworkSnapshot struct {
	ID             model.NetworkID           `json:"id"`
	Local          model.PeerIdentity        `json:"local"`
	Sessions       []contract.SessionInfo    `json:"sessions"`        // 每条链路的指标中包含 Score
	Catalog        []model.ServiceDescriptor `json:"catalog"`
	LocalEndpoints []LocalEndpointInfo       `json:"local_endpoints"` // 插件通过 NetworkHost.AnnounceLocalEndpoint 上报
}

type LocalEndpointInfo struct {
	PluginID string             `json:"plugin_id"` // 插件实例 id
	Name     string             `json:"name"`      // 如 "listen"
	Endpoint model.EndpointDesc `json:"endpoint"`  // 如实际监听的 127.0.0.1:18080
}
```
