# 05 - 标准通用基础插件集规范 (`plugins/*`)

> **目标读者**：实现第一阶段内置标准插件的 Agent。
> **范围**：本分册只定义让 ConnectWithMe 形成完整通用组网闭环所需的**最小通用插件**。所有插件都是纯 Go 实现，不需要管理员或 Root 权限。**严禁在这些插件中耦合任何特定游戏协议或特定第三方穿透工具的私有逻辑。**
> 各插件的 Go 配置结构体都必须遵守 02 §1 与 §5.3 的 Tag 规范。下文为节省篇幅省略了部分 `description`，实现时必须补全。

---

## 0. 默认值总表（唯一权威来源）

其他分册中出现的数值如与本表冲突，**以本表为准**。实现插件时，`NewConfig()` 的 Go 默认值与 `jsonschema:"default=..."` 都必须与本表一致。

### 0.1 可配置默认值

| 配置路径 | 默认值 | 取值约束 |
| :--- | :--- | :--- |
| `runtime.console.level` / `.format` | `info` / `auto` | |
| `runtime.log_file.path` | `""`（不写日志文件） | |
| `runtime.log_file.level` / `.max_size` / `.max_files` | `debug` / `10MiB` / `5` | |
| `runtime.admin_ipc.enabled` | `true` | |
| `runtime.shutdown_timeout` | `5s` | |
| `upstreams[].reconnect_backoff_min` / `_max` | `500ms` / `15s` | |
| `connection.max_concurrent_dials` | `4` | 1–32 |
| `connection.dial_stagger` | `250ms` | |
| `connection.candidate_recheck_interval` | `60s` | ≥ 5s |
| `connection.session_idle_grace` | `60s` | ≥ 5s |
| `connection.peer_session_idle_timeout` | `5m` | |
| `connection.candidate_policy.deny_remote_cidrs` | 见 02 §3.4 | |
| `outbound.direct`: `socket_buffer` | `4MiB` | |
| `outbound.socks5`: `connect_timeout` | `5s` | |
| `transport.tcp`: `no_delay` / `keep_alive` / `dial_timeout` | `true` / `15s` / `5s` | |
| `transport.udp`: `max_datagram_bytes` | `1232` | 1200–1472 |
| `transport.udp`: `pending_handshake_ttl` / `pending_handshake_limit` | `10s` / `1024` | |
| `transport.ws`: `path` / `handshake_timeout` / `dial_timeout` | `/cwm` / `5s` / `5s` | |
| `transport.ws`: `max_message_bytes` | `65535` | ≥ `max_stream_frame_payload + 41`（默认即 ≥ 16425，见 04 §1.1） |
| `transport.loopback`: `queue_depth` | `256` | ≥ 16 |
| `decorator.ip_acl`: `non_ip_policy` | `deny` | |
| `decorator.proxy_protocol`: `untrusted_action` / `require_header` / `read_timeout` | `reject` / `true` / `3s` | |
| `decorator.http_forwarded`: `untrusted_action` | `ignore` | |
| `decorator.http_forwarded`: `header_priority` | `["Forwarded","X-Forwarded-For","X-Real-IP"]` | |
| `auth.noise`: `handshake_timeout` | `5s` | |
| `auth.noise`: `share_roster` / `accept_roster` | `true` / `true` | |
| `auth.noise`: `PeerEntry.allow_relay` | `true` | |
| `mux.multipath`: `probe_interval` | `1s` | 200ms–10s |
| `mux.multipath`: `probe_warmup_interval` / `probe_warmup_count` | `200ms` / `10` | |
| `mux.multipath`: `probe_loss_window` | `64` | 16–256 |
| `mux.multipath`: `link_suspect_timeout` / `link_dead_timeout` | `2.5s` / `10s` | suspect < dead |
| `mux.multipath`: `drain_timeout` | `10s` | |
| `mux.multipath`: `max_stream_frame_payload` | `16384` | 1024–60000 |
| `mux.multipath`: `channel_send_buffer` / `channel_recv_window` | `4MiB` / `4MiB` | |
| `mux.multipath`: `arq_window_packets` | `256` | 32–4096 |
| `mux.multipath`: `datagram_queue_limit` | `64` | |
| `mux.multipath`: `max_concurrent_channels` | `4096` | |
| `path.quality_hysteresis`: `min_probe_samples` | `5` | ≥ 1 |
| `path.quality_hysteresis`: `switch_score_ratio` | `0.80` | 0.1–0.99 |
| `path.quality_hysteresis`: `min_score_delta_ms` | `10` | ≥ 0 |
| `path.quality_hysteresis`: `hold_down_duration` | `5s` | |
| `path.quality_hysteresis`: `keep_standby_links` | `2` | ≥ 0 |
| `path.quality_hysteresis`: `reliable_datagram_penalty_ms` | `30` | ≥ 0 |
| `discovery.host_relay`: `enable_relay_server` / `enable_relay_client` | `true` / `true` | |
| `discovery.host_relay`: `max_relay_bandwidth` | `0`（不限速） | |
| `discovery.host_relay`: `relay_mtu` / `relay_idle_timeout` | `1150` / `60s` | relay_mtu: 512–1194（1194 = 默认 UDP 安全容量 1202 − 8） |
| `discovery.static`: `candidates[].scope` | `network` | |
| `discovery.peer_reflexive`: `publish_udp_reflexive` / `priority` | `true` / `50` | |
| `discovery.host_relay`: `relay_cost_weight` / `relay_priority` | `250` / `0` | |
| `codec.frame_delimiter`: `max_frame_bytes` | `32768` | 64–1048576 |
| `service.tcp_import`: `wait_for_catalog` | `true` | |
| `service.tcp_export`: `dial_timeout` | `5s` | |
| `service.udp_*`: `idle_timeout` | `60s` | |

### 0.2 协议常量（不可配置）

| 常量 | 值 | 出处 |
| :--- | :--- | :--- |
| 链路前导 magic | `"CWM1"` | 04 §2.1 |
| NodeID 派生 | `"n_" + base32_lower_nopad(SHA-256(pub)[:15])` | 04 §2.2 |
| 握手重传 | 首次 400ms，每次 ×2，上限 2s | 04 §2.2 |
| `HS_RESP` 缓存时长 / 临时公钥 LRU | 10s / 120s | 04 §2.2 |
| 防重放窗口 | 2048 位 | 04 §2.2 |
| 传输序号上限 | 2^60（达到后关闭链路） | 04 §2.2 |
| ACK 触发阈值 | 8 帧 / 32 KiB / 20ms / 窗口增长 25% | 04 §4.2 |
| 数据报分片 | 最多 4 片，单条最大 4 KiB，重组超时 250ms | 04 §3.4 |
| 策略最小评估间隔 | 250ms | 03 §4.7 |
| 信令 TTL | 2 | 04 §5.3 |
| RTT / Jitter EWMA 系数 | α = 1/8 / β = 1/4 | 04 §4.4 |
| 探测丢失判定期限 | `max(3·SRTT, 1s)` | 04 §4.4 |
| 计数丢失率 EWMA 系数 | α = 1/4 | 04 §4.4 |
| Score 系数 | Jitter ×2、LossRate ×500、(CostWeight−100) ×0.2 | 04 §4.5 |
| `LINK_GOAWAY` 发送次数 | 3 | 04 §3 |
| 候选重试退避上限 | 10 × `candidate_recheck_interval` | 03 §5.3 |
| ControlChannel #0 初始窗口 | 1 MiB | 04 §5.2 |
| 业务通道初始窗口 | 取各自的 `channel_recv_window`，经 `chan_open` / `chan_open_ack` 通告 | 04 §5.2 |
| 共享套接字订阅队列深度 | 1024 个数据报 | 03 §2.2 |
| outbound 引用链最大深度 | 4 | 03 §6.1 |
| 退出码 4 的触发条件 | 所有上游连续 3 次以 `unauthorized` 失败 | 06 §1.1 |
| UDP cookie 密钥轮换 | 2 分钟（保留上一个） | 04 §6.1 |
| KCP 参数 | `conv=0x43575931`、`NoDelay(1,10,2,0)`、流模式 | 04 §4.1 |
| 中继 ExtID | `0x0001`（`relay.v1`） | 04 §7.3 |

---

## 1. 出站插件（`plugins/outbound/*`）

### 1.1 `outbound.direct`（槽位默认实现，`SlotDefault: true`）
```go
type Config struct {
	LocalBindIP  string          `json:"local_bind_ip,omitempty" jsonschema:"description=可选：出站 TCP 使用的本地源 IP"`
	SocketBuffer schema.ByteSize `json:"socket_buffer,omitempty" jsonschema:"default=4MiB,description=UDP 套接字收发缓冲区大小（尽力设置，失败只记 warn）"`
}
```
- `DialStream`：使用 `net.Dialer{LocalAddr}` 配合 ctx 拨号；`hostport` 类型的目标由系统解析器解析。
- `ListenPacket`：使用 `net.ListenUDP`。`PacketAddr` 的实现为包装 `netip.AddrPort` 的值类型。
- `PluginSpec.OutboundCaps = {Stream: true, Packet: true}`。

### 1.2 `outbound.socks5`（经 SOCKS5 代理出站）
```go
type Config struct {
	Server         string              `json:"server" jsonschema:"required,description=SOCKS5 服务器 host:port"`
	Username       string              `json:"username,omitempty"`
	Password       schema.SecretString `json:"password,omitempty"`
	ConnectTimeout schema.Duration     `json:"connect_timeout,omitempty" jsonschema:"default=5s"`
	Upstream       string              `json:"upstream,omitempty" jsonschema:"description=连接 SOCKS 服务器本身使用的 outbound id（默认直连），可用于代理链"`
}
```
- `DialStream`：执行 CONNECT。域名目标以 `ATYP=0x03` 原样交给代理解析。
- `ListenPacket`：执行 UDP ASSOCIATE，并在整个套接字生命周期内保持 TCP 控制连接（控制连接断开即关闭套接字）。收发时添加/剥离 SOCKS UDP 头（`RSV(2) FRAG(1) ATYP ADDR PORT`），`FRAG ≠ 0` 的数据报直接丢弃。`LocalEndpoint()` 返回代理回复的 `BND.ADDR:PORT`。
- 许多 SOCKS 服务器不支持 UDP。ASSOCIATE 失败时返回明确错误 `socks5: udp associate not supported by server`。
- `PluginSpec.OutboundCaps = {Stream: true, Packet: true}`。

---

## 2. 传输插件（`plugins/transport/*`）

所有 transport 的 `LocalOptions` 都必须内嵌 `contract.CommonLocalOptions`（字段 `outbound`，见 03 §4.2）。各 transport 的 `PluginSpec.LinkKinds`：`transport.tcp` 为 `Stream`；`transport.udp`、`transport.ws`、`transport.loopback` 为 `Packet`。

### 2.1 `transport.loopback`（同进程内存传输）
- **监听配置**：`channel_name`（必填，匹配 `^[a-zA-Z0-9._-]{1,64}$`），`queue_depth`。
- **DialSpec**：`{"channel_name": "main"}`。**LocalOptions**：只有 `CommonLocalOptions`，其中 `outbound` 被忽略。
- **行为**：命名端点表通过 `NetworkHost.EngineAttachment("transport.loopback", ...)` 实现进程级共享。返回 `Packet()` carrier，`Kind = "loopback"`，`Value = "inproc://<channel_name>"`；`NativeReliability = ReliabilityOrderedStream`，`MaxFrameBytes = 65535`。

### 2.2 `transport.tcp`
```go
type ListenerConfig struct {
	Listen    string          `json:"listen" jsonschema:"required,description=监听地址，如 127.0.0.1:17001 或 [::]:17001"`
	NoDelay   bool            `json:"no_delay,omitempty" jsonschema:"default=true"`
	KeepAlive schema.Duration `json:"keep_alive,omitempty" jsonschema:"default=15s"`
}
type DialSpec struct { // 远端可提供
	Address string `json:"address" jsonschema:"required,description=目标 host:port（IP 或域名）"`
}
type LocalOptions struct { // 仅本地
	contract.CommonLocalOptions
	DialTimeout schema.Duration `json:"dial_timeout,omitempty" jsonschema:"default=5s"`
	NoDelay     bool            `json:"no_delay,omitempty" jsonschema:"default=true"`
}
```
- 监听使用 `net.Listen`；拨号通过 `outbound.DialStream` 完成。返回 `Stream()`，`ImmediateRemote = {Kind:"ip", Value: conn.RemoteAddr(), Transport:"tcp"}`；`MaxFrameBytes = 65535`。

### 2.3 `transport.udp`
```go
type ListenerConfig struct {
	Socket                string          `json:"socket" jsonschema:"required,description=使用的共享套接字 id（packet_sockets[].id）"`
	MaxDatagramBytes      int             `json:"max_datagram_bytes,omitempty" jsonschema:"default=1232,minimum=1200,maximum=1472"`
	PendingHandshakeTTL   schema.Duration `json:"pending_handshake_ttl,omitempty" jsonschema:"default=10s"`
	PendingHandshakeLimit int             `json:"pending_handshake_limit,omitempty" jsonschema:"default=1024"`
}
type DialSpec struct {
	Address string `json:"address" jsonschema:"required,description=目标 UDP host:port"`
}
type LocalOptions struct {
	contract.CommonLocalOptions
	Socket           string `json:"socket,omitempty" jsonschema:"description=从哪个共享套接字发出（打洞时必须与反射地址查询使用同一套接字）；空=通过 outbound 新建独占套接字"`
	MaxDatagramBytes int    `json:"max_datagram_bytes,omitempty" jsonschema:"default=1232,minimum=1200,maximum=1472"`
}
```
- 严格实现 04 §6：发起方选择 LinkToken、cookie 机制、PRIME 包、通过 `Attachment` 共享分用表。
- `Capabilities = {NativeReliability: ReliabilityUnreliablePacket, MaxFrameBytes: max_datagram_bytes − 5, SupportsRoaming: true}`。
- `RecvFrame` 返回的 Buffer 通过 `SetOrigin` 附带源 `PacketAddr`；carrier 实现 `RoamingCarrier`。
- LinkMeta 的 `Local.Attributes["socket_id"]` 写入所用的共享套接字 id（独占套接字则为空）。
- 打洞类插件不得 import 本插件。它们按 04 §6.1 的格式，自行通过共享套接字发送 `PRIME` 包；打洞成功后调用 `NetworkHost.Connector("transport.udp")`，并传入相同的 `socket` 发起拨号。

### 2.4 `transport.ws`
```go
type ListenerConfig struct {
	Listen           string          `json:"listen" jsonschema:"required"`
	Path             string          `json:"path,omitempty" jsonschema:"default=/cwm"`
	HandshakeTimeout schema.Duration `json:"handshake_timeout,omitempty" jsonschema:"default=5s"`
	MaxMessageBytes  int             `json:"max_message_bytes,omitempty" jsonschema:"default=65535"`
}
type DialSpec struct {
	URL string `json:"url" jsonschema:"required,description=ws:// 或 wss:// 地址"`
}
type LocalOptions struct {
	contract.CommonLocalOptions
	Headers     map[string]string `json:"headers,omitempty" jsonschema:"description=自定义握手请求头（仅本地）"`
	DialTimeout schema.Duration   `json:"dial_timeout,omitempty" jsonschema:"default=5s"`
}
```
- 服务端：使用 `github.com/coder/websocket`。HTTP Upgrade 完成后写入以下 claim：
  - `transport.ws.http_headers`（`http.Header` 的副本）
  - `transport.ws.host`
  - `transport.ws.uri`
- 客户端：底层 TCP 通过 `outbound.DialStream` 建立（为 `http.Transport.DialContext` 注入），wss 的 TLS 由 `http.Transport` 在其上完成。
- 一条 Binary Message 对应一帧，返回 `Packet()` carrier；`NativeReliability = ReliabilityOrderedStream`，`MaxFrameBytes = max_message_bytes`。

---

## 3. 装饰器插件（`plugins/decorator/*`）

### 3.1 `decorator.ip_acl`
- **配置**：`allow_cidrs`（为空表示默认放行，除非命中 deny）、`deny_cidrs`（优先级高于 allow）、`non_ip_policy`（`allow` | `deny`）。
- **行为**：检查调用时刻的 `EffectiveRemote().TryAddr()`。放在 `proxy_protocol` **之前**时，校验的是转发节点的 IP；放在**之后**时，校验的是真实客户端 IP。两者可以同时串联使用。
- `PluginSpec.LinkKinds`：`Stream | Packet`。

### 3.2 `decorator.proxy_protocol`（HAProxy PROXY v1/v2）
```go
type Config struct {
	TrustedCIDRs    schema.CIDRList `json:"trusted_cidrs" jsonschema:"required"`
	UntrustedAction string          `json:"untrusted_action,omitempty" jsonschema:"enum=reject,enum=ignore,default=reject"`
	RequireHeader   bool            `json:"require_header,omitempty" jsonschema:"default=true,description=前跳受信任但未发送 PROXY 头时是否拒绝"`
	ReadTimeout     schema.Duration `json:"read_timeout,omitempty" jsonschema:"default=3s"`
}
```
1. 前跳（`EffectiveRemote()`）不在 `TrustedCIDRs` 内：
   - `reject`：返回 `ErrUntrustedProxySource`，关闭连接；
   - `ignore`：完全不解析 PROXY 头。如果对方塞入了伪造的头，后续会因链路前导校验失败而被关闭。
2. 前跳受信任：
   - 嗅探前 12 字节，区分 v1（文本 `"PROXY "`）与 v2（二进制签名）。
   - 没有 PROXY 头且 `RequireHeader` 为 true：拒绝连接。
   - 命令为 `LOCAL` 或协议族为 `UNKNOWN`：只记录不追加观测，`EffectiveRemote` 保持不变。
   - 解析出源地址：追加观测 `{Kind:"ip", Value: src, Verified: true, VerifierPlugin: "decorator.proxy_protocol"}`。
   - 用预读缓冲包装 `RawStream` 交给下游，**不得丢失紧跟在 PROXY 头后面的字节**。
- `PluginSpec.LinkKinds`：`Stream`。

### 3.3 `decorator.http_forwarded`（`Forwarded` / `X-Forwarded-For` / `X-Real-IP`）
- **配置**：`trusted_cidrs`（必填）、`header_priority`、`untrusted_action`（`reject` | `ignore`）。
- **行为**：从 claim `transport.ws.http_headers` 读取请求头；该 claim 不存在时，不做任何处理直接放行。
- **防伪造解析（从右向左回溯）**：
  1. 先确认前跳属于 `trusted_cidrs`；
  2. 再从地址链**最右侧**开始向左逐跳回溯，跳过属于 `trusted_cidrs` 的代理，取**第一个不受信任的地址**作为 `Verified` 观测；
  3. 若全部地址都受信任，则取最左侧地址。
  4. **严禁**直接取最左侧地址（客户端可以随意伪造）。
- `PluginSpec.LinkKinds`：`Stream | Packet`（WS 链路为 `Packet()` carrier；本插件只读取 claim，不处理数据）。

### 3.4 `decorator.tls`（TLS 1.3）
```go
type Config struct {
	Mode               string          `json:"mode" jsonschema:"required,enum=server,enum=client"`
	CertFile           schema.FilePath `json:"cert_file,omitempty"`
	KeyFile            schema.FilePath `json:"key_file,omitempty"`
	AutoSelfSigned     bool            `json:"auto_self_signed,omitempty" jsonschema:"description=server 模式：没有证书时自动生成内存自签证书"`
	ServerName         string          `json:"server_name,omitempty"`
	PinnedCertSHA256   []string        `json:"pinned_cert_sha256,omitempty" jsonschema:"description=client 模式：钉扎证书 SHA-256（hex），配置后忽略 CA 校验"`
	InsecureSkipVerify bool            `json:"insecure_skip_verify,omitempty"`
}
```
- `PluginSpec.LinkKinds`：`Stream`。
- server 模式只能挂在入站上，client 模式只能挂在出站上（阶段 7 校验）。
- 注意：链路的身份认证由 `auth.noise` 负责。TLS 只用于伪装流量或穿越只允许 TLS 的网络，不是安全性所依赖的部分。

---

## 4. 鉴权插件：`auth.noise`

### 4.1 密钥文件（`.cwmkey`）
JSONC 格式，**每个节点一个**：
```jsonc
{
  "type": "cwm.node_key",
  "version": 1,
  "name": "玩家B",
  "private_key": "base64:<32 字节 X25519 私钥的标准 base64>"
}
```
- 公钥由私钥推导，不写在文件里。NodeID 按 04 §2.2 的规则派生。
- POSIX 系统上，若文件对 group 或 other 可读，输出 warn（不拒绝启动）。Windows 上依赖用户目录的 ACL。
- 私钥**绝不**写入日志、`--print-resolved` 输出或 IPC 状态输出。

### 4.2 配置
```go
type PeerEntry struct {
	Name            string   `json:"name" jsonschema:"required,description=展示名，如 玩家B"`
	PublicKey       string   `json:"public_key" jsonschema:"required,pattern=^base64:[A-Za-z0-9+/]{43}=$"`
	PublishServices []string `json:"publish_services,omitempty" jsonschema:"description=允许发布的 ServiceID 通配模式；空=不允许发布"`
	AllowRelay      *bool    `json:"allow_relay,omitempty" jsonschema:"default=true"`
	Disabled        bool     `json:"disabled,omitempty" jsonschema:"description=吊销：保留条目但拒绝接入"`
}

type Config struct {
	KeyFile             schema.FilePath `json:"key_file" jsonschema:"required,description=本节点私钥文件"`
	TrustedHosts        []PeerEntry     `json:"trusted_hosts,omitempty" jsonschema:"description=本节点作为客户端时信任的房主/锚点（公钥钉扎）"`
	AuthorizedPeers     []PeerEntry     `json:"authorized_peers,omitempty" jsonschema:"description=本节点作为房主时允许接入的对端"`
	AuthorizedPeersFile schema.FilePath `json:"authorized_peers_file,omitempty" jsonschema:"description=可选：外部 JSONC 文件（PeerEntry 数组），启动时与 authorized_peers 合并"`
	ShareRoster         bool            `json:"share_roster,omitempty" jsonschema:"default=true"`
	AcceptRoster        bool            `json:"accept_roster,omitempty" jsonschema:"default=true"`
	HandshakeTimeout    schema.Duration `json:"handshake_timeout,omitempty" jsonschema:"default=5s"`
}
```
- `Validate()` 检查：`PublicKey` 能解码为 32 字节；同一公钥不得在列表中重复出现。

### 4.3 授权视图与 Grants
| 来源 | `IsAnchor` | `PublishServices` | `AllowRelay` |
| :--- | :--- | :--- | :--- |
| `trusted_hosts` 条目 | `true` | `["*"]` | `true` |
| `authorized_peers`（含 `authorized_peers_file`）条目 | `false` | 取条目值 | 取条目值 |
| 采纳的名册条目 | `false` | 取名册中的值 | 取名册中的值 |

`disabled: true` 的条目一律拒绝接入。

### 4.4 名册（Roster）
- 信令命名空间：`auth.noise.roster.v1`。
- 当 `share_roster` 为 true 且配置了 `authorized_peers` 时，本节点（房主）在会话建立时以及授权列表变化时，向每个已连接的授权对端发送名册：
  ```json
  { "version": 3, "peers": [ { "name": "...", "public_key": "base64:...", "publish_services": [], "allow_relay": true } ] }
  ```
  只包含未禁用的条目。
- 当 `accept_roster` 为 true 时，只采纳来自**锚点**的名册（以 `version` 递增为准，覆盖旧名册），并只保存在内存中。
- **用途**：让同一房主下的玩家之间可以直接相互认证，用于 P2P 直连与中继电路的端到端握手。

### 4.5 发起方目标解析
- `ExpectedPeer` 为空：如果恰好只有一个 trusted host，就使用它；否则返回 `unknown_peer` 错误。
- 查找目标公钥的范围：`trusted_hosts` ∪ `authorized_peers` ∪ 名册。

### 4.6 离线工具（`cwm tool auth.noise <cmd>`）
| 子命令 | 作用 |
| :--- | :--- |
| `keygen --name <名字> --out <file.cwmkey>` | 生成私钥文件，并输出 NodeID、公钥，以及一段可以直接粘贴的 `PeerEntry` JSON |
| `pubkey <file.cwmkey>` | 输出 NodeID、公钥与 `PeerEntry` 片段 |
| `authorize --profile <host.jsonc> [--network <id>] --name <名字> (--key <file.cwmkey> \| --public-key base64:...) [--publish <pattern>...]` | 通过 `ToolContext.PatchJSONC` 把条目追加到 `/networks/<i>/auth/config/authorized_peers`，保留原文件的注释与格式 |
| `revoke --profile <host.jsonc> [--network <id>] --name <名字>` | 把该条目的 `disabled` 设为 true |

---

## 5. 发现插件（`plugins/discovery/*`）

### 5.1 `discovery.static`
- **配置**：`candidates`，每项为 `{id?, handler_type, priority, is_relay, cost_weight, tags, spec, scope(默认 "network"), ttl_ms}`。阶段 6 按 HandlerType 校验 `spec`。
- **行为**：启动时以 `TargetNode = 本节点` 发布这些候选。本插件**不负责拨号**，拨号统一由 ConnectionManager 完成。

### 5.2 `discovery.peer_reflexive`
- **配置**：`publish_udp_reflexive`（默认 true）、`priority`（默认 50）。
- **行为**：订阅 `EventObservedEndpoint` 事件。
  - 满足以下全部条件时，发布一条候选 `{handler_type:"transport.udp", spec:{address: <观测地址>}, tags:["reflexive","socket:<id>"], scope:"network"}`：观测来自锚点、`Transport == "udp"`，且 `SocketID` 非空。
  - TCP 链路的观测**不会**发布为候选（TCP 的 NAT 映射不能复用），只写入日志并在 `cwm status` 中展示。
- 这条候选只在本机 NAT 为"端点无关映射"时才可能被直接拨通。需要协调打洞的场景由第三方打洞插件实现（扩展方式见总纲 §9）。

### 5.3 `discovery.host_relay`
- **配置**：`enable_relay_server`、`enable_relay_client`、`max_relay_bandwidth`、`relay_mtu`、`relay_idle_timeout`、`relay_cost_weight`、`relay_priority`。
- **声明**：`ExtFrames: [{Name:"relay.v1", ID:0x0001}]`；`Connectors: [{HandlerType:"discovery.host_relay", DialSpec:{via: NodeID（必填）}, LocalOptions:{}}]`。
- **行为**：严格实现 04 §7。

---

## 6. 复用与选路插件

### 6.1 `mux.multipath`（槽位默认实现）
- **协议标识**：`Protocol() = "mux.multipath/1"`。
- **配置字段**：`probe_interval`、`probe_warmup_interval`、`probe_warmup_count`、`probe_loss_window`、`link_suspect_timeout`、`link_dead_timeout`、`drain_timeout`、`max_stream_frame_payload`、`channel_send_buffer`、`channel_recv_window`、`arq_window_packets`、`datagram_queue_limit`、`max_concurrent_channels`。类型与默认值见 §0.1。
- **行为**：严格实现 04 §3–§5；不可靠链路上使用 KCP 核心（04 §4.1）。

### 6.2 `path.quality_hysteresis`（槽位默认实现）
- **配置字段**：`min_probe_samples`、`switch_score_ratio`、`min_score_delta_ms`、`hold_down_duration`、`keep_standby_links`、`reliable_datagram_penalty_ms`。
- **行为**：严格实现 04 §4.5。

---

## 7. 编解码插件（`plugins/codec/*`）

### 7.1 `codec.passthrough`
直接返回 `inner`，不做任何处理。`Descriptor = {ExternalProto:"raw/bytes", InternalProto:"raw/bytes", RequiredDelivery:"reliable_ordered"}`。

### 7.2 `codec.frame_delimiter`
- **配置**：`external_framing`（必填，可选值 `line_lf` / `u16be_len` / `u32be_len`）、`max_frame_bytes`。
- **Descriptor**：`{ExternalProto:"raw/bytes", InternalProto:"codec/delimited-frame-v1", RequiredDelivery:"reliable_message"}`。
- **行为**：
  - 消费侧：把本地应用的字节流按 `external_framing` 切成消息，以 `Envelope{Proto:"codec/delimited-frame-v1"}` 发送；
  - 提供侧：按**自己配置的** `external_framing` 把收到的消息重新编码后写给目标服务；
  - 反方向同理。
- 因此两端可以使用不同的分帧格式，例如消费侧 `line_lf`、提供侧 `u32be_len`。超过 `max_frame_bytes` 的消息会导致通道以 `chan_reset` 结束。

> **[v2.1 / Phase-4 实机验证修订（`§7.2`）]**：
> - `codec.frame_delimiter` 支持 `external_framing ∈ {line_lf, u16be_len, u32be_len}`。使用 `u16be_len` 时，双向均强制校验单帧载荷长度 `<= 65535`（同时不超过 `max_frame_bytes`），超限即以 `chan_reset(3 frame_too_large)` 终止通道。
> - 调用 `AsStream().CloseWrite()` 时，若写缓冲中尚存在未形成完整外部帧的残留半截字节，必须以 `chan_reset(2 protocol_error)` 复位底层通道并返回错误；否则向底层流传播 `CloseWrite()`。

---

## 8. 服务插件（`plugins/service/*`）

服务插件连接或监听**本地边缘地址**时可以直接使用 `net` 包，这与 transport 必须经由 outbound 拨号的规则不同。

### 8.1 `service.tcp_export` / `service.tcp_import`
```go
type ExportConfig struct {
	ServiceID   model.ServiceID `json:"service_id" jsonschema:"required"`
	Target      string          `json:"target" jsonschema:"required,description=转发目标 TCP host:port"`
	Kind        string          `json:"kind,omitempty" jsonschema:"default=tcp.forward"`
	DialTimeout schema.Duration `json:"dial_timeout,omitempty" jsonschema:"default=5s"`
	Metadata    map[string]any  `json:"metadata,omitempty"`
}
type ImportConfig struct {
	ServiceID      model.ServiceID `json:"service_id" jsonschema:"required"`
	PreferredOwner model.NodeID    `json:"preferred_owner,omitempty"`
	Listen         string          `json:"listen" jsonschema:"required,description=本地监听地址，如 127.0.0.1:18080；端口为 0 时自动分配"`
	WaitForCatalog bool            `json:"wait_for_catalog,omitempty" jsonschema:"default=true,description=服务目录出现该服务后才开始监听"`
}
```
- **import 端**：每接受一个本地 TCP 连接，就调用 `OpenServiceChannel` 打开一条通道（传入 `ProvisionContext.Codecs`；没有 codec 时为 `reliable_ordered`，有 codec 时由 03 §4.8 决定），然后在 `AsStream()` 视图上双向拷贝，并正确传递半关闭（`CloseWrite`）。实际监听端点通过 `AnnounceLocalEndpoint("listen", ...)` 上报。
- **export 端**：每收到一条通道，就连接 `Target` 并双向拷贝。
- 实际监听端口除了通过 `AnnounceLocalEndpoint` 上报（显示在 `cwm status` 中）之外，也写入 info 日志，便于在端口为 0 时查看。

> **[v2.1 / Phase-4 实机验证修订（`§8.1`）]**：
> - `service.tcp_import` 与 `service.tcp_export` 在双向转发协程中均执行**按方向半关闭传播**：`conn -> stream` 读到 EOF 后仅调用 `stream.CloseWrite()`，`stream -> conn` 读到 EOF 后仅调用 `conn.CloseWrite()`（异常中断则关闭连接）；仅在两个方向均完成后才统一执行 `stream.Close()` 与 `conn.Close()`。
> - `service.tcp_import` 在 `wait_for_catalog=true` 模式下通过 `sync.Once` 保护 `net.Listen` 启动逻辑，确保后续重复的目录 `up` / `update` 事件不会二次监听同一地址。

### 8.2 `service.udp_export` / `service.udp_import`
```go
type UDPExportConfig struct {
	ServiceID   model.ServiceID `json:"service_id" jsonschema:"required"`
	Target      string          `json:"target" jsonschema:"required,description=转发目标 UDP host:port"`
	Kind        string          `json:"kind,omitempty" jsonschema:"default=udp.forward"`
	IdleTimeout schema.Duration `json:"idle_timeout,omitempty" jsonschema:"default=60s"`
	Metadata    map[string]any  `json:"metadata,omitempty"`
}
type UDPImportConfig struct {
	ServiceID      model.ServiceID `json:"service_id" jsonschema:"required"`
	PreferredOwner model.NodeID    `json:"preferred_owner,omitempty"`
	Listen         string          `json:"listen" jsonschema:"required,description=本地 UDP 监听地址，如 127.0.0.1:19132"`
	IdleTimeout    schema.Duration `json:"idle_timeout,omitempty" jsonschema:"default=60s"`
	WaitForCatalog bool            `json:"wait_for_catalog,omitempty" jsonschema:"default=true"`
}
```
- 使用 `unreliable_message` 语义（服务描述符 `Delivery = unreliable_message`，`AcceptedProtos = ["raw/datagram"]`）。
- **import 端**：按本地客户端的源 `IP:Port` 维护映射，每个本地客户端对应一条通道，空闲超过 `idle_timeout` 后以 `chan_reset(4 idle_timeout)` 回收。实际监听端点通过 `AnnounceLocalEndpoint("listen", ...)` 上报。
- **export 端**：每条通道对应一个连接到 `Target` 的本地 UDP 套接字，空闲超过 `idle_timeout` 后回收。
