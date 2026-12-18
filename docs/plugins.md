# 内置标准插件参考

ConnectWithMe 当前内置 **9 大槽位、共 22 个纯 Go 免提权标准插件**。所有配置字段均严格遵循 `snake_case` 与 `additionalProperties: false` 约束，并可通过以下命令按插件查阅实时 JSON Schema：

```bash
cwm plugins list
cwm schema dump --plugin <plugin_type>
```

> 数值默认值的规范性权威来源见 [05 - 标准通用基础插件集规范 §0](blueprint/05-standard-foundational-plugins.md#0-默认值总表唯一权威来源)。

---

## 1. 出站插件（`outbound`）

所有对外拨号与数据报套接字创建均经由 `outbound` 实例完成；多个 outbound 之间支持链式引用（最大引用深度 4，防止环路）。

### 1.1 `outbound.direct` *(槽位默认实现)*

使用操作系统本地套接字直连出站，同时支持流式拨号（`Stream`）与数据报套接字（`Packet`）。当 `networks[].outbounds` 省略时自动物化为 `{"id": "direct", "type": "outbound.direct"}`。

| 字段 | 类型 | 必填 | 默认值 | 说明 |
| :--- | :--- | :---: | :---: | :--- |
| `local_bind_ip` | `string` | 否 | `""` | 出站 TCP 使用的本地源 IP |
| `socket_buffer` | `ByteSize` | 否 | `4MiB` | UDP 套接字收发缓冲区大小（尽力设置，失败仅记录 warn） |

### 1.2 `outbound.socks5`

经由 SOCKS5 代理出站，同时支持 TCP `CONNECT`（域名以 `ATYP=0x03` 交由代理解析）与 UDP `ASSOCIATE`（套接字存续期间保持 TCP 控制连接，控制连接关闭即销毁套接字）。

| 字段 | 类型 | 必填 | 默认值 | 说明 |
| :--- | :--- | :---: | :---: | :--- |
| `server` | `string` | 是 | — | SOCKS5 服务器 `host:port` |
| `username` | `string` | 否 | `""` | SOCKS5 认证用户名 |
| `password` | `SecretString` | 否 | `""` | SOCKS5 认证密码（日志中自动脱敏） |
| `connect_timeout` | `Duration` | 否 | `5s` | 连接与代理握手超时时间 |
| `upstream` | `string` | 否 | 默认 outbound | 连接该 SOCKS5 服务器本身所使用的另一 outbound 实例 ID（用于代理链） |

> 若远端 SOCKS5 服务端不支持 UDP ASSOCIATE，创建 `packet_sockets` 时会返回明确错误：`socks5: udp associate not supported by server`。

---

## 2. 传输插件（`transport`）

所有 `transport` 插件同时提供入站监听器（挂载于 `inbounds[].transport`）和同名的候选连接器（`handler_type == plugin_type`）。其连接器均内置通用的 `local_options.outbound`（省略时使用该网络的 `default_outbound`）。

### 2.1 `transport.tcp`

原始 TCP 字节流承载（`LinkKinds: Stream`，可靠有序，单帧上限 `65535` 字节，由内核归一化为 2 字节大端长度前缀帧）。

- **监听配置（`inbounds[].transport.config`）**：

| 字段 | 类型 | 必填 | 默认值 | 说明 |
| :--- | :--- | :---: | :---: | :--- |
| `listen` | `string` | 是 | — | 本地监听地址，如 `127.0.0.1:17001` 或 `[::]:17001` |
| `no_delay` | `bool` | 否 | `true` | 是否启用 `TCP_NODELAY` |
| `keep_alive` | `Duration` | 否 | `15s` | TCP KeepAlive 周期 |

- **连接器参数（`handler_type: "transport.tcp"`）**：
  - `spec`（远端可提供）：`address`（`string`，必填，目标 `host:port`）
  - `local_options`（仅本地）：`outbound`（`string`）、`dial_timeout`（`Duration`，默认 `5s`）、`no_delay`（`bool`，默认 `true`）

### 2.2 `transport.udp`

UDP 数据报承载（`LinkKinds: Packet`，不可靠无序，由 `mux.multipath` 套上每链路 KCP ARQ），具备以下线级特性：
- **LinkToken 分用与地址漂移**：由发起方生成非 `0` / 非 `0xFFFFFFFF` 的 32 位 `LinkToken`，支持 NAT 重绑定漂移（仅在帧通过 `auth` AEAD 认证后才原子更新回包地址）。
- **抗 DoS Cookie 模式**：待握手链路数超过 `pending_handshake_limit` 时，监听方拒绝分配状态并下发 `COOKIE_CHALLENGE`（HMAC-SHA256 截断 16 字节，密钥每 2 分钟轮换）。
- **共享套接字复用**：监听端与连接器共享 `packet_sockets[]` 中的套接字，通过分类器与其他协议（如 STUN）共存；收到 `PRIME` 打洞预热包直接静默丢弃。

- **监听配置（`inbounds[].transport.config`）**：

| 字段 | 类型 | 必填 | 默认值 | 约束 | 说明 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `socket` | `string` | 是 | — | 须引用已声明的 `packet_sockets[].id` | 所订阅的共享数据报套接字 ID |
| `max_datagram_bytes` | `int` | 否 | `1232` | `1200–1472` | 单个 UDP 数据报最大字节数（默认适配 IPv6 最小 MTU 1280 无分片） |
| `pending_handshake_ttl` | `Duration` | 否 | `10s` | — | 未完成握手的待定链路清理超时 |
| `pending_handshake_limit` | `int` | 否 | `1024` | `>= 1` | 待握手链路上限，超出后自动进入 Cookie 抗 DoS 模式 |

- **连接器参数（`handler_type: "transport.udp"`）**：
  - `spec`：`address`（`string`，必填，目标 UDP `host:port`）
  - `local_options`：`outbound`（`string`）、`socket`（`string`，指定从共享套接字发出以便 NAT 反射与打洞；留空则新建独占套接字）、`max_datagram_bytes`（`int`，默认 `1232`，`1200–1472`）

### 2.3 `transport.ws`

WebSocket 二进制帧承载（`LinkKinds: Packet`，每条 Binary Message 对应一帧，可靠有序）。服务端升级成功后向 `LinkMeta` 写入 `transport.ws.http_headers`、`transport.ws.host` 与 `transport.ws.uri` 供上游装饰器读取。

- **监听配置（`inbounds[].transport.config`）**：

| 字段 | 类型 | 必填 | 默认值 | 说明 |
| :--- | :--- | :---: | :---: | :--- |
| `listen` | `string` | 是 | — | 本地监听地址，如 `127.0.0.1:8080` |
| `path` | `string` | 否 | `/cwm` | WebSocket 握手 HTTP 路径 |
| `handshake_timeout` | `Duration` | 否 | `5s` | HTTP Upgrade 握手超时 |
| `max_message_bytes` | `int` | 否 | `65535` | 单条 Binary Message 上限（须 `>= mux.max_stream_frame_payload + 41`，默认即 `>= 16425`） |

- **连接器参数（`handler_type: "transport.ws"`）**：
  - `spec`：`url`（`string`，必填，`ws://` 或 `wss://` 地址）
  - `local_options`：`outbound`（`string`）、`headers`（`map[string]string`，自定义本地握手请求头）、`dial_timeout`（`Duration`，默认 `5s`）

### 2.4 `transport.loopback`

同进程内跨网络内存传输（`LinkKinds: Packet`，可靠有序，单帧上限 `65535` 字节），适合单进程复合节点或测试拓扑。命名端点表依托 `EngineAttachment` 实现进程级隔离，不使用全局可变状态。

- **监听配置（`inbounds[].transport.config`）**：
  - `channel_name`（`string`，必填，匹配 `^[a-zA-Z0-9._-]{1,64}$`）
  - `queue_depth`（`int`，默认 `256`，最小 `16`）
- **连接器参数（`handler_type: "transport.loopback"`）**：
  - `spec`：`channel_name`（`string`，必填）
  - `local_options`：`outbound`（忽略）

---

## 3. 装饰器插件（`decorator`）

装饰器按配置数组顺序（`0..N-1`）在认证前依次包装或核验 `RawLink`。配置阶段 7 会静态校验装饰器 `LinkKinds` 与所挂载传输是否兼容。

### 3.1 `decorator.ip_acl`

基于当前 `LinkMeta.EffectiveRemote()` 执行 IP CIDR 放行/拒绝控制（`LinkKinds: Stream | Packet`）。放置在来源解析装饰器**之前**时过滤转发器/代理 IP，放置在**之后**时过滤真实客户端 IP，两者可串联使用。

| 字段 | 类型 | 必填 | 默认值 | 说明 |
| :--- | :--- | :---: | :---: | :--- |
| `allow_cidrs` | `CIDRList` | 否 | `[]` | 允许网段列表（为空表示默认放行，除非命中 `deny_cidrs`） |
| `deny_cidrs` | `CIDRList` | 否 | `[]` | 拒绝网段列表（优先级高于 `allow_cidrs`） |
| `non_ip_policy` | `string` | 否 | `"deny"` | `EffectiveRemote` 非 IP 端点时的策略：`allow` \| `deny` |

### 3.2 `decorator.proxy_protocol`

解析 HAProxy PROXY Protocol v1（文本）与 v2（二进制）头，提取真实客户端来源（`LinkKinds: Stream`）。解析前强制校验当前 `EffectiveRemote()` 是否命中 `trusted_cidrs`，命中后追加 `Verified: true` 观测。

| 字段 | 类型 | 必填 | 默认值 | 说明 |
| :--- | :--- | :---: | :---: | :--- |
| `trusted_cidrs` | `CIDRList` | 是 | — | 允许发送 PROXY 头的受信任前跳网段 |
| `untrusted_action` | `string` | 否 | `"reject"` | 前跳不受信任时的处理：`reject`（断开） \| `ignore`（不解析头） |
| `require_header` | `bool` | 否 | `true` | 前跳受信任但未发送 PROXY 头时是否拒绝连接 |
| `read_timeout` | `Duration` | 否 | `3s` | 读取 PROXY 头超时时间 |

### 3.3 `decorator.http_forwarded`

从 `transport.ws.http_headers` 提取反向代理透传的客户端 IP（`LinkKinds: Stream | Packet`）。严格执行**自右向左回溯**，跳过 `trusted_cidrs` 中的代理节点并取第一个不受信任地址，杜绝客户端伪造左侧 `X-Forwarded-For`。若该 claim 不存在则直接放行。

| 字段 | 类型 | 必填 | 默认值 | 说明 |
| :--- | :--- | :---: | :---: | :--- |
| `trusted_cidrs` | `CIDRList` | 是 | — | 受信任的反向代理网段 |
| `header_priority` | `[]string` | 否 | `["Forwarded", "X-Forwarded-For", "X-Real-IP"]` | 按优先级检查的 HTTP 头名称列表 |
| `untrusted_action` | `string` | 否 | `"ignore"` | 前跳不受信任时的处理：`reject` \| `ignore` |

### 3.4 `decorator.tls`

TLS 1.3 流式封装装饰器（`LinkKinds: Stream`），用于流量伪装或穿越仅允许 TLS 的网络边界。链路的真实身份认证仍完全由 `auth.noise` 承担。

| 字段 | 类型 | 必填 | 默认值 | 说明 |
| :--- | :--- | :---: | :---: | :--- |
| `mode` | `string` | 是 | — | `server`（仅限入站） \| `client`（仅限出站） |
| `cert_file` | `FilePath` | 否 | `""` | `server` 模式：PEM 证书文件路径 |
| `key_file` | `FilePath` | 否 | `""` | `server` 模式：PEM 私钥文件路径 |
| `auto_self_signed` | `bool` | 否 | `false` | `server` 模式：无证书时自动生成内存自签证书 |
| `server_name` | `string` | 否 | `""` | `client` 模式：SNI 服务器名称 |
| `pinned_cert_sha256` | `[]string` | 否 | `[]` | `client` 模式：钉扎证书 SHA-256（hex），配置后忽略系统 CA 校验 |
| `insecure_skip_verify` | `bool` | 否 | `false` | `client` 模式：跳过服务端证书校验 |

---

## 4. 鉴权插件（`auth`）

### 4.1 `auth.noise`

基于 `Noise_IK_25519_ChaChaPoly_SHA256` 的 1-RTT 双向认证与每链路独立 AEAD 加密插件。

- **密钥文件（`.cwmkey`）格式**（JSONC，每节点独立）：
  ```jsonc
  {
    "type": "cwm.node_key",
    "version": 1,
    "name": "Alice",
    "private_key": "base64:<32 字节 X25519 私钥>"
  }
  ```
- **NodeID 派生**：`"n_" + base32_lower_nopad(SHA-256(static_public_key)[:15])`（固定 26 字符）。
- **配置项**：

| 字段 | 类型 | 必填 | 默认值 | 说明 |
| :--- | :--- | :---: | :---: | :--- |
| `key_file` | `FilePath` | 是 | — | 本节点 `.cwmkey` 私钥文件路径 |
| `trusted_hosts` | `[]PeerEntry` | 否 | `[]` | 客户端信任的房主/锚点列表（自动赋予 `IsAnchor=true`、`PublishServices=["*"]`、`AllowRelay=true`） |
| `authorized_peers` | `[]PeerEntry` | 否 | `[]` | 房主允许接入的成员列表 |
| `authorized_peers_file` | `FilePath` | 否 | `""` | 外部 JSONC `PeerEntry` 数组文件，启动时与 `authorized_peers` 合并 |
| `share_roster` | `bool` | 否 | `true` | 是否向已连接的授权成员广播名册（命名空间 `auth.noise.roster.v1`） |
| `accept_roster` | `bool` | 否 | `true` | 是否采纳锚点下发的名册（仅内存保存，用于成员间 P2P 或中继端到端握手） |
| `handshake_timeout` | `Duration` | 否 | `5s` | 握手与链路确认超时 |

- **`PeerEntry` 字段**：
  - `name`（`string`，必填）：展示名
  - `public_key`（`string`，必填，正则 `^base64:[A-Za-z0-9+/]{43}=$`）：X25519 公钥
  - `publish_services`（`[]string`，默认 `[]`）：允许发布的 `ServiceID` 通配模式（`path.Match` 语法，如 `"room-*"`）
  - `allow_relay`（`bool`，默认 `true`）：是否允许经锚点中继
  - `disabled`（`bool`，默认 `false`）：吊销开关，设为 `true` 后拒绝接入

- **离线工具（`cwm tool auth.noise <cmd>`）**：
  - `keygen --name <name> --out <file.cwmkey>`：生成新密钥并输出 `NodeID`、`PublicKey` 与 `PeerEntry` JSON
  - `pubkey <file.cwmkey>`：从私钥文件导出 `NodeID`、`PublicKey` 与 `PeerEntry` JSON
  - `authorize --profile <host.jsonc> [--network <id>] --name <name> (--key <file.cwmkey> | --public-key base64:...) [--allow-relay=true|false] [--publish <pattern>...]`：无损 Patch 写入 `authorized_peers`
  - `revoke --profile <host.jsonc> [--network <id>] --name <name>`：将指定成员标记为 `disabled: true`

---

## 5. 发现插件（`discovery`）

发现插件负责产出候选或提供自定义连接器，不自行接管普通候选拨号（拨号调度统一由微内核 `ConnectionManager` 执行）。

### 5.1 `discovery.static`

启动时将配置的静态公网或内网入口发布为本节点候选。

| 字段 | 类型 | 必填 | 默认值 | 说明 |
| :--- | :--- | :---: | :---: | :--- |
| `candidates` | `[]StaticCandidate` | 是 | — | 启动时发布的静态候选列表 |

每个 `StaticCandidate` 包含：`handler_type`（必填）、`spec`（`object`，必填，配置阶段 7 按对应连接器校验）、`id`（可选）、`priority`（`int`）、`is_relay`（`bool`）、`cost_weight`（`int`，`0` 表示默认 `100`）、`tags`（`[]string`）、`scope`（`network` \| `host_only` \| `direct_peers`，默认 `network`）、`ttl_ms`（`int`，`0` 表示随会话存活）。

### 5.2 `discovery.peer_reflexive`

订阅 `EventObservedEndpoint` 事件。当锚点经由**共享 UDP 套接字**汇报本机反射公网地址时，自动发布一条带 `tags: ["reflexive", "socket:<id>"]` 的 `transport.udp` 候选（TCP 观测不发布为候选）。

| 字段 | 类型 | 必填 | 默认值 | 说明 |
| :--- | :--- | :---: | :---: | :--- |
| `publish_udp_reflexive` | `bool` | 否 | `true` | 是否发布锚点上报的 UDP 反射候选 |
| `priority` | `int` | 否 | `50` | 发布的反射候选优先级 |

### 5.3 `discovery.host_relay`

提供经由锚点转发的虚拟不可靠中继链路（信令命名空间 `relay.v1`，数据面扩展帧 `ExtID = 0x0001`）。锚点仅做电路 ID 映射与限速转发，不解密内层载荷，成员间在中继之上仍完成端到端 `auth.noise` 认证，且后续直连打通时可无缝切换升级。

| 字段 | 类型 | 必填 | 默认值 | 约束 | 说明 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `enable_relay_server` | `bool` | 否 | `true` | — | 是否作为锚点为其他已授权成员提供中继转发 |
| `enable_relay_client` | `bool` | 否 | `true` | — | 是否允许本节点拨出或接受中继电路 |
| `max_relay_bandwidth` | `ByteSize` | 否 | `0` | `>= 0` | 中继转发总带宽上限（字节/秒，`0` 表示不限速） |
| `relay_mtu` | `int` | 否 | `1150` | `512–1194` | 中继虚拟链路最大帧字节数 |
| `relay_idle_timeout` | `Duration` | 否 | `60s` | — | 中继电路空闲自动拆除时间 |
| `relay_cost_weight` | `int` | 否 | `250` | `>= 1` | 中继链路的选路代价权重（高于直连基准 `100`） |
| `relay_priority` | `int` | 否 | `0` | — | 发布中继候选的优先级 |

- **连接器参数（`handler_type: "discovery.host_relay"`）**：
  - `spec`：`via`（`string`，必填，锚点 `NodeID`）
  - `local_options`：`{}`（空对象）

---

## 6. 复用与选路插件（`mux` / `path`）

每个 `PeerSession` 拥有独立的 `mux` 与 `path` 实例。两者在配置中省略时均自动物化为默认实现。

### 6.1 `mux.multipath` *(槽位默认实现)*

线级协议标识 `mux.multipath/1`。为不可靠链路套上每链路 KCP ARQ（保留拥塞控制），并在上层实现按通道序列号的无损跨链路迁移、累积确认、多语义通道与周期质量探测。

| 字段 | 类型 | 必填 | 默认值 | 约束 | 说明 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `probe_interval` | `Duration` | 否 | `1s` | `200ms–10s` | 稳态链路探测周期 |
| `probe_warmup_interval` | `Duration` | 否 | `200ms` | — | 新链路预热期快速探测周期 |
| `probe_warmup_count` | `int` | 否 | `10` | `>= 1` | 预热期快速探测次数 |
| `probe_loss_window` | `int` | 否 | `64` | `16–256` | 探测丢包率滑动窗口大小 |
| `link_suspect_timeout` | `Duration` | 否 | `2.5s` | `< link_dead_timeout` | 无收包进入 `LinkSuspect` 的超时 |
| `link_dead_timeout` | `Duration` | 否 | `10s` | `> link_suspect_timeout` | 无收包进入 `LinkDead` 的超时 |
| `drain_timeout` | `Duration` | 否 | `10s` | — | 被裁剪链路排空超时 |
| `max_stream_frame_payload` | `int` | 否 | `16384` | `1024–60000` | 单条 `STREAM_DATA` 最大净荷字节数 |
| `channel_send_buffer` | `ByteSize` | 否 | `4MiB` | — | 每通道发送背压缓冲上限 |
| `channel_recv_window` | `ByteSize` | 否 | `4MiB` | — | 业务通道初始接收窗口 |
| `arq_window_packets` | `int` | 否 | `256` | `32–4096` | 不可靠链路上 KCP 收发窗口包数 |
| `datagram_queue_limit` | `int` | 否 | `64` | `>= 1` | 链路数据报发送队列深度上限 |
| `max_concurrent_channels` | `int` | 否 | `4096` | `>= 1` | 单会话最大并发业务通道数 |

### 6.2 `path.quality_hysteresis` *(槽位默认实现)*

无状态纯决策选路策略，综合 SRTT、Jitter、丢包率与成本权重计算链路代价分，并独立维护 `StreamPrimary` 与 `DatagramPrimary` 的滞回切换逻辑。

| 字段 | 类型 | 必填 | 默认值 | 约束 | 说明 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `min_probe_samples` | `int` | 否 | `5` | `>= 1` | 链路转为 `Active` 并参与切换/裁剪所需最少探测样本数 |
| `switch_score_ratio` | `float64` | 否 | `0.80` | `0.1–0.99` | 健康主链路切换所需最大得分比值（`cand <= cur * ratio`） |
| `min_score_delta_ms` | `float64` | 否 | `10` | `>= 0` | 健康主链路切换所需最小得分差值（`cur - cand >= delta`） |
| `hold_down_duration` | `Duration` | 否 | `5s` | — | 两次主动切换之间的最小冷却时长 |
| `keep_standby_links` | `int` | 否 | `2` | `>= 0` | 除主链路外保留的热备 `Active` 链路数 |
| `reliable_datagram_penalty_ms` | `float64` | 否 | `30` | `>= 0` | 计算 `DatagramPrimary` 时对可靠有序链路附加的额外惩罚分 |

---

## 7. 编解码插件（`codec`）

挂接于 `services[].codecs[]`（索引 `0` 最靠近本地应用，最后一个最靠近逻辑通道），两端可独立配置不同的外部帧格式实现透明跨协议翻译。

### 7.1 `codec.passthrough`

直通透传，无配置项（`config` 可省略）。声明 `ExternalProto: "raw/bytes"`、`InternalProto: "raw/bytes"`、`RequiredDelivery: "reliable_ordered"`。

### 7.2 `codec.frame_delimiter`

将本地字节流与内部 `reliable_message` 离散消息（`InternalProto: "codec/delimited-frame-v1"`）相互翻译。例如消费侧使用 `line_lf` 而提供侧使用 `u32be_len`，双方均可自动完成边界切分与重封装。

| 字段 | 类型 | 必填 | 默认值 | 约束 | 说明 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `external_framing` | `string` | 是 | — | `line_lf` \| `u16be_len` \| `u32be_len` | 面向本地应用侧的字节流分帧格式 |
| `max_frame_bytes` | `int` | 否 | `32768` | `64–1048576` | 单帧最大净荷字节数（`u16be_len` 额外受 `65535` 字节上限约束），超限触发 `chan_reset(3)` |

---

## 8. 服务插件（`service`）

服务插件可直接使用标准 `net` 包监听或拨号本地边缘地址，并在组网内以 `(OwnerNode, ServiceID)` 逻辑坐标发布或消费服务。

### 8.1 `service.tcp_export`

将本地或可达的 TCP 目标发布为逻辑服务（默认 `Delivery: reliable_ordered`、`Kind: tcp.forward`）。支持按方向精确传播 TCP 半关闭（`CloseWrite`）。

| 字段 | 类型 | 必填 | 默认值 | 说明 |
| :--- | :--- | :---: | :---: | :--- |
| `service_id` | `string` | 是 | — | 发布的逻辑服务 ID（`^[a-zA-Z0-9._/-]{1,128}$`） |
| `target` | `string` | 是 | — | 转发目标 TCP `host:port` |
| `kind` | `string` | 否 | `"tcp.forward"` | 服务语义分类标签 |
| `dial_timeout` | `Duration` | 否 | `5s` | 连接本地目标的超时时间 |
| `metadata` | `map[string]any` | 否 | `{}` | 随服务目录同步的附加业务元数据 |

### 8.2 `service.tcp_import`

在本地监听 TCP 端口，为每个入站本地连接打开一条逻辑通道并双向透明转发（支持半关闭传播）。实际监听端口（特别是配置 `:0` 随机端口时）会通过 `AnnounceLocalEndpoint` 上报至 `cwm status` 与启动日志。

| 字段 | 类型 | 必填 | 默认值 | 说明 |
| :--- | :--- | :---: | :---: | :--- |
| `service_id` | `string` | 是 | — | 要接入的逻辑服务 ID |
| `listen` | `string` | 是 | — | 本地监听地址，如 `127.0.0.1:18080`（端口 `0` 表示自动分配） |
| `preferred_owner` | `string` | 否 | `""` | 优先选择的提供方 `NodeID`（留空时自动按唯一提供方 → 锚点 → 字典序最小 NodeID 选择） |
| `wait_for_catalog` | `bool` | 否 | `true` | 是否等待服务目录出现目标服务后再开启本地监听 |

### 8.3 `service.udp_export`

将本地或可达的 UDP 目标发布为不可靠数据报逻辑服务（`Delivery: unreliable_message`、`AcceptedProtos: ["raw/datagram"]`）。每条逻辑通道映射一个独立的本地 UDP 套接字，空闲超时自动回收。

| 字段 | 类型 | 必填 | 默认值 | 说明 |
| :--- | :--- | :---: | :---: | :--- |
| `service_id` | `string` | 是 | — | 发布的逻辑服务 ID |
| `target` | `string` | 是 | — | 转发目标 UDP `host:port` |
| `kind` | `string` | 否 | `"udp.forward"` | 服务语义分类标签 |
| `idle_timeout` | `Duration` | 否 | `60s` | 通道空闲回收超时 |
| `metadata` | `map[string]any` | 否 | `{}` | 随服务目录同步的附加元数据 |

### 8.4 `service.udp_import`

在本地监听 UDP 端口，按本地客户端源 `IP:Port` 维护独立的 `unreliable_message` 通道，空闲超时后以 `chan_reset(4)` 回收。

| 字段 | 类型 | 必填 | 默认值 | 说明 |
| :--- | :--- | :---: | :---: | :--- |
| `service_id` | `string` | 是 | — | 要接入的逻辑服务 ID |
| `listen` | `string` | 是 | — | 本地 UDP 监听地址，如 `127.0.0.1:19132`（端口 `0` 自动分配） |
| `preferred_owner` | `string` | 否 | `""` | 优先选择的提供方 `NodeID` |
| `idle_timeout` | `Duration` | 否 | `60s` | 客户端映射空闲回收超时 |
| `wait_for_catalog` | `bool` | 否 | `true` | 是否等待服务目录出现目标服务后再开启本地监听 |
