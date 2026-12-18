# 内置标准插件参考

ConnectWithMe 当前通过 `plugins/standard` 内置 **9 大槽位、共 33 个纯 Go 标准插件**（22 个核心基础插件 + 11 个 Phase 6 扩展插件；除 `service.tun` 仅在配置启用时要求系统特权外，其余 32 个插件均默认免提权运行）。所有配置字段均严格遵循 `snake_case` 与 `additionalProperties: false` 约束，并可通过以下命令按插件查阅实时 JSON Schema：

```bash
cwm plugins list
cwm schema dump --plugin <plugin_type>
```

> 数值默认值的规范性权威来源见 [05 - 标准通用基础插件集规范 §0](blueprint/05-standard-foundational-plugins.md#0-默认值总表唯一权威来源) 与 [07 - Phase 6 扩展能力与硬化规范 §0](blueprint/07-phase6-extensions-and-hardening.md#0-phase-6-新增默认值总表增补-05-01)。
>
> **原地热重载（`contract.Reloadable`）支持**：以下 9 个内置插件支持在配置热重载时**零中断原地更新**，无需关闭监听或断开已有会话：`auth.noise`（含重读外部 `authorized_peers_file` 与即时踢出吊销对端）、`decorator.ip_acl`、`decorator.proxy_protocol`、`decorator.http_forwarded`、`decorator.tls`（含重读证书/私钥 PEM）、`discovery.static`（差量发布/撤回候选）、`path.quality_hysteresis`、`outbound.direct`、`outbound.socks5`。其余插件在配置变化时由微内核以“预检通过后安全替换”的方式完成热更新。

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

### 3.5 `decorator.external_process`

将链路审查与流式前导（preamble）装饰代理到外部可执行程序（`LinkKinds: Stream | Packet`），经由 4 字节大端长度前缀 JSON-RPC（stdin/stdout）通信。支持自动崩溃退避重启与环境变量敏感信息清洗（详见 [§9 Bridge 公共配置](#9-bridge-扩展插件公共配置) 与 [插件开发指南](plugin-development.md#5-编写外部进程与-wasm-bridge-插件)）。

**安全不变量**：
- 宿主在导出 `LinkMeta` 时仅传递已核验的观测与白名单非敏感 claims（`transport.ws.http_headers`/`host`/`uri` 及 `forward_claims` 显式指定且非敏感的键），永不暴露私钥或敏感头。
- 若外部插件请求写入 `Verified: true` 的来源观测，**宿主会独立核验当前 `EffectiveRemote()` 是否命中 `trusted_cidrs`**；未命中时按 `untrusted_action` 拒绝或忽略，外部进程无法伪造已验证来源。
- 外部插件返回的 `set_claims` 自动强制追加 `decorator.external_process.` 命名空间前缀，并过滤敏感键名。

除包含 [§9.1 外部进程公共配置（`ProcessConfig`）](#91-外部进程公共配置processconfig) 的全部字段外，额外支持以下字段：

| 字段 | 类型 | 必填 | 默认值 | 约束 | 说明 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `direction` | `string` | 否 | `"both"` | `both` \| `inbound` \| `outbound` | 允许挂载的链路方向（Stage 7 静态校验） |
| `trusted_cidrs` | `CIDRList` | 否 | `[]` | — | 允许产生 `Verified` 来源观测的受信任前跳网段 |
| `untrusted_action` | `string` | 否 | `"reject"` | `reject` \| `ignore` | 前跳不受信任却请求 `Verified` 观测时的处理策略 |
| `peek_bytes` | `int` | 否 | `0` | `0–65536` | 调用 `decorator.decorate` 前从流式链路预读的最大前导字节数（数据报链路不支持） |
| `peek_exact` | `bool` | 否 | `false` | — | 为 `true` 时强制读满 `peek_bytes` 后再调用外部装饰器 |
| `peek_timeout` | `Duration` | 否 | `3s` | `>= 0` | 预读或写出流式前导字节的超时时间 |
| `forward_claims` | `[]string` | 否 | `[]` | — | 额外转发给外部装饰器的非敏感 `LinkMeta` claim 键列表 |

### 3.6 `decorator.wasm`

与 `decorator.external_process` 具备完全一致的装饰器能力与安全不变量（`LinkKinds: Stream | Packet`，claims 前缀为 `decorator.wasm.`），但运行在纯 Go `wazero` WebAssembly 沙箱中（无外部进程、无默认文件系统/网络权限、支持内存页与调用超时硬限制，陷入 trap 或超时后自动重建干净实例）。

配置包含 [§9.2 WebAssembly 公共配置（`WASMConfig`）](#92-webassembly-公共配置wasmconfig) 的全部字段，以及与 `decorator.external_process` 完全相同的 7 个装饰器字段：`direction`（默认 `"both"`）、`trusted_cidrs`、`untrusted_action`（默认 `"reject"`）、`peek_bytes`（默认 `0`）、`peek_exact`（默认 `false`）、`peek_timeout`（默认 `3s`）、`forward_claims`。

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

### 5.4 `discovery.stun`

基于 RFC 5389 的纯 Go STUN 客户端，以高优先级（`priority = 100`，按 STUN Magic Cookie 与活跃事务 ID 精确匹配）订阅指定的 `SharedPacketSocket`，定期向 STUN 服务器发送 Binding Request 探测本机公网 UDP 反射地址并发布候选（自动附带 `["stun", "reflexive", "socket:<id>"]` 标签）。若 `packet_sockets[]` 挂载在 `outbound.socks5` 上，即可透明经由 SOCKS5 `UDP ASSOCIATE` 探测代理侧外部反射地址。

| 字段 | 类型 | 必填 | 默认值 | 约束 | 说明 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `socket` | `string` | 是 | — | 须引用已声明的 `packet_sockets[].id` | 订阅的共享数据报套接字 ID |
| `servers` | `[]string` | 是 | — | `minItems=1`，合法 `host:port` | STUN 服务器列表，按顺序自动故障转移 |
| `refresh_interval` | `Duration` | 否 | `30s` | `> 0` | 定期重新探测外部反射地址的刷新间隔 |
| `request_timeout` | `Duration` | 否 | `3s` | `> 0` | 单次 STUN Binding Request 响应超时时间 |
| `max_retries` | `int` | 否 | `2` | `0–10` | 单个 STUN 服务器超时后的最大重试次数（收到明确 STUN 错误响应时立即故障转移） |
| `priority` | `int` | 否 | `60` | — | 发布的 UDP 反射候选优先级 |
| `cost_weight` | `int` | 否 | `100` | `>= 0` | 发布的反射候选代价权重（`0` 表示默认 `100`） |
| `publish_transport` | `string` | 否 | `"transport.udp"` | `minLength=1` | 发布候选所使用的 `HandlerType`（设为 `"discovery.udp_punch"` 可直接联动打洞） |
| `scope` | `string` | 否 | `"network"` | `network` \| `host_only` \| `direct_peers` | 候选发布范围 |
| `ttl_ms` | `int64` | 否 | `0` | `>= 0` | 候选有效毫秒数（`0` 表示随会话存活） |
| `tags` | `[]string` | 否 | `[]` | — | 附加到发布候选的额外标签列表 |

### 5.5 `discovery.udp_punch`

双向协调 UDP 打洞插件，同时提供自定义连接器 `handler_type: "discovery.udp_punch"`。工作流程：
1. 自动收集本机在指定 `socket` 上已知的外部 UDP 端点（来自 `announce_addresses`、本套接字已发布的 `transport.udp` 候选及 `EventObservedEndpoint`），在 `publish_candidate: true` 时自动发布打洞候选。
2. 拨号时通过跨节点信令命名空间 `punch.v1`（无直连时经锚点转发）交换 `punch_propose` / `punch_ready` / `punch_reject`，并按已认证 `NodeID` 字典序确定性选举角色：**字典序较小方为发起方（Initiator），较大方为响应方（Responder）**，彻底消除双方同时互拨竞态。
3. 响应方通过 `SharedPacketSocket`（优先使用 `contract.PacketSocketWriter` 直接发送）向对端端点连发 `prime_burst_count` 个 `PRIME` 预热包打开本侧 NAT 针孔；发起方同步预热并在 `sync_delay` 后经 `contract.JSONConnectorDialer` 使用同一共享套接字调用 `transport.udp` 拨号，成功后链路自动以 `bind_session` 并入现有会话并无损替代中继链路。

| 字段 | 类型 | 必填 | 默认值 | 约束 | 说明 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `socket` | `string` | 是 | — | 须引用已声明的 `packet_sockets[].id` | 用于发送 `PRIME` 预热包及拨号 `transport.udp` 的共享数据报套接字 ID |
| `enable_punch` | `bool` | 否 | `true` | — | 是否启用双向协调 UDP 打洞 |
| `publish_candidate` | `bool` | 否 | `true` | — | 是否基于已知本机外部 UDP 端点自动发布 `discovery.udp_punch` 候选 |
| `announce_addresses` | `[]string` | 否 | `[]` | 合法 `host:port` | 可选：手动声明用于打洞协商的本机外部 UDP 地址列表 |
| `deny_remote_cidrs` | `CIDRList` | 否 | 同 `02 §3.4` 默认黑名单 | — | 拒绝发送 `PRIME` 包或拨号的对端远程地址网段（默认拒绝回环、未指定、链路本地与组播；显式设为空数组 `[]` 可用于本地测试） |
| `max_retries` | `int` | 否 | `3` | `0–10` | 打洞协商与建连的最大重试次数 |
| `prime_burst_count` | `int` | 否 | `5` | `1–32` | 每轮打洞向对端发送的 `PRIME` 预热包数量 |
| `prime_burst_interval` | `Duration` | 否 | `50ms` | `>= 0` | 相邻 `PRIME` 预热包之间的发送间隔 |
| `sync_delay` | `Duration` | 否 | `50ms` | `>= 0` | 发起方收到就绪信号后等待响应方打开 NAT 映射的同步延迟 |
| `signal_timeout` | `Duration` | 否 | `3s` | `> 0` | 等待对端打洞协商信令应答的超时时间 |
| `punch_timeout` | `Duration` | 否 | `10s` | `> 0` | 单次完整打洞协商与链路绑定的总超时时间 |
| `max_datagram_bytes` | `int` | 否 | `1232` | `1200–1472` | 发起方经 `transport.udp` 拨号时使用的最大数据报字节数 |
| `priority` | `int` | 否 | `70` | — | 自动发布的 `discovery.udp_punch` 候选优先级 |
| `cost_weight` | `int` | 否 | `100` | `>= 0` | 自动发布的打洞候选代价权重（`0` 表示默认 `100`） |
| `scope` | `string` | 否 | `"network"` | `network` \| `host_only` \| `direct_peers` | 候选发布范围 |
| `tags` | `[]string` | 否 | `[]` | — | 附加到自动发布候选的额外标签列表 |

- **连接器参数（`handler_type: "discovery.udp_punch"`）**：
  - `spec`（远端可提供）：`address`（`string`，主要外部 UDP `host:port`）、`addresses`（`[]string`，备选外部 UDP 地址列表；同时实现 `TargetEndpointProvider` 受 `candidate_policy.deny_remote_cidrs` 约束）
  - `local_options`（仅本地）：`socket`（`string`，可选覆盖默认共享套接字 ID）、`max_datagram_bytes`（`int`，默认 `1232`，`1200–1472`）

---

## 6. 复用与选路插件（`mux` / `path`）

每个 `PeerSession` 拥有独立的 `mux` 与 `path` 实例。两者在配置中省略时均自动物化为默认实现。

### 6.1 `mux.multipath` *(槽位默认实现)*

线级协议标识 `mux.multipath/1`。为不可靠链路套上自研轻量级、零外部依赖的纯 Go KCP ARQ 核心（`plugins/mux/multipath/internal/kcp`，线级兼容标准 KCP 协议，保留 Reno/AIMD 拥塞控制，不依赖 `kcp-go/v5` / `reedsolomon` / `gmsm`），并在上层实现按通道序列号的无损跨链路迁移、累积确认、多语义通道与周期质量探测。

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

### 7.3 `codec.external_process`

将逻辑通道的编码/解码委托给外部可执行程序（stdio 长度前缀 JSON-RPC，方法 `codec.descriptor` / `codec.open` / `codec.encode` / `codec.decode` / `codec.close`）。支持任意语言实现自定义协议翻译或流/消息转换。

除包含 [§9.1 外部进程公共配置（`ProcessConfig`）](#91-外部进程公共配置processconfig) 的全部字段外，额外支持以下字段：

| 字段 | 类型 | 必填 | 默认值 | 约束 | 说明 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `external_proto` | `string` | 否 | `"raw/bytes"` | — | 面向本地应用侧的载荷协议标识 |
| `internal_proto` | `string` | 否 | `"codec/external-process-v1"` | — | 面向 CWM 逻辑通道侧的载荷协议标识 |
| `required_delivery` | `string` | 否 | `"reliable_ordered"` | `reliable_ordered` \| `reliable_message` \| `unreliable_message` | 该 codec 要求的底层逻辑通道交付语义 |
| `max_frame_bytes` | `int` | 否 | `65536` | `64–4194304` | 转换后单帧最大载荷字节数（超限触发 `chan_reset(3)`） |

### 7.4 `codec.wasm`

基于纯 Go `wazero` 沙箱的 WebAssembly 编解码插件，复用与 `codec.external_process` 完全一致的 RPC 语义。

配置包含 [§9.2 WebAssembly 公共配置（`WASMConfig`）](#92-webassembly-公共配置wasmconfig) 的全部字段，以及：`external_proto`（默认 `"raw/bytes"`）、`internal_proto`（默认 `"codec/wasm-v1"`）、`required_delivery`（默认 `"reliable_ordered"`）、`max_frame_bytes`（默认 `65536`，范围 `64–4194304`）。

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

### 8.5 `service.dynamic_probe`

周期性探测本机单个端口或端口范围（如每次启动随机绑定端口的局域网游戏房间或本地服务），探测命中后自动通过 `PublishService` 发布并承担入站 TCP/UDP 转发；当目标端口变化时自动撤销旧发布并重新发布新目标；连续失败达到 `failure_threshold` 后自动撤销服务并关闭旧目标转发。

发布的服务元数据除合并用户 `metadata` 外，自动注入：`discovered_addr`、`discovered_host`、`discovered_port`、`protocol`（`tcp`/`udp`）、`probe_name`、`probe_strategy`；若 `expect_regex` 包含命名捕获组（如 `(?P<motd>...)`），匹配结果会自动以 `probe_<组名>` 写入服务元数据（可与客户端 `service.lan_beacon` 的 `{{meta.probe_<组名>}}` 无缝联动）。

| 字段 | 类型 | 必填 | 默认值 | 约束 | 说明 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `service_id` | `string` | 是 | — | 合法 `ServiceID` | 动态发现后发布的逻辑服务 ID |
| `probe_name` | `string` | 否 | 同 `service_id` | — | 探测任务展示名称，写入元数据 `probe_name` |
| `kind` | `string` | 否 | 自动 | — | 服务语义分类（留空时 `tcp_connect` 默认 `tcp.forward`，`udp_probe` 默认 `udp.forward`） |
| `strategy` | `string` | 是 | — | `tcp_connect` \| `udp_probe` | 本地服务探测策略 |
| `host` | `string` | 否 | `"127.0.0.1"` | — | 探测目标主机地址 |
| `port` | `int` | 条件必填 | `0` | `1–65535` | 单个探测端口（与 `port_range` 严格二选一） |
| `port_range` | `string` | 条件必填 | `""` | `start..end`（如 `25565..25575`） | 探测端口范围（按升序并发扫描，与 `port` 严格二选一） |
| `probe_interval` | `Duration` | 否 | `3s` | `> 0` | 周期性探测间隔 |
| `probe_timeout` | `Duration` | 否 | `500ms` | `> 0` | 单次端口探测超时时间 |
| `failure_threshold` | `int` | 否 | `2` | `1–100` | 连续探测失败多少次后判定离线并撤销服务 |
| `max_concurrency` | `int` | 否 | `16` | `1–256` | 扫描端口范围时的最大并发探测数 |
| `send_text` | `string` | 否 | `""` | 与 `send_hex` 互斥 | 探测时发送的文本载荷 |
| `send_hex` | `string` | 否 | `""` | 与 `send_text` 互斥 | 探测时发送的十六进制载荷（允许空格与 `0x` 前缀） |
| `expect_regex` | `string` | 否 | `""` | 合法 Go 正则 | 响应内容须匹配的正则表达式（支持命名捕获组写入元数据） |
| `expect_hex_prefix` | `string` | 否 | `""` | 合法十六进制 | 响应内容须匹配的十六进制字节前缀 |
| `read_limit` | `int` | 否 | `4096` | `1–65535` | 探测响应最大读取字节数 |
| `dial_timeout` | `Duration` | 否 | `5s` | `>= 0` | 转发入站 TCP 通道连接目标的超时时间 |
| `idle_timeout` | `Duration` | 否 | `60s` | `>= 0` | 转发入站 UDP 通道的空闲回收超时时间 |
| `metadata` | `map[string]any` | 否 | `{}` | — | 附加到发布服务目录的静态业务元数据 |

### 8.6 `service.lan_beacon`

面向客户端的局域网发现信标与自动端口代理插件：通过 `WatchServices` 订阅符合过滤条件的远程服务 → 为每个匹配服务动态绑定本地 TCP/UDP 端口（并通过 `AnnounceLocalEndpoint` 上报，服务下线或停止时通过 `LocalEndpointRevoker` 自动撤销）→ 周期性向局域网广播或组播地址发送自定义 UDP 发现信标（例如 Minecraft LAN `[MOTD]...[/MOTD][AD]{{port}}[/AD]` 或二进制游戏局域网公告包），让本机应用无需手动输入端口即可在“局域网房间列表”中直接发现并连接。

- **文本模板变量（`payload_template`）**：`{{port}}`、`{{host}}`、`{{addr}}`、`{{service_id}}`、`{{owner_node}}`、`{{kind}}`、`{{protocol}}`、`{{meta.<key>}}`（支持默认值语法 `{{meta.<key>:-fallback}}`）。
- **二进制十六进制模板变量（`payload_hex_template`）**：`{{port_u16be}}`、`{{port_u16le}}`、`{{port_ascii_hex}}`（别名 `{{port}}`）、`{{host_hex}}`、`{{addr_hex}}`、`{{service_id_hex}}`、`{{owner_node_hex}}`、`{{kind_hex}}`、`{{protocol_hex}}`、`{{meta_hex.<key>}}`（支持 `:-fallback`）。

| 字段 | 类型 | 必填 | 默认值 | 约束 | 说明 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `service_id` | `string` | 否 | `""` | 合法 `ServiceID` | 可选：精确匹配的远程服务 ID |
| `service_prefix` | `string` | 否 | `""` | — | 可选：按前缀匹配的远程服务 ID |
| `kind` | `string` | 否 | `""` | — | 可选：按服务语义分类（`Kind`）过滤，如 `tcp.forward` |
| `owner_node` | `string` | 否 | `""` | 合法 `NodeID` | 可选：仅匹配指定提供方 `NodeID` 的服务 |
| `metadata_match` | `map[string]string` | 否 | `{}` | — | 可选：要求服务 `Metadata` 中所有指定键值均匹配 |
| `ignore_local` | `bool` | 否 | `true` | — | 是否忽略本节点自身发布的服务 |
| `listen_protocol` | `string` | 否 | `"auto"` | `auto` \| `tcp` \| `udp` | 本地监听协议（`auto` 按服务 `Delivery`/`Kind`/`Metadata.protocol` 自动判定） |
| `bind_address` | `string` | 否 | `"127.0.0.1:0"` | 合法 `host:port` | 为每个匹配服务动态绑定的本地监听地址 |
| `udp_idle_timeout` | `Duration` | 否 | `60s` | `>= 0` | 本地 UDP 客户端会话空闲回收超时时间 |
| `beacon_target` | `string` | 是 | — | 合法 `host:port` | UDP 信标目标地址（如 `255.255.255.255:4445`、`224.0.2.60:4445`） |
| `beacon_bind` | `string` | 否 | `""` | 合法 `host:port` | 可选：发送 UDP 信标所绑定的本地源地址 |
| `beacon_interval` | `Duration` | 否 | `1.5s` | `> 0` | 周期性发送 UDP 发现信标的间隔 |
| `payload_template` | `string` | 条件必填 | `""` | 与 `payload_hex_template` 二选一 | 文本格式信标模板 |
| `payload_hex_template` | `string` | 条件必填 | `""` | 与 `payload_template` 二选一 | 十六进制二进制信标模板 |
| `multicast_ttl` | `int` | 否 | `1` | `1–255` | 当 `beacon_target` 为组播地址时的 IP TTL 跳数（默认 `1`，仅限局域网） |
| `max_udp_clients` | `int` | 否 | `1024` | `1–65535` | 单个本地 UDP 监听器允许的最大并发客户端会话数 |
| `max_beacon_bytes` | `int` | 否 | `8192` | `1–65507` | 渲染后单条 UDP 信标载荷的最大字节数 |

### 8.7 `service.tun` *(需系统特权：`RequiresPrivilege: true`)*

跨平台纯 Go（`CGO_ENABLED=0`）L3 虚拟网卡插件，通过 `unreliable_message` 逻辑通道（`AcceptedProtos: ["raw/datagram"]`）在节点间承载原始 IPv4/IPv6 数据包。

- **权限行为**：仅当 profile **实际启用** `service.tun` 时，Stage 7 才执行特权检查；非管理员/Root 运行时立即返回退出码 `3` 并给出明确提示（不使用 `service.tun` 的 profile 完全不受影响）。
- **平台原生驱动**：Linux 直接操作 `/dev/net/tun`；macOS 使用内核 `utun`（`com.apple.net.utun_control`）；Windows 经纯 Go syscall 动态加载 `wintun.dll`（可通过 `wintun_dll` 指定路径，由 `cwm bundle` 自动打包）。
- **确定性私网 IP 与防伪造路由**：配置 `auto_subnet` 时按 `SHA-256("cwm.tun.v1:" + NodeID)` 为节点确定性派生私网 IP（自动避开网络号与广播地址）；出站按同地址族最长前缀匹配路由，入站严格校验数据包的源 IP 属于对应已认证对端的 `allowed_cidrs` 或派生 IP，并拒绝 IPv4-mapped IPv6 以防止跨族源 IP 伪造。启动时通过 `AnnounceLocalEndpoint("tun", ...)` 上报网卡名、MTU 与地址，停止时自动撤销。

| 字段 | 类型 | 必填 | 默认值 | 约束 | 说明 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `service_id` | `string` | 否 | `"tun.l3"` | 合法 `ServiceID` | 在服务目录发布的逻辑服务 ID（同一 L3 网络内各节点须一致） |
| `kind` | `string` | 否 | `"l3.tun"` | — | 服务语义分类 |
| `interface_name` | `string` | 否 | `""` | — | 可选：期望创建的虚拟网卡名（Linux 如 `cwm0`，macOS 如 `utun`，Windows 如 `CWM`） |
| `addresses` | `CIDRList` | 条件必填 | `[]` | 至少配置 `addresses` 或 `auto_subnet` 之一 | 本机虚拟网卡 IP/前缀列表（如 `["10.99.0.1/24"]`） |
| `auto_subnet` | `CIDR` | 条件必填 | `null` | IPv4 `<= /30`，IPv6 `<= /126` | 可选：按节点 `NodeID` 确定性派生私网 IP 的网段（如 `"10.99.0.0/16"`） |
| `mtu` | `int` | 否 | `1280` | `576–4096`（使用 IPv6 时 `>= 1280`） | 虚拟网卡 MTU（默认 `1280` 兼容 IPv6 最小 MTU；设为 `1180` 可在默认 UDP 1232B 下实现单片零分片） |
| `auto_setup` | `bool` | 否 | `true` | — | 打开系统 TUN 设备后是否自动配置 IP、MTU、启用接口并下发路由 |
| `peers` | `[]PeerRouteConfig` | 否 | `[]` | — | 静态对端路由与源 IP 防伪造白名单列表 |
| `channel_idle_timeout` | `Duration` | 否 | `5m` | `>= 0` | 对端 L3 通道无流量时的空闲超时时间（`0` 表示不回收） |
| `wintun_dll` | `FilePath` | 否 | `""` | — | 可选（仅 Windows）：`wintun.dll` 文件路径，留空按系统搜索路径加载 |
| `metadata` | `map[string]any` | 否 | `{}` | — | 附加到服务目录的业务元数据（自动附带 `interface`、`mtu`、`addresses`） |

每个 `PeerRouteConfig` 包含：`node_id`（已认证 `NodeID`）或 `peer_name`（已认证 `DisplayName`，`node_id` 优先），以及必填的 `allowed_cidrs`（`CIDRList`）。

### 8.8 `service.external_process`

将发布的逻辑服务入站通道（`service.open` / `service.write` / `service.read` / `service.close`）代理给外部可执行程序处理，支持 `reliable_ordered`（字节流）、`reliable_message` 与 `unreliable_message`（离散消息/数据报）三种交付语义。

除包含 [§9.1 外部进程公共配置（`ProcessConfig`）](#91-外部进程公共配置processconfig) 的全部字段外，额外支持以下字段：

| 字段 | 类型 | 必填 | 默认值 | 约束 | 说明 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `service_id` | `string` | 是 | — | 合法 `ServiceID` | 发布到 CWM 服务目录的逻辑服务 ID |
| `kind` | `string` | 否 | `"bridge.external_process"` | — | 服务语义分类 |
| `delivery` | `string` | 否 | `"reliable_ordered"` | `reliable_ordered` \| `reliable_message` \| `unreliable_message` | 对外暴露的通道交付语义 |
| `accepted_protos` | `[]string` | 否 | 按 `delivery` 自动推导 | — | 接受的载荷协议（`unreliable_message` 默认 `["raw/datagram"]`，其余默认 `["raw/bytes"]`） |
| `metadata` | `map[string]any` | 否 | `{}` | — | 发布到服务目录的结构化业务元数据 |
| `read_buffer_bytes` | `int` | 否 | `32768` | `512–1048576` | 读取流数据或轮询 `service.read` 的单次缓冲块大小（字节） |

### 8.9 `service.wasm`

基于纯 Go `wazero` 沙箱的 WebAssembly 服务插件，与 `service.external_process` 复用完全一致的通道代理协议。

配置包含 [§9.2 WebAssembly 公共配置（`WASMConfig`）](#92-webassembly-公共配置wasmconfig) 的全部字段，以及：`service_id`（必填）、`kind`（默认 `"bridge.wasm"`）、`delivery`（默认 `"reliable_ordered"`）、`accepted_protos`、`metadata`、`read_buffer_bytes`（默认 `32768`，范围 `512–1048576`）。

---

## 9. Bridge 扩展插件公共配置

Phase 6 引入的两套 Bridge 家族（`{codec,decorator,service}.external_process` 与 `{codec,decorator,service}.wasm`）分别内嵌以下公共配置段，且在 `NetworkRuntime.Start()` / `Stop()` 及热重载替换时均由微内核自动调用 `Starter` / `Stopper` 回收子进程与 `wazero.Runtime`，确保零资源泄漏。

### 9.1 外部进程公共配置（`ProcessConfig`）

适用于 `codec.external_process`、`decorator.external_process`、`service.external_process`。外部程序直接经 `os/exec` 拉起（**不经过 Shell**），继承环境变量时会自动剥离所有 `CWM_PARAM_*` 及敏感键名（`SECRET`/`TOKEN`/`PASSWORD`/`PRIVATE_KEY` 等）。

| 字段 | 类型 | 必填 | 默认值 | 约束 | 说明 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `command` | `FilePath` | 是 | — | 非空可执行文件路径 | 外部插件可执行文件路径（自动被 `FilePath` 追踪与 `cwm bundle` 收集） |
| `args` | `[]string` | 否 | `[]` | — | 直接传给外部程序的命令行参数列表 |
| `env` | `map[string]string` | 否 | `{}` | — | 额外注入给外部进程的环境变量 |
| `working_dir` | `string` | 否 | `""` | — | 外部进程的工作目录 |
| `startup_timeout` | `Duration` | 否 | `5s` | `>= 0` | 子进程启动与 `bridge.init` 握手的超时上限 |
| `call_timeout` | `Duration` | 否 | `5s` | `>= 0` | 单次 RPC 调用的默认超时（调用方 deadline 更短时取更短值） |
| `shutdown_timeout` | `Duration` | 否 | `3s` | `>= 0` | 发送 `bridge.shutdown` 后等待进程优雅退出的宽限时间 |
| `max_restarts` | `int` | 否 | `3` | `0–100` | 子进程异常崩溃后的最大连续自动重启次数（`0` 禁用自动重启） |
| `restart_backoff` | `Duration` | 否 | `250ms` | `>= 0` | 崩溃重启的初始指数退避延迟（上限 `30s`） |
| `max_payload_bytes` | `ByteSize` | 否 | `4MiB` | `4KiB–16MiB` | 单条长度前缀 JSON-RPC 帧载荷上限 |
| `config_json` | `map[string]any` | 否 | `{}` | — | 在 `bridge.init` 阶段透传给外部插件的自定义 JSON 配置对象 |

### 9.2 WebAssembly 公共配置（`WASMConfig`）

适用于 `codec.wasm`、`decorator.wasm`、`service.wasm`。基于纯 Go `wazero` 运行，无需 CGO 或外部运行时。

| 字段 | 类型 | 必填 | 默认值 | 约束 | 说明 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `wasm_file` | `FilePath` | 是 | — | 有效 `.wasm` 模块（上限 `64MiB`） | 编译好的 WebAssembly 模块路径（自动被 `FilePath` 追踪、`WatchFiles` 监听与 `cwm bundle` 收集） |
| `memory_limit_pages` | `uint32` | 否 | `256` | `1–16384` | WASM 线性内存上限，单位 64KiB 页（默认 `256` = `16MiB`，上限 `1GiB`） |
| `call_timeout` | `Duration` | 否 | `5s` | `>= 0` | 单次 WASM Guest RPC 调用的执行超时上限 |
| `max_payload_bytes` | `ByteSize` | 否 | `4MiB` | `4KiB–16MiB` | 单次 JSON-RPC 请求/响应载荷上限 |
| `config_json` | `map[string]any` | 否 | `{}` | — | 在 `bridge.init` 阶段透传给 WASM 模块的自定义 JSON 配置对象 |

> 编写自定义外部进程与 WASM 插件的完整 Wire 帧格式、Guest ABI 函数签名（`cwm_alloc`、`cwm_free`、`cwm_call`、`cwm.cwm_log`）及全部 JSON-RPC 方法定义，请参见 [插件开发与测试指南 §5](plugin-development.md#5-编写外部进程与-wasm-bridge-插件)。
