# 架构设计、协议分层与安全模型

本文档面向架构评审者与安全审计者，系统梳理 ConnectWithMe 的微内核设计边界、线级协议分层、零依赖纯 Go KCP 与多链路会话迁移原理、配置热重载原子对账架构以及端到端安全防护机制。规范性字节格式、接口签名与 Phase 6 扩展硬化规范详见 [BLUEPRINT.md](../BLUEPRINT.md) 及 `docs/blueprint/` 各分册（含 [07 - Phase 6 扩展能力、插件人机工程、配置热重载与结构化日志规范](blueprint/07-phase6-extensions-and-hardening.md)）。

---

## 1. 五大架构铁律

ConnectWithMe 通过以下五项硬性约束保证核心小巧、安全边界清晰且易于扩展：

1. **微内核纯洁性（Everything is a Plugin）**：`core/*` 只实现机制（注册表、配置与 Schema、链路建立管线、会话管理、连接调度、共享数据报套接字、控制面路由、事件总线），严禁直接调用 `net.Dial*` / `net.Listen*` / `net/http` 服务端，也严禁硬编码任何具体插件类型名。
2. **禁止假设单连接与裸 Socket 来源**：单个对端会话动态管理 `0..N` 条异构物理/虚拟链路；任何来源判断都必须经由 `LinkMeta.EffectiveRemote()`，绝不直接信任底层 `RemoteAddr()` 或未经白名单核验的转发头。
3. **禁止假设虚拟 IP 与固定地址格式**：节点身份由密码学 `NodeID` 表达，端点由协议无关的 `EndpointDesc`（`ip`、`hostport`、`url`、`loopback`、`unix`、`relay`、`opaque`）表达，服务由 `(OwnerNode, ServiceID)` 逻辑坐标发布。
4. **禁止假设载荷必为原始字节流**：逻辑通道原生支持 `reliable_ordered`、`reliable_message` 与 `unreliable_message` 三种交付语义，并支持在通道两端独立挂载 `codec` 管线。
5. **身份即密钥（Identity is a Key）**：`NodeID` 只能由 `auth` 插件从经过密码学认证的凭据派生，禁止在配置中手写或信任对端自报身份。

---

## 2. 线级协议分层

所有网络帧按四层封装结构在链路与会话间流转（所有整数字段均为大端序）：

```text
┌──────────────────────────────────────────────────────────────────────────┐
│ L0 Carrier 分帧（transport 决定）                                          │
│   TCP / TLS:  [2B FrameLen][Frame]（单帧上限 65535B）                       │
│   WebSocket:  单条 Binary Message = 单帧（默认上限 65535B）                 │
│   UDP:        [4B LinkToken][1B UdpType][...]（默认包长 1232B，净载 1227B） │
│   Loopback / RelayLink: 直接传递离散帧                                     │
├──────────────────────────────────────────────────────────────────────────┤
│ L1 链路前导与认证加密（core 前导 + auth.noise）                             │
│   握手期前导: [4B "CWM1"][1B AuthTypeLen][AuthType ASCII]                  │
│   握手帧:     HS_INIT (0x01) / HS_RESP (0x02) / HS_REJECT (0x03)          │
│   传输密文:   [1B 0x04][8B Seq][Ciphertext][16B AEAD Tag]（开销 25B）       │
├──────────────────────────────────────────────────────────────────────────┤
│ L2 链路帧（mux.multipath/1，安全包明文）                                    │
│   首字节 (Ver=1 << 4) | Type：                                            │
│     0x1 PROBE_PING (32B) / 0x2 PROBE_PONG (32B) — 链路直发，不经 ARQ       │
│     0x3 STREAM_DATA (16B 头 + 净荷) / 0x4 STREAM_ACK (20B) — 可靠类帧      │
│     0x5 DATAGRAM (10B 头 + 净荷，最多 4 片/4KiB) / 0x6 EXT_DATAGRAM (4B 头) │
│     0x7 LINK_GOAWAY (4B) / 0xF ARQ_SEGMENT（仅不可靠链路上的 KCP 分段）     │
├──────────────────────────────────────────────────────────────────────────┤
│ L3 无损迁移层（每通道、每方向）                                              │
│   按通道独立 Seq / 累积 ACK / 接收窗口流控 / 链路失效迁移重发 / 乱序重排去重  │
└──────────────────────────────────────────────────────────────────────────┘
```

### 容量预算（默认 UDP 场景）
- IPv6 最小 MTU `1280B` − `40B` IPv6 头 − `8B` UDP 头 = **`1232B`**（`max_datagram_bytes`，避免 IPv4/IPv6/PPPoE 路径分片）
- 扣除 `5B` UDP 链路头 → 原始 carrier 容量 **`1227B`**
- 扣除 `25B` `auth.noise` 帧头与 AEAD Tag → 安全 carrier 明文容量 **`1202B`**
- 不可靠链路上 KCP MTU = `1202 - 1` = **`1201B`**；单片 `DATAGRAM` 净荷上限 = `1202 - 10` = **`1192B`**；`discovery.host_relay` 最大 `relay_mtu` = `1202 - 8` = **`1194B`**（默认 `1150B`）。

---

## 3. 多链路会话、每链路 KCP 与无损迁移

### 3.1 职责拆分：可靠性下沉，迁移层极简

ConnectWithMe 将传统多路径协议中容易相互干扰的两个问题彻底解耦：
- **每链路可靠性与拥塞控制（零依赖纯 Go KCP 核心）**：流式链路（TCP / WS / Loopback）原生有序可靠；不可靠链路（UDP / SOCKS5 UDP / RelayLink）由 `mux.multipath` 为**每条链路单独实例化一个自研轻量级、零外部依赖的纯 Go KCP ARQ 核心**（`plugins/mux/multipath/internal/kcp`，线级兼容标准 KCP 协议，`conv=0x43575931`、`NoDelay(1, 10, 2, 0)`，**严格保留 Reno/AIMD 拥塞控制 `nc=0`**，内置快速重传、RTO 退避与窗口探测，彻底移除 `kcp-go/v5` / `reedsolomon` / `gmsm` 等重型第三方依赖，不使用 KCP 内置加密与 FEC）。写入前按 `<= mss` 切分帧，避免 KCP 分片与接收窗口死锁。
- **薄迁移层**：由于单条链路在健康期间自身保证可靠有序，上层迁移层**不执行超时重传、不做 SACK、不做跨链路拥塞控制**。仅在以下两种事件触发时，将对应链路上未确认的 `STREAM_DATA` 按 `Seq` 顺序迁移重发至当前 `StreamPrimary`：
  1. 原发送链路进入 `Suspect` / `Dead` 或被移除；
  2. 会话从 `Orphaned` 状态恢复并绑定新链路。
- 接收端维护 `nextDeliver` 与受通告窗口约束的乱序缓存，自动去重并按序交付；主链路切换或孤儿恢复时会主动补发 `STREAM_ACK` 刷新窗口，防止零窗口死锁。
- **控制通道（`ChannelID 0`）** 同样运行在该迁移层之上（初始窗口 `1 MiB`，`reliable_message` 语义），保证 `chan_open`、`candidate_sync`、`service_sync`、`signal` 与名册同步在任何链路切换下都可靠送达。

### 3.2 会话状态机与宽限期

```mermaid
stateDiagram-v2
    [*] --> Establishing : 首条链路握手成功
    Establishing --> Active : ControlChannel #0 就绪
    Active --> Orphaned : LinkSet 变为空（全链路断开）
    Orphaned --> Active : 任一链路 bind_session 成功
    Orphaned --> Closed : 超过 session_idle_grace (默认 60s)
    Active --> Closed : 收到 going_away / 本地关闭 / 致命错误
    Closed --> [*]
```

当所有物理链路暂时中断时，会话进入 **`Orphaned`（孤儿态）** 而非立即销毁：全部业务通道与未确认迁移缓冲均完整保留，本地应用写操作在缓冲区满后自然背压阻塞；`ConnectionManager` 立即以 `bind_session` 模式指数退避重拨全部可用候选。只要在 `session_idle_grace` 内恢复任意一条链路，业务连接无需重连即可无缝续传。

### 3.3 并发建连与同时互拨冲突消解

任意两个 `NodeID` 在单个 `NetworkRuntime` 内最终只保留**唯一一个会话**：
- 发起方为一个建连意图生成 16 字节随机 `session_nonce`，并发拨出的所有引导链路携带相同的 `session_nonce`，响应方将它们自动归入同一会话。
- 当两端同时向对方发起 `new_session`（同时互拨）时，以**已认证 `NodeID` 字典序较小的一方**发起的会话胜出（无法伪造）；另一方收到经过认证的 `session_exists` 响应后，用返回的 `session_id` 重新发起 `bind_session` 并正确对齐 `ChannelID` 奇偶性（发起方奇数，响应方非零偶数）。

### 3.4 探测、评分与滞回选路

每条链路加入后立即发送首个 `PROBE_PING`（同时充当响应方的链路确认帧），预热期以 `probe_warmup_interval`（`200ms`）快速采集样本，稳态以 `probe_interval`（`1s`）持续探测。

`path.quality_hysteresis` 按以下公式计算每条链路的代价分（**越小越优**）：

$$\text{Score}(L) = \text{SRTT}_{ms} + 2 \cdot \text{Jitter}_{ms} + 500 \cdot \text{LossRate} + 0.2 \cdot (\text{CostWeight} - 100)$$

- **数据报偏好**：计算 `DatagramPrimary` 时，对可靠有序链路额外加上 `reliable_datagram_penalty_ms`（默认 `30`），引导不可靠业务流量优先走 UDP，规避 TCP 队头阻塞。
- **滞回切换**：当前主链路失联（`Suspect`/`Dead`）时立即切换至最优可用链路；当前主链路健康时，候选链路必须**同时满足** `Active` 状态、样本数 `>= min_probe_samples`、超过 `hold_down_duration` 冷却期、`Score(cand) <= Score(cur) * switch_score_ratio` 且 `Score(cur) - Score(cand) >= min_score_delta_ms` 才触发切换。
- **不对称主链路与仅出站方裁剪**：两端独立评估并允许数据路径不对称；仅本端主动拨出（`DirectionOutbound`）的链路在超出 `keep_standby_links` 后进入 `Draining` 排空并发送 3 次 `LINK_GOAWAY`，避免两端互相关闭对方正在使用的链路。

---

## 4. 经锚点中继与协调打洞向直连的无缝升级

当节点 B 需要访问节点 A 发布的服务，但双方初始位于 NAT 之后无法直连、均只与锚点 H 建立会话时：

1. 锚点 H 通过 `auth.noise` 名册同步（`auth.noise.roster.v1`）向 B 和 A 下发彼此的已授权公钥；同时 H 上的 `discovery.host_relay` 发布 `handler_type: "discovery.host_relay"` 候选（默认 `cost_weight: 250`）。
2. B 打开服务通道时，微内核 `EnsureSession(A)` 触发 `ConnectionManager` 通过信令 `relay.v1` 向 H 申请中继电路，H 校验双方 `Grants.AllowRelay` 后分配两端电路 ID（`cid_B` / `cid_A`）。
3. 数据面通过 `EXT_DATAGRAM`（`ExtID = 0x0001`）转发 `[4B CircuitID][内层帧]`；**H 不解密内层流量**，B 与 A 在 `RelayLink` 之上完成端到端 `Noise_IK` 握手与会话建立，业务立即可用。
4. 与此同时，双方可通过 `discovery.stun`（在共享 UDP 套接字上经直连或 SOCKS5 `UDP ASSOCIATE` 探测外部反射地址）与 `discovery.udp_punch` 协同打洞：经锚点转发的 `punch.v1` 信令按已认证 `NodeID` 字典序选举角色（较小方为 Initiator，较大方为 Responder），响应方通过共享套接字发送 `PRIME` 预热包打开 NAT 针孔，发起方经 `contract.JSONConnectorDialer` 使用同一共享套接字拨出 `transport.udp`。
5. 一旦直连或打洞链路拨通，新链路以 `bind_session` 并入**同一个** B↔A 会话；直连链路预热评分胜出后，`StreamPrimary` 与 `DatagramPrimary` 无损切换至直连，中继电路在排空后自动回收，整个过程上层 TCP/UDP 连接不断开。

---

## 5. 配置热重载架构（Hot-Reload）

ConnectWithMe 通过三阶段原子对账引擎（`core/runtime/reload.go`）支持不停机在线更新配置，同时兼容 `cwm reload`（Admin IPC `POST /v1/reload`）、POSIX `SIGHUP` 与零依赖纯 Go SHA-256 轮询文件监听器（`core/runtime/watcher.go`，`runtime.reload.watch`）：

```mermaid
flowchart LR
    T["触发源\n(POST /v1/reload · SIGHUP · ConfigWatcher)"] --> L["阶段 1: 七阶段 config.Load\n+ 变更插件隔离预装配 (零副作用)"]
    L -- 任一失败 --> Abort["原子拒绝\n保留旧态 100% 不变\n(HTTP 422 / EventConfigReloadFailed)"]
    L -- 全部通过 --> Apply["阶段 2: reloadMu 串行应用\nauth 重载与即时吊销 -> outbound/socket\n-> mux/path -> inbounds -> discovery\n-> services/codecs -> upstreams/connmgr"]
    Apply --> Commit["阶段 3: 递增 generation\n更新 DynamicLevel & Watcher 文件集\n发布 EventConfigReloaded"]
```

核心设计不变量：
1. **校验与预装配先行、失败零污染**：阶段 1 在不打开任何端口、不停止任何运行组件的前提下完成全部七阶段校验以及新增/替换插件的 `Provision`；任一环节出错（如语法错、未知字段、证书不可读）立即丢弃暂存实例并保持运行态完全不变。
2. **无损原地更新优先**：未变更的网络、监听端口与健康会话零中断；支持 `contract.Reloadable` 的 9 个标准插件（含 `auth.noise`、`decorator.{ip_acl,proxy_protocol,http_forwarded,tls}`、`discovery.static`、`path.quality_hysteresis`、`outbound.{direct,socks5}`）在原地原子切换状态，无需重建监听或断开会话；包含外部 `schema.FilePath` 的 `Reloadable` 插件跳过 JSON 相等短路，确保仅修改外部文件（如 `authorized_peers_file` 或 TLS PEM）也能即时生效。
3. **吊销即时生效（铁律五）**：`auth` 重载后立即对全部非 `Closed` 会话执行 `LookupPeer` 对账。被删除或 `disabled: true` 的成员在同一次重载事务内尽力收到 `going_away{"reason":"revoked"}`（500ms 上限），随后会话与所有物理链路立即断开、候选与服务目录清除，并向留存授权对端推送新版名册；其他未吊销成员的连接全程零丢字节。若本机身份密钥变更导致 `NodeID` 改变，则自动升级为该网络的完整重启。
4. **生命周期防泄漏**：热重载替换或停机时，微内核统一对实现 `contract.Stopper` 的 `codecs`、`decorators`（含外部进程子进程与 `wazero.Runtime`）执行优雅关闭。

---

## 6. 安全模型与威胁防护

| 安全维度 | 威胁场景 | ConnectWithMe 防护机制 |
| :--- | :--- | :--- |
| **身份认证与加密** | 窃听、中间人攻击、节点冒充 | `Noise_IK_25519_ChaChaPoly_SHA256` 1-RTT 双向认证（向被动窃听者隐藏发起方公钥）；`NodeID` 由公钥派生，无法自报；每条链路独立派生密钥与 64 位显式序号（达 $2^{60}$ 自动断开重拨） |
| **重放攻击** | 截获并重放握手首包 `HS_INIT` 或传输密文 | 传输层不可靠链路采用 2048 位滑动防重放窗口，可靠链路要求序号严格递增；握手层维护 120s 临时公钥 LRU，且响应方必须在 `Respond` 后收到首个通过 AEAD 认证的帧才完成链路确认（重放首包无法伪造该帧） |
| **访问控制与即时吊销** | 未授权接入、越权发布服务、已吊销成员继续占用旧连接 | 公钥白名单 + `PeerGrants`（`PublishServices` 通配校验、`AllowRelay`、`IsAnchor`）；锚点与接收方均核验服务发布权限且防多锚点转播环路；支持 `revoke` + 热重载 `< 1s` 即时踢出活跃会话并推送最新名册 |
| **结构化日志与凭据防泄漏** | `Debug` 日志、IPC 或 `--print-resolved` 意外泄露私钥或密码 | 全链路日志外层包裹 `events.NewRedactingHandler`，递归清洗 `private_key`/`password`/`secret`/`token`/`authorization` 等键及 HTTP 头为 `"[REDACTED]"`；`schema.SecretString` 实现 `slog.LogValuer`；私钥与 Admin IPC Bearer Token 永不进入日志或状态快照 |
| **来源 IP 伪造** | 恶意客户端伪造 PROXY Protocol 头或 `X-Forwarded-For` | `LinkMeta.ImmediateRemote` 构造后不可变；`EffectiveRemote()` 仅采纳 `Verified == true` 的观测；`proxy_protocol`、`http_forwarded`、Bridge 装饰器与 `contract.ObservedPacketAddr` 均强制由受信任逻辑核验前跳命中 `trusted_cidrs`，HTTP 转发头采用**自右向左回溯** |
| **UDP 漂移劫持** | 攻击者伪造源 IP 与 `LinkToken` 劫持合法会话回包 | 原始 UDP 接收帧仅附加 `Origin` 标记；`RoamingCarrier.CommitOrigin` **仅在 `auth` AEAD 校验与防重放通过后**才原子更新回包地址（并同步提交携带的新 `Verified` 观测） |
| **UDP 握手洪水 DoS** | 海量伪造源地址首包耗尽内存 | 待握手链路数超过 `pending_handshake_limit`（默认 `1024`）时自动切换至无状态 `COOKIE_CHALLENGE` 模式（HMAC-SHA256 截断 16B，密钥每 2 分钟轮换）；热路径丢包告警经 `events.RateLimiter`（10s）聚合防磁盘打爆 |
| **远端候选 SSRF** | 恶意对端下发指向 `127.0.0.1`、链路本地或元数据服务的候选 | 远端候选仅能提供 `spec`，无法控制本地 `outbound`/`socket`/`decorators`；拨号前经 `candidate_policy.deny_remote_cidrs` 与 `discovery.udp_punch.deny_remote_cidrs` 拦截（含 IPv4-mapped IPv6 归一化及域名解析后全量 IP 核验） |
| **L3 虚拟网卡源 IP 伪造** | 恶意对端在 `service.tun` 通道中伪造其他节点的源 IP 发包 | `service.tun` 入站严格执行同地址族源 IP 校验（必须落在已认证对端的 `allowed_cidrs` 或确定性派生 IP 内），并直接丢弃 IPv4-mapped IPv6 包防止跨族绕过 |
| **Bridge 外部插件沙箱隔离** | 第三方外部进程或 WASM 模块越权窃密、伪造来源或死循环耗尽资源 | 私钥永不跨 Bridge 暴露；外部进程不经 Shell 启动并自动剥离 `CWM_PARAM_*` 及敏感环境变量；`wazero` WASM 无默认文件系统/网络权限，强制实施 `memory_limit_pages` 与 `call_timeout` 上限并在 trap/超时后销毁重建；Bridge 装饰器的 `Verified` 观测由宿主独立核验 `trusted_cidrs`，claims 强制附加插件类型前缀 |
| **多网络串扰** | 同一进程加入多个不信任网络导致会话/服务泄露 | 每个 `NetworkRuntime` 独立持有密钥、会话表、候选存储与服务目录；禁止跨 Runtime 的包级可变全局变量 |
