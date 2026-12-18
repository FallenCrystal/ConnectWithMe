# 架构设计、协议分层与安全模型

本文档面向架构评审者与安全审计者，系统梳理 ConnectWithMe 的微内核设计边界、线级协议分层、多链路会话迁移原理以及端到端安全防护机制。规范性字节格式与接口签名详见 [BLUEPRINT.md](../BLUEPRINT.md) 及 `docs/blueprint/` 各分册。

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
- **每链路可靠性与拥塞控制**：流式链路（TCP / WS / Loopback）原生有序可靠；不可靠链路（UDP / SOCKS5 UDP / RelayLink）由 `mux.multipath` 为**每条链路单独实例化一个 KCP ARQ 核心**（`conv=0x43575931`、`NoDelay(1, 10, 2, 0)`，**严格保留拥塞控制 `nc=0`**，不使用 KCP 内置加密与 FEC）。写入前按 `<= mss` 切分帧，避免 KCP 分片与接收窗口死锁。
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

## 4. 经锚点中继到直连的无缝升级

当节点 B 需要访问节点 A 发布的服务，但双方初始无法直连、均只与锚点 H 建立会话时：

1. 锚点 H 通过 `auth.noise` 名册同步（`auth.noise.roster.v1`）向 B 和 A 下发彼此的已授权公钥；同时 H 上的 `discovery.host_relay` 发布 `handler_type: "discovery.host_relay"` 候选（默认 `cost_weight: 250`）。
2. B 打开服务通道时，微内核 `EnsureSession(A)` 触发 `ConnectionManager` 通过信令 `relay.v1` 向 H 申请中继电路，H 校验双方 `Grants.AllowRelay` 后分配两端电路 ID（`cid_B` / `cid_A`）。
3. 数据面通过 `EXT_DATAGRAM`（`ExtID = 0x0001`）转发 `[4B CircuitID][内层帧]`；**H 不解密内层流量**，B 与 A 在 `RelayLink` 之上完成端到端 `Noise_IK` 握手与会话建立，业务立即可用。
4. 随后一旦 B 与 A 之间的直连候选（如静态候选或 UDP 反射候选）拨通，新链路以 `bind_session` 并入**同一个** B↔A 会话；直连链路预热评分胜出后，`StreamPrimary` 无损切换至直连，中继电路在排空后自动回收，整个过程上层 TCP/UDP 连接不断开。

---

## 5. 安全模型与威胁防护

| 安全维度 | 威胁场景 | ConnectWithMe 防护机制 |
| :--- | :--- | :--- |
| **身份认证与加密** | 窃听、中间人攻击、节点冒充 | `Noise_IK_25519_ChaChaPoly_SHA256` 1-RTT 双向认证（向被动窃听者隐藏发起方公钥）；`NodeID` 由公钥派生，无法自报；每条链路独立派生密钥与 64 位显式序号（达 $2^{60}$ 自动断开重拨） |
| **重放攻击** | 截获并重放握手首包 `HS_INIT` 或传输密文 | 传输层不可靠链路采用 2048 位滑动防重放窗口，可靠链路要求序号严格递增；握手层维护 120s 临时公钥 LRU，且响应方必须在 `Respond` 后收到首个通过 AEAD 认证的帧才完成链路确认（重放首包无法伪造该帧） |
| **访问控制与授权** | 未授权接入、越权发布服务、泄露成员私钥 | 公钥白名单 + `PeerGrants`（`PublishServices` 通配校验、`AllowRelay`、`IsAnchor`）；锚点与接收方均核验服务发布权限且防多锚点转播环路；支持 `revoke` 吊销成员；私钥文件永不进入日志、`--print-resolved` 或 IPC |
| **来源 IP 伪造** | 恶意客户端伪造 PROXY Protocol 头或 `X-Forwarded-For` | `LinkMeta.ImmediateRemote` 构造后不可变；`EffectiveRemote()` 仅采纳 `Verified == true` 的观测；`proxy_protocol` 与 `http_forwarded` 强制校验当前有效前跳命中 `trusted_cidrs`，HTTP 转发头采用**自右向左回溯** |
| **UDP 漂移劫持** | 攻击者伪造源 IP 与 `LinkToken` 劫持合法会话回包 | 原始 UDP 接收帧仅附加 `Origin` 标记；`RoamingCarrier.CommitOrigin` **仅在 `auth` AEAD 校验与防重放通过后**才原子更新回包地址 |
| **UDP 握手洪水 DoS** | 海量伪造源地址首包耗尽内存 | 待握手链路数超过 `pending_handshake_limit`（默认 `1024`）时自动切换至无状态 `COOKIE_CHALLENGE` 模式（HMAC-SHA256 截断 16B，密钥每 2 分钟轮换） |
| **远端候选 SSRF** | 恶意对端下发指向 `127.0.0.1`、链路本地或元数据服务的候选 | 远端候选仅能提供 `spec`，无法控制本地 `outbound`/`socket`/`decorators`；拨号前经 `candidate_policy.deny_remote_cidrs` 拦截（含 IPv4-mapped IPv6 归一化及域名解析后全量 IP 核验） |
| **多网络串扰** | 同一进程加入多个不信任网络导致会话/服务泄露 | 每个 `NetworkRuntime` 独立持有密钥、会话表、候选存储与服务目录；禁止跨 Runtime 的包级可变全局变量 |
