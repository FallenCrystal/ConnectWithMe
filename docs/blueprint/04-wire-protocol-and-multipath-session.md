# 04 - 线级协议、多链路复用与无缝迁移规范

> **目标读者**：实现链路前导、`auth.noise` 握手、`transport.udp` 线格式、`mux.multipath`、`path.quality_hysteresis`、控制通道与 `discovery.host_relay` 的 Agent。
> **核心设计决策**：
> 1. **可靠性与拥塞控制下沉到每条链路**：TCP/WS/Loopback 自身可靠；UDP、经代理的 UDP 与中继链路这类不可靠链路，由 mux 为其套上一层带拥塞控制的 ARQ（推荐直接使用 `kcp-go` 的 KCP 核心）。
> 2. **mux 只做一层很薄的"迁移层"**：按通道编号、累积确认、**只在链路失效时**把未确认数据迁移到新链路重发、接收端去重排序。迁移层不做 SACK、不做超时重传、不做拥塞控制。
> 3. 所有整数字段均为**大端序**。所有数值默认值见 [05 §0](./05-standard-foundational-plugins.md#0-默认值总表唯一权威来源)。

---

## 1. 封装分层总览

```text
┌──────────────────────────────────────────────────────────────────────────┐
│ L0 Carrier 分帧（由 transport 决定）                                         │
│   TCP / TLS:  [2B FrameLen][Frame]                                         │
│   WebSocket:  一条 Binary Message = 一个 Frame                              │
│   UDP:        [4B LinkToken][1B UdpType][...]（见 §6）                      │
│   Loopback / RelayLink: 直接传递 Frame                                      │
├──────────────────────────────────────────────────────────────────────────┤
│ L1 握手期：链路前导 + auth 握手帧（§2）                                       │
│    握手后：auth 安全包  [1B 0x04][8B Seq][Ciphertext][16B Tag]（auth.noise）  │
├──────────────────────────────────────────────────────────────────────────┤
│ L2 链路帧（安全包的明文，mux.multipath/1，§3）                                │
│    [1B (Ver<<4)|Type][...]                                                 │
│    不可靠链路上：可靠类帧装入 ARQ_SEGMENT，由每链路 KCP 承载（§4.1）            │
├──────────────────────────────────────────────────────────────────────────┤
│ L3 迁移层：按通道 Seq / 累积 ACK / 链路失效时迁移重发（§4.2）                  │
└──────────────────────────────────────────────────────────────────────────┘
```

### 1.1 帧容量（`MaxFrameBytes`）的计算

`FrameCarrier.MaxFrameBytes()` 表示该 carrier 单次 `SendFrame` 可承载的最大字节数：
- **原始 carrier**（transport 产出）：
  - UDP：`max_datagram_bytes − 5`（5 字节为 UDP 头部，§6）。默认 `1232 − 5 = 1227`。
  - TCP/TLS（StreamFrameCarrier）、WS、Loopback：`65535`。
- **安全 carrier**（auth 产出）= 原始容量 − auth 开销。`auth.noise` 的开销为 `1 + 8 + 16 = 25` 字节，因此 UDP 默认为 `1202`，流式链路为 `65510`。
- **mux 的使用方式**：
  - 不可靠链路上 KCP 的 `mtu` = 安全容量 − 1（ARQ_SEGMENT 类型字节），默认 `1201`。
  - 单个 DATAGRAM 分片的净荷上限 = 安全容量 − 10，默认 `1192`。
  - STREAM_DATA 净荷上限为 `max_stream_frame_payload`（默认 16384）。不可靠链路上由 KCP 负责分段；**可靠链路没有分段能力**，因此每条可靠链路的安全容量必须 ≥ `max_stream_frame_payload + 16`，即原始容量 ≥ `max_stream_frame_payload + 41`（默认 16425）。配置阶段 7 会检查这一点（如 `transport.ws` 的 `max_message_bytes`）；运行时，mux 对容量不足的可靠链路拒绝 `AddLink`。
  - UDP 的 `DATA_WITH_COOKIE` 多出 16 字节，只用于发送发起方的握手帧（`HS_INIT` 远小于 1211 字节），不影响上述容量。

`max_datagram_bytes = 1232` 的依据：IPv6 最小 MTU 1280 − 40（IPv6 头）− 8（UDP 头）。在常见的 IPv4 与 PPPoE 路径上都不会产生 IP 分片。

---

## 2. 链路前导与握手

### 2.1 链路前导（Link Preface，由 core 实现）

用于在认证之前快速识别协议与 auth 类型，并给出清晰的错误提示。

- **格式**：`[4B "CWM1"][1B AuthTypeLen][AuthType ASCII]`，例如 `"CWM1" 0x0A "auth.noise"`。
- **携带方式**：在握手完成之前，**发起方发送的每一帧**都以前导开头（这样在数据报链路上即使丢包重传，也能逐帧校验）。core 用一个包装 carrier 实现：发送时添加前导，响应方接收时校验并剥离。握手完成后，包装 carrier 变为直通，不再添加前导。
- **响应方的处理**：
  - magic 不匹配：流式链路直接关闭；数据报链路静默丢弃。
  - auth 类型不匹配：先发送明文帧 `[4B "CWMX"][1B Code=0x01][1B Len][本地 AuthType]`，然后关闭。发起方收到后报告 `auth_mismatch`，日志中给出对端期望的 auth 类型。

### 2.2 `auth.noise` 握手（标准 auth 插件）

- **模式**：`Noise_IK_25519_ChaChaPoly_SHA256`。发起方事先知道响应方的静态公钥（来自 `trusted_hosts` 或名册），握手 1-RTT 完成，同时双向认证，并且对被动窃听者隐藏发起方身份。
- **Prologue**：ASCII `"cwm/1 auth.noise"`。
- **实现库**：`github.com/flynn/noise`（纯 Go）。
- **NodeID 派生**：`"n_" + base32_lower_nopad(SHA-256(static_public_key)[:15])`，结果固定为 26 个字符。

**握手帧**（L1，位于前导之后）：

| Type | 名称 | 格式 |
| :--- | :--- | :--- |
| `0x01` | `HS_INIT` | `[1B 0x01][4B HandshakeID][Noise msg1]`（msg1 内部为 `e, es, s, ss` + 加密的 core 载荷） |
| `0x02` | `HS_RESP` | `[1B 0x02][4B HandshakeID][Noise msg2]`（msg2 内部为 `e, ee, se` + 加密的 core 载荷） |
| `0x03` | `HS_REJECT` | `[1B 0x03][4B HandshakeID][1B Len][Code ASCII]`（明文、未认证，仅用于诊断提示） |
| `0x04` | `TRANSPORT` | `[1B 0x04][8B Seq][Ciphertext][16B Tag]`，AEAD 的附加数据（AD）为前 9 字节 |

**响应方的处理流程**：
1. 解析 msg1，得到发起方的静态公钥并派生出 NodeID。
2. **授权检查**：NodeID 必须出现在 `authorized_peers`、`trusted_hosts` 或已采纳的名册（见 05 §4.4）中，且未被禁用。否则回复 `HS_REJECT "unauthorized"`，发出 `EventAuthRejected` 事件并关闭链路。
3. 调用 `ResponderPolicy.Respond(peer, payload)` 获取响应载荷，然后发送 `HS_RESP`。
4. **链路确认**：响应方的 core 在 `Respond` 返回后，等待安全 carrier 上的第一个通过认证的帧（03 §4.4），超过 `handshake_timeout` 仍未收到则关闭链路。发起方一侧的 mux 在 `AddLink` 后立即发送 `PROBE_PING`（§4.4），正好完成这一确认。

**数据报 carrier 上的握手重传**：
- 发起方从 400ms 开始、按 2 倍指数退避（上限 2s）重发**完全相同**的 `HS_INIT`，直到收到 `HS_RESP` 或超过 `handshake_timeout`。
- 响应方按 `(HandshakeID, 发起方临时公钥)` 缓存已发出的 `HS_RESP` 10 秒；收到重复的 `HS_INIT` 时直接重发缓存的响应，不重新执行握手。
- 抗重放：响应方维护一个 120 秒的发起方临时公钥 LRU 缓存；与缓存的 HandshakeID 不匹配的重复 `HS_INIT` 一律丢弃。即使攻击者重放了旧握手，由于无法完成确认，也只会产生一个未确认链路并在超时后被清理。

**传输阶段的密钥与序号**：
- 握手完成后调用 `Split()` 得到 `cs1`（发起方→响应方）与 `cs2`（响应方→发起方）。加密时使用 `cs.Cipher().Encrypt(out, n, ad, plaintext)`，其中 **n 为显式携带的 Seq**，不使用 CipherState 的隐式计数器。
- Seq 在每条链路的每个方向上独立从 0 开始递增；当 Seq 达到 2^60 时必须关闭该链路，由 ConnectionManager 重新拨号。
- 防重放：不可靠链路使用 2048 位滑动窗口（RFC 6479 风格）；可靠链路要求 Seq 严格递增。
- 对每个通过认证的入站帧执行地址漂移提交（03 §2.3）。

### 2.3 core 握手载荷（加密在 Noise 消息中）

UTF-8 JSON，对 auth 插件不透明。

**发起方 → 响应方**：
```json
{ "v": 1, "mode": "new_session", "session_nonce": "<32 位 hex>", "mux": "mux.multipath/1", "features": [] }
```
```json
{ "v": 1, "mode": "bind_session", "session_id": "<32 位 hex>", "mux": "mux.multipath/1", "features": [] }
```

**响应方 → 发起方**：
```json
{
  "v": 1,
  "status": "ok",
  "session_id": "<32 位 hex>",
  "mux": "mux.multipath/1",
  "observed_remote": { "kind": "ip", "value": "203.0.113.45:61020", "transport": "tcp" },
  "features": []
}
```
```json
{ "v": 1, "status": "error", "code": "session_not_found" }
```
```json
{ "v": 1, "status": "error", "code": "session_exists", "session_id": "<应当改为 bind 的会话>" }
```

**规则**：
- 会话层错误（`session_not_found`、`session_exists`、`mux_mismatch`、`version_unsupported`、`busy`）通过 `status: "error"` 的载荷返回。这样错误信息本身经过认证；core 在握手完成后关闭该链路。`HS_REJECT` 只用于授权失败。
- `new_session` 与既有会话的关系（并入、替换或返回 `session_exists`）严格按 01 §7.2 判定。响应中的 `session_id` 可能是一个已存在的会话，发起方按该 id 挂载链路。发起方收到 `session_exists` 后，对给出的会话重新发起 `bind_session`。
- `mux` 必须与响应方本地 mux 插件的 `Protocol()` 完全一致，否则返回 `mux_mismatch`。
- `bind_session` 校验：会话存在，且会话对端 NodeID 等于本次握手认证出的 NodeID，否则返回 `session_not_found`。因为身份由密码学认证，攻击者即使猜中 SessionID 也无法绑定到别人的会话上。
- 发起方收到 `session_not_found` 时：若本地会话处于 Orphaned，则关闭它（重置所有通道），然后以 `new_session` 重新建立。
- `observed_remote` 取自响应方 `meta.EffectiveRemote()`。发起方 core 据此发出 `EventObservedEndpoint` 事件，`Transport` 与 `SocketID` 字段取自本条链路的 LinkMeta（见 03 §3 关于其适用范围的说明）。

---

## 3. 链路帧（`mux.multipath/1`）

首字节为 `(Version << 4) | Type`，当前 Version 为 `1`。

| Type | 名称 | 类别 | 不可靠链路上的承载方式 |
| :--- | :--- | :--- | :--- |
| `0x1` | `PROBE_PING` | 链路级 | 直接发送（不经 ARQ） |
| `0x2` | `PROBE_PONG` | 链路级 | 直接发送（必须从收到 PING 的同一链路回复） |
| `0x3` | `STREAM_DATA` | 可靠 | 装入 ARQ |
| `0x4` | `STREAM_ACK` | 可靠 | 装入 ARQ |
| `0x5` | `DATAGRAM` | 不可靠 | 直接发送 |
| `0x6` | `EXT_DATAGRAM` | 不可靠 | 直接发送 |
| `0x7` | `LINK_GOAWAY` | 链路级 | 直接发送（连发 3 次） |
| `0xF` | `ARQ_SEGMENT` | 承载 | 只出现在不可靠链路上 |

可靠链路上不存在 `ARQ_SEGMENT`，每个 FrameCarrier 帧恰好是一个链路帧。

### 3.1 `PROBE_PING` / `PROBE_PONG`（固定 32 字节）
```text
 0       1       2       3
+-------+-------+-------+-------+
|Ver|Typ| Flags |   Reserved    |   4B
+-------+-------+-------+-------+
|           ProbeSeq            |   4B   (uint32)
+-------+-------+-------+-------+
|        OriginSentNano         |   8B   (int64，发起方单调时钟；PONG 原样回显)
|                               |
+-------+-------+-------+-------+
|           TxFrames            |   8B   (uint64，发送方迄今在本链路上发出的 L2 帧数)
|                               |
+-------+-------+-------+-------+
|           RxFrames            |   8B   (uint64，发送方迄今在本链路上收到的 L2 帧数)
|                               |
+-------+-------+-------+-------+
```
合计 1+1+2+4+8+8+8 = **32 字节**。PONG 回显 `ProbeSeq` 与 `OriginSentNano`，`TxFrames`/`RxFrames` 填写回复方自己的计数。

### 3.2 `STREAM_DATA`（16 字节头 + 净荷）
```text
[1B Ver|Type=3][1B Flags][2B Reserved][4B ChannelID][8B Seq][Payload ≤ max_stream_frame_payload]
```
- `Seq`：每个通道、每个方向独立编号，从 1 开始。
- `Flags`：
  - `0x01 MSG_END`：`reliable_message` 模式下标识一条消息的最后一个分片。
  - `0x02 FIN`：本方向结束。FIN 帧占用一个 Seq，可以不带净荷；对端只有在之前的数据全部交付后才会读到 `io.EOF`。
  - `0x04 ENV_HDR`：只出现在消息的第一个分片上；净荷以 `[2B HdrLen][JSON {"p":"<proto>","h":{...}}]` 开头，后面才是消息体。
- `reliable_ordered` 模式下 `MSG_END` 与 `ENV_HDR` 恒为 0。

### 3.3 `STREAM_ACK`（固定 20 字节）
```text
[1B Ver|Type=4][1B Flags][2B Reserved][4B ChannelID][8B CumSeq][4B WindowBytes]
```
- `CumSeq`：所有 `Seq ≤ CumSeq` 的帧都已连续收妥。
- `WindowBytes`：接收方在 `CumSeq` 之后还能缓存的字节数（用于流量控制）。

### 3.4 `DATAGRAM`（10 字节头 + 净荷）
```text
[1B Ver|Type=5][1B Flags][4B ChannelID][2B DatagramID][1B FragIdx][1B FragTotal][Payload]
```
净荷不超过单片上限（§1.1）时，`FragTotal = 1`，收到即交付。超过时最多拆为 4 片（单条数据报最大 4 KiB）。接收方为每个未完成的数据报保留 250ms 重组时间，超时直接丢弃，不阻塞后续数据报。
- `Flags` 当前恒为 0（保留）。
- `unreliable_message` 通道上的 `Envelope.Proto` 固定为该通道 `chan_open` 时的 `payload_proto`，`Envelope.Headers` **不传输**（发送方忽略，接收方得到 nil）。需要逐条元数据的协议应在 codec 中自行编码进载荷。

### 3.5 `EXT_DATAGRAM`（4 字节头 + 净荷）
```text
[1B Ver|Type=6][1B Flags][2B ExtID][Payload]
```
按 `ExtID` 分发给 `SessionBinding.OnExtDatagram`，再由 core 交给 `RegisterExtDatagramHandler` 注册的处理器。不可靠传输，选路与 DATAGRAM 相同（使用 `DatagramPrimary`）。

### 3.6 `LINK_GOAWAY`（固定 4 字节）
```text
[1B Ver|Type=7][1B Reason][2B Reserved]     Reason: 1=被裁剪(pruned) 2=进程关闭(shutdown)
```
收到 `LINK_GOAWAY` 的一方：立即把该链路标记为 `Draining`（不再在其上发送新数据，并将其上未确认的帧迁移到当前主链路），并把对应候选交给 ConnectionManager 按"已裁剪"处理（`candidate_recheck_interval` 后才会重试）。链路由发送方关闭，或在 `drain_timeout` 后由本方关闭。

### 3.7 `ARQ_SEGMENT`
```text
[1B Ver|Type=F][KCP Segment bytes ...]
```

---

## 4. 每链路可靠化、迁移层与选路

### 4.1 每链路可靠管道（Per-Link Reliable Pipe）

mux 为每条链路维护一个"可靠有序帧管道"：
- **可靠链路**（`NativeReliability = ReliabilityOrderedStream`）：可靠类帧直接调用 `Secured.SendFrame` 发送。
- **不可靠链路**：每条链路一个 KCP 实例（推荐使用 `github.com/xtaci/kcp-go/v5` 导出的 `kcp.NewKCP`，只用其 ARQ 核心，**不使用**它的会话层加密与 FEC）。
  - `conv = 0x43575931`（链路已经由 transport 分用，conv 只是固定值）。
  - 使用流模式（`stream = 1`）。写入 KCP 的数据是一串 `[2B Len][链路帧]`；KCP 的输出回调把每个分段封装为 `ARQ_SEGMENT` 帧发送。
  - `SetMtu(安全容量 − 1)`、`NoDelay(1, 10, 2, 0)`（**最后一个参数为 0，表示保留拥塞控制**）、`WndSize(arq_window_packets, arq_window_packets)`。
  - 用 `Check()` 返回的时间驱动 `Update()`；收到的 `ARQ_SEGMENT` 通过 `Input()` 交给 KCP。
- 可靠类帧（STREAM_DATA / STREAM_ACK）在单条链路上保证有序且不丢失，除非该链路本身失效。

> **[v2.1 / Phase-3 实机验证修订（`§4.1`）]**：
> - **`kcp-go/v5@v5.7.2` `KCP.stream` 未导出兼容方案**：`kcp.KCP.stream` 为未导出字段（`stream == 0`）。若直接将长度 `> mss` 的帧交给 `kcp.Send`，KCP 会设置 `seg.frg = count - i - 1`；当 `count > rcv_wnd` 时（例如 `max_stream_frame_payload = 60000` 对应 `count = 53`，而 `arq_window_packets = 32`），`PeekSize()` 需要 `rcv_queue.Len() >= int(seg.frg+1)` 而 `parse_data()` 限制 `rcv_queue.Len() < int(rcv_wnd)`，导致永久死锁。因此实机实现保持 `stream == 0`（不使用 `unsafe` 或 fork），在写入前将 `[2B Len][L2 Frame]` 切分为 **`<= mss` 的切片**再逐片调用 `kcp.Send`（使 `seg.frg == 0` 恒成立），并在接收端经 `kcp.Recv` 按字节流重组还原 `[2B Len][L2 Frame]`。
> - **初始化、并发与零拷贝安全**：`kcp.NewKCP` 初始时 `cwnd == 0`，初始化完成配置后须**立即调用一次 `kcp.Update()`** 使 `cwnd` 初始化为 `1`（避免首帧 10ms 停顿）；`kcp.KCP` 非线程安全，须以专用互斥锁 `kcpMu` 保护；调用 `kcp.Input(..., true)` 传入 `ackNoDelay = true` 避免额外 10ms 延迟 ACK；并在 `output(buf, size)` 回调中立即拷贝 `buf[:size]` 到独立 `*model.Buffer` 队列，待释放 `kcpMu` 后再投递给链路写协程，避免锁序反转与内部缓冲区复用覆盖。

### 4.2 迁移层（每个通道、每个方向）

**发送端**：
- 维护 `nextSeq`，以及一个按 Seq 排序的未确认队列，每项为 `{Seq, Frame(已 Retain), SentOn LinkID}`。
- 未确认总字节数不超过 `min(对端 WindowBytes, channel_send_buffer)`；超出时应用写入**阻塞**（背压）。
- 新帧总是发往当前的 `StreamPrimary`。没有可用链路时（Orphaned）先排队。
- **迁移重发只在以下两种情况发生**（不存在基于计时器的重传）：
  1. `SentOn` 所在链路进入 `Suspect` 或 `Dead`，或被移除：把该链路上所有未确认帧按 Seq 顺序重发到当前 `StreamPrimary`，并更新 `SentOn`。
  2. 会话从 Orphaned 恢复（新链路加入）：把全部未确认帧按顺序重发到新的 `StreamPrimary`。
- 收到 `STREAM_ACK` 后释放 `Seq ≤ CumSeq` 的帧，并更新对端窗口。

**接收端**：
- 维护 `nextDeliver`。`Seq < nextDeliver` 或已缓存的帧直接丢弃（Release），并触发一次立即 ACK。
- `Seq > nextDeliver` 的帧进入乱序缓存。乱序只会在跨链路时出现，缓存总量受所通告的窗口约束。
- 一旦 `Seq == nextDeliver`，连续交付所有可交付的帧。

**ACK 时机**（满足任一即发送，发往 `StreamPrimary`）：
- 自上次 ACK 以来收到 ≥ 8 帧或 ≥ 32 KiB；
- 延迟 ACK 计时器到期（20ms）；
- 应用读取后窗口增长 ≥ 25%；
- 收到重复帧（说明对端刚刚进行过迁移重发）。

**正确性说明**：每条链路自身可靠有序，而链路失效必然触发迁移重发，因此数据不会丢失。重复帧由 Seq 去除，乱序由缓存重排。所以链路切换（包括可靠与不可靠链路之间的切换、中继与直连之间的切换）对上层应用完全透明。

**ControlChannel #0** 使用同一套迁移机制，因此控制消息在任何链路切换下都可靠。

> **[v2.1 / Phase-3 实机验证修订（`§4.2`）]**：当 `StreamPrimary` 发生切换或会话从 `Orphaned` 状态恢复时，mux 须为各活跃可靠通道向新的 `StreamPrimary` 补发一次 `STREAM_ACK` 刷新（确保对端获知最新 `CumSeq` 与 `WindowBytes`），防止先前在失效链路上丢失开窗 ACK 造成对端永久停留在零窗口（`remoteWindow == 0`）的切换死锁。

### 4.3 不可靠数据报
- DATAGRAM 与 EXT_DATAGRAM 发往 `DatagramPrimary`，没有可用链路时直接丢弃，从不重发。
- 若 `DatagramPrimary` 是可靠链路：只有当该链路的发送队列小于 `datagram_queue_limit` 帧时才入队，否则丢弃，避免队头阻塞拖累可靠流量。

### 4.4 探测与链路指标
- 每条链路在 `AddLink` 后**立即**发送第一个 PING（同时充当响应方的链路确认帧，§2.2）。之后每条链路（包括 Standby、Draining、Suspect 状态）每隔 `probe_interval` 发送一次 PING；新链路的前 `probe_warmup_count` 次探测使用 `probe_warmup_interval`。
- **RTT**：`sample = now − OriginSentNano`（发起方单调时钟）。`SRTT ← 7/8·SRTT + 1/8·sample`；`Jitter ← 3/4·Jitter + 1/4·|sample − SRTT|`。第一个样本直接作为 SRTT 初值，Jitter 初值为 sample/2。
- **丢包率**：
  - 探测丢失率：在最近 `probe_loss_window` 次探测中，超过 `max(3·SRTT, 1s)` 仍未收到 PONG 的比例。在可靠链路上，"迟到"同样计为丢失，从而反映 TCP 重传造成的停顿。
  - 计数丢失率（仅不可靠链路）：相邻两次 PONG 之间，取 `1 − Δ(对端 RxFrames) / Δ(本端 TxFrames)`，限制在 [0,1] 内，并做 EWMA（α = 1/4）。
  - `LossRate` = 可靠链路取探测丢失率；不可靠链路取两者中的较大值。
- **状态迁移**：
  - `WarmingUp → Active`：`ProbeSamples ≥ min_probe_samples`。
  - `→ Suspect`：超过 `link_suspect_timeout` 未收到任何帧。之后再收到帧则恢复原状态。
  - `→ Dead`：超过 `link_dead_timeout` 未收到任何帧，或底层 carrier 返回错误。随后执行 `RemoveLink`。

> **[v2.1 / Phase-3 实机验证修订（`§4.4`）]**：计算不可靠链路的 `countLossRate` 时，必须将收到的 `pong.RxFrames` 与**发送对应 `PROBE_PING` 时在 pending 表中记录的 `TxFrames` 快照**配对计算（而不是使用收到 PONG 时刻的最新本地 `TxFrames`），并校验 `ProbeSeq` 单调递增且 `ΔTx > 0` 后再更新 EWMA，从而消除飞行中并发探测与额外发送帧造成的计数错位。

### 4.5 选路策略（`path.quality_hysteresis`）

**代价分**（越小越好）：
$$
\text{Score}(L) = \text{SRTT}_{ms} + 2\cdot\text{Jitter}_{ms} + 500\cdot\text{LossRate} + 0.2\cdot(\text{CostWeight} - 100)
$$
计算 `DatagramPrimary` 时，可靠链路的分数额外加上 `reliable_datagram_penalty_ms`，使数据报优先走不可靠链路，避免队头阻塞。

**主链路切换**（`StreamPrimary` 与 `DatagramPrimary` 各自独立判定，各有自己的 hold-down 计时）：
1. 当前没有主链路，或当前主链路处于 `Suspect` / `Dead`：**立即**切换到得分最低的 `Active` 链路；若没有 Active 链路，则选 `WarmingUp` 链路。
2. 当前主链路健康时，候选链路必须**同时满足**以下条件才切换：
   - 状态为 `Active`，且 `ProbeSamples ≥ min_probe_samples`；
   - 距离上次主动切换已超过 `hold_down_duration`；
   - $\text{Score}(cand) \le \text{Score}(cur)\times$ `switch_score_ratio`；
   - $\text{Score}(cur) - \text{Score}(cand) \ge$ `min_score_delta_ms`。

**备用与裁剪**：除两条主链路外，按得分保留 `keep_standby_links` 条 `Active` 链路作为热备。其余样本数已达 `min_probe_samples` 的 `Active` 链路列入 `Prune`。策略同时在 `PathDecision.Scores` 中给出各链路得分，供状态展示。

**只有拨号方裁剪**：两端各自运行策略，结果可能不同。为避免互相关闭对方正在使用的链路，mux **只对本端 `Meta().Direction() == DirectionOutbound` 的链路**执行 `Prune`；入站链路即使在 `Prune` 中也只是不作为本端主链路，由对端决定其去留。两端的主链路可以不同（数据可以不对称地走不同链路），迁移层对此没有要求。

**排空（Draining）**：被裁剪的链路不再承载新数据。当其 `InFlightFrames` 降为 0 时，发送 `LINK_GOAWAY(pruned)` 并回调 `OnLinkPrune`，由 core 关闭该链路。若超过 `drain_timeout` 仍未排空，先对剩余帧执行迁移重发，再关闭链路。

---

## 5. 控制通道（`ChannelID 0`）

### 5.1 编码
ControlChannel 使用 `reliable_message` 语义。每条控制消息是一个 `Envelope{Proto: "cwm/control-v1"}`，其净荷为 UTF-8 JSON：
```json
{ "type": "<消息类型>", "payload": { } }
```

### 5.2 消息类型

| type | 方向 | payload | 说明 |
| :--- | :--- | :--- | :--- |
| `chan_open` | 双向 | `{"channel_id":3,"spec":ChannelOpenSpec,"initial_window":4194304}` | `initial_window` 为发起方的接收窗口（字节）。发起方在收到 `ok` 之前**不得**发送该通道的 STREAM_DATA / DATAGRAM |
| `chan_open_ack` | 双向 | `{"channel_id":3,"ok":true,"initial_window":4194304}` 或 `{"channel_id":3,"ok":false,"code":"no_such_service"}` | `initial_window` 为响应方的接收窗口，是发起方收到首个 STREAM_ACK 前使用的对端窗口。code 取值：`no_such_service`、`proto_unsupported`、`forbidden`、`busy` |
| `chan_reset` | 双向 | `{"channel_id":3,"code":1}` | 异常终止通道（code 见下表）。正常关闭使用 STREAM_DATA 的 FIN；双方的 FIN 都被确认后释放通道 |
| `candidate_sync` | 双向 | `{"upserts":[Candidate...],"withdraw_ids":["..."]}` | 见 §5.4 |
| `service_sync` | 双向 | `{"upserts":[ServiceDescriptor...],"withdraw":[{"owner_node":"n_x","service_id":"s"}]}` | 授权规则见 03 §4.9 |
| `signal` | 双向 | `{"from":"n_b","to":"n_a","namespace":"relay.v1","data_b64":"...","ttl":2}` | 见 §5.3 |
| `going_away` | 双向 | `{"reason":"shutdown"}` | 对端收到后立即关闭该会话（不进入 Orphaned）。若对端是本地 upstream 的锚点目标，ConnectionManager 按 03 §5.3 的"会话不存在"情形重新建立会话，首次重拨前等待 `reconnect_backoff_min`；按需会话则不自动重建 |

**`chan_reset` 错误码**（也是 `Channel.Reset(code)` 的取值）：

| code | 含义 |
| :--- | :--- |
| `1` | `cancelled`：本地应用主动中止 |
| `2` | `protocol_error`：对端违反协议（如越过窗口发送） |
| `3` | `frame_too_large`：消息超过 codec 或服务的大小限制 |
| `4` | `idle_timeout`：空闲超时 |
| `5` | `target_unreachable`：提供方连接本地目标失败 |
| `6` | `session_closed`：会话关闭导致的重置（只在本地生成，不上线） |
| `7` | `internal`：内部错误 |
| `≥ 0x100` | 由 service / codec 插件自定义 |

**ControlChannel #0 的初始窗口**为协议常量 1 MiB（05 §0.2），两端在收到首个 STREAM_ACK 前都以此为准。

> **[v2.1 / Phase-3 实机验证修订（`§5.2`）]**：
> - **`ControlChannel #0` 双重消费与发送串行化**：`ControlChannel #0` 同时承载 core 控制消息与 mux 内部通道信令（`chan_open`、`chan_open_ack`、`chan_reset`）。并发调用 `SendEnvelope` 时须通过每通道写锁（`writeMu`）对多片（`ENV_HDR .. MSG_END`）发送进行串行化，防止多协程分片交错；内部 `chan_*` 信令与外部 `control.SendEnvelope` 共用 `ChannelID 0` 的单调 `Seq` 与未确认迁移队列。入站方向在重组成完整 `Envelope` 后由 mux 先行识别 `type ∈ {"chan_open", "chan_open_ack", "chan_reset"}` 并就地拦截消费，不交付给 `control.RecvEnvelope`；且对 `ChannelID == 0` 或已处于开启状态的通道收到的 `chan_open_ack` 一律忽略。
> - **通道拒绝路径对齐（见 `03 §4.6` / `§4.8`）**：mux 层的 `busy`（超出 `max_concurrent_channels`）与 `protocol_error`（如非法 `ChannelID` / `Delivery` / 奇偶性冲突）通过 `chan_open_ack{ok:false}` 返回；服务层的 `no_such_service` / `proto_unsupported` 在 `OnAcceptChannel(ch)` 回调内通过 `ch.Reset(...)` 拒绝。

### 5.3 信令路由
- `SendSignal(target)`：如果与 target 有会话，直接发送；否则发给所有锚点会话，`ttl = 2`。
- 锚点收到 `to` 不是自己的信令时：如果它与 `to` 有会话且 `ttl > 1`，就将 `ttl` 减 1 后转发，并**把 `from` 改写为收到该消息的那个会话的已认证对端 NodeID**，忽略消息里自称的 `from`。
- 接收方的采纳规则：消息来自 `from` 本人的会话，或者来自锚点会话（锚点为 `from` 作担保）时才接受，否则丢弃。

### 5.4 候选同步范围
- 节点按 `Scope` 把**自己的**候选发给各会话：
  - `network`：发给所有会话；
  - `host_only`：只发给锚点；
  - `direct_peers`：只发给非锚点的直接会话。
- 锚点把其各对端的 `network` 范围候选转发给其他对端，便于它们直接建连。
- 接收方只采纳两类候选：`TargetNode == 会话对端` 的候选，以及由锚点转发的第三方候选。

> **[v2.1 / Phase-4 实机验证修订（`§5.4` 源作用域隔离、时钟偏移免疫与防环路中继）]**：
> - **`(sourcePeer, sessionID)` 作用域隔离与多源保留**：`CandidateStore` 与 `ServiceCatalog` 对远端条目按 `(sourcePeer, sessionID)` 维度记录来源；非锚点对端仅允许更新/撤销 `TargetNode == sourcePeer`（或 `OwnerNode == sourcePeer`）的自有条目，不得撤销第三方条目。当某会话进入 `SessionClosed`（`EventSessionDown`）时，仅清理归属于该 `(sourcePeer, sessionID)` 的公告记录；若同一条目仍存在其他活跃来源（如多个锚点或会话替换过渡期），予以保留而不误删。
> - **本地 `receivedAt` 时钟偏移免疫**：远端候选的 `TTLMs` 过期判定以接收方本地单调接收时间 `receivedAt`（`now.Sub(receivedAt) > TTLMs`）为准，避免跨主机墙上时钟不同步导致候选被错误提前过期或永不过期（发布方仍正常填写 `IssuedAt`）。
> - **仅 Owner 源发条目允许锚点转播（防环路）**：锚点节点仅当从**非锚点**对端 `P`（`!P.Grants.IsAnchor`）收到满足 `TargetNode == P`（候选，`Scope == network`）或 `OwnerNode == P`（服务，且匹配 `PublishServices`）的源发条目时，才向其他活跃会话转播；**绝不**将从另一个锚点学到的第三方条目再次转播，彻底杜绝多锚点拓扑中的同步环路。

---

## 6. `transport.udp` 线格式

### 6.1 数据报头
```text
[4B LinkToken][1B UdpType][...]
```

| UdpType | 名称 | 后续内容 |
| :--- | :--- | :--- |
| `0x01` | `DATA` | `[Frame]` |
| `0x02` | `COOKIE_CHALLENGE` | `[16B Cookie]` |
| `0x03` | `DATA_WITH_COOKIE` | `[16B Cookie][Frame]` |
| `0x04` | `PRIME` | `[0..16B 随机填充]`（打洞预热包，接收方直接丢弃） |

- **LinkToken 由发起方选择**：一个随机的 32 位数，不能为 `0` 或 `0xFFFFFFFF`。同一条链路在整个生命周期内、两个方向上都使用同一个 token。每次重新拨号都必须选择新的 token。
- **分用**：每个共享套接字上维护 `token → link` 的映射表。地址漂移（NAT 重绑定）不影响分用，回包地址只经 `CommitOrigin` 更新。
- **新链路**：收到未知 token 的 `DATA` 时创建待握手链路，超过 `pending_handshake_ttl` 仍未完成握手则清理。
- **抗 DoS**：待握手链路数超过 `pending_handshake_limit` 时，监听方对未知 token 的 `DATA` 只回复 `COOKIE_CHALLENGE`，不创建任何状态。
  - Cookie 计算：`HMAC-SHA256(secret, token ‖ 源地址字符串)` 截断为 16 字节，`secret` 每 2 分钟轮换一次（同时保留上一个）。
  - 发起方收到 challenge 后，改用 `DATA_WITH_COOKIE` 重发握手帧。cookie 只用于发起方的握手帧；握手完成后双方只使用 `DATA`。
- **token 冲突**：若新发起方选中的 token 恰好与已有链路相同，它的握手帧会被已有链路的安全 carrier 当作非 `TRANSPORT` 帧丢弃。发起方握手超时后换一个 token 重试即可。

### 6.2 共享套接字上的分类
- `transport.udp` 订阅共享套接字时使用的分类器：`len ≥ 5 且 pkt[4] ∈ {0x01..0x04} 且 token ∉ {0, 0xFFFFFFFF}`。
- 同一套接字上的 STUN 消费者应以更高优先级订阅，并按 RFC 5389 的 magic cookie（第 4–7 字节为 `0x2112A442`）识别。STUN 报文第 4 字节为 `0x21`，不会与上面的分类器冲突。
- 同一套接字上的监听实例与连接器实例必须共用一张分用表，通过 `SharedPacketSocket.Attachment("transport.udp", ...)` 获取（见 03 §2.2），不得使用包级全局变量。

---

## 7. 经锚点的虚拟中继链路（`discovery.host_relay`）

适用场景：B 要访问 A 发布的服务，但 B 与 A 之间暂时没有直连路径，双方都只与锚点 H 建有会话。

### 7.1 候选
H 上的 `discovery.host_relay` 为每个已连接且 `AllowRelay` 的对端 X 发布一条候选：
```json
{ "target_node": "<X>", "handler_type": "discovery.host_relay", "spec": { "via": "<H 的 NodeID>" },
  "priority": <relay_priority>, "is_relay": true, "cost_weight": <relay_cost_weight>, "scope": "network" }
```

### 7.2 电路建立（信令命名空间 `relay.v1`）
1. B 的连接器发送 `relay_open {"req_id":n, "target":"<A>"}` 给 H。
2. H 校验：B 与 A 的 `Grants.AllowRelay` 均为 true，且 H 与 A 之间有 Active 会话。校验通过后为两段分别分配电路 ID：`cid_B`（B 一侧）与 `cid_A`（A 一侧），均为 uint32。
3. H 向 A 发送 `relay_incoming {"cid":cid_A, "from":"<B>", "mtu":relay_mtu}`，向 B 回复 `relay_open_ok {"req_id":n, "cid":cid_B, "mtu":relay_mtu}`；失败时回复 `relay_open_err {"req_id":n, "code":"..."}`。
4. 任一方都可以发送 `relay_close {"cid":...}` 拆除电路。电路空闲超过 `relay_idle_timeout` 后自动拆除。

### 7.3 数据面
- 使用 `EXT_DATAGRAM`，`ExtID = 0x0001`，净荷为 `[4B CircuitID][内层帧]`。
- H 按 `(来源会话, cid)` 查表，改写为对端一侧的 cid 后用 `SendExtDatagram` 转发。**H 不解析内层内容，不缓存，不重传**，只按 `max_relay_bandwidth` 限速。

### 7.4 RelayLink
- 两端各自把电路包装为一个不可靠的 `FrameCarrier`：`NativeReliability = ReliabilityUnreliablePacket`、`IsRelay = true`、`CostWeight = relay_cost_weight`、`MaxFrameBytes = relay_mtu`。
- `relay_mtu` 默认为 1150。只要任意一段会话上所有 Active 链路的最小安全容量减去 8（ExtID 头 4 字节 + cid 4 字节）小于 `relay_mtu`，H 就拒绝建立电路。
- B 一侧：连接器把 RelayLink 作为 `RawLink` 返回给 ConnectionManager，之后走标准出站管线（前导 → `auth.Initiate`）。
- A 一侧：插件收到 `relay_incoming` 后创建 RelayLink，调用 `AcceptDynamicInbound` 走标准入站管线。
- 于是 B↔A 在中继之上建立端到端认证的会话；mux 为这条不可靠链路套上 KCP，迁移层照常工作。
- **升级为直连**：之后一旦 B↔A 的直连候选拨通，新链路以 `bind_session` 并入**同一个** B↔A 会话，选路策略按得分择优切换，业务通道不断开。

> **[v2.1 / Phase-4 实机验证修订（`§7.4` 实机容量校验与电路竞态消除）]**：
> - **`rawMaxFrame - 33 >= relay_mtu` 容量判定**：由于 `SessionInfo.Links[].Meta.Capabilities().MaxFrameBytes` 报告的是**原始传输容量**（默认 UDP 为 `1227`）而非扣除加密开销后的安全容量（`1202`），H 在处理 `relay_open` 时以 `rawMaxFrame - 33 >= relay_mtu` 判定每条待检链路（`25B auth.noise` 开销 + `4B EXT_DATAGRAM` 头 + `4B CircuitID` = `33B`，默认 UDP 下 `1227 - 33 = 1194`，与 `05 §0.1` 的 `relay_mtu <= 1194` 上限严格一致）。
> - **`LinkWarmingUp` 回退**：对 `SessionActive` 的 `B<->H` 与 `H<->A` 会话，优先检查所有 `LinkActive` 链路；若该会话尚无 `LinkActive` 链路（例如刚完成握手正在预热探测），回退检查其 `LinkWarmingUp` 链路；若既无 `LinkActive` 也无 `LinkWarmingUp` 链路，则拒绝 `relay_open`。
> - **同步注册 `RelayLink` 与 `via` 发送者核验**：A 在 `relay_incoming` 处理器中必须**先同步创建并将 `RelayLink` 注册进本地 `clientCircuits` 映射表**，然后再异步启动 `go host.AcceptDynamicInbound(...)`，防止 B 收到 `relay_open_ok` 后立即发送的 `EXT_DATAGRAM` 先到被丢弃；同时 B 在收到 `relay_open_ok` / `relay_open_err` 时校验信令 `msg.From == pending.via`，拒绝来自非目标锚点的伪造应答。
