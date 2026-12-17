# ConnectWithMe (CWM) 架构与工程实现总蓝图

> **文档定位**：本蓝图是 `ConnectWithMe`（命令行名 `cwm`）的最高工程规范。开发 Agent 或工程师在读完本总纲及 `docs/blueprint/` 下的六个分册后，应能独立完成微内核底座、配置与 JSON Schema 引擎、多链路会话层以及标准插件集的编码与验证。
> **权威顺序**：Go 接口签名以 [03 分册](./docs/blueprint/03-plugin-contracts-and-lifecycle.md) 为准；字节格式以 [04 分册](./docs/blueprint/04-wire-protocol-and-multipath-session.md) 为准；**所有数值默认值以 [05 分册 §0](./docs/blueprint/05-standard-foundational-plugins.md#0-默认值总表唯一权威来源) 为准**。
> **版本**：v2（2026-12-17 修订，变更摘要见 §10）。

---

## 1. 项目愿景与产品分层

ConnectWithMe 是一个**微内核、全插件化、跨平台、免提权**的通用组网与协议承载底座，面向两类截然不同的用户：

1. **配置面向高级用户与 AI Agent（Config-as-Code）**
   - 拓扑、出站路径、传输、来源元数据提取、认证授权、候选发现、多链路选路、协议翻译、服务暴露，全部用 **JSONC + 统一生成的 JSON Schema（Draft 2020-12）** 描述。
   - 插件配置信封格式完全统一；提供静态校验、精确到行列号的诊断、`--format json` 机器可读输出，以及按插件查询 Schema。
2. **使用面向普通用户（发放包，双击即用）**
   - 房主或高级用户为**每个用户单独生成密钥**，用 `cwm bundle` 生成发放包（二进制 + profile + 该用户的密钥文件 + 启动脚本）。
   - 普通用户双击 `start-windows.bat` / `start-macos.command` / `start-linux.sh` 即可运行。脚本写好了 `--profile`，退出时暂停窗口，并写出完整日志文件。
   - 默认不需要管理员或 Root 权限。

---

## 2. 五大架构铁律

**任何实现 base 或编写插件的 Agent 必须遵守以下五条，违反任意一条即视为架构违规。**

### 铁律一：微内核纯洁性（Everything is a Plugin）
- `core/*` 只实现机制：插件注册表、生命周期编排、JSONC 加载与 profile 合成、JSON Schema 生成、核心领域模型、链路建立管线、会话表、连接管理器（候选拨号调度）、共享数据报套接字的分流、控制面消息分发、事件总线。
- **所有具体网络功能都是插件**：出站方式（直连 / SOCKS5）、传输（TCP/UDP/WS/Loopback）、来源解析（PROXY/XFF）、认证加密、候选发现、中继、多链路复用、选路、编解码、服务转发、虚拟网卡。
- `core/*` **严禁**调用 `net.Dial*` / `net.Listen*` / `net/http` 服务端，也严禁硬编码任何具体插件类型名（槽位默认实现通过 `PluginSpec.SlotDefault` 声明）。本机状态查询 IPC 位于 `cmd/cwm/adminipc`，不属于 core。

### 铁律二：禁止假设"单连接"或"Socket 对端即真实来源"
- 一个对端会话在任意时刻可以同时绑定 `0..N` 条异构链路（多条中转 TCP、WebSocket、直连 UDP、经代理的 UDP、经锚点的中继链路）。链路数为 0 时会话进入宽限期，而不是立即销毁。
- 严禁把 `RemoteAddr()` 当作真实来源。必须通过 `LinkMeta.EffectiveRemote()` 取得来源，它只采纳经 `trusted_cidrs` 核验过的观测。

### 铁律三：禁止假设"节点必有虚拟 IP"或"地址必为 `ip:port`"
- 节点以 `NodeID` 标识，不强制分配 L3 虚拟 IP（虚拟网卡只是一个可选的 service 插件）。
- 端点使用 `EndpointDesc` 表达（ip / hostport / url / loopback / relay / opaque）；候选的 `Spec` 对 core 不透明，由对应连接器解释。
- 服务以 `(OwnerNode, ServiceID)` + `Kind` + `Metadata` 发布，不绑定固定端口。

### 铁律四：禁止假设"转发载荷必为原始字节流"
- 逻辑通道支持三种语义：可靠有序字节流、可靠有序消息（保留边界和 Envelope 头）、不可靠无队头阻塞消息。
- 可串联的 codec 插件可以在两端分别把一种协议翻译为另一种协议。

### 铁律五：身份即密钥（Identity is a Key）
- `NodeID` **只能**由 auth 插件从经过密码学认证的凭据派生（标准实现 `auth.noise`：每个节点一对 X25519 密钥，NodeID 为公钥指纹）。**严禁信任对端自报的身份**，也严禁在配置中手写 NodeID 来代表身份。
- 授权采用"房主持有公钥名单、客户端钉扎房主公钥"的模型；锚点下发名册，使同一房主下的成员之间可以直接相互认证。

---

## 3. 多服务器与复合角色

1. **多网络隔离**：单个进程可以配置 `1..K` 个互相隔离的 `networks[]`。每个网络拥有独立的身份、认证、会话表、候选与服务目录。只连一个服务器时只需要 1 个网络。
2. **统一节点模型**：不硬编码 client / server 分支。
   - 挂载 `inbounds` 即可接受接入（扮演房主，或接受 P2P 直连）；
   - 挂载 `upstreams` 即可主动连接锚点（扮演客户端）；
   - 两者都挂载，或配合本地 `services`，即可在一个进程内同时扮演 Client + Host。同进程内多个节点之间可以用 `transport.loopback` 相连。

---

## 4. 技术栈

| 维度 | 选型 | 理由与约束 |
| :--- | :--- | :--- |
| 语言 | **Go 1.24+**（以 `go.mod` 为准） | 原生协程适合多路复用；`init()` 静态注册插件；Agent 编写并发网络代码准确率高 |
| CGO | **`CGO_ENABLED=0`（强制）** | 一键交叉编译 windows/linux/darwin × amd64/arm64 六个目标的单文件二进制 |
| 插件形态 | 源码级模块 → 单二进制 | 插件位于 `plugins/<category>/<name>`，只依赖 `core/contract`、`core/model`、`core/schema` 与第三方库；在 `cmd/cwm/plugins.go` 中通过匿名 import 汇总注册。将来可以用一个 bridge 插件扩展外部进程或 WASM（`wazero`），不需要改动 core |
| JSONC | `github.com/tailscale/hujson` | 支持注释与尾逗号；提供字节偏移，可换算为行列号；支持保留格式的 Patch（供 `authorize` 工具使用） |
| Schema 生成 | `github.com/invopop/jsonschema` + `core/schema` 聚合 | 从 Go 结构体反射生成 Draft 2020-12；由 core 组装槽位判别式 |
| Schema 校验 | `github.com/santhosh-tekuri/jsonschema/v6` | 纯 Go，完整支持 2020-12，输出 JSON Pointer |
| 认证握手 | `github.com/flynn/noise` | `Noise_IK_25519_ChaChaPoly_SHA256`；支持显式 nonce 加密，适合数据报链路 |
| 不可靠链路可靠化 | `github.com/xtaci/kcp-go/v5`（只使用 `kcp.NewKCP` 核心） | 成熟的 ARQ 与拥塞控制；不使用其会话层加密与 FEC |
| WebSocket | `github.com/coder/websocket` | 纯 Go，支持 ctx；只被 `transport.ws` 依赖 |
| CLI | `github.com/spf13/cobra` | |
| 日志 | 标准库 `log/slog` | 控制台精简文本，日志文件为完整的 JSON 或文本 |

---

## 5. 系统架构图

### 5.1 微内核与九大插件槽位

```mermaid
flowchart TB
    subgraph CLI["配置与交互层 (cmd/cwm, core/config, core/schema)"]
        Profile["Profile / Template (JSONC)"]
        SchemaGen["Schema 引擎 (编辑器版 / template 版 / 严格版)"]
        Loader["七阶段加载管线"]
        Bundle["cwm bundle / cwm tool"]
        Profile --> Loader
        SchemaGen --> Loader
    end

    subgraph Kernel["微内核 (core/runtime)"]
        Registry["插件注册表"]
        Lifecycle["生命周期编排"]
        ConnMgr["连接管理器 (候选拨号调度)"]
        Pipeline["链路建立管线 (装饰器 → 前导 → 认证 → 会话)"]
        Sessions["会话表 (含宽限期)"]
        Sockets["共享数据报套接字 (分类分流)"]
        Control["控制通道分发 (候选 / 服务 / 信令)"]
        Events["事件总线"]
    end

    subgraph Plugins["九大插件槽位 (plugins/*)"]
        P9["9 service：服务发布与本地接入"]
        P8["8 codec：协议翻译"]
        P6["6 mux：多链路复用与迁移"]
        P7["7 path：选路策略"]
        P5["5 discovery：候选 / 信令 / 中继 / 打洞"]
        P4["4 auth：身份认证与每链路加密"]
        P3["3 decorator：ACL / PROXY / XFF / TLS"]
        P2["2 transport：TCP / UDP / WS / Loopback"]
        P1["1 outbound：直连 / SOCKS5"]
    end

    Loader --> Lifecycle
    Registry --> Lifecycle
    P9 <--> P8
    P8 <--> P6
    P6 <--> P7
    P6 <--> Control
    P6 <-->|"动态链路集合"| Sessions
    Pipeline --> P4
    P4 <--> P3
    P3 <--> P2
    P2 --> P1
    Sockets --> P2
    P1 --> Sockets
    P5 <-->|"候选 / 信令 / 动态链路注入"| Kernel
    ConnMgr --> Pipeline
```

### 5.2 建连、优选与无缝迁移时序

```mermaid
sequenceDiagram
    autonumber
    participant App as 本地应用
    participant C as 客户端 core + mux
    participant L1 as 链路 1 (中转 TCP)
    participant L2 as 链路 2 (直连 UDP + KCP)
    participant H as 房主 core + mux

    Note over C,H: 阶段 1：任意一条引导候选建立会话
    C->>L1: 前导 + Noise IK (new_session)
    L1->>H: 房主核验公钥名单，读取 EffectiveRemote
    H-->>C: HS_RESP (session_id, observed_remote)

    Note over App,H: 阶段 2：控制通道同步，业务立即可用
    H-->>C: candidate_sync + service_sync
    App->>C: 建立本地连接 → chan_open
    C->>L1: STREAM_DATA Seq 1..N

    Note over C,H: 阶段 3：后台尝试其他候选并测速
    C->>L2: 前导 + Noise IK (bind_session)
    L2->>H: 校验对端 NodeID 与会话一致
    H-->>C: ok → L2 加入同一会话
    C->>L1: PROBE
    C->>L2: PROBE

    Note over C,H: 阶段 4：策略判定 L2 更优 → 切换主链路
    C->>L2: STREAM_DATA Seq N+1..M
    H->>H: 迁移层按 Seq 重排 L1 的尾部数据与 L2 的新数据
    Note over C,H: 若 L1 失效：其上未确认的帧立即迁移到 L2 重发，接收端按 Seq 去重
```

---

## 6. 代码仓库目录结构

Go module 名固定为 `ConnectWithMe`：

```text
ConnectWithMe/
├── BLUEPRINT.md
├── AGENTS.md
├── docs/blueprint/                     # 01 ~ 06 分册
├── go.mod
├── cmd/
│   └── cwm/
│       ├── main.go
│       ├── plugins.go                  # 唯一的插件匿名 import 汇总
│       ├── adminipc/                   # 本机只读状态 HTTP 服务（不属于 core）
│       └── commands/                   # up, validate, schema, plugins, template, bundle, tool, status, version
├── core/                               # 【微内核：不含任何具体网络协议实现】
│   ├── model/                          # ID、EndpointDesc、LinkMeta、Buffer、Candidate、PeerIdentity、ServiceDescriptor
│   ├── contract/                       # 九大槽位接口、NetworkHost、链路与通道接口
│   ├── registry/                       # 注册表与注册期校验
│   ├── schema/                         # 公共类型与 Schema 生成
│   ├── config/                         # 七阶段加载、合并、插值、来源追踪、JSONC Patch
│   ├── control/                        # ControlChannel 消息编解码与分发
│   ├── runtime/                        # 生命周期、NetworkRuntime、链路管线、会话表、连接管理器、共享套接字
│   ├── internal/metaaccess/            # 仅 core 可用的 LinkMeta 写入通道（01 §3）
│   └── events/                         # 事件总线与 slog 适配
├── plugins/
│   ├── outbound/{direct,socks5}/
│   ├── transport/{loopback,tcp,udp,ws}/
│   ├── decorator/{ipacl,proxyproto,httpforwarded,tls}/
│   ├── auth/noise/
│   ├── discovery/{static,reflexive,hostrelay}/ # static (discovery.static), reflexive (discovery.peer_reflexive), hostrelay (discovery.host_relay)
│   ├── mux/multipath/
│   ├── path/hysteresis/
│   ├── codec/{passthrough,framedelimiter}/   # passthrough (codec.passthrough), framedelimiter (codec.frame_delimiter)
│   └── service/{tcpforward,udpforward}/      # tcpforward (service.tcp_import, service.tcp_export), udpforward (service.udp_import, service.udp_export)
├── templates/                          # go:embed 的 builtin: template 与示例 profile
└── internal/
    └── testsim/                        # 确定性网络仿真器、进程内 SOCKS5 测试服务器
```

---

## 7. 分册索引

编写对应模块前，**必须完整阅读**相应分册：

1. **[01 核心领域模型](./docs/blueprint/01-core-domain-and-data-model.md)**：标识符、`EndpointDesc`、不可篡改的 `LinkMeta`、`Buffer`、`Candidate`（远端参数与本地选项分离）、`PeerIdentity` / `PeerGrants`、服务与通道模型、会话状态机（含宽限期）。
2. **[02 配置与 Schema 引擎](./docs/blueprint/02-config-as-code-and-json-schema.md)**：4 字段信封与挂载对象、公共类型（含 `FilePath`）、根配置示例、远端候选安全策略、七阶段加载、三种 Schema 产物、显式 `--profile` 启动。
3. **[03 插件契约与生命周期](./docs/blueprint/03-plugin-contracts-and-lifecycle.md)**：`PluginSpec`、`NetworkHost`、共享套接字、九大槽位接口、连接管理器、链路建立管线、启停顺序。
4. **[04 线级协议与多链路迁移](./docs/blueprint/04-wire-protocol-and-multipath-session.md)**：帧容量计算、链路前导、Noise IK 握手、会话载荷、链路帧格式、每链路 KCP、迁移层、探测与选路、控制通道、UDP 线格式、中继。
5. **[05 标准插件集与默认值总表](./docs/blueprint/05-standard-foundational-plugins.md)**：唯一权威默认值；各插件的配置结构与行为。
6. **[06 CLI、发放包与验收测试](./docs/blueprint/06-cli-ux-and-testing-strategy.md)**：命令与退出码、发放包与启动脚本、IPC、仿真器、10 组强制验收套件。

---

## 8. 分阶段实施路线图

每个阶段都必须通过门禁，才能进入下一阶段：

| 阶段 | 目标 | 交付物 | 门禁 |
| :--- | :--- | :--- | :--- |
| **Phase 0** | 工程骨架与领域模型 | `go.mod`、`core/model`、`core/contract`、`core/registry` | `Buffer` 引用计数与头尾扩展单测；`LinkMeta` 不变量单测（01 §3.1）；registry 注册期校验单测；`CGO_ENABLED=0` 编译通过 |
| **Phase 1** | 配置引擎与 Schema | `core/schema`、`core/config` | 06 Suite 1 全部通过（使用 mock 插件） |
| **Phase 2** | 出站、传输、装饰器、认证 | `plugins/outbound/*`、`plugins/transport/*`、`plugins/decorator/*`、`plugins/auth/noise`、`core/runtime` 的链路管线与共享套接字、`internal/testsim` | Suite 2、Suite 4、Suite 10 通过；Suite 8 中握手相关的用例通过 |
| **Phase 3** | 多链路复用与选路 | `plugins/mux/multipath`、`plugins/path/hysteresis`、会话表与宽限期 | **核心门禁**：Suite 3 与 Suite 9 的 mux 层版本通过。由于服务插件与连接管理器在 Phase 4 才交付，此阶段使用 `internal/testsim` 中的测试用夹具：直接调用 `mux.OpenChannel` 传输数据，由测试代码手动注入和重拨链路。Phase 4 再以端到端方式（经 service 插件与连接管理器）完整运行这两组套件 |
| **Phase 4** | 控制面、连接管理器、发现、服务、编解码 | `core/control`、`core/runtime/connmgr.go`、`plugins/discovery/*`、`plugins/service/*`、`plugins/codec/*` | Suite 3 与 Suite 9（端到端版本）、Suite 5、Suite 6、Suite 7（隔离部分）通过；Suite 8 全部通过 |
| **Phase 5** | CLI、发放包、交叉编译 | `cmd/cwm`、`templates/` | `validate` / `schema dump` / `up` / `status` / `bundle` / `tool` 全部可用；Suite 7 交叉编译部分通过；用生成的发放包在三个平台各手动冒烟测试一次 |

---

## 9. 扩展能力核对清单（未来插件如何接入）

下表说明更复杂的组网能力如何**只靠新增插件**实现，不需要修改 core。本蓝图**不实现**这些插件，只保证契约足以支撑它们。

| 能力 | 实现方式（所用契约） |
| :--- | :--- |
| 房主位于多条端口转发 / 反向代理线路之后，并获取真实来源 | 多个 `inbounds`，配合 `decorator.ip_acl` + `decorator.proxy_protocol`；用 `discovery.static` 广播各条线路的公网入口 |
| 查询本机 UDP 反射地址（STUN 类） | 新的 discovery 插件：通过 `NetworkHost.PacketSocket(id)` 以高优先级订阅共享套接字（按 STUN magic cookie 分类），查询后用 `PublishCandidate` 发布，候选带上 `socket:<id>` 标签 |
| 经代理查询反射地址 / 经代理打洞 | 配置一个 `outbound: <socks5 实例>` 的 `packet_sockets` 条目，让上面的同一个插件订阅该套接字；后续拨号的 `local_options.socket` 指向它 |
| 双方协调打洞 | 新的 discovery 插件：声明自定义连接器（如 `discovery.udp_punch`），通过 `SendSignal`（无直连时经锚点转发）交换时机；按 NodeID 字典序决定角色；响应方通过共享套接字发送 `PRIME` 包，发起方调用 `Connector("transport.udp")` 并使用同一个 `socket` 拨号；成功的链路自动 `bind_session` 并入现有会话 |
| 房主端动态发现本地服务（如端口每次随机的本地服务） | 新的 service 插件：自行探测本地服务，运行时调用 `PublishService`，并把展示信息放进 `Metadata`；端口变化时撤销后重新发布 |
| 客户端本地发现信标（局域网广播 / 组播公告） | 新的 service 插件：`WatchServices` 订阅目录 → 开启本地监听（内部调用 `OpenServiceChannel`）→ 在本地网络发送信标，信标中指向该本地端口。插件之间不需要互相引用 |
| 优选线路并无缝切换 | 内置的 `mux.multipath` + `path.quality_hysteresis` + 连接管理器 |
| 协议翻译 | codec 插件链 |
| 虚拟网卡 / L3 组网 | service 插件（`RequiresPrivilege: true`），使用 `unreliable_message` 通道承载 IP 包 |
| 外部进程 / WASM 插件 | 一个 bridge 插件，把契约代理到外部进程或 `wazero` 运行时 |

---

## 10. v2 修订摘要（相对 v1）

1. **传输可靠性重构**：不可靠链路上使用每链路 KCP（带拥塞控制）；mux 退化为一层薄迁移层，删除了 SACK、计时器重传和"1100 字节分片铁律"。控制消息全部走可靠的控制通道。新增会话宽限期（`Orphaned` 状态）。
2. **身份与安全**：用每节点密钥 + `Noise_IK` 取代共享 PSK。NodeID 改为公钥指纹；授权基于公钥名单与 `PeerGrants`；新增名册、吊销、`HS_REJECT` 与退出码 4；握手载荷经过认证（`observed_remote` 无法再被篡改）。
3. **打洞与代理可插拔**：新增 `outbound` 槽位（直连 / SOCKS5，含 UDP ASSOCIATE）、共享数据报套接字及分类分流、`PRIME` 包、由发起方选择的 LinkToken、cookie 抗 DoS、数据报链路上的握手重传。
4. **职责明确化**：新增连接管理器，统一调度候选拨号；候选拆分为远端 `spec` 与本地 `local_options` / `dial_profiles`，并增加远端候选过滤；中继改用短电路 ID + 扩展数据报；新增 mux 协议协商；补齐所有此前未定义的类型。
5. **配置**：明确区分 4 字段信封与挂载对象；新增 `FilePath` 类型与槽位默认实现物化；导出三种 Schema（编辑器版接受占位符，template 版允许局部片段）；合并过程追踪来源；取消自动查找配置，必须显式 `--profile`；新增 `cwm bundle` 与 `cwm tool`。
6. **一致性**：所有默认值集中到 05 §0；修正帧长计算（PROBE 为 32 字节，STREAM_DATA 头为 16 字节）；仿真器分离流式与数据报两种损伤模型；验收门禁改为可测的时限。
