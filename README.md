# ConnectWithMe (`cwm`)

ConnectWithMe 是一个**微内核、全插件化、跨平台、免提权**的通用多路径组网与协议承载底座，使用纯 Go（强制 `CGO_ENABLED=0`）实现，可交叉编译为 Windows / Linux / macOS 单文件可执行程序。

项目采用清晰的产品分层设计：
- **配置面向高级用户与自动化工具（Config-as-Code）**：通过带注释的 JSONC 与统一生成的 Draft 2020-12 JSON Schema 描述网络拓扑、出站代理、传输协议、来源核验、密钥认证、候选发现、多链路选路、协议编解码与服务转发；支持精确到文件与行列号的静态诊断和 `--format json` 机器可读输出。
- **使用面向终端用户（发放包，双击即用）**：通过 `cwm bundle` 为每个成员生成包含独立密钥、已固化配置、跨平台二进制与启动脚本的发放包；默认无需管理员或 Root 权限，双击即可运行。

---

## 核心特性

- **微内核与全插件化架构**：`core/*` 仅提供注册表、生命周期编排、配置与 Schema 引擎、链路建立管线、会话管理、连接调度、共享数据报套接字与事件总线；全部 9 大能力槽位（**33 个内置标准插件**：22 个核心基础插件 + 11 个 Phase 6 扩展插件）均以插件形式实现，内核不直接拨号或监听网络。
- **异构多链路复用与零依赖纯 Go KCP**：单个对端会话可同时承载 `0..N` 条异构链路（TCP、UDP、WebSocket、Loopback、SOCKS5 代理链路、经锚点的虚拟中继链路及协调 UDP 打洞链路）。不可靠链路通过自研轻量级、零外部依赖的纯 Go KCP ARQ 核心（`plugins/mux/multipath/internal/kcp`，无 `kcp-go/v5` / `reedsolomon` / `gmsm` 依赖）提供可靠传输与拥塞控制；上层复用器按序列号实现跨链路无损迁移与重排，主链路切换或单链路中断时业务连接不断开；全链路断开时会话进入宽限期（`Orphaned`），期间恢复任一链路即可续传。
- **NAT 穿透、动态发现与 L3 虚拟网卡**：内置 RFC 5389 `discovery.stun` 与双向协调 `discovery.udp_punch`（按 `NodeID` 字典序选角 + `PRIME` 预热打洞）、动态本地端口探测发布 `service.dynamic_probe`、客户端自动绑定并发送局域网发现信标 `service.lan_beacon`，以及跨平台纯 Go L3 虚拟网卡 `service.tun`（仅在配置启用时要求系统特权）。
- **外部进程与 WebAssembly 沙箱扩展**：内置 `*.external_process`（stdio 长度前缀 JSON-RPC）与 `*.wasm`（基于纯 Go `wazero` 沙箱，支持内存页与调用超时上限）两套 Bridge 插件，覆盖 `codec`、`decorator`、`service` 三大槽位，无需重新编译主程序即可使用任意语言扩展能力。
- **质量感知与滞回选路**：内置 `path.quality_hysteresis` 结合 SRTT、Jitter、丢包率与成本权重评分，通过预热样本门槛、得分比值、最小差值与冷却时间避免链路抖动，并支持流流量与数据报流量独立选主。
- **身份即密钥（Identity is a Key）**：标准鉴权插件 `auth.noise` 基于 `Noise_IK_25519_ChaChaPoly_SHA256` 实现 1-RTT 双向认证与每链路独立 AEAD 加密；`NodeID` 由已认证公钥派生，不可自报或伪造；支持公钥白名单、`PeerGrants` 细粒度授权、锚点名册同步（Roster）与密钥吊销。
- **配置热重载与即时吊销**：支持通过 `cwm reload`（Admin IPC `POST /v1/reload`）、POSIX `SIGHUP` 或零依赖纯 Go SHA-256 文件轮询监听（`runtime.reload.watch`）在线热重载配置。七阶段预检失败保持运行态 100% 不变；授权吊销时 1 秒内即时踢出目标会话并广播最新名册，同时保持未吊销成员的健康连接零中断。
- **结构化 `slog` 与凭据自动脱敏**：全仓库内核与插件统一使用结构化 `slog`（携带 `network_id`、`plugin_type`、`plugin_id` 等规范键），提供无锁动态日志级别（`DynamicLevel`）、热路径限频（`RateLimiter`）与纵深防御脱敏处理器（`RedactingHandler` + `SecretString`），确保私钥、代理密码与 Bearer 令牌永不落盘。
- **可审计的来源防伪造**：禁止将底层 Socket `RemoteAddr()` 直接视作真实来源。`LinkMeta.EffectiveRemote()` 仅采纳经过 `trusted_cidrs` 核验的观测记录；内置 `decorator.ip_acl`、`decorator.proxy_protocol`（v1/v2）、`decorator.http_forwarded`（自右向左回溯防伪造）与 `decorator.tls`。
- **多语义逻辑通道与跨协议翻译**：支持 `reliable_ordered`（有序字节流）、`reliable_message`（有序离散消息）与 `unreliable_message`（无队头阻塞数据报）；支持在服务消费侧与提供侧独立挂载 `codec` 管线实现端到端协议翻译。
- **多网络隔离与易嵌入扩展**：单进程可运行 `1..K` 个互相隔离的 `networks[]`；节点无需区分固定客户端或服务端模式；外部 Go 二进制可通过单行匿名导入 `ConnectWithMe/plugins/standard` 并配合 `commands.AppOptions` 快速定制品牌与扩展子命令。

---

## 架构概览

```mermaid
flowchart TB
    subgraph CLI["配置与交互层 (cmd/cwm, core/config, core/schema)"]
        Profile["Profile / Template (JSONC)"]
        Schema["Draft 2020-12 Schema 引擎"]
        Loader["七阶段加载与诊断管线"]
        Tools["cwm bundle / cwm tool / reload / AdminIPC"]
        Profile --> Loader
        Schema --> Loader
    end

    subgraph Kernel["微内核底座 (core/runtime)"]
        Registry["插件注册表"]
        Reloader["原子热重载与纯 Go Watcher"]
        ConnMgr["连接管理器 (候选调度与安全过滤)"]
        Pipeline["链路建立管线 (装饰器 -> 前导 -> 认证 -> 会话)"]
        Sessions["多链路会话表 (含 Orphaned 宽限期)"]
        Sockets["共享数据报套接字 (分类分流)"]
        Control["控制通道 #0 (候选 / 服务 / 信令)"]
        Events["事件总线与脱敏 slog"]
    end

    subgraph Plugins["九大插件槽位 (plugins/*, 共 33 个内置插件)"]
        P9["9 service: TCP/UDP 转发 / 动态探测 / LAN 信标 / TUN / Process / WASM"]
        P8["8 codec: 直通 / 分帧 / Process / WASM"]
        P6["6 mux: 多链路复用、纯 Go KCP ARQ 与迁移"]
        P7["7 path: 质量评分与滞回选路"]
        P5["5 discovery: 静态 / 反射 / 锚点中继 / STUN / UDP 打洞"]
        P4["4 auth: Noise IK 认证与每链路加密"]
        P3["3 decorator: IP ACL / PROXY / XFF / TLS / Process / WASM"]
        P2["2 transport: TCP / UDP / WS / Loopback"]
        P1["1 outbound: 直连 / SOCKS5"]
    end

    Loader --> Kernel
    Registry --> Kernel
    P9 <--> P8
    P8 <--> P6
    P6 <--> P7
    P6 <--> Control
    P6 <--> Sessions
    ConnMgr --> Pipeline
    Pipeline --> P4
    P4 <--> P3
    P3 <--> P2
    P2 --> P1
    Sockets --> P2
    P1 --> Sockets
    P5 <--> Kernel
```

更深入的协议分层、状态机与安全模型说明请参见 [架构与安全模型](docs/architecture.md)。

---

## 快速开始

### 1. 构建二进制

要求 Go 1.24+（仓库 `go.mod` 当前声明 `go 1.26.0`），构建时强制禁用 CGO：

```bash
CGO_ENABLED=0 go build -trimpath -o cwm ./cmd/cwm
./cwm version
```

跨平台编译六个标准目标（可配合 `cwm bundle --binary-dir ./release` 使用）：

```bash
mkdir -p release
for target in linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/amd64 darwin/arm64; do
  GOOS=${target%/*} GOARCH=${target#*/}
  ext=""; [ "$GOOS" = "windows" ] && ext=".exe"
  CGO_ENABLED=0 GOOS=$GOOS GOARCH=$GOARCH \
    go build -trimpath -o "release/cwm-${GOOS}-${GOARCH}${ext}" ./cmd/cwm
done
```

### 2. 最小组网示例（房主发布本地 TCP 服务，客户端接入）

**步骤 1：生成房主与客户端的独立 X25519 密钥**

```bash
mkdir -p demo/keys
./cwm tool auth.noise keygen --name Host   --out demo/keys/host.cwmkey
./cwm tool auth.noise keygen --name Client --out demo/keys/client.cwmkey
```

记下房主输出的 `PublicKey`（形如 `base64:...`），供客户端钉扎使用。

**步骤 2：基于内置模板初始化配置**

```bash
./cwm template init demo/host.jsonc   --from builtin:host-basic
./cwm template init demo/client.jsonc --from builtin:client-basic
```

该命令会在 `demo/` 目录生成带中文注释的 JSONC profile，以及供编辑器自动补全使用的 `cwm.schema.json` 与 `cwm.template.schema.json`。

**步骤 3：将客户端公钥授权写入房主配置（保留原文件注释与格式）**

```bash
./cwm tool auth.noise authorize \
  --profile demo/host.jsonc \
  --name Client \
  --key demo/keys/client.cwmkey
```

**步骤 4：静态校验并启动**

```bash
# 校验并启动房主（将本地 127.0.0.1:25565 发布为逻辑服务 demo-service）
./cwm validate --profile demo/host.jsonc \
  -p key_file=./keys/host.cwmkey \
  -p public_address=198.51.100.10:17001 \
  -p target_address=127.0.0.1:25565

./cwm up --profile demo/host.jsonc \
  -p key_file=./keys/host.cwmkey \
  -p public_address=198.51.100.10:17001 \
  -p target_address=127.0.0.1:25565
```

在客户端机器（或另一终端）启动客户端：

```bash
./cwm up --profile demo/client.jsonc \
  -p key_file=./keys/client.cwmkey \
  -p host_public_key="base64:<房主公钥>" \
  -p host_address=198.51.100.10:17001 \
  -p local_port=18080
```

就绪后，本地应用连接 `127.0.0.1:18080` 即可透明访问房主的 `127.0.0.1:25565`。运行 `./cwm status` 可实时查看节点身份、会话状态、各条链路 RTT/抖动/丢包率/得分与本地监听端口。

**步骤 5（可选）：为普通用户打包双击即用的发放包**

```bash
./cwm bundle \
  --profile demo/client.jsonc \
  -p key_file=./keys/client.cwmkey \
  -p host_public_key="base64:<房主公钥>" \
  -p host_address=198.51.100.10:17001 \
  --name "Client" \
  --out dist/client \
  --platforms windows/amd64,darwin/arm64,linux/amd64 \
  --binary-dir ./release
```

完整部署场景（反向代理 / PROXY Protocol、SOCKS5 代理出站、发放包分发流程）请参见 [安装与快速上手](docs/getting-started.md)。

---

## 内置标准插件总览

当前默认二进制通过 `plugins/standard` 内嵌 **9 大槽位、共 33 个标准插件**（22 个核心基础插件 + 11 个 Phase 6 扩展插件；可通过 `cwm plugins list` 查询；除 `service.tun` 仅在配置启用时要求系统特权外，其余 32 个插件均默认免提权运行）：

| 槽位类别 | 内置插件 | 角色说明 |
| :--- | :--- | :--- |
| `outbound` | `outbound.direct` *(默认)*、`outbound.socks5` | 出站路径：OS 直连与 SOCKS5（含 TCP CONNECT、UDP ASSOCIATE 与代理链） |
| `transport` | `transport.tcp`、`transport.udp`、`transport.ws`、`transport.loopback` | 原始承载：TCP 流、UDP（LinkToken 分用/漂移/Cookie 抗 DoS）、WebSocket、进程内回环 |
| `decorator` | `decorator.ip_acl`、`decorator.proxy_protocol`、`decorator.http_forwarded`、`decorator.tls`、`decorator.external_process`、`decorator.wasm` | 入站/出站装饰：IP 访问控制、PROXY v1/v2、HTTP 转发头防伪造提取、TLS 1.3 流量伪装，以及外部进程 / `wazero` WASM 自定义装饰器 |
| `auth` | `auth.noise` | 身份与加密：Noise IK 双向认证、每链路 AEAD、公钥授权与名册同步（附 `keygen`/`pubkey`/`authorize`/`revoke` 工具，支持热重载即时吊销） |
| `discovery` | `discovery.static`、`discovery.peer_reflexive`、`discovery.host_relay`、`discovery.stun`、`discovery.udp_punch` | 候选发现与穿透：静态公网候选、锚点上报 UDP 反射地址、经锚点虚拟中继、RFC 5389 STUN 反射发现与双向协调 UDP 打洞 |
| `mux` | `mux.multipath` *(默认)* | 多链路会话复用：零依赖纯 Go KCP ARQ、无损通道迁移、多语义逻辑通道与探测 |
| `path` | `path.quality_hysteresis` *(默认)* | 选路策略：综合延迟/抖动/丢包/权重的滞回切换、热备保留与出站裁剪 |
| `codec` | `codec.passthrough`、`codec.frame_delimiter`、`codec.external_process`、`codec.wasm` | 协议编解码：直通、字节流与离散消息分帧翻译（`line_lf` / `u16be_len` / `u32be_len`），以及外部进程 / WASM 自定义编解码 |
| `service` | `service.tcp_export`、`service.tcp_import`、`service.udp_export`、`service.udp_import`、`service.dynamic_probe`、`service.lan_beacon`、`service.tun` *(需特权)*、`service.external_process`、`service.wasm` | 业务服务：TCP/UDP 静态发布与导入、动态本地端口探测发布、客户端局域网发现信标、L3 虚拟网卡（TUN），以及外部进程 / WASM 自定义服务 |

所有插件的配置字段、连接器参数与权威默认值表请参见 [内置插件参考](docs/plugins.md)。

---

## CLI 命令速查

`cwm` 遵循显式配置原则，不自动扫描配置文件；全局支持 `--format text|json` 与 `--log-level debug|info|warn|error`。

| 命令 | 说明 |
| :--- | :--- |
| `cwm up --profile <file>` | 启动节点并驻留前台（别名 `run`，简写 `-c`，支持 `--dry-run` 与 `-p/--param`） |
| `cwm validate --profile <file>` | 执行七阶段静态配置校验（支持 `--print-resolved` 与精确行列号 JSON 诊断） |
| `cwm schema dump [-o <dir>] [--plugin <type>]` | 导出 Draft 2020-12 JSON Schema（profile 版、template 版或单插件独立版） |
| `cwm plugins list [--category <cat>]` | 列出已编译的插件、连接器与离线工具 |
| `cwm template list \| inspect \| init` | 查看内嵌模板、检视参数定义或初始化入门配置 |
| `cwm bundle --profile <file> --out <dir>` | 校验、固化配置、自动收集引用资产并生成跨平台发放包 |
| `cwm tool <plugin_type> [subcmd]` | 调用插件离线工具（如 `auth.noise keygen / pubkey / authorize / revoke`） |
| `cwm status [--pid <pid>]` | 通过本机 Admin IPC 查询运行中实例的会话、链路质量与服务目录 |
| `cwm reload [--pid <pid>]` | 通过本机认证 Admin IPC (`POST /v1/reload`) 触发校验先行的配置热重载（亦支持 POSIX `SIGHUP` 与 `runtime.reload.watch`） |
| `cwm version` | 输出版本号、Go 运行时、平台架构与内置插件数量 |

**标准退出码**：`0` 正常退出 · `1` 运行时内部错误 · `2` 用法或配置/校验错误 · `3` 系统权限不足 · `4` 所有上游连续认证被拒（未授权或已吊销）。

详细命令用法与排障手册请参见 [CLI 与运维指南](docs/cli-and-operations.md)。

---

## 文档导航

### 使用、运维与开发文档（`docs/`）

- [文档总目录](docs/README.md)
- [安装、构建与快速上手](docs/getting-started.md) — 构建、跨平台编译、基础组网、反向代理、SOCKS5 与发放包全流程
- [Config-as-Code 配置指南](docs/configuration.md) — JSONC 语法、七阶段加载、模板继承、参数插值、Schema、`runtime.reload`、`FilePath` 追踪与远端候选安全策略
- [内置标准插件参考](docs/plugins.md) — 9 大槽位 33 个插件的完整配置项、连接器参数与默认值总表
- [CLI、本地 IPC 与运维排障](docs/cli-and-operations.md) — 全部子命令、`cwm reload` / `SIGHUP` / `POST /v1/reload` 热重载、结构化 `slog` 与脱敏、日志滚动与常见故障排查
- [架构设计、协议与安全模型](docs/architecture.md) — 微内核边界、纯 Go KCP、热重载架构、线级协议分层、会话宽限期、多链路迁移与安全威胁防护
- [插件开发与测试指南](docs/plugin-development.md) — 编写与注册新插件、`plugins/standard` 与 `AppOptions` 外部嵌入、Phase 6 可选契约、外部进程 / WASM Bridge 协议与验收测试体系

### 工程规范与架构蓝图（权威参考）

开发或修改微内核与插件前，请先阅读 [AGENTS.md](AGENTS.md) 与 [BLUEPRINT.md](BLUEPRINT.md)，以及 `docs/blueprint/` 下的七份分册规范：

1. [01 - 核心领域模型与数据结构规范](docs/blueprint/01-core-domain-and-data-model.md)
2. [02 - Config-as-Code 与 Profile 引擎规范](docs/blueprint/02-config-as-code-and-json-schema.md)
3. [03 - 九大插件接口契约与微内核生命周期规范](docs/blueprint/03-plugin-contracts-and-lifecycle.md)
4. [04 - 线级协议、多链路复用与无缝迁移规范](docs/blueprint/04-wire-protocol-and-multipath-session.md)
5. [05 - 标准通用基础插件集规范与默认值总表](docs/blueprint/05-standard-foundational-plugins.md)
6. [06 - CLI、发放包、本地状态 IPC 与测试验收规范](docs/blueprint/06-cli-ux-and-testing-strategy.md)
7. [07 - Phase 6 扩展能力、插件人机工程、配置热重载与结构化日志规范](docs/blueprint/07-phase6-extensions-and-hardening.md)

---

## 测试与验证

项目包含完整的单元测试、确定性网络仿真器（`internal/testsim`）以及覆盖配置、防伪造、异构多链路热切换、UDP 漂移抗 DoS、中继升级直连、协议翻译、多网络隔离、身份授权、会话宽限期、SOCKS5 共享套接字、配置热重载与即时吊销、结构化日志与凭据防泄漏、以及 Phase 6 扩展插件与六平台交叉编译的 **13 组强制验收测试套件**：

```bash
# 运行全量测试（带竞态检测）
go test -race ./...

# 仅运行验收测试套件
go test -race -v ./tests/acceptance/...
```

## 项目结构

```text
ConnectWithMe/
├── cmd/cwm/                  # CLI 入口、子命令实现（含 reload 与 AppOptions）、插件注册与本机 Admin IPC
├── core/                     # 微内核（model / contract / registry / schema / config / control / runtime / events）
├── plugins/
│   ├── standard/             # 33 个标准内置插件的一站式聚合注册包（供 cwm 及外部二进制复用）
│   ├── bridge/               # 外部进程（stdio RPC）与纯 Go wazero WASM 沙箱 Bridge 插件及共享协议
│   └── ...                   # 九大槽位原生插件（outbound / transport / decorator / auth / discovery / mux / path / codec / service）
├── templates/                # go:embed 内嵌 builtin: 模板与入门 profile
├── internal/testsim/         # 确定性网络仿真器与进程内 SOCKS5 测试服务器
├── tests/acceptance/         # 13 组端到端验收测试与跨进程实机测试
├── docs/                     # 用户文档、开发指南与 blueprint/ 工程蓝图分册（01–07）
├── BLUEPRINT.md              # 架构与工程实现总蓝图
└── AGENTS.md                 # 仓库开发约束与权威规范索引
```
