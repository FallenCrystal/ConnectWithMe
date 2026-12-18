# ConnectWithMe 文档中心

本目录包含 ConnectWithMe（`cwm`）的用户使用文档、配置与插件参考、架构与安全说明、开发者指南，以及位于 `blueprint/` 下的规范性工程蓝图。

## 按角色阅读

### 1. 部署与日常使用
- **[安装、构建与快速上手](getting-started.md)**
  - 从源码构建与 6 平台免 CGO 交叉编译
  - 房主 + 客户端最小组网闭环
  - 生成并分发跨平台双击即用发放包（`cwm bundle`）
  - 端口转发/反向代理后端部署与 SOCKS5 代理出站配置
- **[Config-as-Code 配置指南](configuration.md)**
  - `profile` 与 `template` 的区别、`PluginEnvelope` 四字段规范与挂载对象
  - 七阶段确定性加载管线、`extends` 按 ID 合并与参数强类型插值
  - 三种 Draft 2020-12 JSON Schema 与编辑器/AI Agent 集成
  - `runtime.reload` 文件监听热重载配置与 `FilePath` 资产追踪（含 Bridge 二进制与 WASM 模块）
  - 远端候选安全策略（`candidate_policy`、`deny_remote_cidrs`、`dial_profiles`）与内置模板参数总表
- **[内置标准插件参考](plugins.md)**
  - 9 大扩展槽位、**33 个内置标准插件**（22 个核心 + 11 个 Phase 6 扩展：STUN、UDP 打洞、动态探测、局域网信标、L3 TUN、外部进程与 `wazero` WASM Bridge）的完整配置项、连接器参数、离线工具与行为说明
  - 全项目权威默认值速查与 `Reloadable` 原地热重载能力清单
- **[CLI、本地 IPC 与运维排障](cli-and-operations.md)**
  - 全部 10 个子命令（含 `cwm reload`）的参数、`--format json` 结构与进程退出码定义
  - 本机认证 Admin IPC（`GET /v1/health`、`GET /v1/status`、`POST /v1/reload`）与发现文件机制
  - 配置热重载运维（`cwm reload`、POSIX `SIGHUP`、`runtime.reload.watch`）与授权吊销即时踢出
  - 结构化 `slog`、凭据自动脱敏、日志滚动配置与常见故障排查清单

### 2. 架构评估与安全审计
- **[架构设计、协议与安全模型](architecture.md)**
  - 微内核边界与五大架构铁律
  - 线级封装分层（L0–L3）、零依赖纯 Go KCP ARQ 与无损通道迁移机制
  - 配置热重载三阶段原子对账与即时吊销架构
  - 会话状态机（含 `Orphaned` 宽限期）、同时互拨冲突消解与质量滞回选路算法
  - 经锚点中继与 STUN / UDP 打洞向直连升级的完整过程
  - 密码学身份、防重放、来源防伪造、SSRF 防护、L3 TUN 源 IP 防伪造、日志脱敏与 Bridge 沙箱隔离设计

### 3. 插件扩展与代码贡献
- **[插件开发与测试指南](plugin-development.md)**
  - 编译期插件模型、依赖红线、`plugins/standard` 聚合包与 `commands.AppOptions` 外部二进制嵌入
  - 编写新插件的完整步骤（配置结构体、Tag 规范、`PluginSpec`、生命周期接口与注册）
  - 宿主接口 `NetworkHost`、Phase 6 可选契约（`Reloadable`、`ObservedPacketAddr`、`JSONConnectorDialer`、`LocalEndpointRevoker`、`PacketSocketWriter`）与 `core/events` 日志基础设施
  - 编写外部进程与 `wazero` WASM Bridge 插件（完整 JSON-RPC v1 协议与 Guest ABI 规范）
  - 使用 `internal/testsim` 仿真器与 13 组验收测试套件进行验证

---

## 文档权威性说明

本仓库文档分为两层：

1. **操作与开发者指南（`README.md` 与 `docs/*.md`）**：面向使用者、运维人员与新加入的开发者，提供清晰的上手路径、参考表格与原理解释。
2. **规范性工程蓝图（`AGENTS.md`、`BLUEPRINT.md` 与 `docs/blueprint/01–07`）**：系统的最高工程规范。当需要精确核对 Go 接口签名、字节级线协议格式或参数权威默认值时，以蓝图为准：
   - Go 接口签名权威：[03 - 九大插件接口契约与微内核生命周期规范](blueprint/03-plugin-contracts-and-lifecycle.md)（Phase 6 可选契约与扩展增补见 [07 分册](blueprint/07-phase6-extensions-and-hardening.md)）
   - 线级字节格式权威：[04 - 线级协议、多链路复用与无缝迁移规范](blueprint/04-wire-protocol-and-multipath-session.md)
   - 数值默认值权威：[05 - 标准通用基础插件集规范 §0](blueprint/05-standard-foundational-plugins.md#0-默认值总表唯一权威来源)（Phase 6 新增默认值见 [07 分册 §0](blueprint/07-phase6-extensions-and-hardening.md#0-phase-6-新增默认值总表增补-05-01)）
   - 领域模型与数据结构：[01 - 核心领域模型与数据结构规范](blueprint/01-core-domain-and-data-model.md)
   - 配置加载与 Schema 引擎：[02 - Config-as-Code 与 Profile 引擎规范](blueprint/02-config-as-code-and-json-schema.md)
   - CLI 交互与验收测试门禁：[06 - CLI、发放包、本地状态 IPC 与测试验收规范](blueprint/06-cli-ux-and-testing-strategy.md)
   - Phase 6 扩展能力、热重载与结构化日志：[07 - Phase 6 扩展能力、插件人机工程、配置热重载与结构化日志规范](blueprint/07-phase6-extensions-and-hardening.md)
