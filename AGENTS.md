# AGENTS.md — ConnectWithMe 开发与扩展强制规范

任何在本仓库工作的 AI Agent 在编写、修改或评审代码前，**必须按顺序阅读并严格遵守以下蓝图文档**：

1. **总纲与实施路线图**：[BLUEPRINT.md](./BLUEPRINT.md)
2. **分册 01（核心领域模型）**：[docs/blueprint/01-core-domain-and-data-model.md](./docs/blueprint/01-core-domain-and-data-model.md)
3. **分册 02（JSONC + 统一 JSON Schema 配置引擎）**：[docs/blueprint/02-config-as-code-and-json-schema.md](./docs/blueprint/02-config-as-code-and-json-schema.md)
4. **分册 03（九大插件接口契约与生命周期）**：[docs/blueprint/03-plugin-contracts-and-lifecycle.md](./docs/blueprint/03-plugin-contracts-and-lifecycle.md)
5. **分册 04（线级协议、多链路复用与无缝迁移）**：[docs/blueprint/04-wire-protocol-and-multipath-session.md](./docs/blueprint/04-wire-protocol-and-multipath-session.md)
6. **分册 05（标准插件集与默认值总表）**：[docs/blueprint/05-standard-foundational-plugins.md](./docs/blueprint/05-standard-foundational-plugins.md)
7. **分册 06（CLI、发放包与验收测试）**：[docs/blueprint/06-cli-ux-and-testing-strategy.md](./docs/blueprint/06-cli-ux-and-testing-strategy.md)

权威顺序：接口签名以 03 为准，字节格式以 04 为准，数值默认值以 05 §0 为准。

## 不可违背的红线约束
- **微内核纯洁性**：`core/*` 只提供底座机制与抽象接口，所有具体出站方式、传输、协议装饰器、鉴权、发现、多路复用、选路、协议翻译与服务暴露一律实现在 `plugins/<category>/<name>` 中；`core/*` 不得直接拨号/监听网络，不得硬编码具体插件类型名。
- **反假设设计**：严禁假设“单对端单连接”、严禁把底层 Socket `RemoteAddr()` 直接当作真实来源（必须经 `LinkMeta.EffectiveRemote()` 与白名单核验）、严禁假设节点必有虚拟 IP 或 `ip:port`、严禁假设转发载荷只能是原始字节流。
- **身份即密钥**：`NodeID` 只能由 auth 插件从经过认证的密钥派生，严禁信任对端自报身份；私钥不得出现在日志、`--print-resolved` 或 IPC 输出中。
- **配置统一性**：所有插件配置一律包裹在标准 `PluginEnvelope`（`id`, `enabled`, `type`, `config`）内，额外结构只能由 core 定义的挂载对象承载；字段严格采用 `snake_case` 并导出至统一的 Draft 2020-12 JSON Schema。
- **跨平台免提权**：强制 `CGO_ENABLED=0` 纯 Go 实现，核心与标准插件默认无需管理员/Root 权限即可在 Windows / Linux / macOS 单文件运行。
