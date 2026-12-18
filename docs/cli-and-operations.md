# CLI 命令参考、本地 IPC、热重载与运维排障

本文档详述 `cwm` 全部子命令参数、机器可读输出格式、进程退出码、本机认证 Admin IPC、配置热重载（`cwm reload` / `SIGHUP` / 文件监听）、结构化 `slog` 与自动脱敏、日志滚动机制以及常见运维排障方法。

---

## 1. 全局参数与退出码

### 1.1 全局约定
- **无隐式查找**：运行不带子命令的 `cwm` 仅向 stderr 打印简明用法并以退出码 `2` 退出；任何运行命令都必须显式传入 profile 路径。
- **全局参数**：
  - `--format text|json`（默认 `text`）：设为 `json` 时，所有命令的 stdout 输出严格为合法 JSON（`cwm up` 输出 JSON Lines 事件流；内部结构化日志始终输出至 stderr 与日志文件，不污染 stdout）。
  - `--log-level debug|info|warn|error`：覆盖配置中的 `runtime.console.level`。

### 1.2 标准退出码

| 退出码 | 含义 | 典型触发场景 |
| :---: | :--- | :--- |
| `0` | 正常完成 / 优雅退出 | 命令成功完成，或 `cwm up` 收到 `SIGINT` / `SIGTERM`（Windows 下 Ctrl+C）后优雅关停 |
| `1` | 运行时或内部错误 | 端口被占用、无法写入日志文件、IPC 绑定失败、I/O 异常 |
| `2` | 用法或配置校验错误 | 未知命令/参数、profile 不存在、JSONC 语法错、Schema/语义校验失败、本地 `.cwmkey` 缺失或损坏 |
| `3` | 系统权限不足 | 启用了声明 `RequiresPrivilege: true` 的插件但当前进程非管理员/Root |
| `4` | 认证持续被拒 | 所有上游连续 3 次以 `unauthorized` 失败（密钥未授权或已被房主吊销），stderr 会提示本机公钥以便联系房主 |

---

## 2. 子命令详解

### 2.1 `cwm up`（别名 `cwm run`）

启动微内核并驻留前台运行：

```bash
cwm up --profile <path> [flags]
# 或位置参数形式 / 简写 -c：
cwm up -c <path>
cwm up <path>
```

| 参数 | 说明 |
| :--- | :--- |
| `-c, --profile <path>` | Profile JSONC 路径（与位置参数二选一，必填） |
| `-p, --param k=v` | 覆盖参数值（可重复指定） |
| `--param-file <path>` | 从 JSON/JSONC 或 `key=value` 文件加载参数 |
| `--log-file <path>` | 覆盖 `runtime.log_file.path` |
| `--dry-run` | 完成七阶段加载与全部插件 `Provision` 后立即以 `0` 退出，不打开任何网络端口或 IPC |

**`--format json` 实时事件流（JSON Lines）**：
- 启动完成时输出 `{"type":"engine.started","time":"...","data":{"profile":"...","ipc_addr":"127.0.0.1:..."}}`
- 运行期间每行输出一条 `RuntimeEvent`（如 `session.up`、`link.up`、`path.primary_changed`、`session.orphaned`、`session.down`、`services.updated`、`auth.rejected`、`config.reloaded`、`config.reload_failed` 等）
- 退出时输出 `{"type":"engine.stopped","time":"...","exit_code":0,"data":{...}}`

### 2.2 `cwm validate`

执行完整的七阶段静态配置加载与语义校验，不启动任何网络资源：

```bash
cwm validate --profile <path> [-p k=v ...] [--param-file <path>] [--print-resolved] [--show-secrets]
```

| 参数 | 说明 |
| :--- | :--- |
| `--print-resolved` | 输出经过 `extends` 合并、参数插值、槽位默认值物化后的最终 JSON；`SecretString` 与 `secret: true` 参数默认脱敏为 `"[REDACTED]"` |
| `--show-secrets` | 与 `--print-resolved` 联用，显示配置内 `SecretString` 明文（**`.cwmkey` 私钥文件内容在任何情况下均不输出**） |

**`--format json` 校验失败诊断示例**：

```json
{
  "valid": false,
  "errors": [
    {
      "stage": "json_schema",
      "file": "/abs/path/profile.jsonc",
      "line": 48,
      "column": 11,
      "json_pointer": "/networks/0/inbounds/0/decorators/1/config/trust_cidrs",
      "message": "property 'trust_cidrs' is not allowed (did you mean 'trusted_cidrs'?)"
    }
  ],
  "warnings": []
}
```

`stage` 取值涵盖七个阶段：`jsonc_parse`、`extends`、`params`、`slot_defaults`、`json_schema`、`decode`、`semantic`。

### 2.3 `cwm schema dump`

导出基于当前二进制插件集生成的 Draft 2020-12 JSON Schema：

```bash
# 向 stdout 输出编辑器版 profile Schema
cwm schema dump

# 向指定目录同时写出 cwm.schema.json 与 cwm.template.schema.json
cwm schema dump -o ./configs

# 仅输出单个插件的配置 Schema（含其连接器的 dial_spec 与 local_options）
cwm schema dump --plugin transport.udp
cwm schema dump --plugin transport.udp -o ./schemas
```

### 2.4 `cwm plugins list`

列出编译进当前二进制的全部插件、`slot_default` / `requires_privilege` 标记、摘要、连接器 `HandlerType` 及离线工具：

```bash
cwm plugins list
cwm plugins list --category transport
cwm plugins list --format json
```

### 2.5 `cwm template`

管理内嵌 `builtin:` 模板与入门配置：

```bash
# 列出所有内嵌模板
cwm template list

# 检查模板或 profile（含其 extends 继承链）声明的全部参数
cwm template inspect builtin:host-basic
cwm template inspect ./my-profile.jsonc

# 生成带中文注释的入门 profile，若同目录缺失 Schema 则自动写出两份 Schema 文件
cwm template init ./host.jsonc --from builtin:host-basic [--force]
```

### 2.6 `cwm bundle`

生成面向普通用户的跨平台双击即用发放包：

```bash
cwm bundle \
  --profile <file> \
  --out <dir> \
  [-p k=v ...] [--param-file <file>] \
  [--include <extra-file> ...] \
  [--name "<display-name>"] \
  [--platforms windows/amd64,darwin/arm64,linux/amd64] \
  [--binary-dir ./release]
```

要点：
- 未指定 `--platforms` 时仅打包当前平台并复制当前运行中的 `cwm` 二进制。
- 指定非当前平台时必须同时提供 `--binary-dir`，其中二进制命名须遵循 `cwm-<goos>-<goarch>[.exe]`。
- 自动收集配置中全部 `FilePath` 资产（如 `.cwmkey`、TLS 证书、`authorized_peers_file`、`wintun_dll`、外部进程二进制 `command`、WASM 模块 `wasm_file`），去重复制并改写 `profile.jsonc` 内路径为包内相对路径；`.cwmkey` / `.key` / `_key.pem` 资产在 POSIX 上自动设为 `0600` 权限，脚本与二进制自动设为 `0755`。

### 2.7 `cwm tool`

调用插件在 `PluginSpec.Tools` 中注册的离线子命令：

```bash
# 列出插件提供的全部离线工具
cwm tool auth.noise

# 生成新密钥对
cwm tool auth.noise keygen --name Alice --out ./alice.cwmkey

# 查看公钥与 PeerEntry JSON
cwm tool auth.noise pubkey ./alice.cwmkey

# 无损 Patch 添加授权成员（保留注释）
cwm tool auth.noise authorize \
  --profile ./host.jsonc [--network default] \
  --name Alice (--key ./alice.cwmkey | --public-key base64:...) \
  [--allow-relay=true] [--publish "room-*"]

# 吊销成员授权（将 disabled 置为 true）
cwm tool auth.noise revoke --profile ./host.jsonc [--network default] --name Alice
```

`cwm tool` 同样支持 `--format json` 以便脚本与自动化系统解析输出。

### 2.8 `cwm status`

通过本机 Admin IPC 查询正在运行的 `cwm` 实例：

```bash
# 单个实例时自动查询；多实例时列出 PID 并要求指定 --pid
cwm status
cwm status --pid 41820
cwm status --format json
```

返回内容包括版本、启动时间、profile 路径、每个 Network 的本机身份、本地实际监听端点（`LocalEndpoints`）、已同步服务目录（`Catalog`）、活跃/孤儿会话、主备链路分配（`StreamPrimary`、`DatagramPrimary`、`Standby`）及每条链路的 `transport`、`EffectiveRemote`、`SRTT`、`Jitter`、`LossRate` 与 `Score`。

### 2.9 `cwm reload`

通过本机认证 Admin IPC（`POST /v1/reload`）向正在运行的 `cwm` 实例触发校验先行的配置热重载：

```bash
# 单个运行实例时自动触发；多实例时须指定 --pid
cwm reload
cwm reload --pid 41820
cwm reload --pid 41820 --format json
```

| 参数 | 说明 |
| :--- | :--- |
| `--pid <pid>` | 指定目标实例 PID（存在多个运行中实例时必填，发现逻辑与 `cwm status` 一致） |
| `--format text\|json` | 全局参数：`text` 打印人类可读变更摘要；`json` 直接输出 `ReloadResponse` 或 `ReloadErrorResponse` |

**退出码语义**：
- `0`：热重载成功提交（输出 `generation`、增删改/重启网络列表、踢出吊销对端数及日志级别是否变化）。
- `2`：远端实例返回 HTTP `422` 配置七阶段静态校验或预检失败（打印精确行列号诊断，目标实例运行态保持 100% 不变）、指定的 `--pid` 未匹配任何运行中实例，或本机存在多个实例但未指定 `--pid`。
- `1`：本机无运行中实例、IPC 通信失败或远端返回 `409`/`500`/`501`。

`--format json` 成功响应示例：

```json
{
  "reloaded_at": "2026-12-18T05:30:00Z",
  "summary": {
    "generation": 2,
    "reason": "ipc",
    "networks_updated": ["default"],
    "revoked_peers": ["n_..."],
    "log_level_changed": true
  }
}
```

### 2.10 `cwm version`

```bash
cwm version
cwm version --format json
```

输出版本号、Go 工具链版本、`GOOS/GOARCH` 及已注册插件总数（标准构建为 `33`）。

---

## 3. 本机认证 Admin IPC（`cmd/cwm/adminipc`）

Admin IPC 实现于 CLI 层（而非 `core/*`），用于暴露微内核的只读状态快照 `EngineRuntime.Snapshot()` 与受控的校验先行热重载入口，绝不暴露任何私钥材料。

- **监听地址**：当 `runtime.admin_ipc.enabled` 为 `true`（默认）时，仅绑定 `127.0.0.1:0`（随机本地回环端口，不对外暴露）。
- **鉴权方式**：每次启动生成 32 字节（64 位 hex）随机 Bearer Token，所有请求必须携带 `Authorization: Bearer <token>`（常数时间 `subtle.ConstantTimeCompare` 比对），令牌缺失或无效返回 HTTP `401 Unauthorized`。
- **接口路径与方法约束**：
  - `GET /v1/health` → `200 OK` + `{"status":"ok"}`（非 `GET` 返回 `405`）
  - `GET /v1/status` → `200 OK` + 序列化后的 `EngineSnapshot` JSON（非 `GET` 返回 `405`）
  - `POST /v1/reload` → 触发串行化的七阶段校验与热重载（默认请求超时 `15s`；非 `POST` 返回 `405`）
- **`POST /v1/reload` 完整状态码约定**：

| HTTP 状态码 | 含义 | 响应体 / 行为说明 |
| :---: | :--- | :--- |
| `200 OK` | 重载成功 | 返回 `ReloadResponse`（`reloaded_at` + `summary`），运行态已原子更新 |
| `401 Unauthorized` | 鉴权失败 | 缺少或无效的 `Authorization: Bearer <token>`（记录 `Warn` 审计日志，不输出令牌明文） |
| `405 Method Not Allowed` | HTTP 方法错误 | 对 `/v1/reload` 使用非 `POST`（或对 `/v1/health`、`/v1/status` 使用非 `GET`） |
| `409 Conflict` | 重载冲突 | 实例正在关停或当前无法接受重载（`ErrReloadConflict` / `ErrClosed`） |
| `422 Unprocessable Entity` | 配置校验或预检失败 | 返回 `ReloadErrorResponse`（`error` + 精确行列号 `diagnostics[]`），运行态**零改动** |
| `500 Internal Server Error` | 运行时内部错误 | 非配置类的应用错误，返回 `ReloadErrorResponse` |
| `501 Not Implemented` | 未启用热重载 | 实例启动时未挂载 `ReloadProvider` |

- **发现文件**：原子写入 `<os.UserConfigDir()>/cwm/run/instance-<pid>.json`（目录权限 `0700`，文件权限 `0600`）：
  ```json
  {
    "pid": 41820,
    "addr": "127.0.0.1:54921",
    "token": "<64-hex>",
    "profile": "/abs/path/to/profile.jsonc",
    "started_at": "2026-12-18T01:40:00Z"
  }
  ```
- **生命周期与清理**：正常退出时删除自身发现文件；`cwm status` 与 `cwm reload` 在发现阶段会核验 OS 进程存活性并探测 `/v1/health`，自动清理异常退出遗留的陈旧文件。

---

## 4. 配置热重载运维（Hot-Reload）

ConnectWithMe 支持在不重启进程、不中断既有健康连接的前提下在线更新配置，所有重载均由 `EngineRuntime` 内部互斥锁（`reloadMu`）串行执行，并遵循**“七阶段校验与预装配先行、失败原子回滚、成功无损提交”**原则。

### 4.1 三种触发方式

| 触发方式 | 平台支持 | 触发机制与说明 |
| :--- | :--- | :--- |
| **`cwm reload` / `POST /v1/reload`** | Linux / macOS / Windows | 同步返回结构化变更摘要或 HTTP `422` 精确行列号诊断，推荐用于脚本与人工变更确认（`reason: "ipc"`） |
| **POSIX `SIGHUP`** | Linux / macOS | `kill -HUP <pid>` 异步触发重载（带缓冲合并信号风暴，绝不阻塞 `SIGINT`/`SIGTERM` 优雅退出；Windows 下静默无操作，`reason: "sighup"`） |
| **纯 Go 文件监听（`runtime.reload.watch`）** | Linux / macOS / Windows | 在配置中将 `runtime.reload.watch` 设为 `true`（`watch_interval` 默认 `2s`/最小 `200ms`，`debounce` 默认 `500ms`/最小 `50ms`），通过 SHA-256 内容哈希轮询自动监测变更并在防抖窗口稳定后触发重载（`reason: "watch"`） |

> **文件监听自动覆盖范围**：基于 `LoadResult.WatchFiles()`，除主 `profile.jsonc` 外，还自动监测所有本地 `extends` 模板、`--param-file` 参数文件，以及配置中全部 `schema.FilePath` 引用资产（如 `authorized_peers_file`、`key_file`、TLS `cert_file`/`key_file`、Bridge 可执行文件与 `.wasm` 模块），并自动排除 `runtime.log_file.path` 与 `builtin:*`。因采用内容哈希轮询而非 `fsnotify`，天然免疫 `vim`/VSCode/原子 `rename` 换 inode 问题，在 Docker 挂载卷与三平台下表现完全一致。

### 4.2 生效范围与即时吊销行为

- **授权变更与即时踢出**：每次重载始终重读 `auth.noise`（含外部 `authorized_peers_file`）。对被删除或 `disabled: true` 的成员，微内核在同一次重载事务内尽力发送 `going_away{"reason":"revoked"}`（最长等待 `500ms`），随后立即关闭其会话与物理链路、清理其发布的候选与服务，并向仍存活的授权对端广播最新名册（`< 1s` 内完成），**同时保持其他未吊销成员的 TCP/UDP 转发连接零中断**；若本节点 `key_file` 导致本机 `NodeID` 改变，则自动升级为该网络的完整重启。
- **规则与日志级别实时生效**：`decorator.ip_acl`、`decorator.proxy_protocol`、`decorator.http_forwarded`、`decorator.tls`、`discovery.static`、`path.quality_hysteresis`、`outbound.direct`/`socks5` 均原地原子生效；`runtime.console.level`（若启动时未通过 `--log-level` 强制覆盖）与 `runtime.log_file.level` 通过无锁 `DynamicLevel` 即刻生效。
- **零中断原则**：未发生变化的网络、入站监听器、服务转发与健康会话均保持原实例不动；配置出错时拒绝重载并记录 `Warn` 诊断日志与 `EventConfigReloadFailed` 事件。

---

## 5. 结构化日志（`slog`）、自动脱敏与轮转

ConnectWithMe 全仓库内核与 33 个插件均基于标准库 `log/slog` 与 `core/events` 公共基础设施输出结构化日志：

- **双输出与无锁动态级别**：
  - **控制台日志**：输出至 **stderr**，级别由 `runtime.console.level`（默认 `info`）或 `--log-level` 控制，支持 `text` / `json` / `auto` 格式。`text` 模式下面向用户的简明状态摘要输出到 stdout；`--format json` 时 stdout 保持纯净 JSON / JSON Lines。
  - **文件日志**：配置 `runtime.log_file.path` 或 `--log-file` 后，以 JSON 格式写出完整结构化日志（默认 `debug` 级别），经 `events.RotatingFileWriter` 在达到 `max_size`（默认 `10MiB`）时自动轮转为 `.1` .. `.<max_files-1>`（默认保留 `5` 个文件）。
  - 控制台与文件日志分别绑定独立的 `events.DynamicLevel`，支持热重载期间实时调整日志级别而无需重启。
- **规范属性与上下文传播**：所有日志统一使用 `snake_case` 属性键。微内核自动为引擎、网络、控制面、连接管理器、共享套接字与插件绑定 `component`、`network_id`、`plugin_type`、`plugin_id`（无重复 `network_id`），关键事件附带 `peer`、`session_id`、`link_id`、`remote`、`rtt_ms`、`loss_rate`、`score`、`err` 等诊断字段。
- **热路径限频（`RateLimiter`）**：对共享数据报套接字队列溢出、未匹配 UDP 包丢弃、重放洪水等高频热路径日志，默认采用 `10s` 限频窗口并附带 `suppressed` 聚合计数，避免攻击流量打爆磁盘。
- **纵深防御凭据脱敏（铁律五）**：
  - 所有日志输出管线最外层均包裹 `events.NewRedactingHandler`，自动将命中敏感键名（不区分大小写且归一化 `-`/`_`：`private_key`、`priv_key`、`privatekey`、`privkey`、`password`、`passwd`、`secret`、`token`、`authorization`、`bearer`、`api_key`、`apikey`、`credential`，以及 map / HTTP Header 中的 `cookie`、`set-cookie`、`proxy-authorization`）的属性值、嵌套分组与映射值替换为 `"[REDACTED]"`。
  - 显式保留排障必需的白名单非敏感键：`public_key`、`pub_key`、`pubkey`、`key_file`、`key_path`、`cert_file`、`cert_path`。
  - 所有配置敏感字段使用 `schema.SecretString`（实现 `slog.LogValuer` 恒定输出 `"[REDACTED]"`）；X25519 私钥、Noise 会话密钥、SOCKS5 密码、Admin IPC Bearer Token 与 `secret: true` 参数在任何日志级别（含 `debug`）与 IPC 输出中均**零出现**。

---

## 6. 常见运维排障

| 现象 / 退出码 | 常见原因 | 排查与解决方式 |
| :--- | :--- | :--- |
| 退出码 `2`，提示 `property '...' is not allowed` | 配置字段拼写错误或将插件私有字段写到了信封外层 | 运行 `cwm validate --profile <file>` 查看精确行列号与 `did you mean` 提示；核对所有插件参数位于 `config` 内 |
| 退出码 `2`，提示相对路径找不到密钥文件 | 误以为相对路径基于当前工作目录 | `FilePath` 相对路径始终以**顶层 `--profile` 文件所在目录**为基准，修正相对路径或使用绝对路径 |
| 退出码 `2`，提示 `ws max_message_bytes ...` 语义错误 | `transport.ws` 的 `max_message_bytes` 小于 `mux.max_stream_frame_payload + 41` | 增大 `max_message_bytes`（默认 `65535`）或调小 `max_stream_frame_payload`（默认 `16384`） |
| 退出码 `3`，提示需要系统特权 | Profile 中启用了声明 `RequiresPrivilege: true` 的插件（如 `service.tun`），但当前非管理员/Root | 以 `sudo` / 管理员终端运行，或移除/禁用 `service.tun` 以恢复默认免提权模式；Windows 使用 `service.tun` 时还需确保 `wintun.dll` 可访问 |
| 退出码 `4`，提示“房主拒绝了你的密钥（未授权）” | 客户端公钥未加入房主 `authorized_peers` 或已被 `revoke` 禁用 | 使用 stderr 打印的公钥，在房主端执行 `cwm tool auth.noise authorize ...` 后运行 `cwm reload` 立即生效，或检查 `disabled` 字段 |
| `cwm reload` 退出码 `2`（HTTP `422`） | 修改后的 profile 或外部引用文件未通过七阶段校验或预装配 | 根据 stderr/JSON 输出的行列号与 `diagnostics` 修正配置后重试；原运行中实例不受任何影响 |
| 客户端连上房主但提示 `auth_mismatch` / `mux_mismatch` | 两端配置的 `auth` 插件类型或 `mux` 协议版本不一致 | 核对两端 `auth.type` 与 `mux.type` 是否一致 |
| 经反代/转发器接入立即断开 | 前跳 IP 不在 `decorator.proxy_protocol` 的 `trusted_cidrs` 内，或上游未开启 PROXY Protocol | 确认转发器实际连向 CWM 的源 IP 命中 `trusted_cidrs`，并在上游开启 PROXY v1/v2（或将 `require_header` 设为 `false`） |
| `outbound.socks5` 创建 `packet_sockets` 失败 | SOCKS5 服务端不支持 `UDP ASSOCIATE` | 检查服务端 UDP 代理配置，或仅对 TCP 候选走 SOCKS5、将 `packet_sockets` 留在 `outbound.direct` |
| 客户端本地端口未监听 | `service.tcp_import` 默认 `wait_for_catalog: true`，尚未从房主同步到对应 `service_id` | 运行 `cwm status` 检查会话状态与 `Catalog`；确认房主 `service_id` 一致且发布方拥有 `publish_services` 授权 |
| macOS 发放包双击被系统拦截 | 未签名二进制触发 Gatekeeper 隔离属性 | 在 Finder 中右键 `start-macos.command` → 打开，或在终端执行 `xattr -dr com.apple.quarantine <发放包目录>` |
| Windows 发放包弹出 SmartScreen 警告 | 未签名可执行文件 | 点击“更多信息” → “仍要运行”；若需排查故障，请收集包内 `logs\cwm.log` |
