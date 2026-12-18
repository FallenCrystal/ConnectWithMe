# CLI 命令参考、本地状态 IPC 与运维排障

本文档详述 `cwm` 全部子命令参数、机器可读输出格式、进程退出码、本机只读 Admin IPC、日志滚动机制以及常见运维排障方法。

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
- 运行期间每行输出一条 `RuntimeEvent`（如 `session.up`、`link.up`、`path.primary_changed`、`session.orphaned`、`session.down`、`services.updated`、`auth.rejected` 等）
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
- 自动收集配置中全部 `FilePath` 资产（如 `.cwmkey`、TLS 证书），去重复制并改写 `profile.jsonc` 内路径为包内相对路径；`.cwmkey` / `.key` / `_key.pem` 资产在 POSIX 上自动设为 `0600` 权限，脚本与二进制自动设为 `0755`。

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

通过本机只读 Admin IPC 查询正在运行的 `cwm` 实例：

```bash
# 单个实例时自动查询；多实例时列出 PID 并要求指定 --pid
cwm status
cwm status --pid 41820
cwm status --format json
```

返回内容包括版本、启动时间、profile 路径、每个 Network 的本机身份、本地实际监听端点（`LocalEndpoints`）、已同步服务目录（`Catalog`）、活跃/孤儿会话、主备链路分配（`StreamPrimary`、`DatagramPrimary`、`Standby`）及每条链路的 `transport`、`EffectiveRemote`、`SRTT`、`Jitter`、`LossRate` 与 `Score`。

### 2.9 `cwm version`

```bash
cwm version
cwm version --format json
```

输出版本号、Go 工具链版本、`GOOS/GOARCH` 及已注册插件总数。

---

## 3. 本机只读状态 IPC（`cmd/cwm/adminipc`）

Admin IPC 实现于 CLI 层（而非 `core/*`），仅暴露微内核的只读 `EngineRuntime.Snapshot()`，不提供任何写操作接口，也不暴露任何私钥材料。

- **监听地址**：当 `runtime.admin_ipc.enabled` 为 `true`（默认）时，绑定 `127.0.0.1:0`（随机本地回环端口）。
- **鉴权方式**：每次启动生成 32 字节（64 位 hex）随机 Bearer Token，所有请求必须携带 `Authorization: Bearer <token>`（常数时间比对），且仅允许 `GET` 方法。
- **接口路径**：
  - `GET /v1/health` → `{"status":"ok"}`
  - `GET /v1/status` → 序列化后的 `EngineSnapshot` JSON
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
- **生命周期与清理**：正常退出时删除自身发现文件；`cwm status` 在发现阶段会核验 OS 进程存活性并探测 `/v1/health`，自动清理异常退出遗留的陈旧文件。

---

## 4. 日志与轮转

- **控制台日志**：通过标准库 `log/slog` 输出至 **stderr**，级别由 `runtime.console.level`（默认 `info`）或 `--log-level` 控制，支持 `text` / `json` / `auto` 格式。`text` 模式下面向用户的简明状态摘要输出到 stdout。
- **文件日志**：配置 `runtime.log_file.path` 或 `--log-file` 后，以 JSON 格式写出完整结构化日志（默认 `debug` 级别）。文件大小达到 `max_size`（默认 `10MiB`）时自动轮转为 `.1` .. `.<max_files-1>`（默认保留 `5` 个文件）。
- **敏感信息保护**：所有 `SecretString` 字段在 `slog` 输出中均为 `"[REDACTED]"`；`.cwmkey` 私钥内容绝不进入日志。

---

## 5. 常见运维排障

| 现象 / 退出码 | 常见原因 | 排查与解决方式 |
| :--- | :--- | :--- |
| 退出码 `2`，提示 `property '...' is not allowed` | 配置字段拼写错误或将插件私有字段写到了信封外层 | 运行 `cwm validate --profile <file>` 查看精确行列号与 `did you mean` 提示；核对所有插件参数位于 `config` 内 |
| 退出码 `2`，提示相对路径找不到密钥文件 | 误以为相对路径基于当前工作目录 | `FilePath` 相对路径始终以**顶层 `--profile` 文件所在目录**为基准，修正相对路径或使用绝对路径 |
| 退出码 `2`，提示 `ws max_message_bytes ...` 语义错误 | `transport.ws` 的 `max_message_bytes` 小于 `mux.max_stream_frame_payload + 41` | 增大 `max_message_bytes`（默认 `65535`）或调小 `max_stream_frame_payload`（默认 `16384`） |
| 退出码 `4`，提示“房主拒绝了你的密钥（未授权）” | 客户端公钥未加入房主 `authorized_peers` 或已被 `revoke` 禁用 | 使用 stderr 打印的公钥，在房主端执行 `cwm tool auth.noise authorize ...` 或检查 `disabled` 字段 |
| 客户端连上房主但提示 `auth_mismatch` / `mux_mismatch` | 两端配置的 `auth` 插件类型或 `mux` 协议版本不一致 | 核对两端 `auth.type` 与 `mux.type` 是否一致 |
| 经反代/转发器接入立即断开 | 前跳 IP 不在 `decorator.proxy_protocol` 的 `trusted_cidrs` 内，或上游未开启 PROXY Protocol | 确认转发器实际连向 CWM 的源 IP 命中 `trusted_cidrs`，并在上游开启 PROXY v1/v2（或将 `require_header` 设为 `false`） |
| `outbound.socks5` 创建 `packet_sockets` 失败 | SOCKS5 服务端不支持 `UDP ASSOCIATE` | 检查服务端 UDP 代理配置，或仅对 TCP 候选走 SOCKS5、将 `packet_sockets` 留在 `outbound.direct` |
| 客户端本地端口未监听 | `service.tcp_import` 默认 `wait_for_catalog: true`，尚未从房主同步到对应 `service_id` | 运行 `cwm status` 检查会话状态与 `Catalog`；确认房主 `service_id` 一致且发布方拥有 `publish_services` 授权 |
| macOS 发放包双击被系统拦截 | 未签名二进制触发 Gatekeeper 隔离属性 | 在 Finder 中右键 `start-macos.command` → 打开，或在终端执行 `xattr -dr com.apple.quarantine <发放包目录>` |
| Windows 发放包弹出 SmartScreen 警告 | 未签名可执行文件 | 点击“更多信息” → “仍要运行”；若需排查故障，请收集包内 `logs\cwm.log` |
