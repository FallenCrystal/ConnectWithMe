# Config-as-Code 配置指南与 JSON Schema

ConnectWithMe 使用 **JSONC**（支持 `//`、`/* */` 注释与尾逗号）作为配置格式，并由编译进二进制的插件元信息自动生成 **Draft 2020-12 JSON Schema**。所有配置均遵循统一信封结构、确定性合并语义与精确到文件行列号的静态校验。

---

## 1. 核心概念

### 1.1 Profile 与 Template

每个配置文件必须在根部声明 `"schema_version": "cwm.config/v1"` 以及 `"kind"`：

| `kind` | 定位 | 能否被 `cwm up` 直接运行 | 能否被 `extends` 继承 |
| :--- | :--- | :---: | :---: |
| `"profile"` | 完整可运行的节点配置 | 可以（必须通过 `--profile` 显式指定） | 不可以 |
| `"template"` | 可复用的配置片段（本地文件或 `builtin:<name>`） | 不可以 | 可以 |

> `cwm` **不执行任何自动查找配置文件的行为**。不带子命令直接运行 `cwm` 仅打印简明用法并以退出码 `2` 退出。

### 1.2 标准插件信封（`PluginEnvelope`）

所有插件实例**严格由 4 个字段**包裹，插件私有参数必须位于 `config` 内，禁止平铺到外层：

```jsonc
{
  "id": "optional_instance_id",       // 可选：^[a-zA-Z0-9._-]{1,64}$，用于日志、extends 按 ID 合并与交叉引用
  "enabled": true,                    // 可选：默认 true；设为 false 时跳过实例化
  "type": "decorator.proxy_protocol", // 必填：插件类型 ID（<category>.<snake_name>）
  "config": {                         // 插件专属配置；无必填项的插件可省略
    "trusted_cidrs": ["127.0.0.0/8"]
  }
}
```

### 1.3 挂载对象（Mount Objects）

需要附带拓扑或管线语义的扩展点由微内核定义为挂载对象，内部再嵌套 `PluginEnvelope`：

- `packet_sockets[]`（`PacketSocketMount`）：声明共享数据报套接字（`id`、`outbound`、`bind`）
- `inbounds[]`（`InboundMount`）：声明入站监听器（`id`、`transport`、`decorators[]`、`tags[]`）
- `upstreams[]`（`UpstreamMount`）：声明主动连接的锚点目标及 `bootstrap_candidates[]`（`CandidateMount`）
- `services[]`（`ServiceMount`）：声明业务服务及按序串联的 `codecs[]` 管线（索引 `0` 最靠近本地应用）

---

## 2. 公共配置类型

所有插件在表达时间、字节数、网段、敏感信息与文件路径时，统一复用 `core/schema` 定义的 6 种公共类型：

| 类型 | Schema `$ref` | 合法写法示例 | 语义说明 |
| :--- | :--- | :--- | :--- |
| `Duration` | `#/$defs/common.Duration` | `"500ms"`、`"5s"`、`"1m30s"` 或非负整数（毫秒，如 `5000`） | Go `time.Duration` 风格字符串或毫秒数 |
| `ByteSize` | `#/$defs/common.ByteSize` | `"1200B"`、`"64KiB"`、`"10MiB"`、`"10MB"` 或非负整数（字节） | 支持二进制（`KiB`/`MiB`/`GiB`/`TiB`）与十进制（`KB`/`MB`/`GB`/`TB`） |
| `CIDR` | `#/$defs/common.CIDR` | `"127.0.0.0/8"`、`"::1/128"` | IPv4/IPv6 CIDR 前缀 |
| `CIDRList` | `#/$defs/common.CIDRList` | `["127.0.0.0/8", "::1/128"]` | CIDR 字符串数组 |
| `SecretString` | `#/$defs/common.SecretString` | `"my-password"` | 日志与默认 `--print-resolved` 输出中自动脱敏为 `"[REDACTED]"` |
| `FilePath` | `#/$defs/common.FilePath` | `"./keys/node.cwmkey"` | 带 `"format": "cwm-file-path"`；相对路径**以顶层 profile 文件所在目录为基准**解析；`cwm bundle` 自动收集并改写路径；`runtime.reload.watch` 自动追踪其内容变更（覆盖密钥、TLS 证书、`authorized_peers_file`、`wintun_dll`、外部进程二进制 `command` 与 WASM 模块 `wasm_file`） |

---

## 3. 七阶段确定性加载管线

无论是 `cwm validate`、`cwm up` 还是 `cwm bundle`，配置加载器（`core/config`）均严格按以下 7 个阶段依次执行，并在任意阶段输出包含**原始文件、行号、列号与 JSON Pointer** 的结构化诊断：

```mermaid
flowchart LR
    S1["1 JSONC 解析与来源映射"] --> S2["2 extends 递归加载与合并"]
    S2 --> S3["3 params 绑定与强类型插值"]
    S3 --> S4["4 槽位默认实现物化"]
    S4 --> S5["5 严格 JSON Schema 校验"]
    S5 --> S6["6 反序列化与插件 Validate"]
    S6 --> S7["7 交叉引用与语义校验"]
```

### 阶段 1：`jsonc_parse`（JSONC 解析与源码位置映射）
- 使用 `hujson` 解析 JSONC，递归记录每个节点的源码来源 `Origin{File, Line, Column}`。

### 阶段 2：`extends`（递归继承与按 ID 合并）
- 按 `extends` 数组顺序递归加载父模板（支持本地相对/绝对路径或 `builtin:<name>`），自动检测循环继承。
- 合并规则 `Merge(base, overlay)`：
  - **对象**：按键递归深度合并；overlay 中显式设为 `null` 的键会从结果中**删除**。
  - **按 `id` 合并的数组**：`networks`、`outbounds`、`packet_sockets`、`inbounds`、`decorators`、`upstreams`、`bootstrap_candidates`、`discovery`、`services`、`codecs`、`dial_profiles`。当 overlay 元素的 `id` 与 base 中某元素相同时，原地深度合并；否则追加到末尾。
  - **其他数组**：overlay 整体替换 base。
- 合并全程保留每个节点的原始 `Origin`，因此即便继承链多层合并导致数组下标变化，后续校验错误仍能精确定位到**原始模板或 profile 文件的准确行列**。

### 阶段 3：`params`（参数绑定与强类型插值）
- 参数可在 `params` 中声明 `type`（`string` | `integer` | `number` | `boolean`）、`default`（省略表示必填）、`secret`、`minimum`、`maximum`、`pattern`、`enum`、`description`。
- **取值优先级（由高到低）**：
  1. 命令行 `-p key=value` / `--param key=value`
  2. 参数文件 `--param-file <path>`（支持 JSON/JSONC 对象或逐行 `key=value`）
  3. 环境变量 `CWM_PARAM_<大写键名>`（如参数 `local_port` 对应 `CWM_PARAM_LOCAL_PORT`）
  4. `params.<name>.default`
- **插值语法**：
  - `${param.<name>}`：引用已声明参数
  - `${env.<NAME>}`：引用环境变量（未定义则报错）
  - `${env.<NAME>:-<default>}`：引用环境变量并在未定义时使用默认值
  - `$${`：转义输出字面量 `${`
- **强类型替换**：当字符串值的**全部内容**恰好是 `"${param.x}"` 且参数 `x` 类型为 `integer`、`number` 或 `boolean` 时，节点会被替换为对应的原生 JSON 数字或布尔类型；当占位符内嵌在更长字符串中（如 `"127.0.0.1:${param.local_port}"`）时，进行字符串拼接。

### 阶段 4：`slot_defaults`（槽位默认实现物化）
以下槽位在配置中省略时自动物化为对应类别的默认插件（标记为 `<default>`）：
- `mux` 省略 → `{"type": "mux.multipath"}`
- `path_policy` 省略 → `{"type": "path.quality_hysteresis"}`
- `outbounds` 省略 → `[{"id": "direct", "type": "outbound.direct"}]`

### 阶段 5：`json_schema`（运行时严格 Schema 校验）
- 所有对象默认 `additionalProperties: false`（未知字段零容忍，`metadata`、`headers` 等映射类型除外）。
- 发生未知字段拼写错误时，诊断引擎自动给出 `"did you mean '...'"` 提示。

### 阶段 6：`decode`（插件配置反序列化与 `Validate()`）
- 将每个启用的信封 `config`、候选 `spec` / `local_options` 及 `dial_profiles[].local_options` 反序列化到已填充默认值的 Go 结构体，并调用插件的 `Validate()` 方法执行跨字段校验。

### 阶段 7：`semantic`（交叉引用与静态语义校验）
- 校验网络 `id` 与各按 `id` 合并数组内的 `id` 唯一性。
- 校验所有跨项引用是否存在：`default_outbound`、`packet_sockets[].outbound`、`local_options.outbound`、`local_options.socket`、`transport.udp` 入站以及 `discovery.stun` / `discovery.udp_punch` 引用的 `socket`（通过 `SocketRefProvider`）。
- 校验 `runtime.reload` 参数下界约束：`watch_interval >= 200ms`、`debounce >= 50ms`。
- 校验插件类别与挂载槽位匹配、装饰器与传输的 `LinkKinds`（流式 vs 数据报）兼容性、`decorator.tls` 及 `decorator.{external_process,wasm}` 的 `inbound`/`outbound` 方向匹配（通过 `DirectionConstraint`）。
- 校验可靠链路容量约束（例如 `transport.ws` 的 `max_message_bytes >= mux.max_stream_frame_payload + 41`）。
- 校验每个 `bootstrap_candidates[].handler_type` 与 `discovery.static` 内嵌候选的 `spec` 合法性。
- 校验 outbound 能力匹配（拨号需支持 `Stream`，共享套接字需支持 `Packet`）。
- 检查是否启用了声明 `RequiresPrivilege: true` 的插件（如 `service.tun`）：**仅当 profile 实际启用该插件时**才检查当前进程权限，权限不足时以退出码 `3` 退出；仅编译进二进制但未启用时不要求特权。
- **路径来源追踪与警告**：`LoadResult.CollectFilePaths()` 遍历全部已启用网络中的插件与连接器结构体（涵盖 `auth`、`mux`、`path_policy`、`outbounds`、`inbounds.transport`、`inbounds.decorators`、`upstreams`、`dial_profiles`、`discovery`、`services`、`services[].codecs`），收集所有非空 `schema.FilePath` 字段（自动排除 `runtime.log_file.path`），供 `cwm bundle` 打包及 `LoadResult.WatchFiles()` 热重载文件监听使用。若相对 `FilePath` 定义在被 `extends` 继承的模板中而非顶层 profile，会发出 warning 提醒确认基准目录。

---

## 4. 三种 JSON Schema 产物与编辑器集成

`core/schema` 基于当前二进制内注册的全部插件动态反射生成 Draft 2020-12 Schema，共有三种形态：

| 产物 | 生成方式 | 行为差异 | 适用场景 |
| :--- | :--- | :--- | :--- |
| `cwm.schema.json` | `cwm schema dump -o <dir>` | 非字符串标量字段额外允许 `${param.*}` / `${env.*}` 占位符 | IDE 编辑 **profile** |
| `cwm.template.schema.json` | `cwm schema dump -o <dir>` | 在编辑器版基础上递归移除全部 `required` 约束 | IDE 编辑 **template** 片段 |
| 运行时严格 Schema | 内部用于阶段 5 校验（不导出） | 不允许占位符，保留全部 `required` 约束 | 阶段 3 插值后的最终静态校验 |

### 导出与按需查阅

```bash
# 同时导出 profile 与 template 两份 Schema 到指定目录
./cwm schema dump -o ./configs

# 仅查询单个插件的配置 Schema（含其连接器的 DialSpec 与 LocalOptions）
./cwm schema dump --plugin transport.udp
```

在 profile 顶部添加 `"$schema": "./cwm.schema.json"` 后，VS Code、JetBrains IDE 等支持 JSON Schema Draft 2020-12 的编辑器即可直接获得字段自动补全、枚举提示、类型校验与中文悬停文档。

---

## 5. 根配置结构与关键配置段

### 5.1 顶层与 `runtime` 配置

```jsonc
{
  "$schema": "./cwm.schema.json",
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "profile_meta": {
    "name": "示例节点",
    "description": "配置说明",
    "version": "1.0.0"
  },
  "extends": [],
  "params": {},
  "runtime": {
    "console": {
      "level": "info",          // debug | info | warn | error（默认 info）
      "format": "auto"          // auto | text | json（默认 auto）
    },
    "log_file": {
      "path": "./logs/cwm.log", // 空表示不写日志文件（默认 ""）
      "level": "debug",         // 默认 debug
      "max_size": "10MiB",      // 单文件滚动阈值（默认 10MiB）
      "max_files": 5            // 保留历史文件数（默认 5）
    },
    "admin_ipc": {
      "enabled": true           // 本机认证状态与热重载 HTTP IPC（默认 true）
    },
    "shutdown_timeout": "5s",   // 优雅关停总超时（默认 5s）
    "reload": {
      "watch": false,           // 是否启用纯 Go SHA-256 轮询式配置文件监听热重载（默认 false）
      "watch_interval": "2s",   // 配置文件与引用资产轮询间隔（默认 2s，最小 200ms）
      "debounce": "500ms"       // 检测到变更后的防抖等待窗口（默认 500ms，最小 50ms）
    }
  },
  "networks": [ /* 至少 1 个 NetworkConfig */ ]
}
```

#### `runtime.reload` 与 `FilePath` 监听资产追踪

| 字段 | 类型 | 默认值 | 取值约束 | 说明 |
| :--- | :--- | :---: | :---: | :--- |
| `runtime.reload.watch` | `bool` | `false` | — | 开启后由微内核 `ConfigWatcher` 后台轮询配置文件及引用资产的 SHA-256 摘要，变更稳定后自动触发热重载 |
| `runtime.reload.watch_interval` | `Duration` | `2s` | `>= 200ms` | 文件轮询检查周期（Stage 7 校验下限） |
| `runtime.reload.debounce` | `Duration` | `500ms` | `>= 50ms` | 检测到内容哈希变化后的防抖稳定窗口，期间再次变更会重置计时 |

`LoadResult.WatchFiles()` 自动归并以下两类本地路径（排序去重，自动剔除 `runtime.log_file.path` 与 `builtin:*`）：
1. **配置加载链（`LoadedFiles`）**：顶层 `--profile` 文件、全部本地 `extends` 模板文件以及 `--param-file` 参数文件；
2. **全部插件 `schema.FilePath` 资产（`CollectFilePaths`）**：包括 `auth.noise` 的 `key_file` 与 `authorized_peers_file`、`decorator.tls` 的 `cert_file` 与 `key_file`、`service.tun` 的 `wintun_dll`、外部进程 Bridge（`{codec,decorator,service}.external_process`）的 `command` 可执行文件，以及 WebAssembly Bridge（`{codec,decorator,service}.wasm`）的 `wasm_file` 模块文件。

因此，无论是编辑 `authorized_peers_file` 吊销对端、轮换 TLS 证书，还是更新编译后的 `.wasm` / 外部插件二进制，只要开启 `runtime.reload.watch`（或执行 `cwm reload` / 发送 `SIGHUP`），均可自动触发安全热重载；同时 `cwm bundle` 也会基于同一套 `CollectFilePaths()` 自动将 Bridge 可执行文件、`.wasm` 模块与 `wintun.dll` 一并收集进发放包并改写为包内相对路径。

### 5.2 `networks[]` 与多网络隔离

每个 `networks[]` 条目构成一个完全隔离的运行时域，拥有独立的本机密钥、授权列表、会话表、候选存储与服务目录。单进程可同时加入多个互不信任的网络，即便它们发布了相同的 `service_id` 也不会串扰。

`NetworkConfig` 核心字段：

| 字段 | 必填 | 默认值 / 说明 |
| :--- | :---: | :--- |
| `id` | 是 | 网络唯一标识（`^[a-zA-Z0-9_-]{1,64}$`），仅本地可见 |
| `enabled` | 否 | `true` |
| `auth` | 是 | 认证插件信封（如 `auth.noise`） |
| `mux` | 否 | 省略时自动物化为 `mux.multipath` |
| `path_policy` | 否 | 省略时自动物化为 `path.quality_hysteresis` |
| `outbounds` | 否 | 省略时自动物化为 `[{"id":"direct","type":"outbound.direct"}]` |
| `default_outbound` | 否 | 省略时取 `outbounds[0].id` |
| `packet_sockets` | 否 | 共享数据报套接字列表（供 `transport.udp`、`discovery.stun`、`discovery.udp_punch` 共用同一端口） |
| `inbounds` | 否 | 入站监听列表（配置即接受对端或 P2P 接入） |
| `upstreams` | 否 | 主动连接的上游锚点列表（`target_node` 省略且 `auth.noise` 仅有一个 `trusted_hosts` 时自动选中） |
| `connection` | 否 | 连接管理器调度与远端候选安全策略 |
| `discovery` | 否 | 候选发现与中继插件列表 |
| `services` | 否 | 服务发布/导入及编解码管线列表 |

### 5.3 `connection` 与远端候选安全策略（`candidate_policy`）

```jsonc
"connection": {
  "max_concurrent_dials": 4,            // 1–32，默认 4
  "dial_stagger": "250ms",              // 错峰拨号间隔，默认 250ms
  "candidate_recheck_interval": "60s",  // >= 5s，失败或被裁剪候选的重试间隔，默认 60s
  "session_idle_grace": "60s",          // >= 5s，全链路断开后的会话宽限期，默认 60s
  "peer_session_idle_timeout": "5m",    // 按需非锚点会话无活跃通道时的空闲关闭时间，默认 5m
  "candidate_policy": {
    "allow_handler_types": [],          // 空 = 允许全部本机已编译类型
    "deny_remote_cidrs": [              // 显式配置将整体替换默认黑名单
      "127.0.0.0/8", "::1/128", "0.0.0.0/8",
      "169.254.0.0/16", "fe80::/10", "224.0.0.0/4", "ff00::/8"
    ],
    "dial_profiles": [
      {
        "id": "udp_shared",
        "match_handler_types": ["transport.udp"],
        "match_tags": [],
        "local_options": { "socket": "udp_main" },
        "decorators": []
      }
    ]
  }
}
```

**远端候选安全机制要点**：
1. **远端 `spec` 与本地 `local_options` 严格分离**：远端节点同步过来的候选只能提供目标地址/URL 等 `spec` 参数；本地绑定套接字、走哪个 outbound、出站 TLS 钉扎等敏感选项只能通过本机的 `dial_profiles` 按顺序首个匹配附加，远端无法注入。
2. **默认 `deny_remote_cidrs` 防 SSRF**：默认拒绝回环、未指定、链路本地与组播地址（同时对 IPv4-mapped IPv6 如 `::ffff:127.0.0.1` 做归一化校验；域名候选经带 3s 超时的解析后对所有返回 IP 核验）；局域网私有网段（如 `192.168.0.0/16`、`10.0.0.0/8`）默认放行以支持同局域网直连。
3. **`bootstrap_candidates` 豁免**：本机在 `upstreams[].bootstrap_candidates` 中显式写明的本地受信任候选不受 `deny_remote_cidrs` 限制。

---

## 6. 内置模板一览（`builtin:`）

二进制通过 `go:embed` 内嵌了 4 套即用模板，可通过 `cwm template list` 与 `cwm template inspect <name>` 随时查看：

| 模板名 | 适用场景 | 声明参数（* 标示必填） |
| :--- | :--- | :--- |
| `builtin:client-basic` | 标准客户端：TCP 引导 + 共享 UDP 套接字 + 反射/中继发现 + TCP 服务导入 | `key_file`*、`host_public_key`*、`host_address`*、`service_id`（`demo-service`）、`local_port`（`18080`） |
| `builtin:host-basic` | 标准房主：TCP/UDP 入站监听 + 静态/反射/中继发现 + TCP 服务发布 | `key_file`*、`public_address`*、`listen_tcp`（`0.0.0.0:17001`）、`listen_udp`（`0.0.0.0:17002`）、`service_id`（`demo-service`）、`target_address`（`127.0.0.1:25565`） |
| `builtin:host-forwarded` | 端口转发/反代后房主：本地回环监听 + `ip_acl` + `proxy_protocol` + 中继 + TCP 服务发布 | `key_file`*、`public_address`*、`listen_local`（`127.0.0.1:17001`）、`service_id`（`demo-service`）、`target_address`（`127.0.0.1:25565`） |
| `builtin:client-socks5` | SOCKS5 出站客户端：经 `outbound.socks5` 连接房主 + 中继 + TCP 服务导入 | `key_file`*、`host_public_key`*、`host_address`*、`socks5_server`*、`service_id`（`demo-service`）、`local_port`（`18080`） |

使用 `cwm validate --profile <file> --print-resolved` 可直接审查合并、插值与槽位物化之后的完整展开 JSON（`SecretString` 与 `secret: true` 参数默认输出为 `"[REDACTED]"`，私钥文件内容永不输出）。
