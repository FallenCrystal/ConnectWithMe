# 02 - Config-as-Code（JSONC + JSON Schema）与 Profile 引擎规范 (`core/config`, `core/schema`)

> **目标读者**：实现 `core/schema`、`core/config`、`templates/` 及任何带配置插件的 Agent。
> **术语**：
> - **Profile**：一个可直接运行的配置文件（`"kind": "profile"`），通过 `cwm up --profile <file>` 启动。
> - **Template**：供 `extends` 继承的配置片段（`"kind": "template"`），可以是本地文件或内嵌的 `builtin:<name>`，不能直接运行。
> - **Bundle（发放包）**：二进制 + profile + 密钥文件 + 启动脚本的组合，由 `cwm bundle` 生成（见 06 §3），发给普通用户。
> **核心目标**：对高级用户与 Agent，提供风格统一、类型完整、带编辑器补全且报错精确到行列号的配置体系；对普通用户，只需双击发放包里的启动脚本。

---

## 1. 跨插件统一配置规范

`core/schema` 在注册阶段**强制执行**以下检查（违反即在 `registry.Register` 时 panic，或使单测失败）：

1. **命名强制 `snake_case`**：所有 JSON Tag 匹配 `^[a-z][a-z0-9_]*$`（根级保留字 `$schema` 除外）。
2. **插件类型 ID**：匹配 `^(outbound|transport|decorator|auth|discovery|mux|path|codec|service)\.[a-z][a-z0-9_]*$`。
3. **插件信封（`PluginEnvelope`）严格只有 4 个字段**：
   ```jsonc
   {
     "id": "optional_instance_id",       // 可选：实例 ID（日志追踪、extends 按 ID 合并、被其他配置项引用）
     "enabled": true,                    // 可选：默认 true；为 false 时跳过实例化
     "type": "decorator.proxy_protocol", // 必填：插件类型
     "config": { }                       // 插件专属配置；无配置项的插件可以省略
   }
   ```
   任何插件都**只能**以信封形式出现。需要额外结构的挂载点（入站、上游、候选、服务等）由 core 定义为**挂载对象（Mount）**，挂载对象内部再嵌套信封（见 §3.3）。插件私有字段一律放在 `config` 内，不得平铺到信封或挂载对象上。
4. **未知字段零容忍**：所有由 Go struct 生成的对象 Schema 都设置 `"additionalProperties": false`。**`map` 类型的字段例外**（如 `metadata`、`headers`），它们生成 `"additionalProperties": <值类型 Schema>`。

---

## 2. 公共配置类型（`core/schema/common_types.go`）

所有插件涉及以下概念时**必须**复用这些类型：

| Go 类型 | `$ref` | 可接受的 JSON 写法 | 说明 |
| :--- | :--- | :--- | :--- |
| `schema.Duration` | `#/$defs/common.Duration` | `"500ms"`、`"5s"`、`"1m30s"`，或非负整数（毫秒） | 包装 `time.Duration` |
| `schema.ByteSize` | `#/$defs/common.ByteSize` | `"64KiB"`、`"16MiB"`、`"1200B"`（也接受 KB/MB，按 1000 进制），或非负整数（字节） | 包装 `int64` |
| `schema.CIDR` | `#/$defs/common.CIDR` | `"127.0.0.0/8"`、`"::1/128"` | 包装 `netip.Prefix` |
| `schema.CIDRList` | `#/$defs/common.CIDRList` | `CIDR` 数组 | 提供 `Contains(netip.Addr) bool` |
| `schema.SecretString` | `#/$defs/common.SecretString` | 字符串 | `String()` / `slog.LogValuer` 输出 `"[REDACTED]"` |
| `schema.FilePath` | `#/$defs/common.FilePath` | 字符串，Schema 带 `"format": "cwm-file-path"` | 相对路径以**顶层 profile 文件所在目录**为基准，由 `ProvisionContext.ResolvePath` 解析；`cwm bundle` 依据该 format 自动收集文件 |

---

## 3. 根配置结构

### 3.1 完整示例：客户端 profile（发放给普通用户的那一份）

```jsonc
{
  "$schema": "./cwm.schema.json",
  "schema_version": "cwm.config/v1",
  "kind": "profile",

  "profile_meta": {
    "name": "示例组网 - 玩家B",
    "description": "连接到示例房主并在本地暴露服务",
    "version": "1.0.0"
  },

  "extends": [],          // 可选：["./base.template.jsonc", "builtin:client-basic"]

  "params": {
    "local_port": { "type": "integer", "default": 18080, "minimum": 1, "maximum": 65535,
                    "description": "本地服务接入端口" }
  },

  "runtime": {
    "console": { "level": "info", "format": "auto" },
    "log_file": { "path": "./logs/cwm.log", "level": "debug", "max_size": "10MiB", "max_files": 5 },
    "admin_ipc": { "enabled": true },
    "shutdown_timeout": "5s"
  },

  "networks": [
    {
      "id": "default",

      // 鉴权（必填）：本节点私钥 + 信任的房主公钥
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": "./player_b.cwmkey",
          "trusted_hosts": [
            { "name": "房主", "public_key": "base64:Q2hhbmdlTWVJbkdlbmVyYXRlZEJ1bmRsZXNYWFhYWFg=" }
          ]
        }
      },

      // mux / path_policy / outbounds 省略：加载时自动物化为各槽位的默认实现（§4 阶段 4）

      "upstreams": [
        {
          "id": "main_host",
          // "target_node" 省略：auth.noise 只配置了一个 trusted host 时自动选用它
          "bootstrap_candidates": [
            { "id": "line_1", "handler_type": "transport.tcp", "priority": 100, "is_relay": true,
              "tags": ["line-1"], "spec": { "address": "line1.example.com:7001" } },
            { "id": "line_2", "handler_type": "transport.tcp", "priority": 90, "is_relay": true,
              "tags": ["line-2"], "spec": { "address": "198.51.100.20:7001" } },
            { "id": "line_ws", "handler_type": "transport.ws", "priority": 80, "is_relay": true,
              "tags": ["ws"], "spec": { "url": "wss://edge.example.com/cwm" },
              "decorators": [] }
          ]
        }
      ],

      "connection": {
        "candidate_policy": {
          "dial_profiles": [
            // 房主广播的 UDP 候选：从共享套接字 "udp_main" 发出（便于打洞）
            { "match_handler_types": ["transport.udp"], "local_options": { "socket": "udp_main" } }
          ]
        }
      },

      "packet_sockets": [
        { "id": "udp_main", "bind": "0.0.0.0:0" }   // outbound 省略 = 默认 outbound
      ],

      "discovery": [
        { "type": "discovery.host_relay", "config": { "enable_relay_server": false } }
      ],

      "services": [
        {
          "id": "local_access",
          "service": {
            "type": "service.tcp_import",
            "config": { "service_id": "demo-service", "listen": "127.0.0.1:${param.local_port}" }
          },
          "codecs": []
        }
      ]
    }
  ]
}
```

### 3.2 示例：房主 profile 片段（位于多条端口转发 / 反向代理线路之后）

```jsonc
{
  "networks": [
    {
      "id": "default",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": "./host.cwmkey",
          "authorized_peers": [
            { "name": "玩家B", "public_key": "base64:...", "publish_services": [], "allow_relay": true },
            { "name": "玩家C", "public_key": "base64:...", "publish_services": ["room-*"] }
          ]
        }
      },
      "inbounds": [
        {
          "id": "via_forwarders",
          "transport": { "type": "transport.tcp", "config": { "listen": "127.0.0.1:17001" } }, // 只绑回环：Windows 不会弹出防火墙授权
          "decorators": [
            { "type": "decorator.ip_acl", "config": { "allow_cidrs": ["127.0.0.0/8"] } },
            { "type": "decorator.proxy_protocol", "config": { "trusted_cidrs": ["127.0.0.0/8"] } }
          ],
          "tags": ["forwarded"]
        },
        {
          "id": "udp_direct",
          "transport": { "type": "transport.udp", "config": { "socket": "udp_main" } }
        }
      ],
      "packet_sockets": [ { "id": "udp_main", "bind": "0.0.0.0:17002" } ],
      "discovery": [
        { "type": "discovery.static", "config": { "candidates": [
          { "handler_type": "transport.tcp", "priority": 100, "is_relay": true, "tags": ["line-1"],
            "spec": { "address": "line1.example.com:7001" } }
        ] } },
        { "type": "discovery.peer_reflexive" },
        { "type": "discovery.host_relay" }
      ],
      "services": [
        { "id": "export_local", "service": { "type": "service.tcp_export",
          "config": { "service_id": "demo-service", "target": "127.0.0.1:25565" } } }
      ]
    }
  ]
}
```

### 3.3 挂载对象定义（core 定义，`core/config/types.go`）

```go
// PluginEnvelope 见 §1.3。Config 在阶段 6 按 Type 反序列化为插件的 NewConfig() 结构。
type PluginEnvelope struct {
	ID      string          `json:"id,omitempty"`
	Enabled *bool           `json:"enabled,omitempty"`
	Type    string          `json:"type"`
	Config  json.RawMessage `json:"config,omitempty"`
}

type RootConfig struct {
	Schema        string               `json:"$schema,omitempty"`
	SchemaVersion string               `json:"schema_version"`              // 固定 "cwm.config/v1"
	Kind          string               `json:"kind"`                        // "profile" | "template"
	ProfileMeta   *ProfileMeta         `json:"profile_meta,omitempty"`
	Extends       []string             `json:"extends,omitempty"`
	Params        map[string]ParamDecl `json:"params,omitempty"`
	Runtime       RuntimeConfig        `json:"runtime,omitempty"`
	Networks      []NetworkConfig      `json:"networks"`                    // profile 至少 1 个
}

type ProfileMeta struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Version     string `json:"version,omitempty"`
}

type ParamDecl struct {
	Type        string   `json:"type"` // "string" | "integer" | "number" | "boolean"
	Description string   `json:"description,omitempty"`
	Default     any      `json:"default,omitempty"` // 无默认值即为必填参数
	Secret      bool     `json:"secret,omitempty"`
	Minimum     *float64 `json:"minimum,omitempty"`
	Maximum     *float64 `json:"maximum,omitempty"`
	Pattern     string   `json:"pattern,omitempty"`
	Enum        []any    `json:"enum,omitempty"`
}

type RuntimeConfig struct {
	Console struct {
		Level  string `json:"level,omitempty"`  // debug|info|warn|error
		Format string `json:"format,omitempty"` // auto|text|json
	} `json:"console,omitempty"`
	LogFile struct {
		Path     schema.FilePath `json:"path,omitempty"`      // 空 = 不写日志文件
		Level    string          `json:"level,omitempty"`
		MaxSize  schema.ByteSize `json:"max_size,omitempty"`  // 超过后滚动
		MaxFiles int             `json:"max_files,omitempty"` // 保留的历史文件数
	} `json:"log_file,omitempty"`
	AdminIPC struct {
		Enabled bool `json:"enabled,omitempty"`
	} `json:"admin_ipc,omitempty"`
	ShutdownTimeout schema.Duration `json:"shutdown_timeout,omitempty"`
}

type NetworkConfig struct {
	ID            string              `json:"id"`
	Enabled       *bool               `json:"enabled,omitempty"`
	Auth          PluginEnvelope      `json:"auth"`                   // 必填
	Mux           *PluginEnvelope     `json:"mux,omitempty"`          // 省略 = mux 槽位默认实现
	PathPolicy    *PluginEnvelope     `json:"path_policy,omitempty"`  // 省略 = path 槽位默认实现
	Outbounds     []PluginEnvelope    `json:"outbounds,omitempty"`    // 省略 = [{id:"direct", type:<outbound 槽位默认>}]
	DefaultOutbound string            `json:"default_outbound,omitempty"` // 省略 = outbounds[0].id
	PacketSockets []PacketSocketMount `json:"packet_sockets,omitempty"`
	Inbounds      []InboundMount      `json:"inbounds,omitempty"`
	Upstreams     []UpstreamMount     `json:"upstreams,omitempty"`
	Connection    ConnectionConfig    `json:"connection,omitempty"`
	Discovery     []PluginEnvelope    `json:"discovery,omitempty"`
	Services      []ServiceMount      `json:"services,omitempty"`
}

type PacketSocketMount struct {
	ID       string `json:"id"`
	Enabled  *bool  `json:"enabled,omitempty"`
	Outbound string `json:"outbound,omitempty"` // 省略 = default_outbound
	Bind     string `json:"bind,omitempty"`     // 如 "0.0.0.0:17002"；空 = 任意端口
}

type InboundMount struct {
	ID         string           `json:"id"`
	Enabled    *bool            `json:"enabled,omitempty"`
	Transport  PluginEnvelope   `json:"transport"`            // 必须是 transport 类别
	Decorators []PluginEnvelope `json:"decorators,omitempty"` // 必须是 decorator 类别；从外到内依次执行
	Tags       []string         `json:"tags,omitempty"`       // 写入该入站所产生链路的 LinkMeta
}

type UpstreamMount struct {
	ID                  string           `json:"id"`
	Enabled             *bool            `json:"enabled,omitempty"`
	TargetNode          string           `json:"target_node,omitempty"` // 省略 = 由 auth 解析（03 §4.4）
	BootstrapCandidates []CandidateMount `json:"bootstrap_candidates"`
	ReconnectBackoffMin schema.Duration  `json:"reconnect_backoff_min,omitempty"`
	ReconnectBackoffMax schema.Duration  `json:"reconnect_backoff_max,omitempty"`
}

// CandidateMount 是本地配置的候选；spec 为远端可提供参数，local_options 与 decorators 仅限本地。
type CandidateMount struct {
	ID           string           `json:"id"`
	Enabled      *bool            `json:"enabled,omitempty"`
	HandlerType  string           `json:"handler_type"`
	Priority     int              `json:"priority,omitempty"`
	IsRelay      bool             `json:"is_relay,omitempty"`
	CostWeight   int              `json:"cost_weight,omitempty"`
	Tags         []string         `json:"tags,omitempty"`
	Spec         json.RawMessage  `json:"spec"`                    // 按 ConnectorSpec.NewDialSpec 校验
	LocalOptions json.RawMessage  `json:"local_options,omitempty"` // 按 ConnectorSpec.NewLocalOptions 校验
	Decorators   []PluginEnvelope `json:"decorators,omitempty"`    // 出站装饰器（如 decorator.tls 客户端模式）
}

type ServiceMount struct {
	ID      string           `json:"id"`
	Enabled *bool            `json:"enabled,omitempty"`
	Service PluginEnvelope   `json:"service"`          // 必须是 service 类别
	Codecs  []PluginEnvelope `json:"codecs,omitempty"` // 必须是 codec 类别；索引 0 最靠近本地应用
}

type ConnectionConfig struct {
	MaxConcurrentDials       int             `json:"max_concurrent_dials,omitempty"`
	DialStagger              schema.Duration `json:"dial_stagger,omitempty"`
	CandidateRecheckInterval schema.Duration `json:"candidate_recheck_interval,omitempty"`
	SessionIdleGrace         schema.Duration `json:"session_idle_grace,omitempty"`
	PeerSessionIdleTimeout   schema.Duration `json:"peer_session_idle_timeout,omitempty"`
	CandidatePolicy          CandidatePolicy `json:"candidate_policy,omitempty"`
}

type CandidatePolicy struct {
	// AllowHandlerTypes: 允许拨号的远端候选 HandlerType；空 = 允许所有本机已编译的类型。
	AllowHandlerTypes []string `json:"allow_handler_types,omitempty"`
	// DenyRemoteCIDRs: 远端候选目标地址（解析后）命中即拒绝。默认见 §3.4。
	DenyRemoteCIDRs schema.CIDRList `json:"deny_remote_cidrs,omitempty"`
	// DialProfiles: 为远端候选附加本地选项与出站装饰器；按顺序首个匹配生效。
	DialProfiles []DialProfile `json:"dial_profiles,omitempty"`
}

type DialProfile struct {
	MatchHandlerTypes []string         `json:"match_handler_types,omitempty"` // 空 = 匹配全部
	MatchTags         []string         `json:"match_tags,omitempty"`          // 候选 Tags 含其中任意一个即匹配；空 = 匹配全部
	LocalOptions      json.RawMessage  `json:"local_options,omitempty"`       // 按匹配到的 HandlerType 的 NewLocalOptions 校验
	Decorators        []PluginEnvelope `json:"decorators,omitempty"`
}
```

### 3.4 远端候选安全策略
- **默认 `deny_remote_cidrs`**：`127.0.0.0/8`、`::1/128`、`0.0.0.0/8`、`169.254.0.0/16`、`fe80::/10`、`224.0.0.0/4`、`ff00::/8`。私有网段（如 `192.168.0.0/16`）**默认允许**，以便发现同一局域网内的直连路径。显式配置本字段会**整体替换**默认列表。
- 域名候选（`hostport`）在解析之后再做检查。
- 远端候选只能提供 `spec`。`local_options` 与出站装饰器只能来自本地的 `dial_profiles`。远端候选的 `spec` 中如果出现了只属于本地选项的字段，会因 `additionalProperties: false` 被拒绝。

> **[v2.1 / Phase-4 实机验证修订（`§3.4`）]**：
> - **`TargetEndpointProvider` 无硬编码地址提取**：`ConnectionManager` 对远端候选先按 `ConnectorSpec.NewDialSpec()` 反序列化并校验，再通过可选接口 `contract.TargetEndpointProvider`（`TargetEndpoints() []model.EndpointDesc`）提取目标端点（未知连接器则回退检查 JSON `"address"` / `"url"` 字段），避免 `core/*` 硬编码任何传输类型名。
> - **IPv4-mapped IPv6 / Zone 归一化与非 IP 豁免**：对提取出的 `ip` / `hostport` / `url` 端点中所有字面或解析得到的 `netip.Addr`，在匹配 `deny_remote_cidrs` 前一律执行 `addr.Unmap().WithZone("")` 归一化（防止 `::ffff:127.0.0.1` 或带 zone 的 IPv6 绕过）；`relay`、`loopback`、`unix`、`opaque` 等非 IP 端点类型跳过 CIDR/DNS 检查。
> - **有界 DNS 解析与短 TTL 缓存**：`hostport` / `url` 域名采用带超时上下文（`3s`）和短 TTL 缓存（`15s`、上限 256 条）的解析器进行解析，解析失败、超时或任意返回 IP 命中黑名单均拒绝该候选。
> - **`bootstrap_candidates` 豁免**：本地配置的 `upstreams[].bootstrap_candidates` 属于受信任的本地配置，**不受 `deny_remote_cidrs` 拦截**；仅来自 `CandidateStore` 的远端候选受 `candidate_policy` 约束。

---

## 4. 七阶段确定性加载管线

`core/config/loader.go` 必须严格按以下顺序执行，不得跳过或合并阶段：

```mermaid
flowchart LR
    S1["1 JSONC 解析与源码位置映射"] --> S2["2 extends 递归加载与按 ID 合并"]
    S2 --> S3["3 params 绑定与强类型插值"]
    S3 --> S4["4 槽位默认实现物化"]
    S4 --> S5["5 严格 JSON Schema 校验"]
    S5 --> S6["6 反序列化与插件 Validate"]
    S6 --> S7["7 交叉引用与语义校验"]
```

### 阶段 1：JSONC 解析与源码位置映射
1. 使用 `github.com/tailscale/hujson` 解析文件。
2. 遍历 AST，为**每个值节点**记录来源 `Origin{File, Line, Column}`；行列号由字节偏移换算得到。
3. 调用 `Standardize()` 转换为标准 JSON。

### 阶段 2：`extends` 加载与合并（全程携带来源信息）
1. 按数组顺序递归执行阶段 1，并用访问栈检测循环继承（发现循环返回 `ErrCircularExtends`）。被继承的文件必须是 `"kind": "template"`。
2. 合并规则 `Merge(base, overlay)`：
   - **对象**：按键递归合并；overlay 中显式写 `null` 的键从结果中删除。
   - **按 `id` 合并的数组**：`networks`、`outbounds`、`packet_sockets`、`inbounds`、`decorators`、`upstreams`、`bootstrap_candidates`、`discovery`、`services`、`codecs`、`dial_profiles`。overlay 元素的 `id` 与 base 中某元素相同时，原地深度合并；否则追加到末尾。
   - **其他数组**：overlay 整体替换 base。
3. 合并后的每个节点仍保留其 `Origin`（来自哪个文件的哪一行），供阶段 5–7 报错时使用。**不能**只按合并后的 JSON Pointer 去查单个文件的映射表，因为按 id 合并后数组下标会变化。

### 阶段 3：params 绑定与强类型插值
1. **参数取值优先级**（从高到低）：`-p/--param k=v` > `--param-file` > 环境变量 `CWM_PARAM_<大写键名>` > `params.<k>.default`。缺少必填参数时报错。
2. 按声明的 `type`、`minimum`、`maximum`、`pattern`、`enum` 校验参数值。
3. **插值语法**（全项目唯一写法）：
   - `${param.<name>}`：引用参数；
   - `${env.<NAME>}`：引用环境变量，未定义时报错；
   - `${env.<NAME>:-<default>}`：未定义时使用默认值；
   - `$${`：转义，得到字面量 `${`。
4. **完整占位符强类型替换**：如果字符串的**全部内容**恰好是 `"${param.x}"`，且参数 x 的类型为 integer / number / boolean，则把该节点替换为对应的 JSON 数字或布尔值。
5. **内嵌插值**：例如 `"127.0.0.1:${param.local_port}"`，替换为字符串形式。

### 阶段 4：槽位默认实现物化
- `mux` 或 `path_policy` 省略时，插入 `{"type": "<该槽位 SlotDefault 插件>"}`。
- `outbounds` 省略时，插入 `[{"id": "direct", "type": "<outbound 槽位 SlotDefault 插件>"}]`。
- 若需要物化但该槽位没有注册默认实现，报错 `ErrNoSlotDefault`。
- 物化出的节点 `Origin` 标记为 `<default>`。`cwm validate --print-resolved` 的输出中能看到这些物化结果。

### 阶段 5：严格 JSON Schema 校验
1. 使用**运行时严格 Schema**（§5.1）校验阶段 4 的结果，校验库为 `github.com/santhosh-tekuri/jsonschema/v6`。
2. 校验失败时，用错误的 `InstanceLocation` 找到对应节点的 `Origin`，输出包含**文件、行、列、JSON Pointer、期望约束**的结构化诊断（格式见 06 §1.3）。

### 阶段 6：反序列化与插件语义校验
1. 对每个 `enabled != false` 的信封，向 registry 请求 `cfg := NewConfig()`，再把 `config` 反序列化到 `cfg` 中（`NewConfig` 已填好 Go 默认值，必须与 `jsonschema:"default=..."` 一致）。
2. 如果 `cfg` 实现了 `contract.Validator`，调用 `Validate()`。
3. 对 `CandidateMount.spec` / `local_options` 与 `DialProfile.local_options`，同样按对应 `ConnectorSpec` 反序列化并调用 `Validate()`。

### 阶段 7：交叉引用与语义校验
- 各个按 id 合并的数组内 `id` 唯一；网络 `id` 唯一。
- 引用必须存在：`packet_sockets[].outbound`、`default_outbound`、各种 `local_options.outbound` / `local_options.socket`、`inbounds[].transport.config.socket`。
- 槽位类别必须正确，例如 `inbounds[].transport` 必须是 transport 类别，`services[].codecs[]` 必须是 codec 类别。
- 装饰器支持的链路类型必须与挂载位置兼容：比较装饰器与对应 transport 的 `PluginSpec.LinkKinds`（静态声明，无需创建实例）。例如挂在 UDP 入站上的装饰器必须声明支持 `LinkKindPacket`。
- 可靠链路的容量必须容得下最大流帧：例如 `transport.ws` 的 `max_message_bytes ≥ mux.max_stream_frame_payload + 41`（04 §1.1）。
- 每个 `bootstrap_candidates[].handler_type` 在本二进制中都必须有可用的连接器；每个 HandlerType 至多由一个已挂载的插件实例提供。
- 引用了 outbound 的地方，该 outbound 的 `PluginSpec.OutboundCaps` 必须具备对应能力（拨号要求 `Stream`，套接字要求 `Packet`）。
- 若使用了 `RequiresPrivilege` 插件，检查当前进程权限，不足时以退出码 3 退出（06 §1.1）。
- **路径来源警告**：如果某个 `FilePath` 的值是相对路径，且来自 extends 进来的 template 而不是顶层 profile，输出警告（相对路径总是以顶层 profile 所在目录为基准，这可能不是 template 作者的本意）。

> **[v2.1 / Phase-4 实机验证修订（`§4` 阶段 7）]**：
> - **`discovery.static` `candidates[].spec` 阶段 7 校验**：为在不违反“插件不 import `core/registry`”约束的前提下校验插件内嵌候选参数，新增可选接口 `contract.CandidateSpecProvider`（`CandidateSpecs() []CandidateSpecEntry`）。`discovery.static.Config` 实现该接口，配置引擎在阶段 7 按各条目的 `handler_type` 查表获取 `ConnectorSpec.NewDialSpec()`，以 `json.Decoder` + `DisallowUnknownFields()` 解码并调用 `Validator.Validate()`。同时 `StaticCandidate` 实现 `JSONSchemaExtend`，使导出的 Schema 中 `spec` 字段类型为 `"type": "object"`。

### 配置阶段的标准错误（`core/config/errors.go`）

| 错误 | 阶段 | 含义 |
| :--- | :--- | :--- |
| `ErrJSONCSyntax` | 1 | JSONC 语法错误 |
| `ErrCircularExtends` | 2 | 循环继承 |
| `ErrExtendsKind` | 2 | 被继承的文件不是 template，或 `--profile` 指向的不是 profile |
| `ErrMissingParam` / `ErrInvalidParam` | 3 | 缺少必填参数 / 参数值不满足约束 |
| `ErrUndefinedEnv` | 3 | `${env.X}` 未定义且没有默认值 |
| `ErrNoSlotDefault` | 4 | 槽位被省略，但没有注册默认实现 |
| `ErrSchemaViolation` | 5 | 严格 Schema 校验失败 |
| `ErrUnknownPluginType` | 5/6 | 本二进制未编译该插件类型 |
| `ErrDanglingReference` / `ErrDuplicateID` / `ErrSlotCategory` | 7 | 引用不存在 / id 重复 / 插件类别与挂载位置不符 |

所有配置错误都携带 `Origin{File, Line, Column}` 与 JSON Pointer，并映射为 06 §1.3 中的 `stage` 字段。所有配置错误的进程退出码均为 2。

---

## 5. JSON Schema 生成规范（`core/schema/generator.go`）

### 5.1 三种 Schema 产物

| 产物 | 用途 | 与严格版的区别 |
| :--- | :--- | :--- |
| `cwm.schema.json` | 编辑器与 Agent 编辑 **profile** 时使用（`cwm schema dump` 导出） | 每个**非字符串标量**字段都额外允许"占位符字符串"（见下方说明），这样写了占位符的字段在编辑器里不会标红 |
| `cwm.template.schema.json` | 编辑 **template** 时使用（同上导出） | 在编辑器版的基础上，递归去掉所有 `required`，允许只写局部片段 |
| 运行时严格 Schema | 阶段 5 内部使用，不导出 | 不允许占位符，保留全部 `required` |

占位符字符串的 Schema（在编辑器版中以 `anyOf` 与原字段类型并列）：
```json
{ "type": "string", "pattern": "^\\$\\{(param|env)\\.[A-Za-z0-9_]+(:-[^}]*)?\\}$" }
```

### 5.2 生成算法
1. **反射**：使用 `github.com/invopop/jsonschema`，设置 `Reflector{RequiredFromJSONSchemaTags: true}`，使得只有标了 `jsonschema:"required"` 的字段才是必填（不以有无 `omitempty` 判断）。结构体生成 `additionalProperties: false`；map 生成值类型 Schema。
2. **插件配置定义**：每个插件的 `NewConfig()` 结构生成 `#/$defs/plugin.<type>`；每个 ConnectorSpec 生成 `#/$defs/dialspec.<handler_type>` 与 `#/$defs/localopts.<handler_type>`。
3. **槽位判别式**：每个类别生成一个 `#/$defs/slot.<category>`，结构如下（以 decorator 为例）：

```json
{
  "$defs": {
    "slot.decorator": {
      "type": "object",
      "additionalProperties": false,
      "required": ["type"],
      "properties": {
        "id": { "type": "string", "pattern": "^[a-zA-Z0-9._-]{1,64}$" },
        "enabled": { "type": "boolean", "default": true },
        "type": { "enum": ["decorator.http_forwarded", "decorator.ip_acl", "decorator.proxy_protocol", "decorator.tls"] },
        "config": { "type": "object" }
      },
      "allOf": [
        {
          "if": { "properties": { "type": { "const": "decorator.proxy_protocol" } }, "required": ["type"] },
          "then": { "properties": { "config": { "$ref": "#/$defs/plugin.decorator.proxy_protocol" } } }
        }
      ]
    }
  }
}
```

   插件配置结构中**有必填字段**时，对应的 `then` 分支加上 `"required": ["config"]`；没有必填字段时，`config` 可以省略。
4. **候选判别式**：`CandidateMount` 与 `DialProfile` 按 `handler_type`（DialProfile 为 `match_handler_types` 只有一个元素时）生成同样的 `if/then` 结构，分别约束 `spec` 与 `local_options`。

### 5.3 插件配置结构体 Tag 规范

```go
type Config struct {
	TrustedCIDRs    schema.CIDRList `json:"trusted_cidrs" jsonschema:"required,description=允许发送 PROXY 头的受信任前跳网段"`
	UntrustedAction string          `json:"untrusted_action,omitempty" jsonschema:"enum=reject,enum=ignore,default=reject,description=前跳不受信任时的处理方式"`
	ReadTimeout     schema.Duration `json:"read_timeout,omitempty" jsonschema:"default=3s,description=读取 PROXY 头的超时时间"`
}
```
每个字段都必须有 `json` 与 `jsonschema` Tag，并且必须写 `description`（用于编辑器悬停提示，以及 `cwm schema dump --plugin`）。

> **[v2.1 / Phase-4 实机验证修订（`§5.3`）]**：
> - **`invopop/jsonschema` 正则量词逗号转义要求**：`github.com/invopop/jsonschema` 按未转义的 `,` 切分 `jsonschema:"..."` Tag 中的指令。因此任何包含 `{m,n}` 量词的 `pattern=` 必须将逗号写为 `\\,`（例如 `transport.loopback` 的 `channel_name` 与 `discovery.static` 的 `id` 均须写为 ``pattern=^[a-zA-Z0-9._-]{1\\,64}$``），否则生成的 JSON Schema 正则会截断并导致阶段 5 校验异常。

---

## 6. 启动入口规则

- **必须显式指定 profile**：`cwm up --profile <path>`（简写 `-c`；也接受位置参数 `cwm up <path>`）。**不存在**任何自动查找配置文件的行为。不带子命令运行 `cwm` 时，只打印简明用法，并以退出码 2 退出。
- `--profile` 指向的文件必须是 `"kind": "profile"`；内嵌的 `builtin:` template 只能出现在 `extends` 中。
- 普通用户通过发放包中的启动脚本运行，脚本里写好了 `--profile`（见 06 §3）。
