package config

import (
	"encoding/json"
	"time"

	"ConnectWithMe/core/schema"
	"github.com/invopop/jsonschema"
)

// SchemaVersionV1 is the only supported root config schema_version.
const SchemaVersionV1 = "cwm.config/v1"

// KindProfile and KindTemplate are valid RootConfig.Kind values.
const (
	KindProfile  = "profile"
	KindTemplate = "template"
)

// PluginEnvelope is the strict 4-field configuration wrapper for every plugin instance.
type PluginEnvelope struct {
	ID      string          `json:"id,omitempty" jsonschema:"pattern=^[a-zA-Z0-9._-]{1\\,64}$,description=可选：插件实例 ID"`
	Enabled *bool           `json:"enabled,omitempty" jsonschema:"default=true,description=可选：是否启用该插件实例（默认 true）"`
	Type    string          `json:"type" jsonschema:"required,description=必填：插件类型 ID"`
	Config  json.RawMessage `json:"config,omitempty" jsonschema:"description=插件专属配置"`
}

// IsEnabled returns true if enabled is nil or *enabled == true.
func (e PluginEnvelope) IsEnabled() bool {
	return e.Enabled == nil || *e.Enabled
}

// RootConfig is the top-level profile or template configuration.
type RootConfig struct {
	Schema        string               `json:"$schema,omitempty" jsonschema:"description=可选：JSON Schema 路径"`
	SchemaVersion string               `json:"schema_version" jsonschema:"required,description=配置架构版本（固定 cwm.config/v1）"`
	Kind          string               `json:"kind" jsonschema:"required,enum=profile,enum=template,description=配置类型（profile 或 template）"`
	ProfileMeta   *ProfileMeta         `json:"profile_meta,omitempty" jsonschema:"description=Profile 元信息"`
	Extends       []string             `json:"extends,omitempty" jsonschema:"description=继承的 template 列表（本地路径或 builtin:<name>）"`
	Params        map[string]ParamDecl `json:"params,omitempty" jsonschema:"description=可参数化声明表"`
	Runtime       RuntimeConfig        `json:"runtime,omitempty" jsonschema:"description=运行时日志与 IPC 配置"`
	Networks      []NetworkConfig      `json:"networks" jsonschema:"required,minItems=1,description=逻辑隔离的网络列表"`
}

// JSONSchemaExtend enforces schema_version const constraint.
func (RootConfig) JSONSchemaExtend(s *jsonschema.Schema) {
	if s.Properties == nil {
		return
	}
	if sv, ok := s.Properties.Get("schema_version"); ok && sv != nil {
		sv.Const = SchemaVersionV1
	}
}

// ProfileMeta describes human-readable metadata for a profile.
type ProfileMeta struct {
	Name        string `json:"name" jsonschema:"required,description=配置显示名称"`
	Description string `json:"description,omitempty" jsonschema:"description=配置说明"`
	Version     string `json:"version,omitempty" jsonschema:"description=配置版本"`
}

// ParamDecl declares a strongly typed parameter accepted by Stage 3 interpolation.
type ParamDecl struct {
	Type        string   `json:"type" jsonschema:"required,enum=string,enum=integer,enum=number,enum=boolean,description=参数类型"`
	Description string   `json:"description,omitempty" jsonschema:"description=参数说明"`
	Default     any      `json:"default,omitempty" jsonschema:"description=默认值（省略则为必填参数）"`
	Secret      bool     `json:"secret,omitempty" jsonschema:"description=是否为敏感参数"`
	Minimum     *float64 `json:"minimum,omitempty" jsonschema:"description=数值最小值约束"`
	Maximum     *float64 `json:"maximum,omitempty" jsonschema:"description=数值最大值约束"`
	Pattern     string   `json:"pattern,omitempty" jsonschema:"description=字符串正则约束"`
	Enum        []any    `json:"enum,omitempty" jsonschema:"description=允许的枚举值列表"`
}

// RuntimeConfig configures console logging, rotating file logs, admin IPC, and shutdown.
type RuntimeConfig struct {
	Console struct {
		Level  string `json:"level,omitempty" jsonschema:"enum=debug,enum=info,enum=warn,enum=error,default=info,description=控制台日志级别"`
		Format string `json:"format,omitempty" jsonschema:"enum=auto,enum=text,enum=json,default=auto,description=控制台输出格式"`
	} `json:"console,omitempty" jsonschema:"description=控制台输出配置"`
	LogFile struct {
		Path     schema.FilePath `json:"path,omitempty" jsonschema:"description=日志文件路径（空表示不写文件）"`
		Level    string          `json:"level,omitempty" jsonschema:"enum=debug,enum=info,enum=warn,enum=error,default=debug,description=文件日志级别"`
		MaxSize  schema.ByteSize `json:"max_size,omitempty" jsonschema:"description=单个日志文件最大大小（默认 10MiB）"`
		MaxFiles int             `json:"max_files,omitempty" jsonschema:"minimum=1,default=5,description=保留的历史日志文件数"`
	} `json:"log_file,omitempty" jsonschema:"description=日志文件配置"`
	AdminIPC struct {
		Enabled bool `json:"enabled,omitempty" jsonschema:"default=true,description=是否开启本机只读状态 IPC"`
	} `json:"admin_ipc,omitempty" jsonschema:"description=本机状态 IPC 配置"`
	ShutdownTimeout schema.Duration `json:"shutdown_timeout,omitempty" jsonschema:"description=优雅关停总超时（默认 5s）"`
	Reload          struct {
		Watch         bool            `json:"watch,omitempty" jsonschema:"default=false,description=是否自动监听配置文件及引用文件变更并热重载"`
		WatchInterval schema.Duration `json:"watch_interval,omitempty" jsonschema:"description=配置文件变更轮询间隔（默认 2s，最小 200ms）"`
		Debounce      schema.Duration `json:"debounce,omitempty" jsonschema:"description=检测到文件变更后的防抖等待时间（默认 500ms，最小 50ms）"`
	} `json:"reload,omitempty" jsonschema:"description=配置热重载配置"`
}

// DefaultRuntimeConfig returns a RuntimeConfig populated with 05 §0.1 and 07 §0 defaults.
func DefaultRuntimeConfig() RuntimeConfig {
	var rc RuntimeConfig
	rc.Console.Level = "info"
	rc.Console.Format = "auto"
	rc.LogFile.Level = "debug"
	rc.LogFile.MaxSize = 10 * 1024 * 1024
	rc.LogFile.MaxFiles = 5
	rc.AdminIPC.Enabled = true
	rc.ShutdownTimeout = schema.Duration(5 * time.Second)
	rc.Reload.Watch = false
	rc.Reload.WatchInterval = schema.Duration(2 * time.Second)
	rc.Reload.Debounce = schema.Duration(500 * time.Millisecond)
	return rc
}

// NetworkConfig defines an isolated virtual network instance.
type NetworkConfig struct {
	ID              string              `json:"id" jsonschema:"required,pattern=^[a-zA-Z0-9_-]{1\\,64}$,description=网络唯一标识"`
	Enabled         *bool               `json:"enabled,omitempty" jsonschema:"default=true,description=是否启用该网络（默认 true）"`
	Auth            PluginEnvelope      `json:"auth" jsonschema:"required,description=身份认证与授权插件（必填）"`
	Mux             *PluginEnvelope     `json:"mux,omitempty" jsonschema:"description=多链路复用插件（省略使用默认实现）"`
	PathPolicy      *PluginEnvelope     `json:"path_policy,omitempty" jsonschema:"description=选路策略插件（省略使用默认实现）"`
	Outbounds       []PluginEnvelope    `json:"outbounds,omitempty" jsonschema:"description=出站插件列表（省略使用默认实现）"`
	DefaultOutbound string              `json:"default_outbound,omitempty" jsonschema:"description=默认出站实例 ID（省略取 outbounds[0].id）"`
	PacketSockets   []PacketSocketMount `json:"packet_sockets,omitempty" jsonschema:"description=共享数据报套接字列表"`
	Inbounds        []InboundMount      `json:"inbounds,omitempty" jsonschema:"description=入站监听挂载列表"`
	Upstreams       []UpstreamMount     `json:"upstreams,omitempty" jsonschema:"description=主动连接的上游锚点列表"`
	Connection      ConnectionConfig    `json:"connection,omitempty" jsonschema:"description=连接管理器与候选策略配置"`
	Discovery       []PluginEnvelope    `json:"discovery,omitempty" jsonschema:"description=候选发现与中继插件列表"`
	Services        []ServiceMount      `json:"services,omitempty" jsonschema:"description=服务发布与接入挂载列表"`
}

// IsEnabled returns true if enabled is nil or *enabled == true.
func (n NetworkConfig) IsEnabled() bool {
	return n.Enabled == nil || *n.Enabled
}

// JSONSchemaExtend binds slot schemas to NetworkConfig's plugin envelope fields.
func (NetworkConfig) JSONSchemaExtend(s *jsonschema.Schema) {
	if s.Properties == nil {
		return
	}
	setSlotRef(s, "auth", "slot.auth")
	setSlotRef(s, "mux", "slot.mux")
	setSlotRef(s, "path_policy", "slot.path")
	setSlotArrayRef(s, "outbounds", "slot.outbound")
	setSlotArrayRef(s, "discovery", "slot.discovery")
}

// PacketSocketMount declares a shared datagram socket managed by an outbound plugin.
type PacketSocketMount struct {
	ID       string `json:"id" jsonschema:"required,pattern=^[a-zA-Z0-9._-]{1\\,64}$,description=共享套接字 ID"`
	Enabled  *bool  `json:"enabled,omitempty" jsonschema:"default=true,description=是否启用该套接字（默认 true）"`
	Outbound string `json:"outbound,omitempty" jsonschema:"description=使用的 outbound 实例 ID（省略为 default_outbound）"`
	Bind     string `json:"bind,omitempty" jsonschema:"description=本地绑定地址（空表示任意端口）"`
}

// IsEnabled returns true if enabled is nil or *enabled == true.
func (p PacketSocketMount) IsEnabled() bool {
	return p.Enabled == nil || *p.Enabled
}

// InboundMount declares a raw transport listener plus ordered decorator chain.
type InboundMount struct {
	ID         string           `json:"id" jsonschema:"required,pattern=^[a-zA-Z0-9._-]{1\\,64}$,description=入站唯一标识"`
	Enabled    *bool            `json:"enabled,omitempty" jsonschema:"default=true,description=是否启用该入站（默认 true）"`
	Transport  PluginEnvelope   `json:"transport" jsonschema:"required,description=底层传输监听插件"`
	Decorators []PluginEnvelope `json:"decorators,omitempty" jsonschema:"description=入站装饰器链（从外到内执行）"`
	Tags       []string         `json:"tags,omitempty" jsonschema:"description=写入该入站链路 LinkMeta 的标签"`
}

// IsEnabled returns true if enabled is nil or *enabled == true.
func (m InboundMount) IsEnabled() bool {
	return m.Enabled == nil || *m.Enabled
}

// JSONSchemaExtend binds slot.transport and slot.decorator to InboundMount.
func (InboundMount) JSONSchemaExtend(s *jsonschema.Schema) {
	if s.Properties == nil {
		return
	}
	setSlotRef(s, "transport", "slot.transport")
	setSlotArrayRef(s, "decorators", "slot.decorator")
}

// UpstreamMount defines a target anchor peer and its bootstrap candidates.
type UpstreamMount struct {
	ID                  string           `json:"id" jsonschema:"required,pattern=^[a-zA-Z0-9._-]{1\\,64}$,description=上游唯一标识"`
	Enabled             *bool            `json:"enabled,omitempty" jsonschema:"default=true,description=是否启用该上游（默认 true）"`
	TargetNode          string           `json:"target_node,omitempty" jsonschema:"description=目标节点 NodeID（省略由 auth 插件自动解析）"`
	BootstrapCandidates []CandidateMount `json:"bootstrap_candidates" jsonschema:"required,description=引导候选列表"`
	ReconnectBackoffMin schema.Duration  `json:"reconnect_backoff_min,omitempty" jsonschema:"description=重连最小退避（默认 500ms）"`
	ReconnectBackoffMax schema.Duration  `json:"reconnect_backoff_max,omitempty" jsonschema:"description=重连最大退避（默认 15s）"`
}

// IsEnabled returns true if enabled is nil or *enabled == true.
func (u UpstreamMount) IsEnabled() bool {
	return u.Enabled == nil || *u.Enabled
}

// CandidateMount is a locally configured candidate with separate spec and local_options.
type CandidateMount struct {
	ID           string           `json:"id" jsonschema:"required,pattern=^[a-zA-Z0-9._-]{1\\,64}$,description=候选唯一标识"`
	Enabled      *bool            `json:"enabled,omitempty" jsonschema:"default=true,description=是否启用该候选（默认 true）"`
	HandlerType  string           `json:"handler_type" jsonschema:"required,minLength=1,description=连接器 HandlerType"`
	Priority     int              `json:"priority,omitempty" jsonschema:"description=优先级（越大越优先）"`
	IsRelay      bool             `json:"is_relay,omitempty" jsonschema:"description=是否为中继候选"`
	CostWeight   int              `json:"cost_weight,omitempty" jsonschema:"description=费用/偏好权重（基准 100）"`
	Tags         []string         `json:"tags,omitempty" jsonschema:"description=候选标签"`
	Spec         json.RawMessage  `json:"spec" jsonschema:"required,description=远端连接参数（按 ConnectorSpec.NewDialSpec 校验）"`
	LocalOptions json.RawMessage  `json:"local_options,omitempty" jsonschema:"description=仅本地拨号选项（按 ConnectorSpec.NewLocalOptions 校验）"`
	Decorators   []PluginEnvelope `json:"decorators,omitempty" jsonschema:"description=出站装饰器链"`
}

// IsEnabled returns true if enabled is nil or *enabled == true.
func (c CandidateMount) IsEnabled() bool {
	return c.Enabled == nil || *c.Enabled
}

// JSONSchemaExtend binds slot.decorator and object hints on CandidateMount.
func (CandidateMount) JSONSchemaExtend(s *jsonschema.Schema) {
	if s.Properties == nil {
		return
	}
	if p, ok := s.Properties.Get("spec"); ok && p != nil {
		p.Type = "object"
	}
	if p, ok := s.Properties.Get("local_options"); ok && p != nil {
		p.Type = "object"
	}
	setSlotArrayRef(s, "decorators", "slot.decorator")
}

// ServiceMount declares a service plugin and its ordered codec pipeline.
type ServiceMount struct {
	ID      string           `json:"id" jsonschema:"required,pattern=^[a-zA-Z0-9._-]{1\\,64}$,description=服务挂载唯一标识"`
	Enabled *bool            `json:"enabled,omitempty" jsonschema:"default=true,description=是否启用该服务（默认 true）"`
	Service PluginEnvelope   `json:"service" jsonschema:"required,description=服务插件配置"`
	Codecs  []PluginEnvelope `json:"codecs,omitempty" jsonschema:"description=编解码插件链（索引 0 最靠近本地应用）"`
}

// IsEnabled returns true if enabled is nil or *enabled == true.
func (m ServiceMount) IsEnabled() bool {
	return m.Enabled == nil || *m.Enabled
}

// JSONSchemaExtend binds slot.service and slot.codec to ServiceMount.
func (ServiceMount) JSONSchemaExtend(s *jsonschema.Schema) {
	if s.Properties == nil {
		return
	}
	setSlotRef(s, "service", "slot.service")
	setSlotArrayRef(s, "codecs", "slot.codec")
}

// ConnectionConfig controls ConnectionManager dialing, idle grace, and remote candidate policy.
type ConnectionConfig struct {
	MaxConcurrentDials       int             `json:"max_concurrent_dials,omitempty" jsonschema:"minimum=1,maximum=32,default=4,description=最大并发拨号数（默认 4）"`
	DialStagger              schema.Duration `json:"dial_stagger,omitempty" jsonschema:"description=错峰拨号间隔（默认 250ms）"`
	CandidateRecheckInterval schema.Duration `json:"candidate_recheck_interval,omitempty" jsonschema:"description=失败/裁剪候选重试间隔（默认 60s）"`
	SessionIdleGrace         schema.Duration `json:"session_idle_grace,omitempty" jsonschema:"description=无链路会话宽限期（默认 60s）"`
	PeerSessionIdleTimeout   schema.Duration `json:"peer_session_idle_timeout,omitempty" jsonschema:"description=按需会话空闲超时（默认 5m）"`
	CandidatePolicy          CandidatePolicy `json:"candidate_policy,omitempty" jsonschema:"description=远端候选安全过滤与本地拨号选项策略"`
}

// DefaultConnectionConfig returns a ConnectionConfig populated with 05 §0.1 defaults.
func DefaultConnectionConfig() ConnectionConfig {
	return ConnectionConfig{
		MaxConcurrentDials:       4,
		DialStagger:              schema.Duration(250 * time.Millisecond),
		CandidateRecheckInterval: schema.Duration(60 * time.Second),
		SessionIdleGrace:         schema.Duration(60 * time.Second),
		PeerSessionIdleTimeout:   schema.Duration(5 * time.Minute),
		CandidatePolicy: CandidatePolicy{
			DenyRemoteCIDRs: DefaultDenyRemoteCIDRs(),
		},
	}
}

// CandidatePolicy filters remote candidates and attaches local dial options / decorators.
type CandidatePolicy struct {
	AllowHandlerTypes []string        `json:"allow_handler_types,omitempty" jsonschema:"description=允许拨号的远端候选 HandlerType 白名单（空表示允许全部已编译类型）"`
	DenyRemoteCIDRs   schema.CIDRList `json:"deny_remote_cidrs,omitempty" jsonschema:"description=拒绝拨号的远端目标网段（默认屏蔽回环/链路本地/组播）"`
	DialProfiles      []DialProfile   `json:"dial_profiles,omitempty" jsonschema:"description=远端候选附加的本地选项与出站装饰器规则"`
}

// DefaultDenyRemoteCIDRs returns the default denied remote CIDRs per 02 §3.4.
func DefaultDenyRemoteCIDRs() schema.CIDRList {
	raw := []string{
		"127.0.0.0/8",
		"::1/128",
		"0.0.0.0/8",
		"169.254.0.0/16",
		"fe80::/10",
		"224.0.0.0/4",
		"ff00::/8",
	}
	out := make(schema.CIDRList, 0, len(raw))
	for _, s := range raw {
		c, err := schema.ParseCIDR(s)
		if err == nil {
			out = append(out, c)
		}
	}
	return out
}

// DialProfile attaches local_options and outbound decorators to matching remote candidates.
type DialProfile struct {
	ID                string           `json:"id,omitempty" jsonschema:"pattern=^[a-zA-Z0-9._-]{1\\,64}$,description=可选：DialProfile 标识（用于 extends 按 ID 合并）"`
	MatchHandlerTypes []string         `json:"match_handler_types,omitempty" jsonschema:"description=匹配的 HandlerType 列表（空表示匹配全部）"`
	MatchTags         []string         `json:"match_tags,omitempty" jsonschema:"description=匹配的候选标签（含任一即匹配，空表示匹配全部）"`
	LocalOptions      json.RawMessage  `json:"local_options,omitempty" jsonschema:"description=附加的本地拨号选项"`
	Decorators        []PluginEnvelope `json:"decorators,omitempty" jsonschema:"description=附加的出站装饰器链"`
}

// JSONSchemaExtend binds slot.decorator and object hints on DialProfile.
func (DialProfile) JSONSchemaExtend(s *jsonschema.Schema) {
	if s.Properties == nil {
		return
	}
	if p, ok := s.Properties.Get("local_options"); ok && p != nil {
		p.Type = "object"
	}
	setSlotArrayRef(s, "decorators", "slot.decorator")
}

func setSlotRef(s *jsonschema.Schema, prop string, defName string) {
	if p, ok := s.Properties.Get(prop); ok && p != nil {
		desc := p.Description
		*p = jsonschema.Schema{
			Ref:         "#/$defs/" + defName,
			Description: desc,
		}
	}
}

func setSlotArrayRef(s *jsonschema.Schema, prop string, defName string) {
	if p, ok := s.Properties.Get(prop); ok && p != nil {
		p.Type = "array"
		p.Items = &jsonschema.Schema{
			Ref: "#/$defs/" + defName,
		}
	}
}
