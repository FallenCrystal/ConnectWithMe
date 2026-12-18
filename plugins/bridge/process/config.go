package process

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/plugins/bridge/protocol"
)

const (
	TypeCodec     = "codec.external_process"
	TypeDecorator = "decorator.external_process"
	TypeService   = "service.external_process"

	defaultStartupTimeout  = 5 * time.Second
	defaultCallTimeout     = 5 * time.Second
	defaultShutdownTimeout = 3 * time.Second
	defaultMaxRestarts     = 3
	defaultRestartBackoff  = 250 * time.Millisecond
	defaultMaxFrameBytes   = 65536
	defaultPeekTimeout     = 3 * time.Second
	defaultReadBufferBytes = 32768
)

func init() {
	registry.Register(contract.PluginSpec{
		Type:      TypeCodec,
		Category:  contract.CategoryCodec,
		Summary:   "Bridges protocol codec operations to an external executable over length-prefixed stdio RPC",
		NewConfig: func() any { return NewCodecConfig() },
		NewPlugin: func() contract.Plugin { return NewCodec() },
	})
	registry.Register(contract.PluginSpec{
		Type:      TypeDecorator,
		Category:  contract.CategoryDecorator,
		Summary:   "Bridges link inspection and preamble decoration to an external executable over stdio RPC",
		LinkKinds: contract.LinkKindStream | contract.LinkKindPacket,
		NewConfig: func() any { return NewDecoratorConfig() },
		NewPlugin: func() contract.Plugin { return NewDecorator() },
	})
	registry.Register(contract.PluginSpec{
		Type:      TypeService,
		Category:  contract.CategoryService,
		Summary:   "Exposes a logical CWM service handled by an external executable over length-prefixed stdio RPC",
		NewConfig: func() any { return NewServiceConfig() },
		NewPlugin: func() contract.Plugin { return NewService() },
	})
}

var (
	_ contract.Validator           = (*CodecConfig)(nil)
	_ contract.Validator           = (*DecoratorConfig)(nil)
	_ contract.DirectionConstraint = (*DecoratorConfig)(nil)
	_ contract.Validator           = (*ServiceConfig)(nil)
)

// ProcessConfig holds common external subprocess settings embedded by all external_process bridge plugins.
type ProcessConfig struct {
	Command         schema.FilePath   `json:"command" jsonschema:"required,description=Path to the external plugin executable (executed directly without a shell)"`
	Args            []string          `json:"args,omitempty" jsonschema:"description=Optional command-line arguments passed directly to the external executable"`
	Env             map[string]string `json:"env,omitempty" jsonschema:"description=Optional additional environment variables passed to the external process"`
	WorkingDir      string            `json:"working_dir,omitempty" jsonschema:"description=Optional working directory for the external process"`
	StartupTimeout  schema.Duration   `json:"startup_timeout,omitempty" jsonschema:"default=5s,description=Maximum duration allowed for process startup and bridge.init handshake"`
	CallTimeout     schema.Duration   `json:"call_timeout,omitempty" jsonschema:"default=5s,description=Default timeout applied to each RPC call when caller has no shorter deadline"`
	ShutdownTimeout schema.Duration   `json:"shutdown_timeout,omitempty" jsonschema:"default=3s,description=Graceful wait window after bridge.shutdown before terminating the process"`
	MaxRestarts     int               `json:"max_restarts,omitempty" jsonschema:"default=3,minimum=0,maximum=100,description=Maximum consecutive automatic restarts after unexpected process crash (0 disables restart)"`
	RestartBackoff  schema.Duration   `json:"restart_backoff,omitempty" jsonschema:"default=250ms,description=Initial exponential backoff delay before restarting a crashed process"`
	MaxPayloadBytes schema.ByteSize   `json:"max_payload_bytes,omitempty" jsonschema:"default=4MiB,description=Maximum JSON RPC frame payload size in bytes"`
	ConfigJSON      map[string]any    `json:"config_json,omitempty" jsonschema:"description=Optional plugin-specific JSON configuration object passed during bridge.init"`
}

func defaultProcessConfig() ProcessConfig {
	return ProcessConfig{
		StartupTimeout:  schema.Duration(defaultStartupTimeout),
		CallTimeout:     schema.Duration(defaultCallTimeout),
		ShutdownTimeout: schema.Duration(defaultShutdownTimeout),
		MaxRestarts:     defaultMaxRestarts,
		RestartBackoff:  schema.Duration(defaultRestartBackoff),
		MaxPayloadBytes: schema.ByteSize(protocol.DefaultMaxPayloadBytes),
	}
}

func (c *ProcessConfig) applyDefaults() {
	if c.StartupTimeout == 0 {
		c.StartupTimeout = schema.Duration(defaultStartupTimeout)
	}
	if c.CallTimeout == 0 {
		c.CallTimeout = schema.Duration(defaultCallTimeout)
	}
	if c.ShutdownTimeout == 0 {
		c.ShutdownTimeout = schema.Duration(defaultShutdownTimeout)
	}
	if c.MaxPayloadBytes == 0 {
		c.MaxPayloadBytes = schema.ByteSize(protocol.DefaultMaxPayloadBytes)
	}
}

func (c *ProcessConfig) validate(pluginType string) error {
	if strings.TrimSpace(string(c.Command)) == "" {
		return fmt.Errorf("%s: command is required", pluginType)
	}
	if strings.ContainsRune(string(c.Command), 0) {
		return fmt.Errorf("%s: command contains NUL byte", pluginType)
	}
	for i, arg := range c.Args {
		if strings.ContainsRune(arg, 0) {
			return fmt.Errorf("%s: args[%d] contains NUL byte", pluginType, i)
		}
	}
	for k, v := range c.Env {
		if k == "" || strings.ContainsAny(k, "=\x00") {
			return fmt.Errorf("%s: invalid environment variable key %q", pluginType, k)
		}
		if strings.ContainsRune(v, 0) {
			return fmt.Errorf("%s: environment variable %q value contains NUL byte", pluginType, k)
		}
	}
	if c.StartupTimeout < 0 {
		return fmt.Errorf("%s: startup_timeout must be non-negative", pluginType)
	}
	if c.CallTimeout < 0 {
		return fmt.Errorf("%s: call_timeout must be non-negative", pluginType)
	}
	if c.ShutdownTimeout < 0 {
		return fmt.Errorf("%s: shutdown_timeout must be non-negative", pluginType)
	}
	if c.MaxRestarts < 0 || c.MaxRestarts > 100 {
		return fmt.Errorf("%s: max_restarts must be between 0 and 100 (got %d)", pluginType, c.MaxRestarts)
	}
	if c.RestartBackoff < 0 {
		return fmt.Errorf("%s: restart_backoff must be non-negative", pluginType)
	}
	if c.MaxPayloadBytes != 0 && (c.MaxPayloadBytes < protocol.MinMaxPayloadBytes || c.MaxPayloadBytes > protocol.HardMaxPayloadBytes) {
		return fmt.Errorf("%s: max_payload_bytes must be between %d and %d (got %d)", pluginType, protocol.MinMaxPayloadBytes, protocol.HardMaxPayloadBytes, c.MaxPayloadBytes)
	}
	return nil
}

func resolveCommandPath(ctx contract.ProvisionContext, cmd schema.FilePath) (string, error) {
	raw := string(cmd)
	resolved := raw
	if ctx.ResolvePath != nil {
		resolved = ctx.ResolvePath(cmd)
	}
	if resolved == "" {
		return "", errors.New("empty command path")
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("command %q not accessible: %w", resolved, err)
	}
	if info.IsDir() {
		return "", fmt.Errorf("command %q is a directory, not an executable", resolved)
	}
	if abs, err := filepath.Abs(resolved); err == nil {
		resolved = abs
	}
	return resolved, nil
}

// --- CodecConfig ---

// CodecConfig configures codec.external_process.
type CodecConfig struct {
	ProcessConfig
	ExternalProto    string                 `json:"external_proto,omitempty" jsonschema:"default=raw/bytes,description=Application-facing payload protocol identifier"`
	InternalProto    string                 `json:"internal_proto,omitempty" jsonschema:"default=codec/external-process-v1,description=Channel-facing payload protocol identifier"`
	RequiredDelivery model.DeliverySemantic `json:"required_delivery,omitempty" jsonschema:"enum=reliable_ordered,enum=reliable_message,enum=unreliable_message,default=reliable_ordered,description=Channel delivery semantic required by this codec"`
	MaxFrameBytes    int                    `json:"max_frame_bytes,omitempty" jsonschema:"default=65536,minimum=64,maximum=4194304,description=Maximum transformed frame payload size in bytes"`
}

// NewCodecConfig returns a CodecConfig initialized with defaults.
func NewCodecConfig() *CodecConfig {
	return &CodecConfig{
		ProcessConfig:    defaultProcessConfig(),
		ExternalProto:    model.ProtoRawBytes,
		InternalProto:    "codec/external-process-v1",
		RequiredDelivery: model.DeliveryReliableOrdered,
		MaxFrameBytes:    defaultMaxFrameBytes,
	}
}

// Validate validates CodecConfig.
func (c *CodecConfig) Validate() error {
	if err := c.ProcessConfig.validate(TypeCodec); err != nil {
		return err
	}
	switch c.RequiredDelivery {
	case "", model.DeliveryReliableOrdered, model.DeliveryReliableMessage, model.DeliveryUnreliableMessage:
	default:
		return fmt.Errorf("%s: invalid required_delivery %q", TypeCodec, c.RequiredDelivery)
	}
	if c.MaxFrameBytes != 0 && (c.MaxFrameBytes < 64 || c.MaxFrameBytes > 4194304) {
		return fmt.Errorf("%s: max_frame_bytes must be between 64 and 4194304 (got %d)", TypeCodec, c.MaxFrameBytes)
	}
	return nil
}

// --- DecoratorConfig ---

// DecoratorConfig configures decorator.external_process.
type DecoratorConfig struct {
	ProcessConfig
	Direction       string          `json:"direction,omitempty" jsonschema:"enum=both,enum=inbound,enum=outbound,default=both,description=Allowed link direction for this decorator (both, inbound, or outbound)"`
	TrustedCIDRs    schema.CIDRList `json:"trusted_cidrs,omitempty" jsonschema:"description=Optional trusted previous-hop CIDRs allowed to produce Verified LinkMeta observations"`
	UntrustedAction string          `json:"untrusted_action,omitempty" jsonschema:"enum=reject,enum=ignore,default=reject,description=Action when an untrusted hop requests a Verified observation (reject or ignore)"`
	PeekBytes       int             `json:"peek_bytes,omitempty" jsonschema:"default=0,minimum=0,maximum=65536,description=Optional maximum stream preamble bytes to peek before invoking decorator.decorate"`
	PeekExact       bool            `json:"peek_exact,omitempty" jsonschema:"default=false,description=When true, read exactly peek_bytes from stream preamble before invoking decorator.decorate"`
	PeekTimeout     schema.Duration `json:"peek_timeout,omitempty" jsonschema:"default=3s,description=Timeout for reading or writing stream preamble bytes"`
	ForwardClaims   []string        `json:"forward_claims,omitempty" jsonschema:"description=Optional additional non-sensitive LinkMeta claim keys forwarded to the external decorator"`
}

// NewDecoratorConfig returns a DecoratorConfig initialized with defaults.
func NewDecoratorConfig() *DecoratorConfig {
	return &DecoratorConfig{
		ProcessConfig:   defaultProcessConfig(),
		Direction:       "both",
		UntrustedAction: "reject",
		PeekTimeout:     schema.Duration(defaultPeekTimeout),
	}
}

// AllowedDirections implements contract.DirectionConstraint for Stage 7 validation.
func (c DecoratorConfig) AllowedDirections() (inbound, outbound bool) {
	switch c.Direction {
	case "", "both":
		return true, true
	case "inbound":
		return true, false
	case "outbound":
		return false, true
	default:
		return false, false
	}
}

// Validate validates DecoratorConfig.
func (c *DecoratorConfig) Validate() error {
	if err := c.ProcessConfig.validate(TypeDecorator); err != nil {
		return err
	}
	switch c.Direction {
	case "", "both", "inbound", "outbound":
	default:
		return fmt.Errorf("%s: invalid direction %q (must be both, inbound, or outbound)", TypeDecorator, c.Direction)
	}
	switch c.UntrustedAction {
	case "", "reject", "ignore":
	default:
		return fmt.Errorf("%s: invalid untrusted_action %q (must be reject or ignore)", TypeDecorator, c.UntrustedAction)
	}
	for i, cidr := range c.TrustedCIDRs {
		if !cidr.IsValid() {
			return fmt.Errorf("%s: invalid CIDR in trusted_cidrs[%d]", TypeDecorator, i)
		}
	}
	if c.PeekBytes < 0 || c.PeekBytes > 65536 {
		return fmt.Errorf("%s: peek_bytes must be between 0 and 65536 (got %d)", TypeDecorator, c.PeekBytes)
	}
	if c.PeekTimeout < 0 {
		return fmt.Errorf("%s: peek_timeout must be non-negative", TypeDecorator)
	}
	return nil
}

// --- ServiceConfig ---

// ServiceConfig configures service.external_process.
type ServiceConfig struct {
	ProcessConfig
	ServiceID       model.ServiceID        `json:"service_id" jsonschema:"required,description=Logical service ID published to the CWM service catalog"`
	Kind            string                 `json:"kind,omitempty" jsonschema:"default=bridge.external_process,description=Service semantic kind in the service catalog"`
	Delivery        model.DeliverySemantic `json:"delivery,omitempty" jsonschema:"enum=reliable_ordered,enum=reliable_message,enum=unreliable_message,default=reliable_ordered,description=Channel delivery semantic exposed by this service"`
	AcceptedProtos  []string               `json:"accepted_protos,omitempty" jsonschema:"description=Accepted payload protocols (defaults to raw/bytes or raw/datagram based on delivery)"`
	Metadata        map[string]any         `json:"metadata,omitempty" jsonschema:"description=Optional structured business metadata published in the service catalog"`
	ReadBufferBytes int                    `json:"read_buffer_bytes,omitempty" jsonschema:"default=32768,minimum=512,maximum=1048576,description=Buffer chunk size in bytes when reading stream data or polling service.read"`
}

// NewServiceConfig returns a ServiceConfig initialized with defaults.
func NewServiceConfig() *ServiceConfig {
	return &ServiceConfig{
		ProcessConfig:   defaultProcessConfig(),
		Kind:            "bridge.external_process",
		Delivery:        model.DeliveryReliableOrdered,
		ReadBufferBytes: defaultReadBufferBytes,
	}
}

// Validate validates ServiceConfig.
func (c *ServiceConfig) Validate() error {
	if err := c.ProcessConfig.validate(TypeService); err != nil {
		return err
	}
	if err := model.ValidateServiceID(c.ServiceID); err != nil {
		return fmt.Errorf("%s: %w", TypeService, err)
	}
	switch c.Delivery {
	case "", model.DeliveryReliableOrdered, model.DeliveryReliableMessage, model.DeliveryUnreliableMessage:
	default:
		return fmt.Errorf("%s: invalid delivery %q", TypeService, c.Delivery)
	}
	if c.ReadBufferBytes != 0 && (c.ReadBufferBytes < 512 || c.ReadBufferBytes > 1048576) {
		return fmt.Errorf("%s: read_buffer_bytes must be between 512 and 1048576 (got %d)", TypeService, c.ReadBufferBytes)
	}
	return nil
}
