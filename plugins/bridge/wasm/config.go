package wasm

import (
	"bytes"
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
	TypeCodec     = "codec.wasm"
	TypeDecorator = "decorator.wasm"
	TypeService   = "service.wasm"

	defaultMemoryLimitPages uint32 = 256 // 256 * 64 KiB = 16 MiB
	minMemoryLimitPages     uint32 = 1
	maxMemoryLimitPages     uint32 = 16384 // 1 GiB

	defaultCallTimeout     = 5 * time.Second
	defaultMaxFrameBytes   = 65536
	defaultPeekTimeout     = 3 * time.Second
	defaultReadBufferBytes = 32768
	maxWasmFileBytes       = 64 * 1024 * 1024 // 64 MiB safety limit on module file size
)

var wasmMagic = []byte{0x00, 'a', 's', 'm'}

func init() {
	registry.Register(contract.PluginSpec{
		Type:      TypeCodec,
		Category:  contract.CategoryCodec,
		Summary:   "Bridges protocol codec operations to a sandboxed WebAssembly (wazero) module",
		NewConfig: func() any { return NewCodecConfig() },
		NewPlugin: func() contract.Plugin { return NewCodec() },
	})
	registry.Register(contract.PluginSpec{
		Type:      TypeDecorator,
		Category:  contract.CategoryDecorator,
		Summary:   "Bridges link inspection and preamble decoration to a sandboxed WebAssembly (wazero) module",
		LinkKinds: contract.LinkKindStream | contract.LinkKindPacket,
		NewConfig: func() any { return NewDecoratorConfig() },
		NewPlugin: func() contract.Plugin { return NewDecorator() },
	})
	registry.Register(contract.PluginSpec{
		Type:      TypeService,
		Category:  contract.CategoryService,
		Summary:   "Exposes a logical CWM service handled by a sandboxed WebAssembly (wazero) module",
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

// WASMConfig holds common WebAssembly runtime settings embedded by all *.wasm bridge plugins.
type WASMConfig struct {
	WasmFile         schema.FilePath `json:"wasm_file" jsonschema:"required,description=Path to the compiled WebAssembly (.wasm) plugin module"`
	MemoryLimitPages uint32          `json:"memory_limit_pages,omitempty" jsonschema:"default=256,minimum=1,maximum=16384,description=Maximum WebAssembly linear memory in 64KiB pages (default 256 = 16MiB)"`
	CallTimeout      schema.Duration `json:"call_timeout,omitempty" jsonschema:"default=5s,description=Maximum execution duration per WASM guest RPC invocation"`
	MaxPayloadBytes  schema.ByteSize `json:"max_payload_bytes,omitempty" jsonschema:"default=4MiB,description=Maximum JSON RPC request/response payload size in bytes"`
	ConfigJSON       map[string]any  `json:"config_json,omitempty" jsonschema:"description=Optional plugin-specific JSON configuration object passed during bridge.init"`
}

func defaultWASMConfig() WASMConfig {
	return WASMConfig{
		MemoryLimitPages: defaultMemoryLimitPages,
		CallTimeout:      schema.Duration(defaultCallTimeout),
		MaxPayloadBytes:  schema.ByteSize(protocol.DefaultMaxPayloadBytes),
	}
}

func (c *WASMConfig) applyDefaults() {
	if c.MemoryLimitPages == 0 {
		c.MemoryLimitPages = defaultMemoryLimitPages
	}
	if c.CallTimeout == 0 {
		c.CallTimeout = schema.Duration(defaultCallTimeout)
	}
	if c.MaxPayloadBytes == 0 {
		c.MaxPayloadBytes = schema.ByteSize(protocol.DefaultMaxPayloadBytes)
	}
}

func (c *WASMConfig) validate(pluginType string) error {
	if strings.TrimSpace(string(c.WasmFile)) == "" {
		return fmt.Errorf("%s: wasm_file is required", pluginType)
	}
	if strings.ContainsRune(string(c.WasmFile), 0) {
		return fmt.Errorf("%s: wasm_file contains NUL byte", pluginType)
	}
	if c.MemoryLimitPages != 0 && (c.MemoryLimitPages < minMemoryLimitPages || c.MemoryLimitPages > maxMemoryLimitPages) {
		return fmt.Errorf("%s: memory_limit_pages must be between %d and %d (got %d)", pluginType, minMemoryLimitPages, maxMemoryLimitPages, c.MemoryLimitPages)
	}
	if c.CallTimeout < 0 {
		return fmt.Errorf("%s: call_timeout must be non-negative", pluginType)
	}
	if c.MaxPayloadBytes != 0 && (c.MaxPayloadBytes < protocol.MinMaxPayloadBytes || c.MaxPayloadBytes > protocol.HardMaxPayloadBytes) {
		return fmt.Errorf("%s: max_payload_bytes must be between %d and %d (got %d)", pluginType, protocol.MinMaxPayloadBytes, protocol.HardMaxPayloadBytes, c.MaxPayloadBytes)
	}
	return nil
}

func readAndValidateWasmFile(ctx contract.ProvisionContext, fp schema.FilePath) (string, []byte, error) {
	resolved := string(fp)
	if ctx.ResolvePath != nil {
		resolved = ctx.ResolvePath(fp)
	}
	if resolved == "" {
		return "", nil, errors.New("empty wasm_file path")
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", nil, fmt.Errorf("wasm_file %q not accessible: %w", resolved, err)
	}
	if info.IsDir() {
		return "", nil, fmt.Errorf("wasm_file %q is a directory", resolved)
	}
	if info.Size() < 8 {
		return "", nil, fmt.Errorf("wasm_file %q is too small (%d bytes) to be a valid WebAssembly module", resolved, info.Size())
	}
	if info.Size() > maxWasmFileBytes {
		return "", nil, fmt.Errorf("wasm_file %q (%d bytes) exceeds maximum allowed module size (%d bytes)", resolved, info.Size(), maxWasmFileBytes)
	}
	data, err := os.ReadFile(resolved)
	if err != nil {
		return "", nil, fmt.Errorf("read wasm_file %q: %w", resolved, err)
	}
	if len(data) < 8 || !bytes.Equal(data[:4], wasmMagic) {
		return "", nil, fmt.Errorf("wasm_file %q does not start with valid WebAssembly magic header", resolved)
	}
	if abs, err := filepath.Abs(resolved); err == nil {
		resolved = abs
	}
	return resolved, data, nil
}

// --- CodecConfig ---

// CodecConfig configures codec.wasm.
type CodecConfig struct {
	WASMConfig
	ExternalProto    string                 `json:"external_proto,omitempty" jsonschema:"default=raw/bytes,description=Application-facing payload protocol identifier"`
	InternalProto    string                 `json:"internal_proto,omitempty" jsonschema:"default=codec/wasm-v1,description=Channel-facing payload protocol identifier"`
	RequiredDelivery model.DeliverySemantic `json:"required_delivery,omitempty" jsonschema:"enum=reliable_ordered,enum=reliable_message,enum=unreliable_message,default=reliable_ordered,description=Channel delivery semantic required by this codec"`
	MaxFrameBytes    int                    `json:"max_frame_bytes,omitempty" jsonschema:"default=65536,minimum=64,maximum=4194304,description=Maximum transformed frame payload size in bytes"`
}

// NewCodecConfig returns a CodecConfig initialized with defaults.
func NewCodecConfig() *CodecConfig {
	return &CodecConfig{
		WASMConfig:       defaultWASMConfig(),
		ExternalProto:    model.ProtoRawBytes,
		InternalProto:    "codec/wasm-v1",
		RequiredDelivery: model.DeliveryReliableOrdered,
		MaxFrameBytes:    defaultMaxFrameBytes,
	}
}

// Validate validates CodecConfig.
func (c *CodecConfig) Validate() error {
	if err := c.WASMConfig.validate(TypeCodec); err != nil {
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

// DecoratorConfig configures decorator.wasm.
type DecoratorConfig struct {
	WASMConfig
	Direction       string          `json:"direction,omitempty" jsonschema:"enum=both,enum=inbound,enum=outbound,default=both,description=Allowed link direction for this decorator (both, inbound, or outbound)"`
	TrustedCIDRs    schema.CIDRList `json:"trusted_cidrs,omitempty" jsonschema:"description=Optional trusted previous-hop CIDRs allowed to produce Verified LinkMeta observations"`
	UntrustedAction string          `json:"untrusted_action,omitempty" jsonschema:"enum=reject,enum=ignore,default=reject,description=Action when an untrusted hop requests a Verified observation (reject or ignore)"`
	PeekBytes       int             `json:"peek_bytes,omitempty" jsonschema:"default=0,minimum=0,maximum=65536,description=Optional maximum stream preamble bytes to peek before invoking decorator.decorate"`
	PeekExact       bool            `json:"peek_exact,omitempty" jsonschema:"default=false,description=When true, read exactly peek_bytes from stream preamble before invoking decorator.decorate"`
	PeekTimeout     schema.Duration `json:"peek_timeout,omitempty" jsonschema:"default=3s,description=Timeout for reading or writing stream preamble bytes"`
	ForwardClaims   []string        `json:"forward_claims,omitempty" jsonschema:"description=Optional additional non-sensitive LinkMeta claim keys forwarded to the WASM decorator"`
}

// NewDecoratorConfig returns a DecoratorConfig initialized with defaults.
func NewDecoratorConfig() *DecoratorConfig {
	return &DecoratorConfig{
		WASMConfig:      defaultWASMConfig(),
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
	if err := c.WASMConfig.validate(TypeDecorator); err != nil {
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

// ServiceConfig configures service.wasm.
type ServiceConfig struct {
	WASMConfig
	ServiceID       model.ServiceID        `json:"service_id" jsonschema:"required,description=Logical service ID published to the CWM service catalog"`
	Kind            string                 `json:"kind,omitempty" jsonschema:"default=bridge.wasm,description=Service semantic kind in the service catalog"`
	Delivery        model.DeliverySemantic `json:"delivery,omitempty" jsonschema:"enum=reliable_ordered,enum=reliable_message,enum=unreliable_message,default=reliable_ordered,description=Channel delivery semantic exposed by this service"`
	AcceptedProtos  []string               `json:"accepted_protos,omitempty" jsonschema:"description=Accepted payload protocols (defaults to raw/bytes or raw/datagram based on delivery)"`
	Metadata        map[string]any         `json:"metadata,omitempty" jsonschema:"description=Optional structured business metadata published in the service catalog"`
	ReadBufferBytes int                    `json:"read_buffer_bytes,omitempty" jsonschema:"default=32768,minimum=512,maximum=1048576,description=Buffer chunk size in bytes when reading stream data or polling service.read"`
}

// NewServiceConfig returns a ServiceConfig initialized with defaults.
func NewServiceConfig() *ServiceConfig {
	return &ServiceConfig{
		WASMConfig:      defaultWASMConfig(),
		Kind:            "bridge.wasm",
		Delivery:        model.DeliveryReliableOrdered,
		ReadBufferBytes: defaultReadBufferBytes,
	}
}

// Validate validates ServiceConfig.
func (c *ServiceConfig) Validate() error {
	if err := c.WASMConfig.validate(TypeService); err != nil {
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
