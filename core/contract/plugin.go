package contract

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"

	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
)

type PluginCategory string

const (
	CategoryOutbound   PluginCategory = "outbound"  // 1. Outbound path: direct / proxied dialing (TCP stream & UDP packet)
	CategoryTransport  PluginCategory = "transport" // 2. Raw bearer: TCP / UDP / WebSocket / Loopback
	CategoryDecorator  PluginCategory = "decorator" // 3. Link wrapper & origin metadata extraction: ACL / PROXY / XFF / TLS
	CategoryAuth       PluginCategory = "auth"      // 4. Identity authentication, authorization & per-link encryption
	CategoryDiscovery  PluginCategory = "discovery" // 5. Candidate discovery, signaling, dynamic link injection
	CategoryMux        PluginCategory = "mux"       // 6. Multipath session multiplexing & seamless migration
	CategoryPathPolicy PluginCategory = "path"      // 7. Link quality evaluation & path selection policy
	CategoryCodec      PluginCategory = "codec"     // 8. Protocol codec & cross-protocol translation
	CategoryService    PluginCategory = "service"   // 9. Service export & local ingress
)

// PluginSpec describes a registered plugin type and its static capabilities.
type PluginSpec struct {
	Type              string
	Category          PluginCategory
	Summary           string
	RequiresPrivilege bool
	// SlotDefault marks this plugin as the default implementation for its slot
	// (only permitted for outbound, mux, and path).
	SlotDefault bool

	// LinkKinds statically declares produced RawLink kinds (for transport) or
	// supported RawLink kinds (for decorator); 0 for other categories.
	LinkKinds LinkKinds
	// OutboundCaps statically declares supported outbound capabilities (required for outbound; 0 otherwise).
	OutboundCaps OutboundCaps
	// RequiredOutboundCaps statically declares outbound capabilities required by this plugin's
	// connector/dialer (e.g. Stream for tcp/ws, Packet for udp, zero for loopback).
	RequiredOutboundCaps OutboundCaps

	NewConfig func() any
	NewPlugin func() Plugin

	Connectors []ConnectorSpec
	ExtFrames  []ExtFrameDecl
	Tools      []ToolSpec
}

// EmptyConfig is used by plugins with no configuration fields.
type EmptyConfig struct{}

// ConnectorSpec declares a candidate HandlerType consumed by a plugin.
type ConnectorSpec struct {
	HandlerType     string
	NewDialSpec     func() any
	NewLocalOptions func() any
}

// ExtFrameDecl declares a session-level extension datagram namespace ID.
type ExtFrameDecl struct {
	Name string
	ID   model.ExtFrameID
}

// ToolSpec defines an offline CLI tool subcommand contributed by a plugin.
type ToolSpec struct {
	Name    string
	Summary string
	Usage   string
	Run     func(tc ToolContext, args []string) (exitCode int)
}

// ToolContext provides I/O and helper hooks to offline plugin tools.
type ToolContext struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	JSON           bool
	WorkDir        string
	PatchJSONC     func(path string, patchJSON []byte) error
}

// Plugin is the base interface implemented by all plugin instances.
type Plugin interface {
	Type() string
}

// Validator may be implemented by plugin config/spec structs for cross-field semantic validation.
type Validator interface {
	Validate() error
}

// ProvisionContext provides per-instance context and helpers during Provision.
type ProvisionContext struct {
	Context     context.Context
	NetworkID   model.NetworkID
	InstanceID  string
	MountID     string
	Codecs      []ProtocolCodecPlugin
	Logger      *slog.Logger
	ResolvePath func(p schema.FilePath) string
}

// Provisioner validates decoded configuration and prepares local resources (e.g. keys/certs).
// Implementations must not open network listeners or spawn persistent goroutines here.
type Provisioner interface {
	Provision(ctx ProvisionContext, cfg any) error
}

// HostBinder is implemented by plugins that interact with NetworkHost.
type HostBinder interface {
	BindNetworkHost(h NetworkHost)
}

// Starter starts background plugin activity and must return without blocking.
type Starter interface {
	Start(ctx context.Context) error
}

// Stopper gracefully shuts down a plugin idempotently within ctx's deadline.
type Stopper interface {
	Stop(ctx context.Context) error
}

// Reloadable is optionally implemented by plugins supporting atomic live configuration updates
// without stopping the plugin instance. Implementations MUST validate and load all external
// resources before mutating internal state; returning a non-nil error MUST leave prior state intact.
type Reloadable interface {
	Reload(ctx ProvisionContext, cfg any) error
}

// --- Optional Stage 7 Semantic-Inspection Interfaces ---

// OutboundRef describes a reference to an outbound plugin instance and required capabilities.
type OutboundRef struct {
	ID           string
	RequiredCaps OutboundCaps
}

// OutboundRefProvider is optionally implemented by config/local-options structs that reference outbound IDs.
type OutboundRefProvider interface {
	ReferencedOutbounds() []OutboundRef
}

// SocketRefProvider is optionally implemented by config/local-options structs that reference packet_sockets IDs.
type SocketRefProvider interface {
	ReferencedSockets() []string
}

// DirectionConstraint is optionally implemented by decorator configs with inbound/outbound restrictions.
type DirectionConstraint interface {
	AllowedDirections() (inbound, outbound bool)
}

// ReliableFrameCapacityProvider is optionally implemented by reliable transport listener configs.
type ReliableFrameCapacityProvider interface {
	MaxReliableFrameBytes() (int, bool)
}

// MuxPayloadRequirementProvider is optionally implemented by mux configs to specify minimum carrier frame bytes.
type MuxPayloadRequirementProvider interface {
	MinReliableCarrierBytes() int
}

// MinProbeSamplesProvider is optionally implemented by path policy plugins to expose
// the minimum probe sample count required before a link transitions from LinkWarmingUp to LinkActive.
type MinProbeSamplesProvider interface {
	MinProbeSamples() int
}

// CandidateSpecEntry describes a static/plugin-configured candidate DialSpec for Stage 7 validation.
type CandidateSpecEntry struct {
	HandlerType string
	Spec        json.RawMessage
}

// CandidateSpecProvider is optionally implemented by plugin configs (e.g. discovery.static)
// that embed candidate DialSpecs for Stage 7 validation against ConnectorSpec.NewDialSpec().
type CandidateSpecProvider interface {
	CandidateSpecs() []CandidateSpecEntry
}

// TargetEndpointProvider is optionally implemented by Connector DialSpec structs to expose
// target endpoints for candidate_policy CIDR/DNS inspection without hardcoding transport types.
type TargetEndpointProvider interface {
	TargetEndpoints() []model.EndpointDesc
}

// ActiveChannelCounter is optionally implemented by SessionMuxPlugin implementations to report
// the number of currently active business channels (excluding ControlChannel #0).
type ActiveChannelCounter interface {
	ActiveChannelCount() int
}

// PathDecisionProvider is optionally implemented by SessionMuxPlugin implementations
// to expose the current path selection decision.
type PathDecisionProvider interface {
	CurrentPathDecision() PathDecision
}

// PublicKeyProvider is optionally implemented by AuthenticatorPlugin implementations
// to expose the local node's encoded public key string.
type PublicKeyProvider interface {
	PublicKey() string
}
