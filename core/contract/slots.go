package contract

import (
	"context"
	"fmt"
	"time"

	"ConnectWithMe/core/model"
)

// --- 4.1 outbound ---

type OutboundCaps struct {
	Stream bool // Supports DialStream
	Packet bool // Supports ListenPacket
}

type OutboundPlugin interface {
	Plugin
	DialStream(ctx context.Context, target model.EndpointDesc) (s RawStream, local, immediateRemote model.EndpointDesc, err error)
	ListenPacket(ctx context.Context, bind string) (PacketSocket, error)
}

// --- 4.2 transport ---

type InboundRawLinkHandler func(ctx context.Context, link RawLink)

type TransportListener interface {
	Plugin
	Listen(ctx context.Context, handler InboundRawLinkHandler) error
	Close() error
}

type CandidateConnector interface {
	Connect(ctx context.Context, target model.NodeID, spec any, local any) (RawLink, error)
}

type ConnectorProvider interface {
	Connector(handlerType string) (CandidateConnector, bool)
}

// CommonLocalOptions is embedded by every transport plugin's NewLocalOptions struct.
type CommonLocalOptions struct {
	Outbound string `json:"outbound,omitempty" jsonschema:"description=使用哪个 outbound 实例拨出（默认为该 Network 的默认 outbound）"`
}

// ReferencedOutbounds implements OutboundRefProvider.
func (o CommonLocalOptions) ReferencedOutbounds() []OutboundRef {
	if o.Outbound == "" {
		return nil
	}
	return []OutboundRef{{ID: o.Outbound}}
}

// --- 4.3 decorator ---

type LinkKinds uint8

const (
	LinkKindStream LinkKinds = 1 << 0
	LinkKindPacket LinkKinds = 1 << 1
)

type LinkDecoratorPlugin interface {
	Plugin
	Decorate(ctx context.Context, link RawLink) (RawLink, error)
}

// --- 4.4 auth ---

type InitiatorRequest struct {
	ExpectedPeer model.NodeID
	Payload      []byte
}

type ResponderPolicy struct {
	Respond func(peer model.PeerIdentity, initiatorPayload []byte) (responderPayload []byte, err error)
}

type HandshakeResult struct {
	Peer        model.PeerIdentity
	PeerPayload []byte
	Secured     FrameCarrier
}

type AuthenticatorPlugin interface {
	Plugin
	LocalIdentity() model.PeerIdentity
	Initiate(ctx context.Context, raw FrameCarrier, meta *model.LinkMeta, req InitiatorRequest) (*HandshakeResult, error)
	Respond(ctx context.Context, raw FrameCarrier, meta *model.LinkMeta, policy ResponderPolicy) (*HandshakeResult, error)
	LookupPeer(id model.NodeID) (model.PeerIdentity, bool)
}

// --- 4.5 discovery ---

type DiscoveryPlugin interface {
	Plugin
}

// --- 4.6 mux ---

type MuxLinkHandle struct {
	ID      model.LinkID
	Meta    *model.LinkMeta
	Carrier FrameCarrier
}

type SessionBinding struct {
	IsInitiator      bool
	Peer             model.PeerIdentity
	Policy           PathPolicyPlugin
	OnAcceptChannel  func(ch Channel)
	OnExtDatagram    func(id model.ExtFrameID, payload *model.Buffer)
	OnLinkState      func(id model.LinkID, st LinkState)
	OnLinkPrune      func(id model.LinkID)
	OnPrimaryChanged func(d PathDecision)
	OnEmpty          func()
}

type SessionMuxPlugin interface {
	Plugin
	Protocol() string
	BindSession(b SessionBinding) (control Channel, err error)
	AddLink(link MuxLinkHandle) error
	RemoveLink(id model.LinkID, reason error)
	SnapshotLinks() []LinkMetricsSnapshot
	OpenChannel(ctx context.Context, spec ChannelOpenSpec) (Channel, error)
	SendExtDatagram(id model.ExtFrameID, payload *model.Buffer) error
	Close(reason error) error
}

// --- 4.7 path ---

type LinkState uint8

const (
	LinkWarmingUp LinkState = 1
	LinkActive    LinkState = 2
	LinkSuspect   LinkState = 3
	LinkDraining  LinkState = 4
	LinkDead      LinkState = 5
)

// String returns the canonical snake_case string name for LinkState.
func (s LinkState) String() string {
	switch s {
	case LinkWarmingUp:
		return "warming_up"
	case LinkActive:
		return "active"
	case LinkSuspect:
		return "suspect"
	case LinkDraining:
		return "draining"
	case LinkDead:
		return "dead"
	default:
		return fmt.Sprintf("unknown(%d)", s)
	}
}

type LinkMetricsSnapshot struct {
	LinkID         model.LinkID    `json:"link_id"`
	Meta           *model.LinkMeta `json:"meta"`
	State          LinkState       `json:"state"`
	ConnectedAt    time.Time       `json:"connected_at"`
	LastRecvAt     time.Time       `json:"last_recv_at"`
	ProbeSamples   uint32          `json:"probe_samples"`
	SmoothedRTT    time.Duration   `json:"smoothed_rtt"`
	RTTJitter      time.Duration   `json:"rtt_jitter"`
	LossRate       float64         `json:"loss_rate"`
	InFlightFrames int             `json:"in_flight_frames"`
	Score          float64         `json:"score"`
	TxBytes        uint64          `json:"tx_bytes"`
	RxBytes        uint64          `json:"rx_bytes"`
	TxFrames       uint64          `json:"tx_frames"`
	RxFrames       uint64          `json:"rx_frames"`
}

// SessionMetricsSnapshot reports session-level mux telemetry counters.
type SessionMetricsSnapshot struct {
	Migrations    uint64 `json:"migrations"`
	DatagramDrops uint64 `json:"datagram_drops"`
}

// SessionMetricsProvider is optionally implemented by SessionMuxPlugin implementations
// to expose session-level migration and datagram drop counters without hardcoding
// concrete mux types in core.
type SessionMetricsProvider interface {
	SessionMetrics() SessionMetricsSnapshot
}

// PluginStatsProvider is optionally implemented by plugins (e.g. service plugins)
// to expose numeric telemetry counters/gauges without core hardcoding concrete plugin types.
type PluginStatsProvider interface {
	StatsMap() map[string]uint64
}

type PathDecision struct {
	StreamPrimary   model.LinkID             `json:"stream_primary"`
	DatagramPrimary model.LinkID             `json:"datagram_primary"`
	Standby         []model.LinkID           `json:"standby,omitempty"`
	Prune           []model.LinkID           `json:"prune,omitempty"`
	Scores          map[model.LinkID]float64 `json:"scores,omitempty"`
}

type PathPolicyPlugin interface {
	Plugin
	Evaluate(now time.Time, links []LinkMetricsSnapshot, current PathDecision) PathDecision
}

// --- 4.8 codec ---

type CodecSide uint8

const (
	CodecSideConsumer CodecSide = 1
	CodecSideProvider CodecSide = 2
)

type CodecDescriptor struct {
	ExternalProto    string
	InternalProto    string
	RequiredDelivery model.DeliverySemantic
}

type ProtocolCodecPlugin interface {
	Plugin
	Descriptor() CodecDescriptor
	WrapChannel(ctx context.Context, inner Channel, side CodecSide) (Channel, error)
}

// --- 4.9 service ---

type ServicePlugin interface {
	Plugin
}

type InboundServiceHandler func(ctx context.Context, ch Channel)

type ServiceFilter struct {
	ServiceID model.ServiceID
	Kind      string
	Owner     model.NodeID
}

type ServiceCatalogEvent struct {
	Type    string // "up" | "update" | "down"
	Service model.ServiceDescriptor
}

type OpenServiceRequest struct {
	ServiceID      model.ServiceID
	PreferredOwner model.NodeID
	Codecs         []ProtocolCodecPlugin
	Metadata       map[string]string
}
