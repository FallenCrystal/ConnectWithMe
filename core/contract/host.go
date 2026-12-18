package contract

import (
	"context"
	"log/slog"
	"time"

	"ConnectWithMe/core/model"
)

// NetworkHost exposes per-network runtime capabilities to plugins implementing HostBinder.
type NetworkHost interface {
	// Basic identity and logging
	NetworkID() model.NetworkID
	Local() model.PeerIdentity
	Logger() *slog.Logger

	// Runtime resources
	Outbound(id string) (OutboundPlugin, bool)
	PacketSocket(id string) (SharedPacketSocket, bool)
	Connector(handlerType string) (CandidateConnector, bool)
	EngineAttachment(key string, create func() any) any

	// Events & local endpoint announcements
	SubscribeEvents(types ...EventType) (ch <-chan RuntimeEvent, unsubscribe func())
	AnnounceLocalEndpoint(name string, ep model.EndpointDesc)

	// Candidates
	PublishCandidate(c model.Candidate)
	WithdrawCandidate(candidateID string)
	RemoteCandidates(target model.NodeID) []model.Candidate

	// Dynamic link injection
	AcceptDynamicInbound(ctx context.Context, link RawLink, decorators []LinkDecoratorPlugin) error
	AttachDynamicOutbound(ctx context.Context, target model.NodeID, candidateID string, link RawLink) error

	// Cross-node signaling
	RegisterSignalHandler(namespace string, h SignalHandler) (unregister func())
	SendSignal(ctx context.Context, target model.NodeID, namespace string, payload []byte) error

	// Session-level extension datagrams
	RegisterExtDatagramHandler(id model.ExtFrameID, h ExtDatagramHandler) (unregister func())
	SendExtDatagram(target model.NodeID, id model.ExtFrameID, payload *model.Buffer) error

	// Session views
	Sessions() []SessionInfo
	EnsureSession(ctx context.Context, target model.NodeID) error

	// Service catalog
	PublishService(desc model.ServiceDescriptor, codecs []ProtocolCodecPlugin, handler InboundServiceHandler) (unpublish func(), err error)
	WatchServices(filter ServiceFilter) (ch <-chan ServiceCatalogEvent, unsubscribe func())
	OpenServiceChannel(ctx context.Context, req OpenServiceRequest) (Channel, error)
}

type SignalMessage struct {
	From      model.NodeID // Filled by core from the authenticated session; cannot be spoofed
	To        model.NodeID
	Namespace string
	Payload   []byte
}

type SignalHandler func(ctx context.Context, msg SignalMessage)

type ExtDatagramHandler func(from model.NodeID, payload *model.Buffer) // Handler must call Release()

type SessionInfo struct {
	Peer            model.PeerIdentity    `json:"peer"`
	SessionID       model.SessionID       `json:"session_id"`
	State           SessionState          `json:"state"`
	StreamPrimary   model.LinkID          `json:"stream_primary,omitempty"`
	DatagramPrimary model.LinkID          `json:"datagram_primary,omitempty"`
	Standby         []model.LinkID        `json:"standby,omitempty"`
	Links           []LinkMetricsSnapshot `json:"links"`
}

type SessionState uint8

const (
	SessionEstablishing SessionState = 1
	SessionActive       SessionState = 2
	SessionOrphaned     SessionState = 3
	SessionClosed       SessionState = 4
)

type EventType string

const (
	EventSessionUp        EventType = "session.up"
	EventSessionOrphaned  EventType = "session.orphaned"
	EventSessionDown      EventType = "session.down"
	EventLinkUp           EventType = "link.up"
	EventLinkState        EventType = "link.state"
	EventLinkDown         EventType = "link.down"
	EventPrimaryChanged   EventType = "path.primary_changed"
	EventObservedEndpoint EventType = "endpoint.observed" // Data: ObservedEndpointEvent
	EventCandidates       EventType = "candidates.updated"
	EventServiceCatalog   EventType = "services.updated"
	EventAuthRejected     EventType = "auth.rejected" // Data: AuthRejectedEvent
)

type RuntimeEvent struct {
	Type    EventType       `json:"type"`
	Time    time.Time       `json:"time"`
	Network model.NetworkID `json:"network"`
	Peer    model.NodeID    `json:"peer,omitempty"`
	LinkID  model.LinkID    `json:"link_id,omitempty"`
	Data    any             `json:"data,omitempty"`
}

type ObservedEndpointEvent struct {
	Reporter  model.NodeID       `json:"reporter"`
	Endpoint  model.EndpointDesc `json:"endpoint"`
	Transport string             `json:"transport,omitempty"`
	SocketID  string             `json:"socket_id,omitempty"`
	LinkID    model.LinkID       `json:"link_id,omitempty"`
}

type AuthRejectedEvent struct {
	Direction model.LinkDirection `json:"direction"`
	Code      string              `json:"code"`
	Remote    model.EndpointDesc  `json:"remote"`
}
