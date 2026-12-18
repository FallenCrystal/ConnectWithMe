package adminipc

import (
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

// ReloadResponse is the JSON payload returned by POST /v1/reload on HTTP 200.
type ReloadResponse struct {
	ReloadedAt time.Time                    `json:"reloaded_at"`
	Summary    contract.ConfigReloadedEvent `json:"summary"`
}

// ReloadErrorResponse is returned on HTTP 422 / 409 / 500 / 501.
type ReloadErrorResponse struct {
	Error       string              `json:"error"`
	Diagnostics []config.Diagnostic `json:"diagnostics,omitempty"`
}

// StatusSnapshot is the read-only JSON DTO matching runtime.EngineSnapshot.
type StatusSnapshot struct {
	Version   string          `json:"version"`
	StartedAt time.Time       `json:"started_at"`
	Profile   string          `json:"profile"`
	Networks  []NetworkStatus `json:"networks"`
}

// NetworkStatus is the read-only JSON DTO matching runtime.NetworkSnapshot.
type NetworkStatus struct {
	ID             model.NetworkID           `json:"id"`
	Local          PeerIdentityStatus        `json:"local"`
	Sessions       []SessionStatus           `json:"sessions"`
	Catalog        []ServiceDescriptorStatus `json:"catalog"`
	LocalEndpoints []LocalEndpointStatus     `json:"local_endpoints"`
	PacketSockets  []PacketSocketStatus      `json:"packet_sockets,omitempty"`
	ServiceStats   []ServiceStatsStatus      `json:"service_stats,omitempty"`
}

// PacketSocketStatus is the read-only JSON DTO matching runtime.PacketSocketSnapshot.
type PacketSocketStatus struct {
	ID               string             `json:"id"`
	Local            model.EndpointDesc `json:"local"`
	DroppedUnmatched uint64             `json:"dropped_unmatched"`
	DroppedOverflow  uint64             `json:"dropped_overflow"`
}

// ServiceStatsStatus is the read-only JSON DTO matching runtime.ServiceStatsSnapshot.
type ServiceStatsStatus struct {
	PluginID   string            `json:"plugin_id"`
	PluginType string            `json:"plugin_type"`
	Stats      map[string]uint64 `json:"stats"`
}

// PeerGrantsStatus is the read-only JSON DTO matching model.PeerGrants.
type PeerGrantsStatus struct {
	PublishServices []string `json:"publish_services,omitempty"`
	AllowRelay      bool     `json:"allow_relay"`
	IsAnchor        bool     `json:"is_anchor"`
	Tags            []string `json:"tags,omitempty"`
}

// PeerIdentityStatus is the read-only JSON DTO matching model.PeerIdentity.
type PeerIdentityStatus struct {
	NodeID      model.NodeID     `json:"node_id"`
	DisplayName string           `json:"display_name,omitempty"`
	Grants      PeerGrantsStatus `json:"grants"`
}

// ServiceDescriptorStatus is the read-only JSON DTO matching model.ServiceDescriptor.
type ServiceDescriptorStatus struct {
	ServiceID      model.ServiceID        `json:"service_id"`
	OwnerNode      model.NodeID           `json:"owner_node"`
	Kind           string                 `json:"kind"`
	Delivery       model.DeliverySemantic `json:"delivery"`
	AcceptedProtos []string               `json:"accepted_protos"`
	Metadata       map[string]any         `json:"metadata,omitempty"`
	Version        uint64                 `json:"version"`
}

// LocalEndpointStatus is the read-only JSON DTO matching runtime.LocalEndpointInfo.
type LocalEndpointStatus struct {
	PluginID string             `json:"plugin_id"`
	Name     string             `json:"name"`
	Endpoint model.EndpointDesc `json:"endpoint"`
}

// SessionStatus is the read-only JSON DTO matching contract.SessionInfo.
type SessionStatus struct {
	Peer            PeerIdentityStatus    `json:"peer"`
	SessionID       model.SessionID       `json:"session_id"`
	State           contract.SessionState `json:"state"`
	StreamPrimary   model.LinkID          `json:"stream_primary,omitempty"`
	DatagramPrimary model.LinkID          `json:"datagram_primary,omitempty"`
	Standby         []model.LinkID        `json:"standby,omitempty"`
	ActiveChannels  int                   `json:"active_channels"`
	Migrations      uint64                `json:"migrations"`
	DatagramDrops   uint64                `json:"datagram_drops"`
	Links           []LinkMetricsStatus   `json:"links"`
}

// LinkMetricsStatus is the read-only JSON DTO matching contract.LinkMetricsSnapshot.
type LinkMetricsStatus struct {
	LinkID         model.LinkID       `json:"link_id"`
	Meta           *LinkMetaStatus    `json:"meta"`
	State          contract.LinkState `json:"state"`
	ConnectedAt    time.Time          `json:"connected_at"`
	LastRecvAt     time.Time          `json:"last_recv_at"`
	ProbeSamples   uint32             `json:"probe_samples"`
	SmoothedRTT    time.Duration      `json:"smoothed_rtt"`
	RTTJitter      time.Duration      `json:"rtt_jitter"`
	LossRate       float64            `json:"loss_rate"`
	InFlightFrames int                `json:"in_flight_frames"`
	Score          float64            `json:"score"`
	TxBytes        uint64             `json:"tx_bytes"`
	RxBytes        uint64             `json:"rx_bytes"`
	TxFrames       uint64             `json:"tx_frames"`
	RxFrames       uint64             `json:"rx_frames"`
}

// LinkMetaStatus is the read-only JSON DTO matching model.LinkMeta's MarshalJSON schema.
type LinkMetaStatus struct {
	LinkID          model.LinkID           `json:"link_id"`
	Direction       model.LinkDirection    `json:"direction"`
	SourceID        string                 `json:"source_id,omitempty"`
	CandidateID     string                 `json:"candidate_id,omitempty"`
	Local           model.EndpointDesc     `json:"local"`
	ImmediateRemote model.EndpointDesc     `json:"immediate_remote"`
	EffectiveRemote model.EndpointDesc     `json:"effective_remote"`
	Capabilities    model.LinkCapabilities `json:"capabilities"`
	Tags            []string               `json:"tags,omitempty"`
}
