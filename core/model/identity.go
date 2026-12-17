package model

// PeerGrants represents core-understandable generic authorizations for an authenticated peer.
type PeerGrants struct {
	// PublishServices lists path.Match wildcard patterns of ServiceIDs the peer may publish (empty = none).
	PublishServices []string `json:"publish_services,omitempty"`
	// AllowRelay indicates whether this node may relay for the peer or accept relay circuits from it.
	AllowRelay bool `json:"allow_relay"`
	// IsAnchor indicates whether the peer is an explicitly configured trusted host anchor.
	IsAnchor bool `json:"is_anchor"`
	// Tags holds optional grouping labels for logging or policy plugins.
	Tags []string `json:"tags,omitempty"`
}

// PeerIdentity represents an authenticated node identity and its granted permissions.
type PeerIdentity struct {
	NodeID      NodeID     `json:"node_id"`
	DisplayName string     `json:"display_name,omitempty"`
	Grants      PeerGrants `json:"grants"`
}
