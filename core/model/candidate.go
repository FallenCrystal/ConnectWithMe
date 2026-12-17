package model

import (
	"encoding/json"
	"time"
)

type CandidateScope string

const (
	ScopeNetwork     CandidateScope = "network"      // Visible to all authenticated & authorized peers in the Network
	ScopeHostOnly    CandidateScope = "host_only"    // Reported only to trusted anchor hosts with direct sessions
	ScopeDirectPeers CandidateScope = "direct_peers" // Distributed only to non-anchor peers with direct sessions
)

// Candidate describes a potential way to reach TargetNode.
// Spec contains remote-supplied parameters only; local dialing options live in local_options / dial_profiles.
type Candidate struct {
	ID           string          `json:"id"`
	TargetNode   NodeID          `json:"target_node"`
	SourcePlugin string          `json:"source_plugin"`
	HandlerType  string          `json:"handler_type"`
	Spec         json.RawMessage `json:"spec"`
	Priority     int             `json:"priority"`
	IsRelay      bool            `json:"is_relay"`
	CostWeight   int             `json:"cost_weight,omitempty"`
	Tags         []string        `json:"tags,omitempty"`
	Scope        CandidateScope  `json:"scope"`
	TTLMs        int64           `json:"ttl_ms"`
	IssuedAt     time.Time       `json:"issued_at"`
}
