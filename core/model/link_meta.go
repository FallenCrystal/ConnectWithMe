package model

import (
	"encoding/json"
	"maps"
	"slices"
	"sync"
	"time"

	"ConnectWithMe/core/internal/metaaccess"
)

type LinkDirection uint8

const (
	DirectionInbound  LinkDirection = 1
	DirectionOutbound LinkDirection = 2
)

type ReliabilityKind uint8

const (
	// ReliabilityOrderedStream indicates the link natively guarantees ordered reliable frames (TCP, WebSocket, Loopback).
	ReliabilityOrderedStream ReliabilityKind = 1
	// ReliabilityUnreliablePacket indicates the link may drop or reorder packets (UDP, proxied UDP, RelayLink).
	ReliabilityUnreliablePacket ReliabilityKind = 2
)

// LinkCapabilities describes transport-level bearer capabilities populated on link creation.
type LinkCapabilities struct {
	NativeReliability ReliabilityKind `json:"native_reliability"`
	MaxFrameBytes     int             `json:"max_frame_bytes"`
	SupportsRoaming   bool            `json:"supports_roaming"`
	IsRelay           bool            `json:"is_relay"`
	CostWeight        int             `json:"cost_weight"`
}

// ObservedEndpoint records an upstream peer observation made by a decorator plugin.
type ObservedEndpoint struct {
	Endpoint       EndpointDesc `json:"endpoint"`
	Verified       bool         `json:"verified"`
	VerifierPlugin string       `json:"verifier_plugin"`
	ObservedAt     time.Time    `json:"observed_at"`
	Note           string       `json:"note,omitempty"`
}

// LinkMeta is a thread-safe container of immutable origin and append-only observations
// associated with a single link across its lifetime.
type LinkMeta struct {
	mu              sync.RWMutex
	linkID          LinkID
	direction       LinkDirection
	sourceID        string
	candidateID     string
	local           EndpointDesc
	immediateRemote EndpointDesc
	observations    []ObservedEndpoint
	caps            LinkCapabilities
	tags            []string
	claims          map[string]any
}

func init() {
	metaaccess.SetLinkID = func(meta any, id uint64) {
		if meta == nil {
			return
		}
		m := meta.(*LinkMeta)
		m.mu.Lock()
		m.linkID = LinkID(id)
		m.mu.Unlock()
	}
	metaaccess.SetCandidateID = func(meta any, id string) {
		if meta == nil {
			return
		}
		m := meta.(*LinkMeta)
		m.mu.Lock()
		m.candidateID = id
		m.mu.Unlock()
	}
	metaaccess.AddTags = func(meta any, tags ...string) {
		if meta == nil || len(tags) == 0 {
			return
		}
		m := meta.(*LinkMeta)
		m.mu.Lock()
		m.tags = append(m.tags, tags...)
		m.mu.Unlock()
	}
}

func cloneEndpointDesc(ep EndpointDesc) EndpointDesc {
	if ep.Attributes != nil {
		ep.Attributes = maps.Clone(ep.Attributes)
	}
	return ep
}

// NewLinkMeta constructs a new LinkMeta. immediateRemote is immutable after construction.
func NewLinkMeta(dir LinkDirection, sourceID string, local, immediateRemote EndpointDesc, caps LinkCapabilities) *LinkMeta {
	return &LinkMeta{
		direction:       dir,
		sourceID:        sourceID,
		local:           cloneEndpointDesc(local),
		immediateRemote: cloneEndpointDesc(immediateRemote),
		caps:            caps,
	}
}

func (m *LinkMeta) LinkID() LinkID {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.linkID
}

func (m *LinkMeta) Direction() LinkDirection {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.direction
}

func (m *LinkMeta) SourceID() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sourceID
}

func (m *LinkMeta) CandidateID() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.candidateID
}

func (m *LinkMeta) Local() EndpointDesc {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneEndpointDesc(m.local)
}

func (m *LinkMeta) ImmediateRemote() EndpointDesc {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneEndpointDesc(m.immediateRemote)
}

// Observations returns a deep copy of all recorded observations.
func (m *LinkMeta) Observations() []ObservedEndpoint {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.observations) == 0 {
		return nil
	}
	out := make([]ObservedEndpoint, len(m.observations))
	for i, o := range m.observations {
		o.Endpoint = cloneEndpointDesc(o.Endpoint)
		out[i] = o
	}
	return out
}

func (m *LinkMeta) Capabilities() LinkCapabilities {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.caps
}

// Tags returns a copy of the link's tags.
func (m *LinkMeta) Tags() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.tags) == 0 {
		return nil
	}
	out := make([]string, len(m.tags))
	copy(out, m.tags)
	return out
}

// EffectiveRemote scans observations from last to first and returns the Endpoint
// of the first entry with Verified == true, or ImmediateRemote if none exists.
func (m *LinkMeta) EffectiveRemote() EndpointDesc {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for i := len(m.observations) - 1; i >= 0; i-- {
		if m.observations[i].Verified {
			return cloneEndpointDesc(m.observations[i].Endpoint)
		}
	}
	return cloneEndpointDesc(m.immediateRemote)
}

// AppendObservation appends a new endpoint observation (append-only).
func (m *LinkMeta) AppendObservation(o ObservedEndpoint) {
	o.Endpoint = cloneEndpointDesc(o.Endpoint)
	m.mu.Lock()
	m.observations = append(m.observations, o)
	m.mu.Unlock()
}

// SetClaim sets an extension claim key (must be prefixed by the writer's plugin type).
func (m *LinkMeta) SetClaim(key string, value any) {
	m.mu.Lock()
	if m.claims == nil {
		m.claims = make(map[string]any)
	}
	m.claims[key] = value
	m.mu.Unlock()
}

// Claim retrieves an extension claim by key.
func (m *LinkMeta) Claim(key string) (any, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.claims == nil {
		return nil, false
	}
	v, ok := m.claims[key]
	return v, ok
}

type linkMetaJSON struct {
	LinkID          LinkID           `json:"link_id"`
	Direction       LinkDirection    `json:"direction"`
	SourceID        string           `json:"source_id,omitempty"`
	CandidateID     string           `json:"candidate_id,omitempty"`
	Local           EndpointDesc     `json:"local"`
	ImmediateRemote EndpointDesc     `json:"immediate_remote"`
	EffectiveRemote EndpointDesc     `json:"effective_remote"`
	Capabilities    LinkCapabilities `json:"capabilities"`
	Tags            []string         `json:"tags,omitempty"`
}

// MarshalJSON serializes a read-only snapshot of LinkMeta without exposing claims
// or unverified observations.
func (m *LinkMeta) MarshalJSON() ([]byte, error) {
	if m == nil {
		return []byte("null"), nil
	}
	m.mu.RLock()
	eff := m.immediateRemote
	for i := len(m.observations) - 1; i >= 0; i-- {
		if m.observations[i].Verified {
			eff = m.observations[i].Endpoint
			break
		}
	}
	snap := linkMetaJSON{
		LinkID:          m.linkID,
		Direction:       m.direction,
		SourceID:        m.sourceID,
		CandidateID:     m.candidateID,
		Local:           cloneEndpointDesc(m.local),
		ImmediateRemote: cloneEndpointDesc(m.immediateRemote),
		EffectiveRemote: cloneEndpointDesc(eff),
		Capabilities:    m.caps,
		Tags:            slices.Clone(m.tags),
	}
	m.mu.RUnlock()
	return json.Marshal(snap)
}
