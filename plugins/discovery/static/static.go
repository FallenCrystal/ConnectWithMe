package static

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
)

const PluginType = "discovery.static"

func init() {
	registry.Register(contract.PluginSpec{
		Type:      PluginType,
		Category:  contract.CategoryDiscovery,
		Summary:   "Static candidate publisher",
		NewConfig: func() any { return &Config{} },
		NewPlugin: func() contract.Plugin { return New() },
	})
}

// Plugin implements DiscoveryPlugin for static candidate publishing.
type Plugin struct {
	mu           sync.Mutex
	cfg          Config
	instanceID   string
	host         contract.NetworkHost
	started      bool
	publishedIDs []string
}

// New creates an unprovisioned discovery.static plugin instance.
func New() *Plugin {
	return &Plugin{}
}

func (p *Plugin) Type() string {
	return PluginType
}

// Provision stores and validates the plugin configuration.
func (p *Plugin) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	var cfg Config
	switch v := rawCfg.(type) {
	case nil:
	case *Config:
		if v != nil {
			cfg = *v
		}
	case Config:
		cfg = v
	default:
		return fmt.Errorf("discovery.static: unexpected config type %T", rawCfg)
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	instID := ctx.InstanceID
	if instID == "" {
		instID = PluginType
	}

	p.mu.Lock()
	p.cfg = cfg
	p.instanceID = instID
	p.mu.Unlock()
	return nil
}

// BindNetworkHost binds the runtime NetworkHost.
func (p *Plugin) BindNetworkHost(h contract.NetworkHost) {
	p.mu.Lock()
	p.host = h
	p.mu.Unlock()
}

// Start publishes all configured static candidates for the local node.
func (p *Plugin) Start(_ context.Context) error {
	p.mu.Lock()
	if p.started {
		p.mu.Unlock()
		return nil
	}
	h := p.host
	cfg := p.cfg
	instID := p.instanceID
	if instID == "" {
		instID = PluginType
	}
	if h == nil {
		p.mu.Unlock()
		return errors.New("discovery.static: NetworkHost is not bound")
	}
	p.started = true
	p.mu.Unlock()

	localNode := h.Local().NodeID
	now := time.Now()
	published := make([]string, 0, len(cfg.Candidates))
	usedIDs := make(map[string]bool, len(cfg.Candidates))

	for i, sc := range cfg.Candidates {
		scope := sc.Scope
		if scope == "" {
			scope = model.ScopeNetwork
		}
		specCopy := canonicalJSON(sc.Spec)
		id := sc.ID
		if id == "" {
			id = deriveCandidateID(localNode, sc.HandlerType, specCopy)
			if usedIDs[id] {
				id = deriveCandidateID(localNode, fmt.Sprintf("%s#%d", sc.HandlerType, i), specCopy)
			}
		}
		usedIDs[id] = true

		cand := model.Candidate{
			ID:           id,
			TargetNode:   localNode,
			SourcePlugin: instID,
			HandlerType:  sc.HandlerType,
			Spec:         slices.Clone(sc.Spec),
			Priority:     sc.Priority,
			IsRelay:      sc.IsRelay,
			CostWeight:   sc.CostWeight,
			Tags:         slices.Clone(sc.Tags),
			Scope:        scope,
			TTLMs:        sc.TTLMs,
			IssuedAt:     now,
		}
		h.PublishCandidate(cand)
		published = append(published, id)
	}

	p.mu.Lock()
	if p.started {
		p.publishedIDs = published
	} else {
		p.mu.Unlock()
		for _, id := range published {
			h.WithdrawCandidate(id)
		}
		return nil
	}
	p.mu.Unlock()
	return nil
}

// Stop idempotently withdraws all candidates published by this plugin instance.
func (p *Plugin) Stop(_ context.Context) error {
	p.mu.Lock()
	if !p.started {
		p.mu.Unlock()
		return nil
	}
	p.started = false
	h := p.host
	ids := p.publishedIDs
	p.publishedIDs = nil
	p.mu.Unlock()

	if h != nil {
		for _, id := range ids {
			h.WithdrawCandidate(id)
		}
	}
	return nil
}

func canonicalJSON(raw json.RawMessage) []byte {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return raw
	}
	b, err := json.Marshal(v)
	if err != nil {
		return raw
	}
	return b
}

func deriveCandidateID(target model.NodeID, handlerType string, spec []byte) string {
	h := sha256.New()
	h.Write([]byte(target))
	h.Write([]byte{'|'})
	h.Write([]byte(handlerType))
	h.Write([]byte{'|'})
	h.Write(spec)
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:8])
}
