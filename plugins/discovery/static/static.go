package static

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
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

// Plugin implements DiscoveryPlugin and Reloadable for static candidate publishing.
type Plugin struct {
	mu         sync.Mutex
	cfg        Config
	instanceID string
	logger     *slog.Logger
	host       contract.NetworkHost
	started    bool
	published  map[string]model.Candidate
}

var _ contract.Reloadable = (*Plugin)(nil)

// New creates an unprovisioned discovery.static plugin instance.
func New() *Plugin {
	return &Plugin{
		logger: slog.Default(),
	}
}

func (p *Plugin) Type() string {
	return PluginType
}

func parseConfig(rawCfg any) (Config, error) {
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
		return Config{}, fmt.Errorf("discovery.static: unexpected config type %T", rawCfg)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Provision stores and validates the plugin configuration.
func (p *Plugin) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	cfg, err := parseConfig(rawCfg)
	if err != nil {
		return err
	}

	instID := ctx.InstanceID
	if instID == "" {
		instID = PluginType
	}

	p.mu.Lock()
	p.cfg = cfg
	p.instanceID = instID
	if ctx.Logger != nil {
		p.logger = ctx.Logger
	}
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
	logger := p.logger
	if h == nil {
		p.mu.Unlock()
		return errors.New("discovery.static: NetworkHost is not bound")
	}
	p.started = true
	p.mu.Unlock()

	localNode := h.Local().NodeID
	nextMap, nextOrder := buildCandidates(cfg, localNode, instID, time.Now())

	for _, id := range nextOrder {
		cand := nextMap[id]
		h.PublishCandidate(cand)
		if logger != nil {
			logger.Debug("published static candidate",
				"candidate_id", cand.ID,
				"handler_type", cand.HandlerType,
				"priority", cand.Priority,
				"scope", cand.Scope)
		}
	}

	p.mu.Lock()
	if p.started {
		p.published = nextMap
	} else {
		p.mu.Unlock()
		for _, id := range nextOrder {
			h.WithdrawCandidate(id)
		}
		return nil
	}
	p.mu.Unlock()

	if logger != nil {
		logger.Info("discovery.static published candidates", "count", len(nextOrder))
	}
	return nil
}

// Reload validates newCfg and incrementally withdraws removed candidates and publishes added/changed ones.
func (p *Plugin) Reload(ctx contract.ProvisionContext, rawCfg any) error {
	cfg, err := parseConfig(rawCfg)
	if err != nil {
		return err
	}

	p.mu.Lock()
	if ctx.Logger != nil {
		p.logger = ctx.Logger
	}
	if ctx.InstanceID != "" {
		p.instanceID = ctx.InstanceID
	}
	p.cfg = cfg
	if !p.started || p.host == nil {
		p.mu.Unlock()
		return nil
	}
	h := p.host
	instID := p.instanceID
	if instID == "" {
		instID = PluginType
	}
	logger := p.logger
	oldMap := p.published

	nextMap, nextOrder := buildCandidates(cfg, h.Local().NodeID, instID, time.Now())

	var toWithdraw []string
	for oldID, oldCand := range oldMap {
		nextCand, exists := nextMap[oldID]
		if !exists || !candidateContentEqual(oldCand, nextCand) {
			toWithdraw = append(toWithdraw, oldID)
		}
	}
	slices.Sort(toWithdraw)

	var toPublish []model.Candidate
	for _, id := range nextOrder {
		nextCand := nextMap[id]
		oldCand, existed := oldMap[id]
		if !existed || !candidateContentEqual(oldCand, nextCand) {
			toPublish = append(toPublish, nextCand)
		}
	}
	p.published = nextMap
	p.mu.Unlock()

	for _, id := range toWithdraw {
		h.WithdrawCandidate(id)
		if logger != nil {
			logger.Debug("withdrew static candidate on reload", "candidate_id", id)
		}
	}
	for _, cand := range toPublish {
		h.PublishCandidate(cand)
		if logger != nil {
			logger.Debug("published static candidate on reload",
				"candidate_id", cand.ID,
				"handler_type", cand.HandlerType,
				"priority", cand.Priority,
				"scope", cand.Scope)
		}
	}

	if logger != nil {
		logger.Info("discovery.static reloaded",
			"published", len(toPublish),
			"withdrawn", len(toWithdraw),
			"total", len(nextOrder))
	}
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
	logger := p.logger
	oldMap := p.published
	p.published = nil
	p.mu.Unlock()

	if h != nil {
		for id := range oldMap {
			h.WithdrawCandidate(id)
		}
	}
	if logger != nil {
		logger.Info("discovery.static withdrew candidates", "count", len(oldMap))
	}
	return nil
}

func buildCandidates(cfg Config, localNode model.NodeID, instID string, now time.Time) (map[string]model.Candidate, []string) {
	out := make(map[string]model.Candidate, len(cfg.Candidates))
	order := make([]string, 0, len(cfg.Candidates))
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
		out[id] = cand
		order = append(order, id)
	}
	return out, order
}

func candidateContentEqual(a, b model.Candidate) bool {
	if a.ID != b.ID ||
		a.TargetNode != b.TargetNode ||
		a.HandlerType != b.HandlerType ||
		a.Priority != b.Priority ||
		a.IsRelay != b.IsRelay ||
		a.CostWeight != b.CostWeight ||
		a.Scope != b.Scope ||
		a.TTLMs != b.TTLMs {
		return false
	}
	if !slices.Equal(a.Tags, b.Tags) {
		return false
	}
	return bytes.Equal(canonicalJSON(a.Spec), canonicalJSON(b.Spec))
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
