package reflexive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
)

const PluginType = "discovery.peer_reflexive"

func init() {
	registry.Register(contract.PluginSpec{
		Type:      PluginType,
		Category:  contract.CategoryDiscovery,
		Summary:   "UDP reflexive endpoint discovery from anchor observations",
		NewConfig: func() any { return DefaultConfig() },
		NewPlugin: func() contract.Plugin { return New() },
	})
}

type publishedEntry struct {
	id   string
	addr string
}

// Plugin implements DiscoveryPlugin for peer-reflexive UDP candidate publishing.
type Plugin struct {
	mu         sync.Mutex
	cfg        Config
	instanceID string
	logger     *slog.Logger
	host       contract.NetworkHost

	started  bool
	cancel   context.CancelFunc
	unsub    func()
	bySocket map[string]publishedEntry
	wg       sync.WaitGroup
}

// New creates an unprovisioned discovery.peer_reflexive plugin instance.
func New() *Plugin {
	return &Plugin{
		cfg:      *DefaultConfig(),
		logger:   slog.Default(),
		bySocket: make(map[string]publishedEntry),
	}
}

func (p *Plugin) Type() string {
	return PluginType
}

// Provision stores the plugin configuration.
func (p *Plugin) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	var cfg Config
	switch v := rawCfg.(type) {
	case nil:
		cfg = *DefaultConfig()
	case *Config:
		if v != nil {
			cfg = *v
		} else {
			cfg = *DefaultConfig()
		}
	case Config:
		cfg = v
	default:
		return fmt.Errorf("discovery.peer_reflexive: unexpected config type %T", rawCfg)
	}

	instID := ctx.InstanceID
	if instID == "" {
		instID = PluginType
	}
	logger := ctx.Logger
	if logger == nil {
		logger = slog.Default()
	}

	p.mu.Lock()
	p.cfg = cfg
	p.instanceID = instID
	p.logger = logger
	p.mu.Unlock()
	return nil
}

// BindNetworkHost binds the runtime NetworkHost.
func (p *Plugin) BindNetworkHost(h contract.NetworkHost) {
	p.mu.Lock()
	p.host = h
	p.mu.Unlock()
}

// Start subscribes to EventObservedEndpoint and publishes eligible UDP reflexive candidates.
func (p *Plugin) Start(ctx context.Context) error {
	p.mu.Lock()
	if p.started {
		p.mu.Unlock()
		return nil
	}
	h := p.host
	if h == nil {
		p.mu.Unlock()
		return errors.New("discovery.peer_reflexive: NetworkHost is not bound")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)
	evCh, unsub := h.SubscribeEvents(contract.EventObservedEndpoint)

	p.started = true
	p.cancel = cancel
	p.unsub = unsub
	if p.bySocket == nil {
		p.bySocket = make(map[string]publishedEntry)
	}
	p.wg.Add(1)
	p.mu.Unlock()

	go p.eventLoop(runCtx, evCh)
	return nil
}

// Stop unsubscribes from events and withdraws all published reflexive candidates.
func (p *Plugin) Stop(_ context.Context) error {
	p.mu.Lock()
	if !p.started {
		p.mu.Unlock()
		return nil
	}
	p.started = false
	cancel := p.cancel
	unsub := p.unsub
	h := p.host
	p.cancel = nil
	p.unsub = nil
	p.mu.Unlock()

	if unsub != nil {
		unsub()
	}
	if cancel != nil {
		cancel()
	}
	p.wg.Wait()

	p.mu.Lock()
	toWithdraw := make([]string, 0, len(p.bySocket))
	for _, ent := range p.bySocket {
		toWithdraw = append(toWithdraw, ent.id)
	}
	p.bySocket = make(map[string]publishedEntry)
	logger := p.logger
	p.mu.Unlock()

	if h != nil {
		for _, id := range toWithdraw {
			h.WithdrawCandidate(id)
		}
		if len(toWithdraw) > 0 && logger != nil {
			logger.Debug("discovery.peer_reflexive withdrew reflexive candidates on stop", "count", len(toWithdraw))
		}
	}
	return nil
}

func (p *Plugin) eventLoop(ctx context.Context, evCh <-chan contract.RuntimeEvent) {
	defer p.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-evCh:
			if !ok {
				return
			}
			oe, ok := ev.Data.(contract.ObservedEndpointEvent)
			if !ok {
				continue
			}
			p.handleObserved(ctx, oe)
		}
	}
}

func (p *Plugin) handleObserved(ctx context.Context, oe contract.ObservedEndpointEvent) {
	p.mu.Lock()
	started := p.started
	cfg := p.cfg
	h := p.host
	instID := p.instanceID
	logger := p.logger
	p.mu.Unlock()

	if !started || h == nil || ctx.Err() != nil {
		return
	}
	if instID == "" {
		instID = PluginType
	}

	if oe.Transport != "udp" || oe.SocketID == "" {
		if logger != nil {
			logger.Debug("discovery.peer_reflexive observed endpoint ignored for candidate publishing",
				"peer", oe.Reporter, "transport", oe.Transport, "socket_id", oe.SocketID, "remote", oe.Endpoint.String(), "reason", "non_udp_or_no_socket")
		}
		return
	}

	if !cfg.PublishUDPReflexive {
		return
	}

	isAnchor := false
	for _, s := range h.Sessions() {
		if s.Peer.NodeID == oe.Reporter && s.Peer.Grants.IsAnchor {
			isAnchor = true
			break
		}
	}
	if !isAnchor {
		if logger != nil {
			logger.Debug("discovery.peer_reflexive ignoring observed endpoint from non-anchor peer",
				"peer", oe.Reporter, "socket_id", oe.SocketID, "reason", "not_anchor")
		}
		return
	}

	if oe.Endpoint.Kind != "" && oe.Endpoint.Kind != model.EndpointKindIP {
		return
	}
	ap, err := netip.ParseAddrPort(oe.Endpoint.Value)
	if err != nil || !ap.IsValid() || ap.Port() == 0 || ap.Addr().IsUnspecified() {
		if logger != nil {
			logger.Debug("discovery.peer_reflexive ignoring invalid udp observed endpoint",
				"peer", oe.Reporter, "socket_id", oe.SocketID, "remote", oe.Endpoint.Value, "reason", "invalid_endpoint")
		}
		return
	}

	addrStr := ap.String()
	specBytes, err := json.Marshal(struct {
		Address string `json:"address"`
	}{Address: addrStr})
	if err != nil {
		return
	}

	localNode := h.Local().NodeID
	newID := deriveCandidateID(localNode, oe.SocketID, specBytes)

	p.mu.Lock()
	if !p.started {
		p.mu.Unlock()
		return
	}
	prev, hadPrev := p.bySocket[oe.SocketID]
	if hadPrev && prev.id == newID && prev.addr == addrStr {
		p.mu.Unlock()
		return
	}
	p.bySocket[oe.SocketID] = publishedEntry{id: newID, addr: addrStr}
	p.mu.Unlock()

	if hadPrev && prev.id != newID {
		h.WithdrawCandidate(prev.id)
		if logger != nil {
			logger.Info("discovery.peer_reflexive reflexive UDP endpoint changed",
				"peer", oe.Reporter, "socket_id", oe.SocketID,
				"previous_remote", prev.addr, "remote", addrStr,
				"previous_candidate_id", prev.id, "candidate_id", newID)
		}
	} else if logger != nil {
		logger.Info("discovery.peer_reflexive published reflexive UDP candidate",
			"peer", oe.Reporter, "socket_id", oe.SocketID, "remote", addrStr, "candidate_id", newID)
	}

	cand := model.Candidate{
		ID:           newID,
		TargetNode:   localNode,
		SourcePlugin: instID,
		HandlerType:  "transport.udp",
		Spec:         specBytes,
		Priority:     cfg.Priority,
		IsRelay:      false,
		Tags:         []string{"reflexive", "socket:" + oe.SocketID},
		Scope:        model.ScopeNetwork,
		IssuedAt:     time.Now(),
	}
	h.PublishCandidate(cand)
}

func deriveCandidateID(target model.NodeID, socketID string, spec []byte) string {
	h := sha256.New()
	h.Write([]byte(target))
	h.Write([]byte("|transport.udp|reflexive|"))
	h.Write([]byte(socketID))
	h.Write([]byte{'|'})
	h.Write(spec)
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:8])
}
