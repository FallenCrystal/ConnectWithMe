package hostrelay

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/events"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
)

const (
	sigRelayOpen    = "relay_open"
	sigRelayOpenOK  = "relay_open_ok"
	sigRelayOpenErr = "relay_open_err"
	sigRelayIn      = "relay_incoming"
	sigRelayClose   = "relay_close"

	relayOverheadBytes = 33 // 25B auth.noise + 4B EXT_DATAGRAM + 4B CircuitID
)

func init() {
	registry.Register(contract.PluginSpec{
		Type:      PluginType,
		Category:  contract.CategoryDiscovery,
		Summary:   "Host-relayed virtual packet link discovery and forwarding",
		NewConfig: func() any { return DefaultConfig() },
		NewPlugin: func() contract.Plugin { return New() },
		ExtFrames: []contract.ExtFrameDecl{
			{Name: RelayNamespace, ID: RelayExtFrameID},
		},
		Connectors: []contract.ConnectorSpec{
			{
				HandlerType:     PluginType,
				NewDialSpec:     func() any { return &DialSpec{} },
				NewLocalOptions: func() any { return &LocalOptions{} },
			},
		},
	})
}

type relaySignal struct {
	Type   string       `json:"type"`
	ReqID  uint64       `json:"req_id,omitempty"`
	Target model.NodeID `json:"target,omitempty"`
	From   model.NodeID `json:"from,omitempty"`
	CID    uint32       `json:"cid,omitempty"`
	MTU    int          `json:"mtu,omitempty"`
	Code   string       `json:"code,omitempty"`
}

type circuitKey struct {
	peer model.NodeID
	cid  uint32
}

type serverCircuit struct {
	selfPeer   model.NodeID
	selfCID    uint32
	dstPeer    model.NodeID
	dstCID     uint32
	lastActive *atomic.Int64
}

type relayOpenResult struct {
	ok   bool
	cid  uint32
	mtu  int
	code string
}

type pendingOpenEntry struct {
	via model.NodeID
	ch  chan relayOpenResult
}

type tokenBucket struct {
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newTokenBucket(bytesPerSec int64, mtu int, now time.Time) *tokenBucket {
	if bytesPerSec <= 0 {
		return nil
	}
	rate := float64(bytesPerSec)
	burst := rate / 10.0
	minBurst := float64(mtu + 4)
	if burst < minBurst {
		burst = minBurst
	}
	return &tokenBucket{
		rate:   rate,
		burst:  burst,
		tokens: burst,
		last:   now,
	}
}

func (tb *tokenBucket) allow(n int, now time.Time) bool {
	if tb == nil {
		return true
	}
	if now.After(tb.last) {
		elapsed := now.Sub(tb.last).Seconds()
		tb.tokens += elapsed * tb.rate
		if tb.tokens > tb.burst {
			tb.tokens = tb.burst
		}
		tb.last = now
	}
	need := float64(n)
	if tb.tokens < need {
		return false
	}
	tb.tokens -= need
	return true
}

// Plugin implements DiscoveryPlugin and ConnectorProvider for discovery.host_relay.
type Plugin struct {
	lifeMu sync.Mutex

	mu             sync.Mutex
	cfg            Config
	instanceID     string
	logger         *slog.Logger
	host           contract.NetworkHost
	started        bool
	runCtx         context.Context
	cancel         context.CancelFunc
	unsubEv        func()
	unregSig       func()
	unregExt       func()
	publishedPeers map[model.NodeID]string

	circuitMu      sync.Mutex
	nextReqID      atomic.Uint64
	nextCID        uint32
	pendingOpens   map[uint64]pendingOpenEntry
	serverCircuits map[circuitKey]*serverCircuit
	clientCircuits map[circuitKey]*RelayLink
	limiter        *tokenBucket
	dropRL         *events.RateLimiter

	wg sync.WaitGroup
}

// New creates an unprovisioned discovery.host_relay plugin instance.
func New() *Plugin {
	return &Plugin{
		cfg:            *DefaultConfig(),
		logger:         slog.Default(),
		publishedPeers: make(map[model.NodeID]string),
		pendingOpens:   make(map[uint64]pendingOpenEntry),
		serverCircuits: make(map[circuitKey]*serverCircuit),
		clientCircuits: make(map[circuitKey]*RelayLink),
		dropRL:         events.NewRateLimiter(events.DefaultRateLimitInterval),
	}
}

func (p *Plugin) Type() string {
	return PluginType
}

// Provision configures and validates discovery.host_relay.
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
		return fmt.Errorf("discovery.host_relay: unexpected config type %T", rawCfg)
	}
	if cfg.RelayMTU == 0 {
		cfg.RelayMTU = defaultRelayMTU
	}
	if cfg.RelayIdleTimeout == 0 {
		cfg.RelayIdleTimeout = schema.Duration(defaultRelayIdleTimeout)
	}
	if cfg.RelayCostWeight == 0 {
		cfg.RelayCostWeight = defaultRelayCostWeight
	}
	if err := cfg.Validate(); err != nil {
		return err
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

// Connector returns the CandidateConnector for discovery.host_relay.
func (p *Plugin) Connector(handlerType string) (contract.CandidateConnector, bool) {
	if handlerType != PluginType {
		return nil, false
	}
	return &connector{plugin: p}, true
}

// Start registers signaling and extension datagram handlers and begins candidate/idle loops.
func (p *Plugin) Start(ctx context.Context) error {
	p.lifeMu.Lock()
	defer p.lifeMu.Unlock()

	p.mu.Lock()
	if p.started {
		p.mu.Unlock()
		return nil
	}
	h := p.host
	cfg := p.cfg
	if h == nil {
		p.mu.Unlock()
		return errors.New("discovery.host_relay: NetworkHost is not bound")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)
	p.runCtx = runCtx
	p.cancel = cancel
	p.started = true
	p.mu.Unlock()

	p.circuitMu.Lock()
	if cfg.MaxRelayBandwidth > 0 {
		p.limiter = newTokenBucket(cfg.MaxRelayBandwidth.Int64(), cfg.RelayMTU, time.Now())
	} else {
		p.limiter = nil
	}
	p.circuitMu.Unlock()

	unregSig := h.RegisterSignalHandler(RelayNamespace, p.handleSignal)
	unregExt := h.RegisterExtDatagramHandler(RelayExtFrameID, p.handleExtDatagram)
	evCh, unsubEv := h.SubscribeEvents(contract.EventSessionUp, contract.EventSessionDown)

	p.mu.Lock()
	p.unregSig = unregSig
	p.unregExt = unregExt
	p.unsubEv = unsubEv
	p.mu.Unlock()

	if cfg.EnableRelayServer {
		for _, sess := range h.Sessions() {
			if sess.State == contract.SessionActive && sess.Peer.Grants.AllowRelay {
				p.publishRelayCandidate(sess.Peer.NodeID)
			}
		}
	}

	p.wg.Add(2)
	go p.eventLoop(runCtx, evCh)
	go p.idleLoop(runCtx, cfg.RelayIdleTimeout.AsDuration())

	p.mu.Lock()
	logger := p.logger
	p.mu.Unlock()
	if logger != nil {
		logger.Info("discovery.host_relay started",
			"enable_relay_server", cfg.EnableRelayServer,
			"enable_relay_client", cfg.EnableRelayClient,
			"relay_mtu", cfg.RelayMTU,
		)
	}

	return nil
}

// Stop gracefully stops the plugin, withdraws relay candidates, and closes active relay circuits.
func (p *Plugin) Stop(ctx context.Context) error {
	p.lifeMu.Lock()
	defer p.lifeMu.Unlock()

	p.mu.Lock()
	if !p.started {
		p.mu.Unlock()
		return nil
	}
	p.started = false
	h := p.host
	cancel := p.cancel
	unsubEv := p.unsubEv
	unregSig := p.unregSig
	unregExt := p.unregExt
	p.cancel = nil
	p.unsubEv = nil
	p.unregSig = nil
	p.unregExt = nil

	pubIDs := make([]string, 0, len(p.publishedPeers))
	for _, id := range p.publishedPeers {
		pubIDs = append(pubIDs, id)
	}
	p.publishedPeers = make(map[model.NodeID]string)
	p.mu.Unlock()

	if unsubEv != nil {
		unsubEv()
	}
	if unregSig != nil {
		unregSig()
	}
	if unregExt != nil {
		unregExt()
	}
	if cancel != nil {
		cancel()
	}

	p.circuitMu.Lock()
	pending := p.pendingOpens
	p.pendingOpens = make(map[uint64]pendingOpenEntry)

	clients := make([]*RelayLink, 0, len(p.clientCircuits))
	for _, link := range p.clientCircuits {
		clients = append(clients, link)
	}
	p.clientCircuits = make(map[circuitKey]*RelayLink)

	servers := make([]*serverCircuit, 0, len(p.serverCircuits))
	for _, sc := range p.serverCircuits {
		servers = append(servers, sc)
	}
	p.serverCircuits = make(map[circuitKey]*serverCircuit)
	p.circuitMu.Unlock()

	for _, ent := range pending {
		select {
		case ent.ch <- relayOpenResult{ok: false, code: "closed"}:
		default:
		}
	}
	for _, link := range clients {
		_ = link.closeNoNotify()
	}
	if h != nil {
		for _, id := range pubIDs {
			h.WithdrawCandidate(id)
		}
		if len(servers) > 0 {
			if ctx == nil {
				ctx = context.Background()
			}
			closeCtx, closeCancel := context.WithTimeout(ctx, 200*time.Millisecond)
			for _, sc := range servers {
				p.sendSignal(closeCtx, h, sc.selfPeer, relaySignal{Type: sigRelayClose, CID: sc.selfCID})
			}
			closeCancel()
		}
	}

	p.wg.Wait()
	p.mu.Lock()
	logger := p.logger
	p.mu.Unlock()
	if logger != nil {
		logger.Info("discovery.host_relay stopped",
			"withdrawn_candidates", len(pubIDs),
			"closed_client_circuits", len(clients),
			"closed_server_circuits", len(servers)/2,
		)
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
			switch ev.Type {
			case contract.EventSessionUp:
				p.handleSessionUp(ev.Peer)
			case contract.EventSessionDown:
				p.handleSessionDown(ev.Peer)
			}
		}
	}
}

func (p *Plugin) handleSessionUp(peer model.NodeID) {
	p.mu.Lock()
	started := p.started
	cfg := p.cfg
	h := p.host
	p.mu.Unlock()

	if !started || h == nil || !cfg.EnableRelayServer || peer == "" {
		return
	}
	for _, sess := range h.Sessions() {
		if sess.Peer.NodeID == peer {
			if sess.State == contract.SessionActive && sess.Peer.Grants.AllowRelay {
				p.publishRelayCandidate(peer)
			}
			return
		}
	}
}

func (p *Plugin) handleSessionDown(peer model.NodeID) {
	if peer == "" {
		return
	}
	p.mu.Lock()
	h := p.host
	logger := p.logger
	candID, hadCand := p.publishedPeers[peer]
	if hadCand {
		delete(p.publishedPeers, peer)
	}
	p.mu.Unlock()

	if h != nil && hadCand {
		h.WithdrawCandidate(candID)
		if logger != nil {
			logger.Debug("discovery.host_relay withdrew relay candidate on session down",
				"peer", peer, "candidate_id", candID)
		}
	}

	// Tear down any server circuits involving this peer and notify the opposite side.
	p.circuitMu.Lock()
	var notifyPeers []struct {
		peer model.NodeID
		cid  uint32
	}
	for k, sc := range p.serverCircuits {
		if sc.selfPeer == peer || sc.dstPeer == peer {
			delete(p.serverCircuits, k)
			if sc.selfPeer != peer {
				notifyPeers = append(notifyPeers, struct {
					peer model.NodeID
					cid  uint32
				}{peer: sc.selfPeer, cid: sc.selfCID})
			}
		}
	}
	p.circuitMu.Unlock()

	if h != nil && len(notifyPeers) > 0 {
		if logger != nil {
			logger.Debug("discovery.host_relay tearing down relay circuits after session down",
				"peer", peer, "closed_circuits", len(notifyPeers))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		for _, np := range notifyPeers {
			p.sendSignal(ctx, h, np.peer, relaySignal{Type: sigRelayClose, CID: np.cid})
		}
		cancel()
	}
}

func (p *Plugin) publishRelayCandidate(target model.NodeID) {
	p.mu.Lock()
	if !p.started || p.host == nil || !p.cfg.EnableRelayServer {
		p.mu.Unlock()
		return
	}
	h := p.host
	cfg := p.cfg
	logger := p.logger
	instID := p.instanceID
	if instID == "" {
		instID = PluginType
	}
	localID := h.Local().NodeID
	if target == "" || target == localID {
		p.mu.Unlock()
		return
	}
	specBytes, err := json.Marshal(DialSpec{Via: localID})
	if err != nil {
		p.mu.Unlock()
		return
	}
	candID := deriveRelayCandidateID(target, localID, specBytes)
	p.publishedPeers[target] = candID
	p.mu.Unlock()

	h.PublishCandidate(model.Candidate{
		ID:           candID,
		TargetNode:   target,
		SourcePlugin: instID,
		HandlerType:  PluginType,
		Spec:         specBytes,
		Priority:     cfg.RelayPriority,
		IsRelay:      true,
		CostWeight:   cfg.RelayCostWeight,
		Scope:        model.ScopeNetwork,
		IssuedAt:     time.Now(),
	})
	if logger != nil {
		logger.Debug("discovery.host_relay published relay candidate",
			"peer", target, "candidate_id", candID, "priority", cfg.RelayPriority)
	}
}

func (p *Plugin) idleLoop(ctx context.Context, timeout time.Duration) {
	defer p.wg.Done()
	if timeout <= 0 {
		timeout = defaultRelayIdleTimeout
	}
	interval := timeout / 4
	if interval > time.Second {
		interval = time.Second
	}
	if interval < 10*time.Millisecond {
		interval = 10 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			p.evictIdleCircuits(ctx, now, timeout)
		}
	}
}

func (p *Plugin) evictIdleCircuits(ctx context.Context, now time.Time, timeout time.Duration) {
	p.mu.Lock()
	h := p.host
	started := p.started
	logger := p.logger
	p.mu.Unlock()
	if !started || h == nil {
		return
	}

	cutoff := now.Add(-timeout).UnixNano()
	var expired []*serverCircuit

	p.circuitMu.Lock()
	for k, sc := range p.serverCircuits {
		if sc.lastActive.Load() <= cutoff {
			delete(p.serverCircuits, k)
			delete(p.serverCircuits, circuitKey{peer: sc.dstPeer, cid: sc.dstCID})
			expired = append(expired, sc)
		}
	}
	p.circuitMu.Unlock()

	if len(expired) == 0 {
		return
	}

	closeCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	for _, sc := range expired {
		if logger != nil {
			logger.Debug("discovery.host_relay reaped idle relay circuit",
				"peer", sc.selfPeer, "target", sc.dstPeer, "circuit_id", sc.selfCID, "reason", "idle_timeout")
		}
		p.sendSignal(closeCtx, h, sc.selfPeer, relaySignal{Type: sigRelayClose, CID: sc.selfCID})
		p.sendSignal(closeCtx, h, sc.dstPeer, relaySignal{Type: sigRelayClose, CID: sc.dstCID})
	}
}

func (p *Plugin) handleSignal(ctx context.Context, msg contract.SignalMessage) {
	var sig relaySignal
	if err := json.Unmarshal(msg.Payload, &sig); err != nil {
		p.mu.Lock()
		logger := p.logger
		p.mu.Unlock()
		if logger != nil {
			logger.Debug("discovery.host_relay invalid relay signal payload", "peer", msg.From, "err", err)
		}
		return
	}

	switch sig.Type {
	case sigRelayOpen:
		p.handleRelayOpen(ctx, msg.From, sig)
	case sigRelayOpenOK:
		p.resolvePendingOpen(msg.From, sig.ReqID, relayOpenResult{ok: true, cid: sig.CID, mtu: sig.MTU})
	case sigRelayOpenErr:
		p.resolvePendingOpen(msg.From, sig.ReqID, relayOpenResult{ok: false, code: sig.Code})
	case sigRelayIn:
		p.handleRelayIncoming(msg.From, sig)
	case sigRelayClose:
		p.handleRelayClose(ctx, msg.From, sig.CID)
	}
}

func (p *Plugin) resolvePendingOpen(from model.NodeID, reqID uint64, res relayOpenResult) {
	if from == "" || reqID == 0 {
		return
	}
	p.circuitMu.Lock()
	ent, ok := p.pendingOpens[reqID]
	if !ok || ent.via != from {
		p.circuitMu.Unlock()
		return
	}
	delete(p.pendingOpens, reqID)
	p.circuitMu.Unlock()

	if ent.ch != nil {
		select {
		case ent.ch <- res:
		default:
		}
	}
}

func (p *Plugin) handleRelayOpen(ctx context.Context, fromB model.NodeID, sig relaySignal) {
	p.mu.Lock()
	started := p.started
	cfg := p.cfg
	h := p.host
	logger := p.logger
	p.mu.Unlock()

	if !started || h == nil {
		return
	}
	sendErr := func(code string) {
		if logger != nil {
			logger.Warn("discovery.host_relay rejected relay_open",
				"peer", fromB, "target", sig.Target, "code", code, "reason", code)
		}
		p.sendSignal(ctx, h, fromB, relaySignal{
			Type:  sigRelayOpenErr,
			ReqID: sig.ReqID,
			Code:  code,
		})
	}

	if !cfg.EnableRelayServer {
		sendErr("relay_disabled")
		return
	}
	targetA := sig.Target
	localID := h.Local().NodeID
	if fromB == "" || targetA == "" || targetA == fromB || targetA == localID {
		sendErr("invalid_target")
		return
	}

	var sessB, sessA contract.SessionInfo
	var hasB, hasA bool
	for _, s := range h.Sessions() {
		if s.Peer.NodeID == fromB {
			sessB = s
			hasB = true
		}
		if s.Peer.NodeID == targetA {
			sessA = s
			hasA = true
		}
	}
	if !hasB || sessB.State != contract.SessionActive {
		sendErr("no_session")
		return
	}
	if !hasA || sessA.State != contract.SessionActive {
		sendErr("target_unreachable")
		return
	}
	if !sessB.Peer.Grants.AllowRelay || !sessA.Peer.Grants.AllowRelay {
		sendErr("forbidden")
		return
	}
	if !checkSessionMTU(sessB, cfg.RelayMTU) || !checkSessionMTU(sessA, cfg.RelayMTU) {
		sendErr("insufficient_mtu")
		return
	}

	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())

	p.circuitMu.Lock()
	cidB := p.allocCIDLocked(fromB)
	cidA := p.allocCIDLocked(targetA)
	keyB := circuitKey{peer: fromB, cid: cidB}
	keyA := circuitKey{peer: targetA, cid: cidA}
	scB := &serverCircuit{
		selfPeer:   fromB,
		selfCID:    cidB,
		dstPeer:    targetA,
		dstCID:     cidA,
		lastActive: &lastActive,
	}
	scA := &serverCircuit{
		selfPeer:   targetA,
		selfCID:    cidA,
		dstPeer:    fromB,
		dstCID:     cidB,
		lastActive: &lastActive,
	}
	p.serverCircuits[keyB] = scB
	p.serverCircuits[keyA] = scA
	p.circuitMu.Unlock()

	// Send relay_incoming to A and relay_open_ok to B AFTER circuit registration.
	if err := p.sendSignal(ctx, h, targetA, relaySignal{
		Type: sigRelayIn,
		CID:  cidA,
		From: fromB,
		MTU:  cfg.RelayMTU,
	}); err != nil {
		p.circuitMu.Lock()
		delete(p.serverCircuits, keyB)
		delete(p.serverCircuits, keyA)
		p.circuitMu.Unlock()
		if logger != nil {
			logger.Warn("discovery.host_relay failed to send relay_incoming to target",
				"peer", fromB, "target", targetA, "circuit_id", cidA, "err", err)
		}
		sendErr("target_unreachable")
		return
	}

	if err := p.sendSignal(ctx, h, fromB, relaySignal{
		Type:  sigRelayOpenOK,
		ReqID: sig.ReqID,
		CID:   cidB,
		MTU:   cfg.RelayMTU,
	}); err != nil {
		p.circuitMu.Lock()
		delete(p.serverCircuits, keyB)
		delete(p.serverCircuits, keyA)
		p.circuitMu.Unlock()
		if logger != nil {
			logger.Warn("discovery.host_relay failed to send relay_open_ok to initiator",
				"peer", fromB, "target", targetA, "circuit_id", cidB, "err", err)
		}
		p.sendSignal(ctx, h, targetA, relaySignal{Type: sigRelayClose, CID: cidA})
		return
	}

	if logger != nil {
		logger.Debug("discovery.host_relay established relay circuit",
			"peer", fromB, "target", targetA, "circuit_id", cidB, "target_circuit_id", cidA, "mtu", cfg.RelayMTU)
	}
}

func (p *Plugin) allocCIDLocked(peer model.NodeID) uint32 {
	for {
		p.nextCID++
		if p.nextCID == 0 {
			p.nextCID++
		}
		cid := p.nextCID
		if _, exists := p.serverCircuits[circuitKey{peer: peer, cid: cid}]; !exists {
			return cid
		}
	}
}

func (p *Plugin) handleRelayIncoming(via model.NodeID, sig relaySignal) {
	p.mu.Lock()
	started := p.started
	cfg := p.cfg
	h := p.host
	logger := p.logger
	runCtx := p.runCtx
	instID := p.instanceID
	if instID == "" {
		instID = PluginType
	}
	p.mu.Unlock()

	if !started || h == nil || runCtx == nil || runCtx.Err() != nil {
		return
	}
	if !cfg.EnableRelayClient {
		if logger != nil {
			logger.Warn("discovery.host_relay rejected relay_incoming because relay client is disabled",
				"peer", sig.From, "via", via, "circuit_id", sig.CID, "reason", "relay_client_disabled")
		}
		p.sendSignal(runCtx, h, via, relaySignal{Type: sigRelayClose, CID: sig.CID})
		return
	}
	if via == "" || sig.CID == 0 || sig.From == "" || sig.MTU <= 0 {
		return
	}

	localID := h.Local().NodeID
	localEP := model.EndpointDesc{
		Kind:      model.EndpointKindRelay,
		Value:     fmt.Sprintf("relay://%s/%s", via, localID),
		Transport: "relay",
	}
	remoteEP := model.EndpointDesc{
		Kind:      model.EndpointKindRelay,
		Value:     fmt.Sprintf("relay://%s/%s", via, sig.From),
		Transport: "relay",
	}
	caps := model.LinkCapabilities{
		NativeReliability: model.ReliabilityUnreliablePacket,
		MaxFrameBytes:     sig.MTU,
		SupportsRoaming:   false,
		IsRelay:           true,
		CostWeight:        cfg.RelayCostWeight,
	}
	meta := model.NewLinkMeta(model.DirectionInbound, instID, localEP, remoteEP, caps)

	key := circuitKey{peer: via, cid: sig.CID}

	// Synchronously create and register RelayLink BEFORE spawning AcceptDynamicInbound (H4.8).
	p.circuitMu.Lock()
	if _, dup := p.clientCircuits[key]; dup {
		p.circuitMu.Unlock()
		return
	}
	link := newRelayLink(h, via, sig.CID, sig.MTU, meta, func(notifyPeer bool) {
		p.removeClientCircuit(key, notifyPeer)
	})
	p.clientCircuits[key] = link
	p.circuitMu.Unlock()

	p.mu.Lock()
	if !p.started || p.runCtx == nil || p.runCtx.Err() != nil {
		p.mu.Unlock()
		p.circuitMu.Lock()
		if cur, ok := p.clientCircuits[key]; ok && cur == link {
			delete(p.clientCircuits, key)
		}
		p.circuitMu.Unlock()
		_ = link.closeNoNotify()
		return
	}
	p.wg.Add(1)
	p.mu.Unlock()

	if logger != nil {
		logger.Debug("discovery.host_relay accepted incoming relay circuit",
			"direction", "inbound", "peer", sig.From, "via", via, "circuit_id", sig.CID, "mtu", sig.MTU)
	}

	go func() {
		defer p.wg.Done()
		if err := h.AcceptDynamicInbound(runCtx, link, nil); err != nil {
			if logger != nil {
				logger.Debug("discovery.host_relay AcceptDynamicInbound failed",
					"peer", sig.From, "via", via, "circuit_id", sig.CID, "err", err)
			}
			_ = link.Close()
		}
	}()
}

func (p *Plugin) handleRelayClose(ctx context.Context, from model.NodeID, cid uint32) {
	if from == "" || cid == 0 {
		return
	}
	p.mu.Lock()
	h := p.host
	logger := p.logger
	p.mu.Unlock()

	key := circuitKey{peer: from, cid: cid}

	var clientLink *RelayLink
	var notifyPeer model.NodeID
	var notifyCID uint32

	p.circuitMu.Lock()
	if cl, ok := p.clientCircuits[key]; ok {
		delete(p.clientCircuits, key)
		clientLink = cl
	}
	if sc, ok := p.serverCircuits[key]; ok {
		delete(p.serverCircuits, key)
		delete(p.serverCircuits, circuitKey{peer: sc.dstPeer, cid: sc.dstCID})
		notifyPeer = sc.dstPeer
		notifyCID = sc.dstCID
	}
	p.circuitMu.Unlock()

	if clientLink != nil {
		if logger != nil {
			logger.Debug("discovery.host_relay closed client relay circuit", "peer", from, "circuit_id", cid)
		}
		_ = clientLink.closeNoNotify()
	}
	if h != nil && notifyPeer != "" {
		if logger != nil {
			logger.Debug("discovery.host_relay closed server relay circuit",
				"peer", from, "target", notifyPeer, "circuit_id", cid, "target_circuit_id", notifyCID)
		}
		p.sendSignal(ctx, h, notifyPeer, relaySignal{Type: sigRelayClose, CID: notifyCID})
	}
}

func (p *Plugin) removeClientCircuit(key circuitKey, notifyPeer bool) {
	p.circuitMu.Lock()
	delete(p.clientCircuits, key)
	p.circuitMu.Unlock()

	if !notifyPeer {
		return
	}
	p.mu.Lock()
	if !p.started || p.host == nil || p.runCtx == nil || p.runCtx.Err() != nil {
		p.mu.Unlock()
		return
	}
	h := p.host
	runCtx := p.runCtx
	p.wg.Add(1)
	p.mu.Unlock()

	go func() {
		defer p.wg.Done()
		ctx, cancel := context.WithTimeout(runCtx, time.Second)
		defer cancel()
		p.sendSignal(ctx, h, key.peer, relaySignal{Type: sigRelayClose, CID: key.cid})
	}()
}

func (p *Plugin) handleExtDatagram(from model.NodeID, payload *model.Buffer) {
	if payload == nil {
		return
	}
	p.mu.Lock()
	started := p.started
	cfg := p.cfg
	h := p.host
	logger := p.logger
	p.mu.Unlock()

	if !started || h == nil || payload.Len() < 4 {
		payload.Release()
		return
	}

	cid := binary.BigEndian.Uint32(payload.Bytes()[:4])
	key := circuitKey{peer: from, cid: cid}

	p.circuitMu.Lock()
	cl := p.clientCircuits[key]
	p.circuitMu.Unlock()

	if cl != nil {
		if !cfg.EnableRelayClient {
			payload.Release()
			return
		}
		if err := payload.TrimHead(4); err != nil {
			payload.Release()
			return
		}
		cl.deliverFrame(payload)
		return
	}

	if !cfg.EnableRelayServer {
		payload.Release()
		return
	}

	now := time.Now()
	p.circuitMu.Lock()
	sc := p.serverCircuits[key]
	if sc == nil {
		p.circuitMu.Unlock()
		payload.Release()
		if emit, sup := p.dropRL.Allow(now); emit && logger != nil {
			logger.Debug("discovery.host_relay dropped datagram for unknown circuit",
				"peer", from, "circuit_id", cid, "reason", "unknown_circuit", "suppressed", sup)
		}
		return
	}
	sc.lastActive.Store(now.UnixNano())
	allowed := true
	if p.limiter != nil {
		allowed = p.limiter.allow(payload.Len(), now)
	}
	dstPeer := sc.dstPeer
	dstCID := sc.dstCID
	p.circuitMu.Unlock()

	if !allowed {
		payload.Release()
		if emit, sup := p.dropRL.Allow(now); emit && logger != nil {
			logger.Debug("discovery.host_relay dropped datagram due to bandwidth limit",
				"peer", from, "target", dstPeer, "circuit_id", cid, "reason", "bandwidth_limit", "suppressed", sup)
		}
		return
	}

	binary.BigEndian.PutUint32(payload.Bytes()[:4], dstCID)
	if err := h.SendExtDatagram(dstPeer, RelayExtFrameID, payload); err != nil {
		if emit, sup := p.dropRL.Allow(now); emit && logger != nil {
			logger.Debug("discovery.host_relay forward ext datagram failed",
				"peer", from, "target", dstPeer, "circuit_id", cid, "err", err, "suppressed", sup)
		}
	}
}

func (p *Plugin) sendSignal(ctx context.Context, h contract.NetworkHost, target model.NodeID, sig relaySignal) error {
	if h == nil || target == "" {
		return contract.ErrNoSession
	}
	b, err := json.Marshal(sig)
	if err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return h.SendSignal(ctx, target, RelayNamespace, b)
}

type connector struct {
	plugin *Plugin
}

func (c *connector) Connect(ctx context.Context, target model.NodeID, rawSpec any, _ any) (contract.RawLink, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var spec DialSpec
	switch v := rawSpec.(type) {
	case *DialSpec:
		if v != nil {
			spec = *v
		}
	case DialSpec:
		spec = v
	default:
		return nil, fmt.Errorf("discovery.host_relay: unexpected dial spec type %T", rawSpec)
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}

	p := c.plugin
	p.mu.Lock()
	started := p.started
	cfg := p.cfg
	h := p.host
	logger := p.logger
	runCtx := p.runCtx
	instID := p.instanceID
	if instID == "" {
		instID = PluginType
	}
	p.mu.Unlock()

	if !started || h == nil || runCtx == nil {
		return nil, errors.New("discovery.host_relay: plugin is not started")
	}
	if !cfg.EnableRelayClient {
		return nil, errors.New("discovery.host_relay: relay client is disabled")
	}

	localID := h.Local().NodeID
	if target == "" || target == localID || target == spec.Via {
		return nil, fmt.Errorf("discovery.host_relay: invalid relay target %q via %q", target, spec.Via)
	}

	reqID := p.nextReqID.Add(1)
	respCh := make(chan relayOpenResult, 1)

	p.circuitMu.Lock()
	p.pendingOpens[reqID] = pendingOpenEntry{via: spec.Via, ch: respCh}
	p.circuitMu.Unlock()

	defer func() {
		p.circuitMu.Lock()
		delete(p.pendingOpens, reqID)
		p.circuitMu.Unlock()
	}()

	if err := p.sendSignal(ctx, h, spec.Via, relaySignal{
		Type:   sigRelayOpen,
		ReqID:  reqID,
		Target: target,
	}); err != nil {
		if logger != nil {
			logger.Debug("discovery.host_relay failed to send relay_open",
				"peer", target, "via", spec.Via, "err", err)
		}
		return nil, err
	}

	var res relayOpenResult
	select {
	case res = <-respCh:
	case <-ctx.Done():
		if logger != nil {
			logger.Debug("discovery.host_relay relay_open timed out or cancelled",
				"peer", target, "via", spec.Via, "err", ctx.Err())
		}
		return nil, ctx.Err()
	case <-runCtx.Done():
		return nil, contract.ErrClosed
	}

	if !res.ok {
		if logger != nil {
			logger.Debug("discovery.host_relay relay_open rejected by anchor",
				"peer", target, "via", spec.Via, "code", res.code)
		}
		return nil, fmt.Errorf("discovery.host_relay: relay_open failed (%s)", res.code)
	}
	if res.cid == 0 {
		return nil, errors.New("discovery.host_relay: relay_open returned zero circuit id")
	}
	mtu := res.mtu
	if mtu <= 0 {
		mtu = cfg.RelayMTU
	}

	localEP := model.EndpointDesc{
		Kind:      model.EndpointKindRelay,
		Value:     fmt.Sprintf("relay://%s/%s", spec.Via, localID),
		Transport: "relay",
	}
	remoteEP := model.EndpointDesc{
		Kind:      model.EndpointKindRelay,
		Value:     fmt.Sprintf("relay://%s/%s", spec.Via, target),
		Transport: "relay",
	}
	caps := model.LinkCapabilities{
		NativeReliability: model.ReliabilityUnreliablePacket,
		MaxFrameBytes:     mtu,
		SupportsRoaming:   false,
		IsRelay:           true,
		CostWeight:        cfg.RelayCostWeight,
	}
	meta := model.NewLinkMeta(model.DirectionOutbound, instID, localEP, remoteEP, caps)
	key := circuitKey{peer: spec.Via, cid: res.cid}

	link := newRelayLink(h, spec.Via, res.cid, mtu, meta, func(notifyPeer bool) {
		p.removeClientCircuit(key, notifyPeer)
	})
	p.circuitMu.Lock()
	p.clientCircuits[key] = link
	p.circuitMu.Unlock()

	p.mu.Lock()
	stillStarted := p.started
	p.mu.Unlock()
	if !stillStarted {
		p.circuitMu.Lock()
		if cur, ok := p.clientCircuits[key]; ok && cur == link {
			delete(p.clientCircuits, key)
		}
		p.circuitMu.Unlock()
		_ = link.closeNoNotify()
		return nil, contract.ErrClosed
	}

	if logger != nil {
		logger.Debug("discovery.host_relay opened outbound relay circuit",
			"direction", "outbound", "peer", target, "via", spec.Via, "circuit_id", res.cid, "mtu", mtu)
	}
	return link, nil
}

func checkSessionMTU(sess contract.SessionInfo, relayMTU int) bool {
	var active []contract.LinkMetricsSnapshot
	var warming []contract.LinkMetricsSnapshot
	for _, l := range sess.Links {
		switch l.State {
		case contract.LinkActive:
			active = append(active, l)
		case contract.LinkWarmingUp:
			warming = append(warming, l)
		}
	}
	inspect := active
	if len(inspect) == 0 {
		inspect = warming
	}
	if len(inspect) == 0 {
		return false
	}
	for _, l := range inspect {
		if l.Meta == nil {
			return false
		}
		if l.Meta.Capabilities().MaxFrameBytes-relayOverheadBytes < relayMTU {
			return false
		}
	}
	return true
}

func deriveRelayCandidateID(target, via model.NodeID, spec []byte) string {
	h := sha256.New()
	h.Write([]byte(target))
	h.Write([]byte{'|'})
	h.Write([]byte(via))
	h.Write([]byte{'|'})
	h.Write([]byte(PluginType))
	h.Write([]byte{'|'})
	h.Write(spec)
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:8])
}
