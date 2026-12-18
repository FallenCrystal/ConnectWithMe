package udppunch

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
)

const (
	sigPunchPropose = "punch_propose"
	sigPunchReady   = "punch_ready"
	sigPunchReject  = "punch_reject"
)

// ErrDelegatedToInitiator is returned by the discovery.udp_punch CandidateConnector when the local
// node is deterministically elected Responder (local NodeID > peer NodeID) and has primed its
// NAT pinhole while delegating the outbound transport.udp dial to the Initiator peer.
var ErrDelegatedToInitiator = errors.New("discovery.udp_punch: responder primed pinhole and delegated dial to initiator")

func init() {
	registry.Register(contract.PluginSpec{
		Type:      PluginType,
		Category:  contract.CategoryDiscovery,
		Summary:   "Coordinated bidirectional UDP hole punching over shared packet sockets",
		NewConfig: func() any { return DefaultConfig() },
		NewPlugin: func() contract.Plugin { return New() },
		Connectors: []contract.ConnectorSpec{
			{
				HandlerType:     PluginType,
				NewDialSpec:     func() any { return &DialSpec{} },
				NewLocalOptions: func() any { return DefaultLocalOptions() },
			},
		},
	})
}

type jsonConnectorDialer interface {
	DialConnectorJSON(ctx context.Context, handlerType string, target model.NodeID, specJSON, localOptionsJSON json.RawMessage) (contract.RawLink, error)
}

type packetSocketWriter interface {
	WriteTo(p []byte, to contract.PacketAddr) (int, error)
}

type punchSignal struct {
	Type        string   `json:"type"`
	PunchID     string   `json:"punch_id"`
	Attempt     int      `json:"attempt,omitempty"`
	Role        Role     `json:"role,omitempty"`
	Addresses   []string `json:"addresses,omitempty"`
	SyncDelayMs int64    `json:"sync_delay_ms,omitempty"`
	Code        string   `json:"code,omitempty"`
}

type punchResponse struct {
	ok          bool
	role        Role
	addresses   []string
	syncDelayMs int64
	code        string
}

type pendingPunch struct {
	peer model.NodeID
	ch   chan punchResponse
}

// Plugin implements contract.DiscoveryPlugin and contract.ConnectorProvider for discovery.udp_punch.
type Plugin struct {
	lifeMu    sync.Mutex
	publishMu sync.Mutex

	mu          sync.Mutex
	cfg         Config
	instanceID  string
	logger      *slog.Logger
	host        contract.NetworkHost
	started     bool
	runCtx      context.Context
	cancel      context.CancelFunc
	sock        contract.SharedPacketSocket
	primeWriter packetSocketWriter
	primeSub    contract.PacketSubscription
	unregSig    func()
	unsubEv     func()

	localCandAddrs map[string]string // candidateID -> normalized UDP addr on cfg.Socket
	observedAddrs  []string          // observed UDP addrs on cfg.Socket (most recent first)
	publishedID    string
	publishedKey   string

	coordMu         sync.Mutex
	pendingReady    map[string]pendingPunch // punchID -> waiter
	activeInitiator map[model.NodeID]bool   // peer -> initiator punch in flight
	activeResponder map[model.NodeID]bool   // peer -> responder PRIME worker in flight
	proposeSem      chan struct{}           // bounded concurrency limiter for incoming punch_propose workers

	wg sync.WaitGroup
}

// New creates an unprovisioned discovery.udp_punch plugin instance.
func New() *Plugin {
	return &Plugin{
		cfg:             *DefaultConfig(),
		logger:          slog.Default(),
		localCandAddrs:  make(map[string]string),
		pendingReady:    make(map[string]pendingPunch),
		activeInitiator: make(map[model.NodeID]bool),
		activeResponder: make(map[model.NodeID]bool),
		proposeSem:      make(chan struct{}, maxConcurrentProposals),
	}
}

func (p *Plugin) Type() string {
	return PluginType
}

// Provision validates and stores configuration without opening network resources.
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
		return fmt.Errorf("discovery.udp_punch: unexpected config type %T", rawCfg)
	}

	if cfg.PrimeBurstCount == 0 {
		cfg.PrimeBurstCount = defaultPrimeBurstCount
	}
	if cfg.SignalTimeout == 0 {
		cfg.SignalTimeout = schema.Duration(defaultSignalTimeout)
	}
	if cfg.PunchTimeout == 0 {
		cfg.PunchTimeout = schema.Duration(defaultPunchTimeout)
	}
	if cfg.MaxDatagramBytes == 0 {
		cfg.MaxDatagramBytes = defaultMaxDatagramBytes
	}
	if cfg.Scope == "" {
		cfg.Scope = model.ScopeNetwork
	}
	cfg.AnnounceAddresses = slices.Clone(cfg.AnnounceAddresses)
	cfg.DenyRemoteCIDRs = slices.Clone(cfg.DenyRemoteCIDRs)
	cfg.Tags = slices.Clone(cfg.Tags)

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
	if h != nil && p.logger == slog.Default() && h.Logger() != nil {
		p.logger = h.Logger()
	}
	p.mu.Unlock()
}

// Connector returns the CandidateConnector for discovery.udp_punch.
func (p *Plugin) Connector(handlerType string) (contract.CandidateConnector, bool) {
	if handlerType != PluginType {
		return nil, false
	}
	return &connector{plugin: p}, true
}

// Start registers signaling and event subscriptions, acquires a write handle on the configured
// SharedPacketSocket, and publishes a discovery.udp_punch candidate if local endpoints are known.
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
	instID := p.instanceID
	if instID == "" {
		instID = PluginType
	}
	logger := p.logger
	p.mu.Unlock()

	if h == nil {
		return errors.New("discovery.udp_punch: NetworkHost is not bound")
	}
	sock, ok := h.PacketSocket(cfg.Socket)
	if !ok || sock == nil {
		return fmt.Errorf("discovery.udp_punch: shared packet socket %q not found", cfg.Socket)
	}

	// Prefer direct SharedPacketSocket.WriteTo when supported by the runtime (PacketSocketWriter),
	// falling back to a never-matching write subscription so zero inbound packets are diverted.
	var primeWriter packetSocketWriter
	var primeSub contract.PacketSubscription
	if w, ok := sock.(packetSocketWriter); ok {
		primeWriter = w
	} else {
		sub, err := sock.Subscribe(instID+":prime", primeWriteSubPriority, func([]byte, contract.PacketAddr) bool {
			return false
		})
		if err != nil {
			return fmt.Errorf("discovery.udp_punch: subscribe to packet socket %q: %w", cfg.Socket, err)
		}
		primeSub = sub
		primeWriter = sub
	}

	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)

	unregSig := h.RegisterSignalHandler(PunchNamespace, p.handleSignal)
	evCh, unsubEv := h.SubscribeEvents(contract.EventCandidates, contract.EventObservedEndpoint)

	p.mu.Lock()
	p.started = true
	p.runCtx = runCtx
	p.cancel = cancel
	p.sock = sock
	p.primeWriter = primeWriter
	p.primeSub = primeSub
	p.unregSig = unregSig
	p.unsubEv = unsubEv
	if p.localCandAddrs == nil {
		p.localCandAddrs = make(map[string]string)
	}
	p.coordMu.Lock()
	if p.pendingReady == nil {
		p.pendingReady = make(map[string]pendingPunch)
	}
	if p.activeInitiator == nil {
		p.activeInitiator = make(map[model.NodeID]bool)
	}
	if p.activeResponder == nil {
		p.activeResponder = make(map[model.NodeID]bool)
	}
	if p.proposeSem == nil {
		p.proposeSem = make(chan struct{}, maxConcurrentProposals)
	}
	p.coordMu.Unlock()
	p.wg.Add(1)
	p.mu.Unlock()

	go p.eventLoop(runCtx, evCh)

	// Publish immediately if we already have configured or non-unspecified socket endpoints.
	p.refreshPublishedCandidate()

	if logger != nil {
		logger.Debug("udp_punch discovery started",
			"socket_id", cfg.Socket,
			"enable_punch", cfg.EnablePunch,
			"publish_candidate", cfg.PublishCandidate,
		)
	}
	return nil
}

// Stop gracefully stops the plugin, unregisters handlers, cancels active punch goroutines,
// and withdraws any published discovery.udp_punch candidate. Stop is idempotent.
func (p *Plugin) Stop(_ context.Context) error {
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
	primeSub := p.primeSub
	unregSig := p.unregSig
	unsubEv := p.unsubEv
	p.cancel = nil
	p.runCtx = nil
	p.sock = nil
	p.primeWriter = nil
	p.primeSub = nil
	p.unregSig = nil
	p.unsubEv = nil
	p.mu.Unlock()

	if unsubEv != nil {
		unsubEv()
	}
	if unregSig != nil {
		unregSig()
	}
	if cancel != nil {
		cancel()
	}
	if primeSub != nil {
		_ = primeSub.Close()
	}

	p.coordMu.Lock()
	pending := p.pendingReady
	p.pendingReady = make(map[string]pendingPunch)
	clear(p.activeInitiator)
	clear(p.activeResponder)
	p.coordMu.Unlock()

	for _, ent := range pending {
		select {
		case ent.ch <- punchResponse{ok: false, code: "closed"}:
		default:
		}
	}

	p.wg.Wait()

	p.publishMu.Lock()
	p.mu.Lock()
	withdrawID := p.publishedID
	p.publishedID = ""
	p.publishedKey = ""
	clear(p.localCandAddrs)
	p.observedAddrs = nil
	p.mu.Unlock()
	if h != nil && withdrawID != "" {
		h.WithdrawCandidate(withdrawID)
	}
	p.publishMu.Unlock()

	return nil
}

// Punch actively coordinates a bidirectional UDP hole punch with target and binds the resulting
// direct UDP link into the session (via AttachDynamicOutbound for the Initiator, or by priming
// the NAT pinhole and awaiting inbound link arrival for the Responder).
func (p *Plugin) Punch(ctx context.Context, target model.NodeID, peerAddrs []string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	p.mu.Lock()
	started := p.started
	cfg := p.cfg
	h := p.host
	runCtx := p.runCtx
	p.mu.Unlock()

	if !started || h == nil || runCtx == nil {
		return contract.ErrClosed
	}
	if !cfg.EnablePunch {
		return errors.New("discovery.udp_punch: hole punching is disabled")
	}
	localID := h.Local().NodeID
	if target == "" || target == localID {
		return fmt.Errorf("discovery.udp_punch: invalid target peer %q", target)
	}

	punchCtx, cancel := p.withPunchDeadline(ctx, runCtx, cfg.PunchTimeout.AsDuration())
	defer cancel()

	role := ElectRole(localID, target)
	if role == RoleInitiator {
		return p.runInitiatorAttach(punchCtx, target, peerAddrs, cfg.Socket, cfg.MaxDatagramBytes, false, 0, cfg.MaxRetries+1)
	}
	return p.runResponderTrigger(punchCtx, target, peerAddrs, cfg.Socket, true)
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
			case contract.EventCandidates:
				p.handleCandidateEvent(ev.Data)
			case contract.EventObservedEndpoint:
				if oe, ok := ev.Data.(contract.ObservedEndpointEvent); ok {
					p.handleObservedEndpoint(oe)
				}
			}
		}
	}
}

func (p *Plugin) handleCandidateEvent(data any) {
	p.mu.Lock()
	if !p.started || p.host == nil {
		p.mu.Unlock()
		return
	}
	localID := p.host.Local().NodeID
	socketID := p.cfg.Socket
	p.mu.Unlock()

	socketTag := "socket:" + socketID

	switch v := data.(type) {
	case model.Candidate:
		if v.TargetNode != "" && v.TargetNode != localID {
			return
		}
		if v.HandlerType != transportUDPType {
			return
		}
		if !slices.Contains(v.Tags, socketTag) {
			return
		}
		addr := extractAddressFromSpec(v.Spec)
		norm, ok := normalizeUDPEndpoint(addr)
		if !ok {
			return
		}
		p.mu.Lock()
		if !p.started {
			p.mu.Unlock()
			return
		}
		changed := p.localCandAddrs[v.ID] != norm
		p.localCandAddrs[v.ID] = norm
		p.mu.Unlock()
		if changed {
			p.refreshPublishedCandidate()
		}
	case string:
		if v == "" {
			return
		}
		p.mu.Lock()
		_, existed := p.localCandAddrs[v]
		if existed {
			delete(p.localCandAddrs, v)
		}
		p.mu.Unlock()
		if existed {
			p.refreshPublishedCandidate()
		}
	}
}

func (p *Plugin) handleObservedEndpoint(oe contract.ObservedEndpointEvent) {
	p.mu.Lock()
	if !p.started || p.host == nil || oe.Transport != "udp" || oe.SocketID != p.cfg.Socket {
		p.mu.Unlock()
		return
	}
	h := p.host
	logger := p.logger
	p.mu.Unlock()

	if oe.Endpoint.Kind != "" && oe.Endpoint.Kind != model.EndpointKindIP {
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
			logger.Debug("ignoring observed endpoint from non-anchor peer",
				"reporter", oe.Reporter, "socket_id", oe.SocketID)
		}
		return
	}

	ap, err := netip.ParseAddrPort(oe.Endpoint.Value)
	if err != nil || !ap.IsValid() || ap.Port() == 0 || isDisallowedStaticIP(ap.Addr()) {
		if logger != nil {
			logger.Debug("ignoring invalid udp observed endpoint",
				"reporter", oe.Reporter, "socket_id", oe.SocketID, "value", oe.Endpoint.Value)
		}
		return
	}
	norm := netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String()

	p.mu.Lock()
	if !p.started {
		p.mu.Unlock()
		return
	}
	updated := make([]string, 0, min(len(p.observedAddrs)+1, maxSignaledAddresses))
	updated = append(updated, norm)
	for _, existing := range p.observedAddrs {
		if existing != norm && len(updated) < maxSignaledAddresses {
			updated = append(updated, existing)
		}
	}
	changed := !slices.Equal(p.observedAddrs, updated)
	p.observedAddrs = updated
	p.mu.Unlock()
	if changed {
		p.refreshPublishedCandidate()
	}
}

func (p *Plugin) refreshPublishedCandidate() {
	p.publishMu.Lock()
	defer p.publishMu.Unlock()

	p.mu.Lock()
	if !p.started || p.host == nil || !p.cfg.PublishCandidate {
		p.mu.Unlock()
		return
	}
	cfg := p.cfg
	h := p.host
	sock := p.sock
	instID := p.instanceID
	if instID == "" {
		instID = PluginType
	}
	logger := p.logger
	prevID := p.publishedID
	prevKey := p.publishedKey
	p.mu.Unlock()

	addrs := p.localAddressesForSocket(cfg.Socket, sock)
	if len(addrs) == 0 {
		if prevID != "" {
			p.mu.Lock()
			p.publishedID = ""
			p.publishedKey = ""
			p.mu.Unlock()
			h.WithdrawCandidate(prevID)
		}
		return
	}

	spec := DialSpec{Address: addrs[0]}
	if len(addrs) > 1 {
		spec.Addresses = addrs[1:]
	}
	specBytes, err := json.Marshal(spec)
	if err != nil {
		return
	}

	localID := h.Local().NodeID
	newID := deriveCandidateID(localID, cfg.Socket, specBytes)
	newKey := string(specBytes)
	if prevID == newID && prevKey == newKey {
		return
	}

	p.mu.Lock()
	if !p.started {
		p.mu.Unlock()
		return
	}
	p.publishedID = newID
	p.publishedKey = newKey
	p.mu.Unlock()

	if prevID != "" && prevID != newID {
		h.WithdrawCandidate(prevID)
	}

	tags := buildCandidateTags(cfg.Socket, cfg.Tags)
	scope := cfg.Scope
	if scope == "" {
		scope = model.ScopeNetwork
	}
	h.PublishCandidate(model.Candidate{
		ID:           newID,
		TargetNode:   localID,
		SourcePlugin: instID,
		HandlerType:  PluginType,
		Spec:         specBytes,
		Priority:     cfg.Priority,
		IsRelay:      false,
		CostWeight:   cfg.CostWeight,
		Tags:         tags,
		Scope:        scope,
		IssuedAt:     time.Now(),
	})

	if logger != nil {
		logger.Debug("published discovery.udp_punch candidate",
			"socket_id", cfg.Socket,
			"addresses", addrs,
			"candidate_id", newID,
		)
	}
}

func (p *Plugin) localAddressesForSocket(socketID string, sock contract.SharedPacketSocket) []string {
	p.mu.Lock()
	cfg := p.cfg
	var candAddrs []string
	if socketID == cfg.Socket {
		candAddrs = make([]string, 0, len(p.localCandAddrs))
		for _, a := range p.localCandAddrs {
			candAddrs = append(candAddrs, a)
		}
		slices.Sort(candAddrs)
	}
	obsAddrs := slices.Clone(p.observedAddrs)
	p.mu.Unlock()

	var out []string
	for _, a := range cfg.AnnounceAddresses {
		out = appendUniqueValidAddr(out, a)
	}
	for _, a := range candAddrs {
		out = appendUniqueValidAddr(out, a)
	}
	if socketID == cfg.Socket {
		for _, a := range obsAddrs {
			out = appendUniqueValidAddr(out, a)
		}
	}
	if sock != nil {
		ep := sock.LocalEndpoint()
		if ep.Kind == model.EndpointKindIP {
			if ap, ok := ep.TryAddrPort(); ok && ap.Port() != 0 && !ap.Addr().Unmap().IsUnspecified() {
				out = appendUniqueValidAddr(out, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String())
			}
		}
	}
	return out
}

func (p *Plugin) gatherPeerAddresses(h contract.NetworkHost, target model.NodeID, deny schema.CIDRList, priorityLists ...[]string) []string {
	var raw []string
	for _, list := range priorityLists {
		for _, a := range list {
			raw = appendUniqueValidAddr(raw, a)
		}
	}
	if h != nil {
		for _, cand := range h.RemoteCandidates(target) {
			switch cand.HandlerType {
			case transportUDPType:
				if addr := extractAddressFromSpec(cand.Spec); addr != "" {
					raw = appendUniqueValidAddr(raw, addr)
				}
			case PluginType:
				var ds DialSpec
				if err := json.Unmarshal(cand.Spec, &ds); err == nil {
					for _, a := range ds.AllAddresses() {
						raw = appendUniqueValidAddr(raw, a)
					}
				}
			}
		}
	}
	return filterRemoteAddresses(raw, deny)
}

// --- Signaling ---

func (p *Plugin) handleSignal(_ context.Context, msg contract.SignalMessage) {
	var sig punchSignal
	if err := json.Unmarshal(msg.Payload, &sig); err != nil {
		return
	}
	if msg.From == "" || sig.PunchID == "" {
		return
	}

	switch sig.Type {
	case sigPunchPropose:
		p.onPunchPropose(msg.From, sig)
	case sigPunchReady:
		p.resolvePendingPunch(msg.From, sig.PunchID, punchResponse{
			ok:          true,
			role:        sig.Role,
			addresses:   sanitizeAddresses(sig.Addresses),
			syncDelayMs: sig.SyncDelayMs,
		})
	case sigPunchReject:
		p.resolvePendingPunch(msg.From, sig.PunchID, punchResponse{
			ok:   false,
			code: sig.Code,
		})
	}
}

func (p *Plugin) resolvePendingPunch(from model.NodeID, punchID string, resp punchResponse) {
	p.coordMu.Lock()
	ent, ok := p.pendingReady[punchID]
	if !ok || ent.peer != from {
		p.coordMu.Unlock()
		return
	}
	delete(p.pendingReady, punchID)
	p.coordMu.Unlock()

	if ent.ch != nil {
		select {
		case ent.ch <- resp:
		default:
		}
	}
}

func (p *Plugin) onPunchPropose(from model.NodeID, sig punchSignal) {
	p.mu.Lock()
	if !p.started || p.host == nil || p.runCtx == nil || p.runCtx.Err() != nil {
		p.mu.Unlock()
		return
	}
	cfg := p.cfg
	h := p.host
	runCtx := p.runCtx
	sock := p.sock
	primeWriter := p.primeWriter
	logger := p.logger
	sem := p.proposeSem
	if sem == nil {
		p.mu.Unlock()
		return
	}
	select {
	case sem <- struct{}{}:
	default:
		p.mu.Unlock()
		if logger != nil {
			logger.Warn("dropping punch_propose: concurrent worker limit reached",
				"peer", from, "punch_id", sig.PunchID, "limit", cap(sem))
		}
		return
	}
	p.wg.Add(1)
	p.mu.Unlock()

	go func() {
		defer func() {
			<-sem
			p.wg.Done()
		}()

		localID := h.Local().NodeID
		if from == localID {
			return
		}
		if !cfg.EnablePunch {
			_ = p.sendPunchSignal(runCtx, h, from, punchSignal{
				Type:    sigPunchReject,
				PunchID: sig.PunchID,
				Code:    "disabled",
			})
			return
		}
		if sock == nil || primeWriter == nil {
			_ = p.sendPunchSignal(runCtx, h, from, punchSignal{
				Type:    sigPunchReject,
				PunchID: sig.PunchID,
				Code:    "no_socket",
			})
			return
		}

		peerAddrs := p.gatherPeerAddresses(h, from, cfg.DenyRemoteCIDRs, sanitizeAddresses(sig.Addresses))
		localAddrs := p.localAddressesForSocket(cfg.Socket, sock)
		role := ElectRole(localID, from)

		if logger != nil {
			logger.Debug("received punch_propose",
				"peer", from,
				"punch_id", sig.PunchID,
				"attempt", sig.Attempt,
				"role", role,
				"peer_addrs", peerAddrs,
				"local_addrs", localAddrs,
			)
		}

		if role == RoleResponder {
			if !p.tryClaimResponder(from) {
				if logger != nil {
					logger.Debug("rejecting concurrent responder punch_propose: peer already priming",
						"peer", from, "punch_id", sig.PunchID)
				}
				_ = p.sendPunchSignal(runCtx, h, from, punchSignal{
					Type:    sigPunchReject,
					PunchID: sig.PunchID,
					Code:    "busy",
				})
				return
			}
			defer p.releaseResponder(from)

			// Responder opens its NAT pinhole BEFORE sending punch_ready by emitting the first
			// PRIME packet synchronously, then continues the remaining burst.
			if len(peerAddrs) > 0 {
				p.emitPrimeOnce(sock, primeWriter, peerAddrs, cfg.DenyRemoteCIDRs)
			}
			_ = p.sendPunchSignal(runCtx, h, from, punchSignal{
				Type:        sigPunchReady,
				PunchID:     sig.PunchID,
				Attempt:     sig.Attempt,
				Role:        RoleResponder,
				Addresses:   localAddrs,
				SyncDelayMs: cfg.SyncDelay.AsDuration().Milliseconds(),
			})
			if len(peerAddrs) > 0 && cfg.PrimeBurstCount > 1 {
				interval := cfg.PrimeBurstInterval.AsDuration()
				p.emitPrimeBurst(runCtx, sock, primeWriter, peerAddrs, cfg.DenyRemoteCIDRs, cfg.PrimeBurstCount-1, interval, true)
			}
			return
		}

		// Local is elected Initiator: reply punch_ready so Responder starts/refreshes PRIME burst.
		_ = p.sendPunchSignal(runCtx, h, from, punchSignal{
			Type:        sigPunchReady,
			PunchID:     sig.PunchID,
			Attempt:     sig.Attempt,
			Role:        RoleInitiator,
			Addresses:   localAddrs,
			SyncDelayMs: cfg.SyncDelay.AsDuration().Milliseconds(),
		})

		if len(peerAddrs) == 0 {
			return
		}
		if hasActiveDirectUDPLink(h, from) {
			return
		}

		// Deduplicate against any concurrent Initiator punch (e.g., Connector.Connect already in flight).
		if !p.tryClaimInitiator(from) {
			return
		}
		defer p.releaseInitiator(from)

		punchCtx, cancel := p.withPunchDeadline(runCtx, runCtx, cfg.PunchTimeout.AsDuration())
		defer cancel()

		remoteSync := time.Duration(max(sig.SyncDelayMs, 0)) * time.Millisecond
		if err := p.initiatorDialAndAttach(punchCtx, from, peerAddrs, cfg.Socket, cfg.MaxDatagramBytes, remoteSync); err != nil {
			if logger != nil && runCtx.Err() == nil {
				logger.Debug("initiator punch attach failed after responder proposal",
					"peer", from,
					"punch_id", sig.PunchID,
					"err", err,
				)
			}
		}
	}()
}

// --- Connector ---

type connector struct {
	plugin *Plugin
}

func (c *connector) Connect(ctx context.Context, target model.NodeID, rawSpec any, rawLocal any) (contract.RawLink, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var spec DialSpec
	if rawSpec != nil {
		switch v := rawSpec.(type) {
		case *DialSpec:
			if v != nil {
				spec = *v
			}
		case DialSpec:
			spec = v
		default:
			return nil, fmt.Errorf("discovery.udp_punch: unexpected dial spec type %T", rawSpec)
		}
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}

	localOpts := *DefaultLocalOptions()
	if rawLocal != nil {
		switch v := rawLocal.(type) {
		case *LocalOptions:
			if v != nil {
				localOpts = *v
			}
		case LocalOptions:
			localOpts = v
		default:
			return nil, fmt.Errorf("discovery.udp_punch: unexpected local options type %T", rawLocal)
		}
	}
	if err := localOpts.Validate(); err != nil {
		return nil, err
	}

	p := c.plugin
	p.mu.Lock()
	started := p.started
	cfg := p.cfg
	h := p.host
	runCtx := p.runCtx
	p.mu.Unlock()

	if !started || h == nil || runCtx == nil {
		return nil, contract.ErrClosed
	}
	if !cfg.EnablePunch {
		return nil, errors.New("discovery.udp_punch: hole punching is disabled")
	}

	localID := h.Local().NodeID
	if target == "" || target == localID {
		return nil, fmt.Errorf("discovery.udp_punch: invalid target node %q", target)
	}

	socketID := cfg.Socket
	if localOpts.Socket != "" {
		socketID = localOpts.Socket
	}
	maxDatagram := cfg.MaxDatagramBytes
	if localOpts.MaxDatagramBytes > 0 {
		maxDatagram = localOpts.MaxDatagramBytes
	}

	punchCtx, cancel := p.withPunchDeadline(ctx, runCtx, cfg.PunchTimeout.AsDuration())
	defer cancel()

	role := ElectRole(localID, target)
	if role == RoleResponder {
		_ = p.runResponderTrigger(punchCtx, target, spec.AllAddresses(), socketID, true)
		return nil, ErrDelegatedToInitiator
	}

	// Initiator role: coordinate signaling, prime local pinhole, wait sync_delay, dial transport.udp.
	if !p.tryClaimInitiator(target) {
		return nil, fmt.Errorf("discovery.udp_punch: initiator punch already in progress for %s", target)
	}
	defer p.releaseInitiator(target)

	sock, sub, cleanupSub, err := p.borrowSocketWriter(h, socketID)
	if err != nil {
		return nil, err
	}
	defer cleanupSub()

	peerAddrs, remoteSync, err := p.exchangeProposal(punchCtx, h, target, sock, socketID, spec.AllAddresses())
	if err != nil {
		return nil, err
	}

	targetAddr, err := pickResolvableAllowedAddr(sock, peerAddrs, cfg.DenyRemoteCIDRs)
	if err != nil {
		return nil, err
	}

	// Open Initiator's own NAT pinhole before dialing.
	p.emitPrimeOnce(sock, sub, peerAddrs, cfg.DenyRemoteCIDRs)

	syncDelay := computeSyncDelay(cfg.SyncDelay.AsDuration(), remoteSync, cfg.PunchTimeout.AsDuration())
	if err := sleepContext(punchCtx, syncDelay); err != nil {
		return nil, err
	}

	link, err := p.dialTransportUDP(punchCtx, h, target, targetAddr, socketID, maxDatagram)
	if err != nil {
		return nil, err
	}
	p.logInfo("udp hole punch initiator dialed shared transport.udp link",
		"peer", target,
		"socket_id", socketID,
		"target_addr", targetAddr,
	)
	return link, nil
}

// --- Coordinated Punch Flows ---

func (p *Plugin) runInitiatorAttach(
	ctx context.Context,
	target model.NodeID,
	hintAddrs []string,
	socketID string,
	maxDatagram int,
	alreadyClaimed bool,
	initialRemoteSync time.Duration,
	maxRounds int,
) error {
	if !alreadyClaimed {
		if !p.tryClaimInitiator(target) {
			return fmt.Errorf("discovery.udp_punch: initiator punch already in progress for %s", target)
		}
		defer p.releaseInitiator(target)
	}

	p.mu.Lock()
	cfg := p.cfg
	h := p.host
	p.mu.Unlock()
	if h == nil {
		return contract.ErrClosed
	}

	if maxRounds <= 0 {
		return errors.New("discovery.udp_punch: no remaining punch attempts")
	}

	sock, sub, cleanupSub, err := p.borrowSocketWriter(h, socketID)
	if err != nil {
		return err
	}
	defer cleanupSub()

	var lastErr error
	for round := 0; round < maxRounds; round++ {
		if err := ctx.Err(); err != nil {
			return err
		}

		peerAddrs, remoteSync, err := p.exchangeProposalSingle(ctx, h, target, sock, socketID, hintAddrs, round+1)
		if err != nil {
			lastErr = err
			if isFatalRejectError(err) {
				return err
			}
			continue
		}
		if remoteSync == 0 {
			remoteSync = initialRemoteSync
		}

		// Prime Initiator's own NAT pinhole.
		p.emitPrimeOnce(sock, sub, peerAddrs, cfg.DenyRemoteCIDRs)

		syncDelay := computeSyncDelay(cfg.SyncDelay.AsDuration(), remoteSync, cfg.PunchTimeout.AsDuration())
		if err := sleepContext(ctx, syncDelay); err != nil {
			return err
		}

		if err := p.dialAndAttachAny(ctx, h, target, sock, peerAddrs, cfg.DenyRemoteCIDRs, socketID, maxDatagram); err == nil {
			return nil
		} else {
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("discovery.udp_punch: punch failed")
	}
	return lastErr
}

func (p *Plugin) initiatorDialAndAttach(
	ctx context.Context,
	target model.NodeID,
	initialPeerAddrs []string,
	socketID string,
	maxDatagram int,
	remoteSync time.Duration,
) error {
	p.mu.Lock()
	cfg := p.cfg
	h := p.host
	p.mu.Unlock()
	if h == nil {
		return contract.ErrClosed
	}

	sock, sub, cleanupSub, err := p.borrowSocketWriter(h, socketID)
	if err != nil {
		return err
	}
	defer cleanupSub()

	// Attempt 0: Responder already proposed and will prime on receiving our punch_ready.
	p.emitPrimeOnce(sock, sub, initialPeerAddrs, cfg.DenyRemoteCIDRs)

	syncDelay := computeSyncDelay(cfg.SyncDelay.AsDuration(), remoteSync, cfg.PunchTimeout.AsDuration())
	if err := sleepContext(ctx, syncDelay); err != nil {
		return err
	}

	if err := p.dialAndAttachAny(ctx, h, target, sock, initialPeerAddrs, cfg.DenyRemoteCIDRs, socketID, maxDatagram); err == nil {
		return nil
	} else if cfg.MaxRetries <= 0 || ctx.Err() != nil {
		return err
	}

	// Retry rounds: at most cfg.MaxRetries additional attempts (total attempts = MaxRetries + 1).
	return p.runInitiatorAttach(ctx, target, initialPeerAddrs, socketID, maxDatagram, true, remoteSync, cfg.MaxRetries)
}

func (p *Plugin) dialAndAttachAny(
	ctx context.Context,
	h contract.NetworkHost,
	target model.NodeID,
	sock contract.SharedPacketSocket,
	peerAddrs []string,
	deny schema.CIDRList,
	socketID string,
	maxDatagram int,
) error {
	p.mu.Lock()
	instID := p.instanceID
	if instID == "" {
		instID = PluginType
	}
	p.mu.Unlock()

	var lastErr error
	for _, addr := range peerAddrs {
		if err := ctx.Err(); err != nil {
			return err
		}
		dst, dialAddr, err := resolveAllowedAddr(sock, addr, deny)
		if err != nil {
			lastErr = err
			continue
		}
		_ = dst
		link, err := p.dialTransportUDP(ctx, h, target, dialAddr, socketID, maxDatagram)
		if err != nil {
			lastErr = err
			continue
		}
		candID := derivePunchLinkCandidateID(target, socketID, dialAddr)
		if err := h.AttachDynamicOutbound(ctx, target, candID, link); err != nil {
			_ = link.Close()
			lastErr = err
			p.logDebug("udp hole punch AttachDynamicOutbound attempt failed",
				"peer", target,
				"socket_id", socketID,
				"target_addr", dialAddr,
				"err", err,
			)
			continue
		}
		p.logInfo("udp hole punch succeeded and bound direct UDP link",
			"peer", target,
			"socket_id", socketID,
			"target_addr", dialAddr,
			"plugin_id", instID,
		)
		return nil
	}
	if lastErr == nil {
		lastErr = errors.New("discovery.udp_punch: no resolvable allowed peer UDP addresses")
	}
	return lastErr
}

func (p *Plugin) runResponderTrigger(
	ctx context.Context,
	target model.NodeID,
	hintAddrs []string,
	socketID string,
	waitForLink bool,
) error {
	p.mu.Lock()
	cfg := p.cfg
	h := p.host
	p.mu.Unlock()
	if h == nil {
		return contract.ErrClosed
	}

	sock, sub, cleanupSub, err := p.borrowSocketWriter(h, socketID)
	if err != nil {
		return err
	}
	defer cleanupSub()

	var evCh <-chan contract.RuntimeEvent
	var unsub func()
	if waitForLink {
		evCh, unsub = h.SubscribeEvents(contract.EventLinkUp)
		defer unsub()
	}

	// If peer addresses are already known (e.g. from Candidate.Spec), start opening pinhole immediately.
	knownPeerAddrs := p.gatherPeerAddresses(h, target, cfg.DenyRemoteCIDRs, hintAddrs)
	if len(knownPeerAddrs) > 0 {
		p.emitPrimeOnce(sock, sub, knownPeerAddrs, cfg.DenyRemoteCIDRs)
	}

	peerAddrs, _, err := p.exchangeProposal(ctx, h, target, sock, socketID, hintAddrs)
	if err != nil {
		return err
	}

	// Emit full PRIME burst to Initiator's addresses to open/keep Responder's NAT pinhole open.
	if len(peerAddrs) > 0 {
		p.emitPrimeBurst(ctx, sock, sub, peerAddrs, cfg.DenyRemoteCIDRs, cfg.PrimeBurstCount, cfg.PrimeBurstInterval.AsDuration(), false)
	}

	if !waitForLink {
		return nil
	}
	if hasActiveDirectUDPLink(h, target) {
		return nil
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case ev, ok := <-evCh:
			if !ok {
				return contract.ErrClosed
			}
			if ev.Peer == target && hasActiveDirectUDPLink(h, target) {
				return nil
			}
		}
	}
}

func (p *Plugin) exchangeProposal(
	ctx context.Context,
	h contract.NetworkHost,
	target model.NodeID,
	sock contract.SharedPacketSocket,
	socketID string,
	hintAddrs []string,
) ([]string, time.Duration, error) {
	p.mu.Lock()
	maxRetries := p.cfg.MaxRetries
	p.mu.Unlock()

	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		addrs, remoteSync, err := p.exchangeProposalSingle(ctx, h, target, sock, socketID, hintAddrs, attempt+1)
		if err == nil {
			return addrs, remoteSync, nil
		}
		lastErr = err
		if isFatalRejectError(err) {
			return nil, 0, err
		}
	}
	if lastErr == nil {
		lastErr = context.DeadlineExceeded
	}
	return nil, 0, lastErr
}

type punchRejectError struct {
	code string
}

func (e *punchRejectError) Error() string {
	return fmt.Sprintf("discovery.udp_punch: peer rejected punch (%s)", e.code)
}

func isFatalRejectError(err error) bool {
	var re *punchRejectError
	if !errors.As(err, &re) {
		return false
	}
	return re.code != "busy"
}

func (p *Plugin) exchangeProposalSingle(
	ctx context.Context,
	h contract.NetworkHost,
	target model.NodeID,
	sock contract.SharedPacketSocket,
	socketID string,
	hintAddrs []string,
	attempt int,
) ([]string, time.Duration, error) {
	p.mu.Lock()
	cfg := p.cfg
	p.mu.Unlock()

	punchID, err := newPunchID()
	if err != nil {
		return nil, 0, err
	}
	respCh := make(chan punchResponse, 1)

	p.coordMu.Lock()
	p.pendingReady[punchID] = pendingPunch{peer: target, ch: respCh}
	p.coordMu.Unlock()

	defer func() {
		p.coordMu.Lock()
		delete(p.pendingReady, punchID)
		p.coordMu.Unlock()
	}()

	localAddrs := p.localAddressesForSocket(socketID, sock)
	sigTimeout := cfg.SignalTimeout.AsDuration()
	if sigTimeout <= 0 {
		sigTimeout = defaultSignalTimeout
	}

	sendCtx, sendCancel := context.WithTimeout(ctx, sigTimeout)
	err = p.sendPunchSignal(sendCtx, h, target, punchSignal{
		Type:        sigPunchPropose,
		PunchID:     punchID,
		Attempt:     attempt,
		Addresses:   localAddrs,
		SyncDelayMs: cfg.SyncDelay.AsDuration().Milliseconds(),
	})
	sendCancel()
	if err != nil {
		return nil, 0, err
	}

	timer := time.NewTimer(sigTimeout)
	defer timer.Stop()

	select {
	case resp := <-respCh:
		if !resp.ok {
			if resp.code == "closed" {
				return nil, 0, contract.ErrClosed
			}
			return nil, 0, &punchRejectError{code: resp.code}
		}
		merged := p.gatherPeerAddresses(h, target, cfg.DenyRemoteCIDRs, resp.addresses, hintAddrs)
		if len(merged) == 0 {
			return nil, 0, errors.New("discovery.udp_punch: peer reported no allowed usable UDP addresses")
		}
		return merged, time.Duration(max(resp.syncDelayMs, 0)) * time.Millisecond, nil
	case <-timer.C:
		return nil, 0, context.DeadlineExceeded
	case <-ctx.Done():
		return nil, 0, ctx.Err()
	}
}

// --- Shared Socket Priming & transport.udp Dialing ---

func (p *Plugin) borrowSocketWriter(h contract.NetworkHost, socketID string) (contract.SharedPacketSocket, packetSocketWriter, func(), error) {
	p.mu.Lock()
	if socketID == p.cfg.Socket && p.sock != nil && p.primeWriter != nil {
		sock, writer := p.sock, p.primeWriter
		p.mu.Unlock()
		return sock, writer, func() {}, nil
	}
	instID := p.instanceID
	if instID == "" {
		instID = PluginType
	}
	p.mu.Unlock()

	sock, ok := h.PacketSocket(socketID)
	if !ok || sock == nil {
		return nil, nil, nil, fmt.Errorf("discovery.udp_punch: shared packet socket %q not found", socketID)
	}
	if w, ok := sock.(packetSocketWriter); ok {
		return sock, w, func() {}, nil
	}
	sub, err := sock.Subscribe(instID+":prime:"+socketID, primeWriteSubPriority, func([]byte, contract.PacketAddr) bool {
		return false
	})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("discovery.udp_punch: subscribe to packet socket %q: %w", socketID, err)
	}
	return sock, sub, func() { _ = sub.Close() }, nil
}

func (p *Plugin) emitPrimeOnce(sock contract.SharedPacketSocket, writer packetSocketWriter, addrs []string, deny schema.CIDRList) {
	if sock == nil || writer == nil || len(addrs) == 0 {
		return
	}
	for _, addr := range addrs {
		dst, _, err := resolveAllowedAddr(sock, addr, deny)
		if err != nil {
			p.logDebug("skipping PRIME to disallowed or unresolvable address", "remote", addr, "err", err)
			continue
		}
		pkt, err := BuildPrimePacket()
		if err != nil {
			continue
		}
		_, _ = writer.WriteTo(pkt, dst)
	}
}

func (p *Plugin) emitPrimeBurst(
	ctx context.Context,
	sock contract.SharedPacketSocket,
	writer packetSocketWriter,
	addrs []string,
	deny schema.CIDRList,
	count int,
	interval time.Duration,
	leadDelay bool,
) {
	if sock == nil || writer == nil || count <= 0 || len(addrs) == 0 {
		return
	}
	resolved := make([]contract.PacketAddr, 0, len(addrs))
	for _, addr := range addrs {
		if dst, _, err := resolveAllowedAddr(sock, addr, deny); err == nil {
			resolved = append(resolved, dst)
		} else {
			p.logDebug("skipping PRIME burst target: disallowed or unresolvable", "remote", addr, "err", err)
		}
	}
	if len(resolved) == 0 {
		return
	}

	for i := 0; i < count; i++ {
		if (leadDelay || i > 0) && interval > 0 {
			if err := sleepContext(ctx, interval); err != nil {
				return
			}
		}
		if ctx.Err() != nil {
			return
		}
		for _, dst := range resolved {
			pkt, err := BuildPrimePacket()
			if err != nil {
				continue
			}
			_, _ = writer.WriteTo(pkt, dst)
		}
	}
}

func (p *Plugin) dialTransportUDP(
	ctx context.Context,
	h contract.NetworkHost,
	target model.NodeID,
	addr string,
	socketID string,
	maxDatagramBytes int,
) (contract.RawLink, error) {
	specJSON, localJSON, localPayload, err := encodeUDPDialJSON(addr, socketID, maxDatagramBytes)
	if err != nil {
		return nil, err
	}

	// Prefer NetworkHost's JSONConnectorDialer when implemented (uses the engine's registry
	// directly without cross-plugin imports).
	if dialer, ok := h.(jsonConnectorDialer); ok {
		return dialer.DialConnectorJSON(ctx, transportUDPType, target, specJSON, localJSON)
	}

	conn, ok := h.Connector(transportUDPType)
	if !ok || conn == nil {
		return nil, fmt.Errorf("discovery.udp_punch: connector %q is not available", transportUDPType)
	}
	dialSpec, localOpts, err := decodeUDPDialArgs(specJSON, localJSON, addr, localPayload)
	if err != nil {
		return nil, err
	}
	return conn.Connect(ctx, target, dialSpec, localOpts)
}

func encodeUDPDialJSON(addr, socketID string, maxDatagramBytes int) (json.RawMessage, json.RawMessage, map[string]any, error) {
	specJSON, err := json.Marshal(struct {
		Address string `json:"address"`
	}{Address: addr})
	if err != nil {
		return nil, nil, nil, err
	}

	localPayload := map[string]any{}
	if socketID != "" {
		localPayload["socket"] = socketID
	}
	if maxDatagramBytes > 0 {
		localPayload["max_datagram_bytes"] = maxDatagramBytes
	}
	localJSON, err := json.Marshal(localPayload)
	if err != nil {
		return nil, nil, nil, err
	}
	return specJSON, localJSON, localPayload, nil
}

// decodeUDPDialArgs constructs transport.udp's DialSpec and LocalOptions via registry.Default()
// without importing plugins/transport/udp (preserving zero cross-plugin imports per 05 §2.3).
func decodeUDPDialArgs(specJSON, localJSON json.RawMessage, addr string, localPayload map[string]any) (any, any, error) {
	_, connSpec, ok := registry.Default().Connector(transportUDPType)
	if ok && connSpec.NewDialSpec != nil && connSpec.NewLocalOptions != nil {
		ds := connSpec.NewDialSpec()
		if err := json.Unmarshal(specJSON, ds); err != nil {
			return nil, nil, fmt.Errorf("discovery.udp_punch: decode %s dial spec: %w", transportUDPType, err)
		}
		if v, ok := ds.(contract.Validator); ok {
			if err := v.Validate(); err != nil {
				return nil, nil, err
			}
		}

		lo := connSpec.NewLocalOptions()
		if err := json.Unmarshal(localJSON, lo); err != nil {
			return nil, nil, fmt.Errorf("discovery.udp_punch: decode %s local options: %w", transportUDPType, err)
		}
		if v, ok := lo.(contract.Validator); ok {
			if err := v.Validate(); err != nil {
				return nil, nil, err
			}
		}
		return ds, lo, nil
	}

	// Fallback for isolated unit tests using a mock Connector("transport.udp") without registering transport.udp.
	return map[string]any{"address": addr}, localPayload, nil
}

// --- Helpers ---

func (p *Plugin) sendPunchSignal(ctx context.Context, h contract.NetworkHost, target model.NodeID, sig punchSignal) error {
	if h == nil || target == "" {
		return contract.ErrNoSession
	}
	payload, err := json.Marshal(sig)
	if err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return h.SendSignal(ctx, target, PunchNamespace, payload)
}

func (p *Plugin) tryClaimInitiator(peer model.NodeID) bool {
	p.coordMu.Lock()
	defer p.coordMu.Unlock()
	if p.activeInitiator[peer] {
		return false
	}
	p.activeInitiator[peer] = true
	return true
}

func (p *Plugin) releaseInitiator(peer model.NodeID) {
	p.coordMu.Lock()
	delete(p.activeInitiator, peer)
	p.coordMu.Unlock()
}

func (p *Plugin) tryClaimResponder(peer model.NodeID) bool {
	p.coordMu.Lock()
	defer p.coordMu.Unlock()
	if p.activeResponder[peer] {
		return false
	}
	p.activeResponder[peer] = true
	return true
}

func (p *Plugin) releaseResponder(peer model.NodeID) {
	p.coordMu.Lock()
	delete(p.activeResponder, peer)
	p.coordMu.Unlock()
}

func (p *Plugin) withPunchDeadline(parent, runCtx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	var ctx context.Context
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(parent, timeout)
	} else {
		ctx, cancel = context.WithCancel(parent)
	}
	if runCtx != nil && runCtx != parent {
		stopLink := context.AfterFunc(runCtx, cancel)
		origCancel := cancel
		cancel = func() {
			stopLink()
			origCancel()
		}
	}
	return ctx, cancel
}

func (p *Plugin) logDebug(msg string, args ...any) {
	p.mu.Lock()
	l := p.logger
	p.mu.Unlock()
	if l != nil {
		l.Debug(msg, args...)
	}
}

func (p *Plugin) logInfo(msg string, args ...any) {
	p.mu.Lock()
	l := p.logger
	p.mu.Unlock()
	if l != nil {
		l.Info(msg, args...)
	}
}

func hasActiveDirectUDPLink(h contract.NetworkHost, peer model.NodeID) bool {
	if h == nil || peer == "" {
		return false
	}
	for _, sess := range h.Sessions() {
		if sess.Peer.NodeID != peer {
			continue
		}
		for _, l := range sess.Links {
			if l.State != contract.LinkActive && l.State != contract.LinkWarmingUp {
				continue
			}
			if l.Meta == nil {
				continue
			}
			if l.Meta.Capabilities().IsRelay {
				continue
			}
			if l.Meta.Local().Transport == "udp" || l.Meta.EffectiveRemote().Transport == "udp" {
				return true
			}
		}
	}
	return false
}

func resolveAllowedAddr(sock contract.SharedPacketSocket, rawAddr string, deny schema.CIDRList) (contract.PacketAddr, string, error) {
	norm, ok := normalizeUDPEndpoint(rawAddr)
	if !ok {
		return nil, "", fmt.Errorf("discovery.udp_punch: disallowed UDP endpoint %q", rawAddr)
	}
	if ap, err := netip.ParseAddrPort(norm); err == nil {
		if isDeniedRemoteIP(ap.Addr(), deny) {
			return nil, "", fmt.Errorf("discovery.udp_punch: remote endpoint %q blocked by deny_remote_cidrs", norm)
		}
	}
	dst, err := sock.ResolveAddr(endpointForHostPort(norm))
	if err != nil {
		return nil, "", err
	}
	if dst == nil {
		return nil, "", fmt.Errorf("discovery.udp_punch: resolved nil PacketAddr for %q", norm)
	}
	ep := dst.Endpoint()
	if ip, ok := ep.TryAddr(); ok {
		if isDeniedRemoteIP(ip, deny) {
			return nil, "", fmt.Errorf("discovery.udp_punch: resolved remote endpoint %q (%s) blocked by deny_remote_cidrs", norm, ip)
		}
	} else if ap, err := netip.ParseAddrPort(ep.Value); err == nil {
		if isDeniedRemoteIP(ap.Addr(), deny) {
			return nil, "", fmt.Errorf("discovery.udp_punch: resolved remote endpoint %q (%s) blocked by deny_remote_cidrs", norm, ap.Addr())
		}
	} else if ip, err := netip.ParseAddr(ep.Value); err == nil {
		if isDeniedRemoteIP(ip, deny) {
			return nil, "", fmt.Errorf("discovery.udp_punch: resolved remote endpoint %q (%s) blocked by deny_remote_cidrs", norm, ip)
		}
	}
	if ap, ok := ep.TryAddrPort(); ok && ap.Port() != 0 && !isDisallowedStaticIP(ap.Addr()) {
		return dst, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String(), nil
	}
	return dst, norm, nil
}

func pickResolvableAllowedAddr(sock contract.SharedPacketSocket, addrs []string, deny schema.CIDRList) (string, error) {
	var lastErr error
	for _, addr := range addrs {
		if _, dialAddr, err := resolveAllowedAddr(sock, addr, deny); err == nil {
			return dialAddr, nil
		} else {
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("discovery.udp_punch: no allowed candidate UDP addresses available")
	}
	return "", lastErr
}

func computeSyncDelay(localDelay, remoteDelay, punchTimeout time.Duration) time.Duration {
	d := max(localDelay, remoteDelay)
	if d < 0 {
		d = 0
	}
	if punchTimeout > 0 {
		capDelay := punchTimeout / 2
		if d > capDelay {
			d = capDelay
		}
	}
	return d
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func sanitizeAddresses(raw []string) []string {
	var out []string
	for _, a := range raw {
		out = appendUniqueValidAddr(out, a)
	}
	return out
}

func extractAddressFromSpec(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var obj struct {
		Address string `json:"address"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return ""
	}
	return obj.Address
}

func buildCandidateTags(socketID string, extra []string) []string {
	tags := []string{"udp_punch", "socket:" + socketID}
	for _, t := range extra {
		if t == "" || slices.Contains(tags, t) {
			continue
		}
		tags = append(tags, t)
	}
	return tags
}

func newPunchID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func deriveCandidateID(target model.NodeID, socketID string, spec []byte) string {
	h := sha256.New()
	h.Write([]byte(target))
	h.Write([]byte{'|'})
	h.Write([]byte(PluginType))
	h.Write([]byte{'|'})
	h.Write([]byte(socketID))
	h.Write([]byte{'|'})
	h.Write(spec)
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:8])
}

func derivePunchLinkCandidateID(target model.NodeID, socketID, addr string) string {
	h := sha256.New()
	h.Write([]byte(target))
	h.Write([]byte("|punch_link|"))
	h.Write([]byte(socketID))
	h.Write([]byte{'|'})
	h.Write([]byte(addr))
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:8])
}
