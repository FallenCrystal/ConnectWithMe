package stun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
)

func init() {
	registry.Register(contract.PluginSpec{
		Type:      PluginType,
		Category:  contract.CategoryDiscovery,
		Summary:   "RFC 5389 STUN UDP reflexive address discovery over shared packet sockets",
		NewConfig: func() any { return DefaultConfig() },
		NewPlugin: func() contract.Plugin { return New() },
	})
}

type stunResponse struct {
	data []byte
	from contract.PacketAddr
}

type publishedCandidate struct {
	id   string
	addr netip.AddrPort
}

// Plugin implements contract.DiscoveryPlugin for STUN UDP reflexive address discovery.
type Plugin struct {
	lifeMu    sync.Mutex
	publishMu sync.Mutex

	mu         sync.Mutex
	cfg        Config
	instanceID string
	logger     *slog.Logger
	host       contract.NetworkHost
	started    bool
	runCtx     context.Context
	cancel     context.CancelFunc
	sock       contract.SharedPacketSocket
	sub        contract.PacketSubscription
	preferred  int
	published  *publishedCandidate
	lastMapped netip.AddrPort
	hasMapped  bool

	pendingMu sync.RWMutex
	pending   map[[TransactionIDSize]byte]chan stunResponse

	wg sync.WaitGroup
}

// New creates an unprovisioned discovery.stun plugin instance.
func New() *Plugin {
	return &Plugin{
		cfg:     *DefaultConfig(),
		logger:  slog.Default(),
		pending: make(map[[TransactionIDSize]byte]chan stunResponse),
	}
}

func (p *Plugin) Type() string {
	return PluginType
}

// Provision stores and validates the plugin configuration without opening network sockets.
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
		return fmt.Errorf("discovery.stun: unexpected config type %T", rawCfg)
	}

	if cfg.RefreshInterval == 0 {
		cfg.RefreshInterval = schema.Duration(defaultRefreshInterval)
	}
	if cfg.RequestTimeout == 0 {
		cfg.RequestTimeout = schema.Duration(defaultRequestTimeout)
	}
	if cfg.PublishTransport == "" {
		cfg.PublishTransport = defaultPublishTransport
	}
	if cfg.Scope == "" {
		cfg.Scope = model.ScopeNetwork
	}
	cfg.Servers = slices.Clone(cfg.Servers)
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

// Start subscribes to the configured SharedPacketSocket with high priority and begins
// periodic STUN discovery in the background without blocking.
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
		return errors.New("discovery.stun: NetworkHost is not bound")
	}
	sock, ok := h.PacketSocket(cfg.Socket)
	if !ok || sock == nil {
		return fmt.Errorf("discovery.stun: shared packet socket %q not found", cfg.Socket)
	}

	sub, err := sock.Subscribe(instID, stunSubPriority, p.classifyPacket)
	if err != nil {
		return fmt.Errorf("discovery.stun: subscribe to packet socket %q: %w", cfg.Socket, err)
	}

	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)

	p.mu.Lock()
	p.started = true
	p.runCtx = runCtx
	p.cancel = cancel
	p.sock = sock
	p.sub = sub
	p.preferred = 0
	p.mu.Unlock()

	p.wg.Add(2)
	go p.readLoop(runCtx, sub)
	go p.refreshLoop(runCtx)

	if logger != nil {
		logger.Debug("stun discovery started",
			"socket_id", cfg.Socket,
			"servers", len(cfg.Servers),
			"refresh_interval", cfg.RefreshInterval.AsDuration(),
		)
	}
	return nil
}

// Stop gracefully shuts down background STUN loops, closes the socket subscription,
// and withdraws any published reflexive candidate. Stop is idempotent.
func (p *Plugin) Stop(_ context.Context) error {
	p.lifeMu.Lock()
	defer p.lifeMu.Unlock()

	p.mu.Lock()
	if !p.started {
		p.mu.Unlock()
		return nil
	}
	p.started = false
	cancel := p.cancel
	sub := p.sub
	h := p.host
	p.cancel = nil
	p.runCtx = nil
	p.sock = nil
	p.sub = nil
	p.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if sub != nil {
		_ = sub.Close()
	}

	p.pendingMu.Lock()
	clear(p.pending)
	p.pendingMu.Unlock()

	p.wg.Wait()

	p.publishMu.Lock()
	p.mu.Lock()
	var withdrawID string
	if p.published != nil {
		withdrawID = p.published.id
		p.published = nil
	}
	p.hasMapped = false
	p.lastMapped = netip.AddrPort{}
	p.mu.Unlock()

	if h != nil && withdrawID != "" {
		h.WithdrawCandidate(withdrawID)
	}
	p.publishMu.Unlock()
	return nil
}

// LastMappedAddr returns the most recently discovered reflexive UDP address, if any.
func (p *Plugin) LastMappedAddr() (netip.AddrPort, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastMapped, p.hasMapped
}

// RefreshNow executes an immediate STUN discovery round and updates the published candidate on success.
func (p *Plugin) RefreshNow(ctx context.Context) (netip.AddrPort, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	p.mu.Lock()
	if !p.started || p.sock == nil || p.sub == nil || p.host == nil {
		p.mu.Unlock()
		return netip.AddrPort{}, contract.ErrClosed
	}
	cfg := p.cfg
	sock := p.sock
	sub := p.sub
	runCtx := p.runCtx
	startIdx := p.preferred
	logger := p.logger
	p.mu.Unlock()

	if runCtx != nil && ctx != runCtx {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		stopLink := context.AfterFunc(runCtx, cancel)
		defer func() {
			stopLink()
			cancel()
		}()
	}

	mapped, usedIdx, srv, err := p.probeServers(ctx, cfg, sock, sub, startIdx)
	if err != nil {
		if logger != nil && ctx.Err() == nil {
			logger.Warn("stun discovery failed across all servers",
				"socket_id", cfg.Socket,
				"servers", len(cfg.Servers),
				"err", err,
			)
		}
		return netip.AddrPort{}, err
	}

	p.updatePublished(mapped, usedIdx, srv)
	return mapped, nil
}

func (p *Plugin) classifyPacket(pkt []byte, _ contract.PacketAddr) bool {
	txID, ok := IsSTUNResponseHeader(pkt)
	if !ok {
		return false
	}
	p.pendingMu.RLock()
	_, active := p.pending[txID]
	p.pendingMu.RUnlock()
	return active
}

func (p *Plugin) readLoop(ctx context.Context, sub contract.PacketSubscription) {
	defer p.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, from, err := sub.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, contract.ErrClosed) || errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
				return
			}
			continue
		}
		txID, ok := IsSTUNResponseHeader(buf[:n])
		if !ok {
			continue
		}
		p.pendingMu.RLock()
		ch := p.pending[txID]
		p.pendingMu.RUnlock()
		if ch == nil {
			continue
		}
		cp := make([]byte, n)
		copy(cp, buf[:n])
		select {
		case ch <- stunResponse{data: cp, from: from}:
		default:
		}
	}
}

func (p *Plugin) refreshLoop(ctx context.Context) {
	defer p.wg.Done()

	p.mu.Lock()
	interval := p.cfg.RefreshInterval.AsDuration()
	p.mu.Unlock()
	if interval <= 0 {
		interval = defaultRefreshInterval
	}

	_, _ = p.RefreshNow(ctx)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, _ = p.RefreshNow(ctx)
		}
	}
}

func (p *Plugin) probeServers(
	ctx context.Context,
	cfg Config,
	sock contract.SharedPacketSocket,
	sub contract.PacketSubscription,
	startIdx int,
) (netip.AddrPort, int, string, error) {
	n := len(cfg.Servers)
	if n == 0 {
		return netip.AddrPort{}, 0, "", errors.New("discovery.stun: no servers configured")
	}
	if startIdx < 0 || startIdx >= n {
		startIdx = 0
	}

	var lastErr error
	for offset := 0; offset < n; offset++ {
		if err := ctx.Err(); err != nil {
			return netip.AddrPort{}, 0, "", err
		}
		idx := (startIdx + offset) % n
		srv := cfg.Servers[idx]

		ep := endpointForHostPort(srv)
		serverAddr, err := sock.ResolveAddr(ep)
		if err != nil {
			lastErr = fmt.Errorf("resolve %q: %w", srv, err)
			p.logDebug("stun server address resolution failed", "socket_id", cfg.Socket, "server", srv, "err", err)
			continue
		}

		mapped, err := p.probeSingleServer(ctx, cfg, sub, srv, serverAddr)
		if err == nil {
			return mapped, idx, srv, nil
		}
		lastErr = fmt.Errorf("server %q: %w", srv, err)
		p.logDebug("stun server probe failed; failing over", "socket_id", cfg.Socket, "server", srv, "err", err)
	}
	if lastErr == nil {
		lastErr = errors.New("discovery.stun: probe failed")
	}
	return netip.AddrPort{}, 0, "", lastErr
}

func (p *Plugin) probeSingleServer(
	ctx context.Context,
	cfg Config,
	sub contract.PacketSubscription,
	srv string,
	serverAddr contract.PacketAddr,
) (netip.AddrPort, error) {
	reqTimeout := cfg.RequestTimeout.AsDuration()
	if reqTimeout <= 0 {
		reqTimeout = defaultRequestTimeout
	}

	var lastErr error
	for attempt := 0; attempt <= cfg.MaxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return netip.AddrPort{}, err
		}
		mapped, err := p.exchangeOnce(ctx, sub, serverAddr, reqTimeout)
		if err == nil {
			return mapped, nil
		}
		lastErr = err

		// Do not retry deterministic STUN error responses from the server; fail over immediately.
		var srvErr *ServerError
		if errors.As(err, &srvErr) {
			return netip.AddrPort{}, err
		}
		if errors.Is(err, contract.ErrClosed) || ctx.Err() != nil {
			return netip.AddrPort{}, err
		}
		p.logDebug("stun request attempt failed",
			"socket_id", cfg.Socket,
			"server", srv,
			"attempt", attempt+1,
			"err", err,
		)
	}
	return netip.AddrPort{}, lastErr
}

func (p *Plugin) exchangeOnce(
	ctx context.Context,
	sub contract.PacketSubscription,
	serverAddr contract.PacketAddr,
	timeout time.Duration,
) (netip.AddrPort, error) {
	txID, err := NewTransactionID()
	if err != nil {
		return netip.AddrPort{}, err
	}
	req := BuildBindingRequest(txID)
	respCh := make(chan stunResponse, 1)

	p.pendingMu.Lock()
	p.pending[txID] = respCh
	p.pendingMu.Unlock()

	defer func() {
		p.pendingMu.Lock()
		delete(p.pending, txID)
		p.pendingMu.Unlock()
	}()

	if _, err := sub.WriteTo(req, serverAddr); err != nil {
		return netip.AddrPort{}, err
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	for {
		select {
		case resp := <-respCh:
			mapped, err := ParseBindingResponse(resp.data, txID)
			if err != nil {
				var srvErr *ServerError
				if errors.As(err, &srvErr) {
					return netip.AddrPort{}, err
				}
				// Ignore corrupted/non-matching datagrams and keep waiting until timeout.
				continue
			}
			return mapped, nil
		case <-timer.C:
			return netip.AddrPort{}, context.DeadlineExceeded
		case <-ctx.Done():
			return netip.AddrPort{}, ctx.Err()
		}
	}
}

func (p *Plugin) updatePublished(mapped netip.AddrPort, usedIdx int, srv string) {
	p.publishMu.Lock()
	defer p.publishMu.Unlock()

	p.mu.Lock()
	if !p.started || p.host == nil {
		p.mu.Unlock()
		return
	}
	cfg := p.cfg
	h := p.host
	instID := p.instanceID
	if instID == "" {
		instID = PluginType
	}
	logger := p.logger
	p.preferred = usedIdx
	p.lastMapped = mapped
	p.hasMapped = true

	specBytes, err := json.Marshal(struct {
		Address string `json:"address"`
	}{Address: mapped.String()})
	if err != nil {
		p.mu.Unlock()
		return
	}

	localNode := h.Local().NodeID
	newID := deriveCandidateID(localNode, cfg.Socket, cfg.PublishTransport, specBytes)

	prev := p.published
	unchanged := prev != nil && prev.id == newID && prev.addr == mapped
	if unchanged && cfg.TTLMs == 0 {
		p.mu.Unlock()
		return
	}

	var withdrawID string
	var prevAddr netip.AddrPort
	var hadPrev bool
	if prev != nil && prev.id != newID {
		withdrawID = prev.id
		prevAddr = prev.addr
		hadPrev = true
	}
	p.published = &publishedCandidate{id: newID, addr: mapped}
	p.mu.Unlock()

	if withdrawID != "" {
		h.WithdrawCandidate(withdrawID)
	}

	tags := buildCandidateTags(cfg.Socket, cfg.Tags)
	scope := cfg.Scope
	if scope == "" {
		scope = model.ScopeNetwork
	}
	cand := model.Candidate{
		ID:           newID,
		TargetNode:   localNode,
		SourcePlugin: instID,
		HandlerType:  cfg.PublishTransport,
		Spec:         specBytes,
		Priority:     cfg.Priority,
		IsRelay:      false,
		CostWeight:   cfg.CostWeight,
		Tags:         tags,
		Scope:        scope,
		TTLMs:        cfg.TTLMs,
		IssuedAt:     time.Now(),
	}
	h.PublishCandidate(cand)

	if logger != nil {
		if hadPrev {
			logger.Info("stun reflexive UDP endpoint changed; republished candidate",
				"socket_id", cfg.Socket,
				"server", srv,
				"old_endpoint", prevAddr.String(),
				"new_endpoint", mapped.String(),
				"handler_type", cfg.PublishTransport,
				"candidate_id", newID,
			)
		} else if !unchanged {
			logger.Info("stun discovered reflexive UDP endpoint",
				"socket_id", cfg.Socket,
				"server", srv,
				"endpoint", mapped.String(),
				"handler_type", cfg.PublishTransport,
				"candidate_id", newID,
			)
		}
	}
}

func (p *Plugin) logDebug(msg string, args ...any) {
	p.mu.Lock()
	l := p.logger
	p.mu.Unlock()
	if l != nil {
		l.Debug(msg, args...)
	}
}

func buildCandidateTags(socketID string, extra []string) []string {
	tags := []string{"stun", "reflexive", "socket:" + socketID}
	for _, t := range extra {
		if t == "" || slices.Contains(tags, t) {
			continue
		}
		tags = append(tags, t)
	}
	return tags
}

func endpointForHostPort(addr string) model.EndpointDesc {
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return model.EndpointDesc{
			Kind:      model.EndpointKindIP,
			Value:     netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String(),
			Transport: "udp",
		}
	}
	return model.EndpointDesc{
		Kind:      model.EndpointKindHostPort,
		Value:     addr,
		Transport: "udp",
	}
}

func deriveCandidateID(target model.NodeID, socketID, handlerType string, spec []byte) string {
	h := sha256.New()
	h.Write([]byte(target))
	h.Write([]byte{'|'})
	h.Write([]byte(handlerType))
	h.Write([]byte("|stun|"))
	h.Write([]byte(socketID))
	h.Write([]byte{'|'})
	h.Write(spec)
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:8])
}
