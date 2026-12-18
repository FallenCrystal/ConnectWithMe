package tcpforward

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"sync"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

// ImportPlugin implements service.tcp_import.
type ImportPlugin struct {
	mu      sync.Mutex
	cfg     ImportConfig
	codecs  []contract.ProtocolCodecPlugin
	logger  *slog.Logger
	host    contract.NetworkHost
	started bool
	stopped bool

	listenOnce sync.Once
	listenErr  error
	ln         net.Listener
	announced  bool

	runCtx context.Context
	cancel context.CancelFunc
	unsub  func()

	connsMu sync.Mutex
	nextID  uint64
	active  map[uint64]activeRelay

	wg sync.WaitGroup
}

// NewImport creates a new service.tcp_import plugin instance.
func NewImport() *ImportPlugin {
	return &ImportPlugin{
		cfg:    *defaultImportConfig(),
		active: make(map[uint64]activeRelay),
	}
}

func (p *ImportPlugin) Type() string {
	return TypeTCPImport
}

func (p *ImportPlugin) BindNetworkHost(h contract.NetworkHost) {
	p.mu.Lock()
	p.host = h
	p.mu.Unlock()
}

func (p *ImportPlugin) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	var cfg ImportConfig
	switch v := rawCfg.(type) {
	case *ImportConfig:
		if v != nil {
			cfg = *v
		} else {
			cfg = *defaultImportConfig()
		}
	case ImportConfig:
		cfg = v
	default:
		return fmt.Errorf("%s: unexpected config type %T", TypeTCPImport, rawCfg)
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	logger := ctx.Logger
	if logger == nil {
		logger = slog.Default()
	}

	p.mu.Lock()
	p.cfg = cfg
	p.codecs = slices.Clone(ctx.Codecs)
	p.logger = logger
	p.mu.Unlock()
	return nil
}

func (p *ImportPlugin) Start(ctx context.Context) error {
	p.mu.Lock()
	if p.started {
		p.mu.Unlock()
		return nil
	}
	h := p.host
	if h == nil {
		p.mu.Unlock()
		return errHostNotBound
	}
	cfg := p.cfg
	runCtx, cancel := context.WithCancel(ctx)
	p.runCtx = runCtx
	p.cancel = cancel
	p.stopped = false
	p.started = true
	p.mu.Unlock()

	if !cfg.WaitForCatalog {
		if err := p.ensureListening(); err != nil {
			cancel()
			p.mu.Lock()
			p.started = false
			p.mu.Unlock()
			return err
		}
		return nil
	}

	evCh, unsub := h.WatchServices(contract.ServiceFilter{
		ServiceID: cfg.ServiceID,
		Owner:     cfg.PreferredOwner,
	})
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		unsub()
		cancel()
		return nil
	}
	p.unsub = unsub
	p.mu.Unlock()

	// Check if matching service is already present in initial snapshot.
	alreadyUp := false
drainLoop:
	for {
		select {
		case ev, ok := <-evCh:
			if !ok {
				break drainLoop
			}
			if (ev.Type == "up" || ev.Type == "update") && p.matchesService(ev.Service) {
				alreadyUp = true
			}
		default:
			break drainLoop
		}
	}
	if alreadyUp {
		if err := p.ensureListening(); err != nil {
			unsub()
			cancel()
			p.mu.Lock()
			p.started = false
			p.mu.Unlock()
			return err
		}
	}

	p.mu.Lock()
	if !p.stopped {
		p.wg.Add(1)
		go p.watchCatalog(runCtx, evCh)
	}
	p.mu.Unlock()
	return nil
}

func (p *ImportPlugin) matchesService(desc model.ServiceDescriptor) bool {
	if desc.ServiceID != p.cfg.ServiceID {
		return false
	}
	if p.cfg.PreferredOwner != "" && desc.OwnerNode != p.cfg.PreferredOwner {
		return false
	}
	return true
}

func (p *ImportPlugin) watchCatalog(ctx context.Context, evCh <-chan contract.ServiceCatalogEvent) {
	defer p.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-evCh:
			if !ok {
				return
			}
			if (ev.Type == "up" || ev.Type == "update") && p.matchesService(ev.Service) {
				if err := p.ensureListening(); err != nil {
					p.mu.Lock()
					logger := p.logger
					p.mu.Unlock()
					if logger != nil {
						logger.Error("tcp_import listen failed", "service_id", p.cfg.ServiceID, "listen", p.cfg.Listen, "err", err)
					}
				}
			}
		}
	}
}

func (p *ImportPlugin) ensureListening() error {
	p.listenOnce.Do(func() {
		p.mu.Lock()
		if p.stopped || p.runCtx == nil {
			p.mu.Unlock()
			return
		}
		cfg := p.cfg
		h := p.host
		logger := p.logger
		runCtx := p.runCtx

		ln, err := net.Listen("tcp", cfg.Listen)
		if err != nil {
			p.listenErr = err
			p.mu.Unlock()
			return
		}
		p.ln = ln
		p.announced = true
		p.wg.Add(1)
		p.mu.Unlock()

		addrStr := ln.Addr().String()
		if h != nil {
			h.AnnounceLocalEndpoint("listen", model.EndpointDesc{
				Kind:      model.EndpointKindIP,
				Value:     addrStr,
				Transport: "tcp",
			})
			p.mu.Lock()
			stoppedNow := p.stopped
			p.mu.Unlock()
			if stoppedNow {
				if revoker, ok := h.(interface{ RevokeLocalEndpoint(string) }); ok {
					revoker.RevokeLocalEndpoint("listen")
				}
			}
		}
		if logger != nil {
			logger.Info("tcp_import listening", "service_id", cfg.ServiceID, "local", addrStr)
		}

		go p.acceptLoop(runCtx, ln)
	})
	return p.listenErr
}

func (p *ImportPlugin) acceptLoop(ctx context.Context, ln net.Listener) {
	defer p.wg.Done()
	localAddr := ln.Addr().String()
	for {
		conn, err := ln.Accept()
		if err != nil {
			p.mu.Lock()
			stopped := p.stopped
			logger := p.logger
			serviceID := p.cfg.ServiceID
			p.mu.Unlock()
			if !stopped && ctx.Err() == nil && logger != nil {
				logger.Warn("service.tcp_import accept failed", "service_id", serviceID, "local", localAddr, "err", err)
			}
			return
		}
		p.wg.Add(1)
		go p.handleConn(ctx, conn)
	}
}

func (p *ImportPlugin) handleConn(ctx context.Context, conn net.Conn) {
	defer p.wg.Done()

	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		_ = conn.Close()
		return
	}
	cfg := p.cfg
	h := p.host
	codecs := slices.Clone(p.codecs)
	logger := p.logger
	p.mu.Unlock()

	if h == nil {
		_ = conn.Close()
		return
	}

	ch, err := h.OpenServiceChannel(ctx, contract.OpenServiceRequest{
		ServiceID:      cfg.ServiceID,
		PreferredOwner: cfg.PreferredOwner,
		Codecs:         codecs,
	})
	if err != nil {
		if logger != nil {
			logger.Debug("tcp_import OpenServiceChannel failed",
				"service_id", cfg.ServiceID, "remote", conn.RemoteAddr().String(), "err", err)
		}
		_ = conn.Close()
		return
	}

	p.connsMu.Lock()
	p.mu.Lock()
	stopped := p.stopped
	p.mu.Unlock()
	if stopped {
		p.connsMu.Unlock()
		_ = ch.Close()
		_ = conn.Close()
		return
	}
	p.nextID++
	id := p.nextID
	p.active[id] = activeRelay{conn: conn, ch: ch}
	p.connsMu.Unlock()

	defer func() {
		p.connsMu.Lock()
		delete(p.active, id)
		p.connsMu.Unlock()
		if logger != nil {
			logger.Debug("service.tcp_import session closed",
				"service_id", cfg.ServiceID, "channel_id", ch.ID(), "peer", ch.Peer().NodeID, "remote", conn.RemoteAddr().String())
		}
	}()

	stream, err := ch.AsStream()
	if err != nil {
		if logger != nil {
			logger.Warn("tcp_import AsStream failed",
				"service_id", cfg.ServiceID, "channel_id", ch.ID(), "peer", ch.Peer().NodeID, "err", err)
		}
		_ = ch.Reset(resetCodeInternal)
		_ = conn.Close()
		return
	}

	if logger != nil {
		logger.Debug("service.tcp_import opened service channel",
			"service_id", cfg.ServiceID, "channel_id", ch.ID(), "peer", ch.Peer().NodeID, "remote", conn.RemoteAddr().String())
	}
	relayBidirectional(stream, conn)
}

// Addr returns the local bound listener address, or nil if not listening yet.
func (p *ImportPlugin) Addr() net.Addr {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ln == nil {
		return nil
	}
	return p.ln.Addr()
}

func (p *ImportPlugin) Stop(ctx context.Context) error {
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return nil
	}
	p.stopped = true
	ln := p.ln
	p.ln = nil
	announced := p.announced
	p.announced = false
	h := p.host
	logger := p.logger
	serviceID := p.cfg.ServiceID
	unsub := p.unsub
	p.unsub = nil
	cancel := p.cancel
	p.cancel = nil
	p.mu.Unlock()

	if unsub != nil {
		unsub()
	}
	if cancel != nil {
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if h != nil && (announced || ln != nil) {
		if revoker, ok := h.(interface{ RevokeLocalEndpoint(string) }); ok {
			revoker.RevokeLocalEndpoint("listen")
			if logger != nil {
				logger.Debug("service.tcp_import revoked local endpoint", "service_id", serviceID, "name", "listen")
			}
		}
	}

	p.connsMu.Lock()
	relays := make([]activeRelay, 0, len(p.active))
	for _, r := range p.active {
		relays = append(relays, r)
	}
	p.connsMu.Unlock()

	for _, r := range relays {
		_ = r.conn.Close()
		_ = r.ch.Close()
	}

	if logger != nil {
		logger.Info("service.tcp_import stopped", "service_id", serviceID, "closed_sessions", len(relays))
	}

	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
