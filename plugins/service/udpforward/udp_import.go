package udpforward

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
)

const clientQueueDepth = 64

func schemaDurationDefault() schema.Duration {
	return schema.Duration(defaultIdleTimeout)
}

type udpClientSession struct {
	addr       netip.AddrPort
	outCh      chan *model.Buffer
	ctx        context.Context
	cancel     context.CancelFunc
	lastActive atomic.Int64
	chMu       sync.Mutex
	ch         contract.Channel
}

func (s *udpClientSession) setChannel(ch contract.Channel) {
	s.chMu.Lock()
	s.ch = ch
	s.chMu.Unlock()
}

func (s *udpClientSession) closeChannel() {
	s.chMu.Lock()
	ch := s.ch
	s.ch = nil
	s.chMu.Unlock()
	if ch != nil {
		_ = ch.Close()
	}
}

func (s *udpClientSession) touch() {
	s.lastActive.Store(time.Now().UnixNano())
}

func (s *udpClientSession) lastActiveTime() time.Time {
	return time.Unix(0, s.lastActive.Load())
}

// ImportPlugin implements service.udp_import.
type ImportPlugin struct {
	mu      sync.Mutex
	cfg     UDPImportConfig
	codecs  []contract.ProtocolCodecPlugin
	logger  *slog.Logger
	host    contract.NetworkHost
	started bool
	stopped bool

	listenOnce sync.Once
	listenErr  error
	pc         *net.UDPConn
	announced  bool

	runCtx context.Context
	cancel context.CancelFunc
	unsub  func()

	clientsMu sync.Mutex
	clients   map[netip.AddrPort]*udpClientSession

	wg sync.WaitGroup
}

// NewImport creates a new service.udp_import plugin instance.
func NewImport() *ImportPlugin {
	return &ImportPlugin{
		cfg:     *defaultImportConfig(),
		clients: make(map[netip.AddrPort]*udpClientSession),
	}
}

func (p *ImportPlugin) Type() string {
	return TypeUDPImport
}

func (p *ImportPlugin) BindNetworkHost(h contract.NetworkHost) {
	p.mu.Lock()
	p.host = h
	p.mu.Unlock()
}

func (p *ImportPlugin) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	var cfg UDPImportConfig
	switch v := rawCfg.(type) {
	case *UDPImportConfig:
		if v != nil {
			cfg = *v
		} else {
			cfg = *defaultImportConfig()
		}
	case UDPImportConfig:
		cfg = v
	default:
		return fmt.Errorf("%s: unexpected config type %T", TypeUDPImport, rawCfg)
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = schemaDurationDefault()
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
						logger.Error("udp_import listen failed", "service_id", p.cfg.ServiceID, "listen", p.cfg.Listen, "err", err)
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

		udpAddr, err := net.ResolveUDPAddr("udp", cfg.Listen)
		if err != nil {
			p.listenErr = err
			p.mu.Unlock()
			return
		}
		pc, err := net.ListenUDP("udp", udpAddr)
		if err != nil {
			p.listenErr = err
			p.mu.Unlock()
			return
		}
		p.pc = pc
		p.announced = true
		p.wg.Add(1)
		p.mu.Unlock()

		addrStr := pc.LocalAddr().String()
		if h != nil {
			h.AnnounceLocalEndpoint("listen", model.EndpointDesc{
				Kind:      model.EndpointKindIP,
				Value:     addrStr,
				Transport: "udp",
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
			logger.Info("udp_import listening", "service_id", cfg.ServiceID, "local", addrStr)
		}

		go p.readLoop(runCtx, pc)
	})
	return p.listenErr
}

func (p *ImportPlugin) readLoop(ctx context.Context, pc *net.UDPConn) {
	defer p.wg.Done()
	localAddr := pc.LocalAddr().String()
	buf := make([]byte, maxUDPPacketSize)
	for {
		n, clientAddr, err := pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			p.mu.Lock()
			stopped := p.stopped
			logger := p.logger
			serviceID := p.cfg.ServiceID
			p.mu.Unlock()
			if !stopped && ctx.Err() == nil && logger != nil {
				logger.Warn("service.udp_import read failed", "service_id", serviceID, "local", localAddr, "err", err)
			}
			return
		}

		p.clientsMu.Lock()
		p.mu.Lock()
		stopped := p.stopped
		p.mu.Unlock()
		if stopped {
			p.clientsMu.Unlock()
			return
		}

		sess := p.clients[clientAddr]
		if sess == nil {
			sessCtx, sessCancel := context.WithCancel(ctx)
			sess = &udpClientSession{
				addr:   clientAddr,
				outCh:  make(chan *model.Buffer, clientQueueDepth),
				ctx:    sessCtx,
				cancel: sessCancel,
			}
			sess.touch()
			p.clients[clientAddr] = sess
			p.wg.Add(1)
			go p.runClientSession(sess, pc)
		} else {
			sess.touch()
		}

		pbuf := model.AcquireBuffer(n)
		copy(pbuf.Bytes(), buf[:n])
		select {
		case sess.outCh <- pbuf:
		default:
			pbuf.Release()
		}
		p.clientsMu.Unlock()
	}
}

func (p *ImportPlugin) removeClientSession(sess *udpClientSession) {
	p.clientsMu.Lock()
	if cur, ok := p.clients[sess.addr]; ok && cur == sess {
		delete(p.clients, sess.addr)
	}
	p.clientsMu.Unlock()

	for {
		select {
		case b := <-sess.outCh:
			if b != nil {
				b.Release()
			}
		default:
			return
		}
	}
}

func (p *ImportPlugin) runClientSession(sess *udpClientSession, pc *net.UDPConn) {
	defer p.wg.Done()
	defer sess.cancel()

	p.mu.Lock()
	cfg := p.cfg
	h := p.host
	codecs := slices.Clone(p.codecs)
	logger := p.logger
	p.mu.Unlock()

	if h == nil {
		p.removeClientSession(sess)
		return
	}

	ch, err := h.OpenServiceChannel(sess.ctx, contract.OpenServiceRequest{
		ServiceID:      cfg.ServiceID,
		PreferredOwner: cfg.PreferredOwner,
		Codecs:         codecs,
	})
	if err != nil {
		if logger != nil {
			logger.Debug("udp_import OpenServiceChannel failed",
				"service_id", cfg.ServiceID, "remote", sess.addr.String(), "err", err)
		}
		p.removeClientSession(sess)
		return
	}

	p.mu.Lock()
	stopped := p.stopped
	p.mu.Unlock()
	if stopped {
		_ = ch.Close()
		p.removeClientSession(sess)
		return
	}
	sess.setChannel(ch)
	if logger != nil {
		logger.Debug("service.udp_import opened client session",
			"service_id", cfg.ServiceID, "channel_id", ch.ID(), "peer", ch.Peer().NodeID, "remote", sess.addr.String())
	}

	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			env, err := ch.RecvEnvelope(sess.ctx)
			if err != nil {
				return
			}
			sess.touch()
			if env.Payload != nil {
				_, _ = pc.WriteToUDPAddrPort(env.Payload.Bytes(), sess.addr)
				env.Payload.Release()
			}
		}
	}()

	idleTimeout := cfg.IdleTimeout.AsDuration()
	var timer *time.Timer
	var timerCh <-chan time.Time
	if idleTimeout > 0 {
		timer = time.NewTimer(idleTimeout)
		timerCh = timer.C
		defer timer.Stop()
	}

	timedOut := false
loop:
	for {
		select {
		case pbuf := <-sess.outCh:
			sess.touch()
			if err := ch.SendEnvelope(sess.ctx, contract.Envelope{
				Proto:   model.ProtoRawDatagram,
				Payload: pbuf,
			}); err != nil {
				break loop
			}
		case <-timerCh:
			elapsed := time.Since(sess.lastActiveTime())
			if elapsed >= idleTimeout {
				timedOut = true
				break loop
			}
			timer.Reset(idleTimeout - elapsed)
		case <-readDone:
			break loop
		case <-sess.ctx.Done():
			break loop
		}
	}

	p.removeClientSession(sess)
	if timedOut {
		_ = ch.Reset(resetCodeIdleTimeout)
		if logger != nil {
			logger.Debug("service.udp_import client session timed out",
				"service_id", cfg.ServiceID, "channel_id", ch.ID(), "peer", ch.Peer().NodeID, "remote", sess.addr.String(), "reason", "idle_timeout")
		}
	} else {
		_ = ch.Close()
		if logger != nil {
			logger.Debug("service.udp_import client session closed",
				"service_id", cfg.ServiceID, "channel_id", ch.ID(), "peer", ch.Peer().NodeID, "remote", sess.addr.String(), "reason", "closed")
		}
	}
	sess.cancel()
	<-readDone
}

// Addr returns the local bound UDP address, or nil if not listening yet.
func (p *ImportPlugin) Addr() net.Addr {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pc == nil {
		return nil
	}
	return p.pc.LocalAddr()
}

func (p *ImportPlugin) Stop(ctx context.Context) error {
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return nil
	}
	p.stopped = true
	pc := p.pc
	p.pc = nil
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
	if pc != nil {
		_ = pc.Close()
	}
	if h != nil && (announced || pc != nil) {
		if revoker, ok := h.(interface{ RevokeLocalEndpoint(string) }); ok {
			revoker.RevokeLocalEndpoint("listen")
			if logger != nil {
				logger.Debug("service.udp_import revoked local endpoint", "service_id", serviceID, "name", "listen")
			}
		}
	}

	p.clientsMu.Lock()
	sessions := make([]*udpClientSession, 0, len(p.clients))
	for _, sess := range p.clients {
		sessions = append(sessions, sess)
	}
	p.clientsMu.Unlock()
	for _, sess := range sessions {
		sess.cancel()
		sess.closeChannel()
	}

	if logger != nil {
		logger.Info("service.udp_import stopped", "service_id", serviceID, "closed_sessions", len(sessions))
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
