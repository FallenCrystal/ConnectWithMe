package udpforward

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

type activeUDPRelay struct {
	conn   *net.UDPConn
	ch     contract.Channel
	cancel context.CancelFunc
}

// ExportPlugin implements service.udp_export.
type ExportPlugin struct {
	mu      sync.Mutex
	cfg     UDPExportConfig
	codecs  []contract.ProtocolCodecPlugin
	logger  *slog.Logger
	host    contract.NetworkHost
	started bool
	stopped bool

	runCtx    context.Context
	cancel    context.CancelFunc
	unpublish func()

	connsMu sync.Mutex
	nextID  uint64
	active  map[uint64]activeUDPRelay

	wg sync.WaitGroup
}

// NewExport creates a new service.udp_export plugin instance.
func NewExport() *ExportPlugin {
	return &ExportPlugin{
		cfg:    *defaultExportConfig(),
		active: make(map[uint64]activeUDPRelay),
	}
}

func (p *ExportPlugin) Type() string {
	return TypeUDPExport
}

func (p *ExportPlugin) BindNetworkHost(h contract.NetworkHost) {
	p.mu.Lock()
	p.host = h
	p.mu.Unlock()
}

func (p *ExportPlugin) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	var cfg UDPExportConfig
	switch v := rawCfg.(type) {
	case *UDPExportConfig:
		if v != nil {
			cfg = *v
		} else {
			cfg = *defaultExportConfig()
		}
	case UDPExportConfig:
		cfg = v
	default:
		return fmt.Errorf("%s: unexpected config type %T", TypeUDPExport, rawCfg)
	}
	if cfg.Kind == "" {
		cfg.Kind = defaultKindUDP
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

func (p *ExportPlugin) Start(ctx context.Context) error {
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
	codecs := slices.Clone(p.codecs)
	runCtx, cancel := context.WithCancel(ctx)
	p.runCtx = runCtx
	p.cancel = cancel
	p.stopped = false
	p.mu.Unlock()

	desc := model.ServiceDescriptor{
		ServiceID:      cfg.ServiceID,
		Kind:           cfg.Kind,
		Delivery:       model.DeliveryUnreliableMessage,
		AcceptedProtos: []string{model.ProtoRawDatagram},
		Metadata:       maps.Clone(cfg.Metadata),
	}

	unpub, err := h.PublishService(desc, codecs, p.acceptChannel)
	if err != nil {
		p.mu.Lock()
		logger := p.logger
		p.mu.Unlock()
		if logger != nil {
			logger.Error("service.udp_export publish failed", "service_id", cfg.ServiceID, "target", cfg.Target, "err", err)
		}
		cancel()
		return err
	}

	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		unpub()
		cancel()
		return nil
	}
	p.unpublish = unpub
	p.started = true
	logger := p.logger
	p.mu.Unlock()
	if logger != nil {
		logger.Info("service.udp_export published service", "service_id", cfg.ServiceID, "target", cfg.Target)
	}
	return nil
}

func (p *ExportPlugin) acceptChannel(_ context.Context, ch contract.Channel) {
	p.mu.Lock()
	if p.stopped || p.runCtx == nil {
		p.mu.Unlock()
		_ = ch.Reset(resetCodeInternal)
		return
	}
	cfg := p.cfg
	runCtx := p.runCtx
	logger := p.logger
	p.wg.Add(1)
	p.mu.Unlock()
	defer p.wg.Done()

	raddr, err := net.ResolveUDPAddr("udp", cfg.Target)
	if err != nil {
		if logger != nil {
			logger.Debug("udp_export resolve target failed",
				"service_id", cfg.ServiceID, "channel_id", ch.ID(), "peer", ch.Peer().NodeID, "target", cfg.Target, "err", err)
		}
		_ = ch.Reset(resetCodeTargetUnreachable)
		return
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		if logger != nil {
			logger.Debug("udp_export dial target failed",
				"service_id", cfg.ServiceID, "channel_id", ch.ID(), "peer", ch.Peer().NodeID, "target", cfg.Target, "err", err)
		}
		_ = ch.Reset(resetCodeTargetUnreachable)
		return
	}

	if logger != nil {
		logger.Debug("service.udp_export accepted channel",
			"service_id", cfg.ServiceID, "channel_id", ch.ID(), "peer", ch.Peer().NodeID, "target", cfg.Target)
	}

	sessCtx, sessCancel := context.WithCancel(runCtx)
	defer sessCancel()

	p.connsMu.Lock()
	p.mu.Lock()
	stopped := p.stopped
	p.mu.Unlock()
	if stopped {
		p.connsMu.Unlock()
		_ = conn.Close()
		_ = ch.Reset(resetCodeInternal)
		return
	}
	p.nextID++
	id := p.nextID
	p.active[id] = activeUDPRelay{conn: conn, ch: ch, cancel: sessCancel}
	p.connsMu.Unlock()

	defer func() {
		p.connsMu.Lock()
		delete(p.active, id)
		p.connsMu.Unlock()
	}()

	idleTimeout := cfg.IdleTimeout.AsDuration()
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	var timedOut atomic.Bool

	var pumpWG sync.WaitGroup
	pumpWG.Add(2)

	// Channel -> target UDP socket
	go func() {
		defer pumpWG.Done()
		defer sessCancel()
		defer func() { _ = conn.Close() }()
		for {
			env, err := ch.RecvEnvelope(sessCtx)
			if err != nil {
				return
			}
			lastActive.Store(time.Now().UnixNano())
			if env.Payload != nil {
				_, _ = conn.Write(env.Payload.Bytes())
				env.Payload.Release()
			}
		}
	}()

	// Target UDP socket -> Channel
	go func() {
		defer pumpWG.Done()
		defer sessCancel()
		buf := make([]byte, maxUDPPacketSize)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			lastActive.Store(time.Now().UnixNano())
			pbuf := model.AcquireBuffer(n)
			copy(pbuf.Bytes(), buf[:n])
			if err := ch.SendEnvelope(sessCtx, contract.Envelope{
				Proto:   model.ProtoRawDatagram,
				Payload: pbuf,
			}); err != nil {
				return
			}
		}
	}()

	if idleTimeout > 0 {
		pumpWG.Add(1)
		go func() {
			defer pumpWG.Done()
			timer := time.NewTimer(idleTimeout)
			defer timer.Stop()
			for {
				select {
				case <-sessCtx.Done():
					return
				case <-timer.C:
					elapsed := time.Since(time.Unix(0, lastActive.Load()))
					if elapsed >= idleTimeout {
						timedOut.Store(true)
						_ = ch.Reset(resetCodeIdleTimeout)
						_ = conn.Close()
						sessCancel()
						return
					}
					timer.Reset(idleTimeout - elapsed)
				}
			}
		}()
	}

	pumpWG.Wait()
	_ = conn.Close()
	if !timedOut.Load() {
		_ = ch.Close()
		if logger != nil {
			logger.Debug("service.udp_export session closed",
				"service_id", cfg.ServiceID, "channel_id", ch.ID(), "peer", ch.Peer().NodeID, "reason", "closed")
		}
	} else if logger != nil {
		logger.Debug("service.udp_export session timed out",
			"service_id", cfg.ServiceID, "channel_id", ch.ID(), "peer", ch.Peer().NodeID, "reason", "idle_timeout")
	}
}

func (p *ExportPlugin) Stop(ctx context.Context) error {
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return nil
	}
	p.stopped = true
	unpub := p.unpublish
	p.unpublish = nil
	cancel := p.cancel
	p.cancel = nil
	logger := p.logger
	serviceID := p.cfg.ServiceID
	p.mu.Unlock()

	if unpub != nil {
		unpub()
	}
	if cancel != nil {
		cancel()
	}

	p.connsMu.Lock()
	relays := make([]activeUDPRelay, 0, len(p.active))
	for _, r := range p.active {
		relays = append(relays, r)
	}
	p.connsMu.Unlock()

	for _, r := range relays {
		r.cancel()
		_ = r.conn.Close()
		_ = r.ch.Close()
	}

	if logger != nil {
		logger.Info("service.udp_export stopped", "service_id", serviceID, "closed_sessions", len(relays))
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
