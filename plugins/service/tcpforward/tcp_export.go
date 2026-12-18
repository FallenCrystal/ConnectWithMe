package tcpforward

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"slices"
	"sync"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

type activeRelay struct {
	conn net.Conn
	ch   contract.Channel
}

// ExportPlugin implements service.tcp_export.
type ExportPlugin struct {
	mu      sync.Mutex
	cfg     ExportConfig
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
	active  map[uint64]activeRelay

	wg sync.WaitGroup
}

// NewExport creates a new service.tcp_export plugin instance.
func NewExport() *ExportPlugin {
	return &ExportPlugin{
		cfg:    *defaultExportConfig(),
		active: make(map[uint64]activeRelay),
	}
}

func (p *ExportPlugin) Type() string {
	return TypeTCPExport
}

func (p *ExportPlugin) BindNetworkHost(h contract.NetworkHost) {
	p.mu.Lock()
	p.host = h
	p.mu.Unlock()
}

func (p *ExportPlugin) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	var cfg ExportConfig
	switch v := rawCfg.(type) {
	case *ExportConfig:
		if v != nil {
			cfg = *v
		} else {
			cfg = *defaultExportConfig()
		}
	case ExportConfig:
		cfg = v
	default:
		return fmt.Errorf("%s: unexpected config type %T", TypeTCPExport, rawCfg)
	}
	if cfg.Kind == "" {
		cfg.Kind = defaultKindTCP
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
		Delivery:       model.DeliveryReliableOrdered,
		AcceptedProtos: []string{model.ProtoRawBytes},
		Metadata:       maps.Clone(cfg.Metadata),
	}

	unpub, err := h.PublishService(desc, codecs, p.acceptChannel)
	if err != nil {
		p.mu.Lock()
		logger := p.logger
		p.mu.Unlock()
		if logger != nil {
			logger.Error("service.tcp_export publish failed", "service_id", cfg.ServiceID, "target", cfg.Target, "err", err)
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
		logger.Info("service.tcp_export published service", "service_id", cfg.ServiceID, "target", cfg.Target)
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

	dialCtx := runCtx
	var cancel context.CancelFunc
	if d := cfg.DialTimeout.AsDuration(); d > 0 {
		dialCtx, cancel = context.WithTimeout(runCtx, d)
		defer cancel()
	}

	var dialer net.Dialer
	conn, err := dialer.DialContext(dialCtx, "tcp", cfg.Target)
	if err != nil {
		if logger != nil {
			logger.Debug("tcp_export dial target failed",
				"service_id", cfg.ServiceID, "channel_id", ch.ID(), "peer", ch.Peer().NodeID, "target", cfg.Target, "err", err)
		}
		_ = ch.Reset(resetCodeTargetUnreachable)
		return
	}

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
	p.active[id] = activeRelay{conn: conn, ch: ch}
	p.connsMu.Unlock()

	defer func() {
		p.connsMu.Lock()
		delete(p.active, id)
		p.connsMu.Unlock()
		if logger != nil {
			logger.Debug("service.tcp_export session closed",
				"service_id", cfg.ServiceID, "channel_id", ch.ID(), "peer", ch.Peer().NodeID, "target", cfg.Target)
		}
	}()

	stream, err := ch.AsStream()
	if err != nil {
		if logger != nil {
			logger.Warn("tcp_export AsStream failed",
				"service_id", cfg.ServiceID, "channel_id", ch.ID(), "peer", ch.Peer().NodeID, "err", err)
		}
		_ = conn.Close()
		_ = ch.Reset(resetCodeInternal)
		return
	}

	if logger != nil {
		logger.Debug("service.tcp_export accepted channel",
			"service_id", cfg.ServiceID, "channel_id", ch.ID(), "peer", ch.Peer().NodeID, "target", cfg.Target)
	}
	relayBidirectional(stream, conn)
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
		logger.Info("service.tcp_export stopped", "service_id", serviceID, "closed_sessions", len(relays))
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

func relayBidirectional(stream contract.HalfClosableStream, conn net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	// conn -> stream
	go func() {
		defer wg.Done()
		_, _ = io.Copy(stream, conn)
		_ = stream.CloseWrite()
	}()

	// stream -> conn
	go func() {
		defer wg.Done()
		_, err := io.Copy(conn, stream)
		if err != nil {
			_ = conn.Close()
			return
		}
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	wg.Wait()
	_ = stream.Close()
	_ = conn.Close()
}
