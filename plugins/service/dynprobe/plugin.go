package dynprobe

import (
	"context"
	"fmt"
	"io"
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

type activeRelay struct {
	target string
	conn   io.Closer
	ch     contract.Channel
	cancel context.CancelFunc
}

// Plugin implements service.dynamic_probe.
type Plugin struct {
	mu      sync.Mutex
	parsed  *parsedConfig
	codecs  []contract.ProtocolCodecPlugin
	logger  *slog.Logger
	host    contract.NetworkHost
	started bool
	stopped bool

	runCtx context.Context
	cancel context.CancelFunc

	currentTarget   string
	currentPort     int
	currentCaptures map[string]string
	failCount       int
	publishVersion  uint64
	unpublish       func()

	relaysMu sync.Mutex
	nextID   uint64
	active   map[uint64]activeRelay

	wg sync.WaitGroup
}

// New creates a new service.dynamic_probe plugin instance.
func New() *Plugin {
	return &Plugin{
		active: make(map[uint64]activeRelay),
	}
}

func (p *Plugin) Type() string {
	return TypeDynamicProbe
}

func (p *Plugin) BindNetworkHost(h contract.NetworkHost) {
	p.mu.Lock()
	p.host = h
	p.mu.Unlock()
}

func (p *Plugin) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	var cfg Config
	switch v := rawCfg.(type) {
	case *Config:
		if v != nil {
			cfg = *v
		} else {
			cfg = *defaultConfig()
		}
	case Config:
		cfg = v
	default:
		return fmt.Errorf("%s: unexpected config type %T", TypeDynamicProbe, rawCfg)
	}

	parsed, err := cfg.parse()
	if err != nil {
		return err
	}

	logger := ctx.Logger
	if logger == nil {
		logger = slog.Default()
	}

	p.mu.Lock()
	p.parsed = parsed
	p.codecs = slices.Clone(ctx.Codecs)
	p.logger = logger
	p.mu.Unlock()
	return nil
}

func (p *Plugin) Start(ctx context.Context) error {
	p.mu.Lock()
	if p.started {
		p.mu.Unlock()
		return nil
	}
	if p.host == nil {
		p.mu.Unlock()
		return errHostNotBound
	}
	if p.parsed == nil {
		p.mu.Unlock()
		return fmt.Errorf("%s: plugin not provisioned", TypeDynamicProbe)
	}
	runCtx, cancel := context.WithCancel(ctx)
	p.runCtx = runCtx
	p.cancel = cancel
	p.stopped = false
	p.started = true
	p.wg.Add(1)
	p.mu.Unlock()

	go p.probeLoop(runCtx)
	return nil
}

// CurrentTarget returns the currently discovered and published target address, or "" if offline.
func (p *Plugin) CurrentTarget() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.currentTarget
}

func (p *Plugin) probeLoop(ctx context.Context) {
	defer p.wg.Done()

	p.mu.Lock()
	interval := p.parsed.raw.ProbeInterval.AsDuration()
	p.mu.Unlock()

	// Perform an immediate probe on startup.
	p.runProbeCycle(ctx)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.runProbeCycle(ctx)
		}
	}
}

func (p *Plugin) runProbeCycle(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}

	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return
	}
	pc := p.parsed
	curPort := p.currentPort
	curTarget := p.currentTarget
	p.mu.Unlock()

	// Fast path: if we already have an active target, verify it first.
	if curTarget != "" && curPort > 0 {
		res := pc.probePort(ctx, curPort)
		if res.matched {
			p.handleTargetHealthy(res)
			return
		}
		if ctx.Err() != nil {
			return
		}
		// Current port failed; scan remaining ports in range to detect immediate port migration.
		if pc.startPort != pc.endPort {
			if migrated := pc.scanRange(ctx, curPort); migrated.matched {
				p.publishDiscovered(migrated)
				return
			}
		}
		p.handleProbeMiss()
		return
	}

	// No active target yet: scan the configured port or port range.
	found := pc.scanRange(ctx, 0)
	if ctx.Err() != nil {
		return
	}
	if found.matched {
		p.publishDiscovered(found)
	}
}

func (p *Plugin) handleTargetHealthy(res probeResult) {
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return
	}
	p.failCount = 0
	capturesChanged := !maps.Equal(p.currentCaptures, res.captures)
	p.mu.Unlock()

	if capturesChanged {
		p.publishDiscovered(res)
	}
}

func (p *Plugin) handleProbeMiss() {
	p.mu.Lock()
	if p.stopped || p.currentTarget == "" {
		p.mu.Unlock()
		return
	}
	p.failCount++
	threshold := p.parsed.raw.FailureThreshold
	logger := p.logger
	svcID := p.parsed.raw.ServiceID
	target := p.currentTarget
	failCount := p.failCount
	if failCount < threshold {
		p.mu.Unlock()
		if logger != nil {
			logger.Debug("dynamic_probe check failed; awaiting failure threshold",
				"service_id", svcID, "target", target, "fail_count", failCount, "threshold", threshold)
		}
		return
	}

	unpub := p.unpublish
	p.unpublish = nil
	p.currentTarget = ""
	p.currentPort = 0
	p.currentCaptures = nil
	p.failCount = 0
	p.mu.Unlock()

	if unpub != nil {
		unpub()
	}
	p.closeRelaysForTarget(target)

	if logger != nil {
		logger.Info("dynamic_probe target offline; unpublished service",
			"service_id", svcID, "previous_target", target)
	}
}

func (p *Plugin) publishDiscovered(res probeResult) {
	p.mu.Lock()
	if p.stopped || p.host == nil {
		p.mu.Unlock()
		return
	}
	h := p.host
	pc := p.parsed
	codecs := slices.Clone(p.codecs)
	logger := p.logger
	oldTarget := p.currentTarget
	oldUnpub := p.unpublish
	p.unpublish = nil
	p.publishVersion++
	ver := p.publishVersion
	p.mu.Unlock()

	// Revoke previous service publication before republishing the new target.
	if oldUnpub != nil {
		oldUnpub()
	}
	if oldTarget != "" && oldTarget != res.addr {
		p.closeRelaysForTarget(oldTarget)
	}

	meta := buildMetadata(pc, res)
	delivery := model.DeliveryReliableOrdered
	protos := []string{model.ProtoRawBytes}
	if pc.protocol == "udp" {
		delivery = model.DeliveryUnreliableMessage
		protos = []string{model.ProtoRawDatagram}
	}

	desc := model.ServiceDescriptor{
		ServiceID:      pc.raw.ServiceID,
		Kind:           pc.kind,
		Delivery:       delivery,
		AcceptedProtos: protos,
		Metadata:       meta,
		Version:        ver,
	}

	// Store target before PublishService so any immediate inbound channel sees the new target.
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return
	}
	p.currentTarget = res.addr
	p.currentPort = res.port
	p.currentCaptures = maps.Clone(res.captures)
	p.failCount = 0
	p.mu.Unlock()

	unpub, err := h.PublishService(desc, codecs, p.acceptChannel)
	if err != nil {
		p.mu.Lock()
		p.currentTarget = ""
		p.currentPort = 0
		p.currentCaptures = nil
		p.mu.Unlock()
		if logger != nil {
			logger.Error("dynamic_probe PublishService failed",
				"service_id", pc.raw.ServiceID, "target", res.addr, "err", err)
		}
		return
	}

	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		unpub()
		return
	}
	p.unpublish = unpub
	p.mu.Unlock()

	if logger != nil {
		if oldTarget != "" && oldTarget != res.addr {
			logger.Info("dynamic_probe target changed; revoked and republished service",
				"service_id", pc.raw.ServiceID, "previous_target", oldTarget, "target", res.addr,
				"protocol", pc.protocol, "version", ver)
		} else {
			logger.Info("dynamic_probe discovered target; published service",
				"service_id", pc.raw.ServiceID, "target", res.addr,
				"protocol", pc.protocol, "version", ver)
		}
	}
}

func buildMetadata(pc *parsedConfig, res probeResult) map[string]any {
	meta := make(map[string]any, len(pc.raw.Metadata)+len(res.captures)+6)
	for k, v := range pc.raw.Metadata {
		meta[k] = v
	}
	meta["discovered_addr"] = res.addr
	meta["discovered_host"] = pc.raw.Host
	meta["discovered_port"] = res.port
	meta["protocol"] = pc.protocol
	meta["probe_name"] = pc.probeName
	meta["probe_strategy"] = pc.raw.Strategy
	for k, v := range res.captures {
		key := "probe_" + k
		if _, exists := meta[key]; !exists {
			meta[key] = v
		}
	}
	return meta
}

func (p *Plugin) acceptChannel(_ context.Context, ch contract.Channel) {
	p.mu.Lock()
	if p.stopped || p.runCtx == nil || p.parsed == nil {
		p.mu.Unlock()
		_ = ch.Reset(resetCodeInternal)
		return
	}
	target := p.currentTarget
	pc := p.parsed
	runCtx := p.runCtx
	logger := p.logger
	if target == "" {
		p.mu.Unlock()
		if logger != nil {
			logger.Debug("dynamic_probe rejected inbound channel: no active target", "service_id", pc.raw.ServiceID)
		}
		_ = ch.Reset(resetCodeTargetUnreachable)
		return
	}
	p.wg.Add(1)
	p.mu.Unlock()
	defer p.wg.Done()

	if pc.protocol == "udp" {
		p.forwardUDP(runCtx, ch, pc, target, logger)
		return
	}
	p.forwardTCP(runCtx, ch, pc, target, logger)
}

func (p *Plugin) forwardTCP(runCtx context.Context, ch contract.Channel, pc *parsedConfig, target string, logger *slog.Logger) {
	dialCtx := runCtx
	var cancel context.CancelFunc
	if d := pc.raw.DialTimeout.AsDuration(); d > 0 {
		dialCtx, cancel = context.WithTimeout(runCtx, d)
		defer cancel()
	}

	var dialer net.Dialer
	conn, err := dialer.DialContext(dialCtx, "tcp", target)
	if err != nil {
		if logger != nil {
			logger.Debug("dynamic_probe dial TCP target failed",
				"service_id", pc.raw.ServiceID, "target", target, "err", err)
		}
		_ = ch.Reset(resetCodeTargetUnreachable)
		return
	}

	relayID, ok := p.trackRelay(activeRelay{target: target, conn: conn, ch: ch})
	if !ok {
		_ = conn.Close()
		_ = ch.Reset(resetCodeInternal)
		return
	}
	defer p.untrackRelay(relayID)

	stream, err := ch.AsStream()
	if err != nil {
		if logger != nil {
			logger.Warn("dynamic_probe AsStream failed", "service_id", pc.raw.ServiceID, "err", err)
		}
		_ = conn.Close()
		_ = ch.Reset(resetCodeInternal)
		return
	}

	relayBidirectional(stream, conn)
}

func (p *Plugin) forwardUDP(runCtx context.Context, ch contract.Channel, pc *parsedConfig, target string, logger *slog.Logger) {
	raddr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		if logger != nil {
			logger.Debug("dynamic_probe resolve UDP target failed",
				"service_id", pc.raw.ServiceID, "target", target, "err", err)
		}
		_ = ch.Reset(resetCodeTargetUnreachable)
		return
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		if logger != nil {
			logger.Debug("dynamic_probe dial UDP target failed",
				"service_id", pc.raw.ServiceID, "target", target, "err", err)
		}
		_ = ch.Reset(resetCodeTargetUnreachable)
		return
	}

	sessCtx, sessCancel := context.WithCancel(runCtx)
	defer sessCancel()

	relayID, ok := p.trackRelay(activeRelay{target: target, conn: conn, ch: ch, cancel: sessCancel})
	if !ok {
		_ = conn.Close()
		_ = ch.Reset(resetCodeInternal)
		return
	}
	defer p.untrackRelay(relayID)

	idleTimeout := pc.raw.IdleTimeout.AsDuration()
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
	}
}

func (p *Plugin) trackRelay(r activeRelay) (uint64, bool) {
	p.relaysMu.Lock()
	defer p.relaysMu.Unlock()
	p.mu.Lock()
	stopped := p.stopped
	p.mu.Unlock()
	if stopped {
		return 0, false
	}
	p.nextID++
	id := p.nextID
	p.active[id] = r
	return id, true
}

func (p *Plugin) untrackRelay(id uint64) {
	p.relaysMu.Lock()
	delete(p.active, id)
	p.relaysMu.Unlock()
}

func (p *Plugin) closeRelaysForTarget(target string) {
	p.relaysMu.Lock()
	var doomed []activeRelay
	for _, r := range p.active {
		if target == "" || r.target == target {
			doomed = append(doomed, r)
		}
	}
	p.relaysMu.Unlock()

	for _, r := range doomed {
		if r.cancel != nil {
			r.cancel()
		}
		if r.conn != nil {
			_ = r.conn.Close()
		}
		if r.ch != nil {
			_ = r.ch.Close()
		}
	}
}

func (p *Plugin) Stop(ctx context.Context) error {
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return nil
	}
	p.stopped = true
	unpub := p.unpublish
	p.unpublish = nil
	p.currentTarget = ""
	p.currentPort = 0
	p.currentCaptures = nil
	cancel := p.cancel
	p.cancel = nil
	p.mu.Unlock()

	if unpub != nil {
		unpub()
	}
	if cancel != nil {
		cancel()
	}
	p.closeRelaysForTarget("")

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
