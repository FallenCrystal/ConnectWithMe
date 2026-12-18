package lanbeacon

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

type serviceKey struct {
	owner model.NodeID
	id    model.ServiceID
}

// BindingInfo describes an active dynamically bound local listener and beacon for a remote service.
type BindingInfo struct {
	OwnerNode model.NodeID
	ServiceID model.ServiceID
	Protocol  string
	LocalAddr string
	LocalPort int
}

type tcpActiveRelay struct {
	conn net.Conn
	ch   contract.Channel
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

type serviceEntry struct {
	plugin   *Plugin
	key      serviceKey
	protocol string
	host     string
	port     int
	addr     string

	descMu sync.RWMutex
	desc   model.ServiceDescriptor

	ctx    context.Context
	cancel context.CancelFunc
	notify chan struct{}

	tcpLn *net.TCPListener
	udpPC *net.UDPConn

	relaysMu   sync.Mutex
	nextID     uint64
	tcpRelays  map[uint64]tcpActiveRelay
	udpClients map[netip.AddrPort]*udpClientSession

	wg       sync.WaitGroup
	stopOnce sync.Once
}

// Plugin implements service.lan_beacon.
type Plugin struct {
	mu      sync.Mutex
	cfg     Config
	codecs  []contract.ProtocolCodecPlugin
	logger  *slog.Logger
	host    contract.NetworkHost
	started bool
	stopped bool

	runCtx       context.Context
	cancel       context.CancelFunc
	unsub        func()
	beaconConn   *net.UDPConn
	beaconTarget *net.UDPAddr

	entriesMu sync.Mutex
	entries   map[serviceKey]*serviceEntry

	wg sync.WaitGroup
}

// New creates a new service.lan_beacon plugin instance.
func New() *Plugin {
	return &Plugin{
		cfg:     *defaultConfig(),
		entries: make(map[serviceKey]*serviceEntry),
	}
}

func (p *Plugin) Type() string {
	return TypeLANBeacon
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
		return fmt.Errorf("%s: unexpected config type %T", TypeLANBeacon, rawCfg)
	}
	cfg.applyDefaults()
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

func (p *Plugin) Start(ctx context.Context) error {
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
	logger := p.logger
	p.mu.Unlock()

	targetAddr, err := net.ResolveUDPAddr("udp", cfg.BeaconTarget)
	if err != nil {
		return fmt.Errorf("%s: resolve beacon_target %q: %w", TypeLANBeacon, cfg.BeaconTarget, err)
	}

	network := "udp"
	if targetAddr.IP != nil {
		if targetAddr.IP.To4() != nil {
			network = "udp4"
		} else {
			network = "udp6"
		}
	}

	var localUDP *net.UDPAddr
	if cfg.BeaconBind != "" {
		localUDP, err = net.ResolveUDPAddr(network, cfg.BeaconBind)
		if err != nil {
			return fmt.Errorf("%s: resolve beacon_bind %q: %w", TypeLANBeacon, cfg.BeaconBind, err)
		}
	}

	beaconConn, err := net.ListenUDP(network, localUDP)
	if err != nil {
		return fmt.Errorf("%s: open beacon UDP socket: %w", TypeLANBeacon, err)
	}
	if err := configureBeaconSocket(beaconConn, targetAddr, cfg.MulticastTTL); err != nil && logger != nil {
		logger.Warn("lan_beacon failed to configure multicast TTL", "target", cfg.BeaconTarget, "ttl", cfg.MulticastTTL, "err", err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	evCh, unsub := h.WatchServices(contract.ServiceFilter{
		ServiceID: cfg.ServiceID,
		Kind:      cfg.Kind,
		Owner:     cfg.OwnerNode,
	})

	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		unsub()
		cancel()
		_ = beaconConn.Close()
		return nil
	}
	p.runCtx = runCtx
	p.cancel = cancel
	p.unsub = unsub
	p.beaconConn = beaconConn
	p.beaconTarget = targetAddr
	p.started = true
	p.wg.Add(1)
	p.mu.Unlock()

	go p.watchLoop(runCtx, evCh)
	return nil
}

// ActiveBindings returns a snapshot of all currently bound local listeners managed by this plugin.
func (p *Plugin) ActiveBindings() []BindingInfo {
	p.entriesMu.Lock()
	defer p.entriesMu.Unlock()
	out := make([]BindingInfo, 0, len(p.entries))
	for _, e := range p.entries {
		out = append(out, BindingInfo{
			OwnerNode: e.key.owner,
			ServiceID: e.key.id,
			Protocol:  e.protocol,
			LocalAddr: e.addr,
			LocalPort: e.port,
		})
	}
	return out
}

func (p *Plugin) watchLoop(ctx context.Context, evCh <-chan contract.ServiceCatalogEvent) {
	defer p.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-evCh:
			if !ok {
				return
			}
			p.handleCatalogEvent(ctx, ev)
		}
	}
}

func (p *Plugin) handleCatalogEvent(ctx context.Context, ev contract.ServiceCatalogEvent) {
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return
	}
	cfg := p.cfg
	h := p.host
	logger := p.logger
	p.mu.Unlock()

	var localNode model.NodeID
	if h != nil {
		localNode = h.Local().NodeID
	}

	key := serviceKey{owner: ev.Service.OwnerNode, id: ev.Service.ServiceID}

	switch ev.Type {
	case "down":
		p.removeEntry(key, logger)
	case "up", "update":
		if !cfg.matchesService(ev.Service, localNode) {
			p.removeEntry(key, logger)
			return
		}
		proto := cfg.resolveProtocol(ev.Service)

		p.entriesMu.Lock()
		existing := p.entries[key]
		p.entriesMu.Unlock()

		if existing != nil {
			if existing.protocol == proto {
				existing.updateDescriptor(ev.Service)
				return
			}
			p.removeEntry(key, logger)
		}
		p.startEntry(ctx, key, ev.Service, proto)
	}
}

func (p *Plugin) startEntry(ctx context.Context, key serviceKey, desc model.ServiceDescriptor, proto string) {
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return
	}
	cfg := p.cfg
	h := p.host
	logger := p.logger
	p.mu.Unlock()

	entryCtx, entryCancel := context.WithCancel(ctx)
	entry := &serviceEntry{
		plugin:     p,
		key:        key,
		protocol:   proto,
		desc:       cloneDescriptor(desc),
		ctx:        entryCtx,
		cancel:     entryCancel,
		notify:     make(chan struct{}, 1),
		tcpRelays:  make(map[uint64]tcpActiveRelay),
		udpClients: make(map[netip.AddrPort]*udpClientSession),
	}

	var boundAddr string
	switch proto {
	case ProtocolTCP:
		tcpAddr, err := net.ResolveTCPAddr("tcp", cfg.BindAddress)
		if err != nil {
			entryCancel()
			if logger != nil {
				logger.Error("lan_beacon resolve TCP bind address failed",
					"service_id", key.id, "owner", key.owner, "bind", cfg.BindAddress, "err", err)
			}
			return
		}
		ln, err := net.ListenTCP("tcp", tcpAddr)
		if err != nil {
			entryCancel()
			if logger != nil {
				logger.Error("lan_beacon TCP listen failed",
					"service_id", key.id, "owner", key.owner, "bind", cfg.BindAddress, "err", err)
			}
			return
		}
		entry.tcpLn = ln
		boundAddr = ln.Addr().String()
	case ProtocolUDP:
		udpAddr, err := net.ResolveUDPAddr("udp", cfg.BindAddress)
		if err != nil {
			entryCancel()
			if logger != nil {
				logger.Error("lan_beacon resolve UDP bind address failed",
					"service_id", key.id, "owner", key.owner, "bind", cfg.BindAddress, "err", err)
			}
			return
		}
		pc, err := net.ListenUDP("udp", udpAddr)
		if err != nil {
			entryCancel()
			if logger != nil {
				logger.Error("lan_beacon UDP listen failed",
					"service_id", key.id, "owner", key.owner, "bind", cfg.BindAddress, "err", err)
			}
			return
		}
		entry.udpPC = pc
		boundAddr = pc.LocalAddr().String()
	default:
		entryCancel()
		return
	}

	host, portStr, err := net.SplitHostPort(boundAddr)
	if err != nil {
		entry.stop()
		return
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		entry.stop()
		return
	}
	entry.host = host
	entry.port = port
	entry.addr = boundAddr

	// If replacing an existing entry, stop it synchronously before publishing the replacement.
	p.entriesMu.Lock()
	prev, existed := p.entries[key]
	if existed {
		delete(p.entries, key)
	}
	p.entriesMu.Unlock()
	if existed && prev != nil {
		prev.stop()
	}

	// Start listener & beacon goroutines and announce local endpoint BEFORE exposing entry in p.entries,
	// while Stop() waits for watchLoop (sole caller of startEntry) to exit before draining p.entries.
	p.mu.Lock()
	stopped := p.stopped
	p.mu.Unlock()
	if stopped || ctx.Err() != nil {
		entry.stop()
		return
	}

	if entry.tcpLn != nil {
		entry.wg.Add(1)
		go entry.tcpAcceptLoop()
	} else if entry.udpPC != nil {
		entry.wg.Add(1)
		go entry.udpReadLoop()
	}
	entry.wg.Add(1)
	go entry.beaconLoop()

	if h != nil {
		h.AnnounceLocalEndpoint(fmt.Sprintf("beacon:%s/%s", key.owner, key.id), model.EndpointDesc{
			Kind:      model.EndpointKindIP,
			Value:     boundAddr,
			Transport: proto,
		})
	}

	p.entriesMu.Lock()
	p.entries[key] = entry
	p.entriesMu.Unlock()

	if logger != nil {
		logger.Info("lan_beacon started local listener and beacon",
			"service_id", key.id, "owner", key.owner, "protocol", proto,
			"listen", boundAddr, "beacon_target", cfg.BeaconTarget)
	}
}

func (p *Plugin) removeEntry(key serviceKey, logger *slog.Logger) {
	p.entriesMu.Lock()
	entry, ok := p.entries[key]
	if ok {
		delete(p.entries, key)
	}
	p.entriesMu.Unlock()

	if !ok {
		return
	}
	entry.stop()
	p.mu.Lock()
	h := p.host
	p.mu.Unlock()
	if revoker, ok := h.(interface{ RevokeLocalEndpoint(name string) }); ok {
		revoker.RevokeLocalEndpoint(fmt.Sprintf("beacon:%s/%s", key.owner, key.id))
	}
	if logger != nil {
		logger.Info("lan_beacon stopped listener and beacon for revoked service",
			"service_id", key.id, "owner", key.owner, "listen", entry.addr)
	}
}

func (e *serviceEntry) updateDescriptor(desc model.ServiceDescriptor) {
	e.descMu.Lock()
	e.desc = cloneDescriptor(desc)
	e.descMu.Unlock()
	select {
	case e.notify <- struct{}{}:
	default:
	}
}

func (e *serviceEntry) currentDescriptor() model.ServiceDescriptor {
	e.descMu.RLock()
	defer e.descMu.RUnlock()
	return cloneDescriptor(e.desc)
}

func (e *serviceEntry) beaconLoop() {
	defer e.wg.Done()

	e.plugin.mu.Lock()
	interval := e.plugin.cfg.BeaconInterval.AsDuration()
	e.plugin.mu.Unlock()

	// Emit immediately when bound.
	e.emitBeacon()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-e.ctx.Done():
			return
		case <-e.notify:
			e.emitBeacon()
		case <-ticker.C:
			e.emitBeacon()
		}
	}
}

func (e *serviceEntry) emitBeacon() {
	e.plugin.mu.Lock()
	if e.plugin.stopped || e.plugin.beaconConn == nil || e.plugin.beaconTarget == nil {
		e.plugin.mu.Unlock()
		return
	}
	cfg := e.plugin.cfg
	conn := e.plugin.beaconConn
	target := e.plugin.beaconTarget
	logger := e.plugin.logger
	e.plugin.mu.Unlock()

	vars := templateVars{
		Host:     e.host,
		Port:     e.port,
		Addr:     e.addr,
		Protocol: e.protocol,
		Desc:     e.currentDescriptor(),
	}
	payload, err := renderPayload(cfg, vars)
	if err != nil {
		if logger != nil {
			logger.Warn("lan_beacon render payload failed",
				"service_id", e.key.id, "owner", e.key.owner, "err", err)
		}
		return
	}
	if _, err := conn.WriteToUDP(payload, target); err != nil {
		if e.ctx.Err() == nil && logger != nil {
			logger.Debug("lan_beacon send UDP beacon failed",
				"service_id", e.key.id, "target", target.String(), "err", err)
		}
	}
}

func (e *serviceEntry) tcpAcceptLoop() {
	defer e.wg.Done()
	for {
		conn, err := e.tcpLn.Accept()
		if err != nil {
			return
		}
		e.wg.Add(1)
		go e.handleTCPConn(conn)
	}
}

func (e *serviceEntry) handleTCPConn(conn net.Conn) {
	defer e.wg.Done()

	e.plugin.mu.Lock()
	if e.plugin.stopped {
		e.plugin.mu.Unlock()
		_ = conn.Close()
		return
	}
	h := e.plugin.host
	codecs := slices.Clone(e.plugin.codecs)
	logger := e.plugin.logger
	e.plugin.mu.Unlock()

	if h == nil {
		_ = conn.Close()
		return
	}

	ch, err := h.OpenServiceChannel(e.ctx, contract.OpenServiceRequest{
		ServiceID:      e.key.id,
		PreferredOwner: e.key.owner,
		Codecs:         codecs,
	})
	if err != nil {
		if logger != nil {
			logger.Debug("lan_beacon OpenServiceChannel (TCP) failed",
				"service_id", e.key.id, "owner", e.key.owner, "err", err)
		}
		_ = conn.Close()
		return
	}

	e.relaysMu.Lock()
	if e.ctx.Err() != nil {
		e.relaysMu.Unlock()
		_ = ch.Close()
		_ = conn.Close()
		return
	}
	e.nextID++
	id := e.nextID
	e.tcpRelays[id] = tcpActiveRelay{conn: conn, ch: ch}
	e.relaysMu.Unlock()

	defer func() {
		e.relaysMu.Lock()
		delete(e.tcpRelays, id)
		e.relaysMu.Unlock()
	}()

	stream, err := ch.AsStream()
	if err != nil {
		if logger != nil {
			logger.Warn("lan_beacon AsStream failed", "service_id", e.key.id, "err", err)
		}
		_ = ch.Reset(resetCodeInternal)
		_ = conn.Close()
		return
	}

	relayBidirectional(stream, conn)
}

func (e *serviceEntry) udpReadLoop() {
	defer e.wg.Done()
	e.plugin.mu.Lock()
	maxClients := e.plugin.cfg.MaxUDPClients
	logger := e.plugin.logger
	e.plugin.mu.Unlock()
	if maxClients <= 0 {
		maxClients = defaultMaxUDPClients
	}

	buf := make([]byte, maxUDPPacketSize)
	for {
		n, clientAddr, err := e.udpPC.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}

		e.relaysMu.Lock()
		if e.ctx.Err() != nil {
			e.relaysMu.Unlock()
			return
		}
		sess := e.udpClients[clientAddr]
		if sess == nil {
			if len(e.udpClients) >= maxClients {
				e.relaysMu.Unlock()
				if logger != nil {
					logger.Debug("lan_beacon dropped UDP datagram: max_udp_clients reached",
						"service_id", e.key.id, "owner", e.key.owner, "client", clientAddr, "max_udp_clients", maxClients)
				}
				continue
			}
			sessCtx, sessCancel := context.WithCancel(e.ctx)
			sess = &udpClientSession{
				addr:   clientAddr,
				outCh:  make(chan *model.Buffer, udpClientQueueDepth),
				ctx:    sessCtx,
				cancel: sessCancel,
			}
			sess.touch()
			e.udpClients[clientAddr] = sess
			e.wg.Add(1)
			go e.runUDPClientSession(sess)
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
		e.relaysMu.Unlock()
	}
}

func (e *serviceEntry) removeUDPClientSession(sess *udpClientSession) {
	e.relaysMu.Lock()
	if cur, ok := e.udpClients[sess.addr]; ok && cur == sess {
		delete(e.udpClients, sess.addr)
	}
	e.relaysMu.Unlock()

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

func (e *serviceEntry) runUDPClientSession(sess *udpClientSession) {
	defer e.wg.Done()
	defer sess.cancel()

	e.plugin.mu.Lock()
	h := e.plugin.host
	codecs := slices.Clone(e.plugin.codecs)
	logger := e.plugin.logger
	idleTimeout := e.plugin.cfg.UDPIdleTimeout.AsDuration()
	e.plugin.mu.Unlock()

	if h == nil {
		e.removeUDPClientSession(sess)
		return
	}

	ch, err := h.OpenServiceChannel(sess.ctx, contract.OpenServiceRequest{
		ServiceID:      e.key.id,
		PreferredOwner: e.key.owner,
		Codecs:         codecs,
	})
	if err != nil {
		if logger != nil {
			logger.Debug("lan_beacon OpenServiceChannel (UDP) failed",
				"service_id", e.key.id, "owner", e.key.owner, "client", sess.addr, "err", err)
		}
		e.removeUDPClientSession(sess)
		return
	}

	if e.ctx.Err() != nil {
		_ = ch.Close()
		e.removeUDPClientSession(sess)
		return
	}
	sess.setChannel(ch)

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
				_, _ = e.udpPC.WriteToUDPAddrPort(env.Payload.Bytes(), sess.addr)
				env.Payload.Release()
			}
		}
	}()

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

	e.removeUDPClientSession(sess)
	if timedOut {
		_ = ch.Reset(resetCodeIdleTimeout)
	} else {
		_ = ch.Close()
	}
	sess.cancel()
	<-readDone
}

func (e *serviceEntry) stop() {
	e.stopOnce.Do(func() {
		e.cancel()
		if e.tcpLn != nil {
			_ = e.tcpLn.Close()
		}
		if e.udpPC != nil {
			_ = e.udpPC.Close()
		}

		e.relaysMu.Lock()
		tcpList := make([]tcpActiveRelay, 0, len(e.tcpRelays))
		for _, r := range e.tcpRelays {
			tcpList = append(tcpList, r)
		}
		udpList := make([]*udpClientSession, 0, len(e.udpClients))
		for _, s := range e.udpClients {
			udpList = append(udpList, s)
		}
		e.relaysMu.Unlock()

		for _, r := range tcpList {
			_ = r.conn.Close()
			_ = r.ch.Close()
		}
		for _, s := range udpList {
			s.cancel()
			s.closeChannel()
		}

		e.wg.Wait()
	})
}

func (p *Plugin) Stop(ctx context.Context) error {
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return nil
	}
	p.stopped = true
	unsub := p.unsub
	p.unsub = nil
	cancel := p.cancel
	p.cancel = nil
	bconn := p.beaconConn
	p.beaconConn = nil
	p.mu.Unlock()

	if unsub != nil {
		unsub()
	}
	if cancel != nil {
		cancel()
	}

	p.mu.Lock()
	h := p.host
	p.mu.Unlock()

	done := make(chan struct{})
	go func() {
		// Wait for watchLoop (sole mutator of p.entries & AnnounceLocalEndpoint) to exit first,
		// preventing any concurrent startEntry/entry.wg.Add/AnnounceLocalEndpoint race.
		p.wg.Wait()

		p.entriesMu.Lock()
		entries := make([]*serviceEntry, 0, len(p.entries))
		for k, e := range p.entries {
			entries = append(entries, e)
			delete(p.entries, k)
		}
		p.entriesMu.Unlock()

		for _, e := range entries {
			e.stop()
			if revoker, ok := h.(interface{ RevokeLocalEndpoint(name string) }); ok {
				revoker.RevokeLocalEndpoint(fmt.Sprintf("beacon:%s/%s", e.key.owner, e.key.id))
			}
		}
		if bconn != nil {
			_ = bconn.Close()
		}
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		if bconn != nil {
			_ = bconn.Close()
		}
		return ctx.Err()
	}
}

func cloneDescriptor(d model.ServiceDescriptor) model.ServiceDescriptor {
	d.AcceptedProtos = slices.Clone(d.AcceptedProtos)
	if d.Metadata != nil {
		d.Metadata = maps.Clone(d.Metadata)
	}
	return d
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
