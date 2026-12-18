package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
)

var _ contract.Reloadable = (*Plugin)(nil)

const dialFailureBackoff = 250 * time.Millisecond

// StatsSnapshot reports atomic packet and drop counters for a service.tun instance.
type StatsSnapshot struct {
	TxPackets        uint64
	RxPackets        uint64
	DroppedMTU       uint64
	DroppedMalformed uint64
	DroppedNoRoute   uint64
	DroppedSpoofed   uint64
	DroppedQueueFull uint64
}

type peerState struct {
	nodeID       model.NodeID
	txCh         chan *model.Buffer
	reloadIdleCh chan struct{}
	ctx          context.Context
	cancel       context.CancelFunc

	lastActive atomic.Int64

	chMu     sync.Mutex
	closed   bool
	activeCh contract.Channel
	allChs   map[contract.Channel]struct{}
}

func newPeerState(parent context.Context, nodeID model.NodeID) *peerState {
	ctx, cancel := context.WithCancel(parent)
	ps := &peerState{
		nodeID:       nodeID,
		txCh:         make(chan *model.Buffer, peerTxQueueDepth),
		reloadIdleCh: make(chan struct{}, 1),
		ctx:          ctx,
		cancel:       cancel,
		allChs:       make(map[contract.Channel]struct{}),
	}
	ps.touch()
	return ps
}

func (ps *peerState) touch() {
	ps.lastActive.Store(time.Now().UnixNano())
}

func (ps *peerState) lastActiveTime() time.Time {
	return time.Unix(0, ps.lastActive.Load())
}

func (ps *peerState) currentChannel() contract.Channel {
	ps.chMu.Lock()
	ch := ps.activeCh
	ps.chMu.Unlock()
	return ch
}

func (ps *peerState) attachChannel(ch contract.Channel, replace bool) bool {
	ps.chMu.Lock()
	defer ps.chMu.Unlock()
	if ps.closed {
		return false
	}
	ps.allChs[ch] = struct{}{}
	if replace || ps.activeCh == nil {
		ps.activeCh = ch
	}
	return true
}

func (ps *peerState) detachChannel(ch contract.Channel) {
	ps.chMu.Lock()
	delete(ps.allChs, ch)
	if ps.activeCh == ch {
		ps.activeCh = nil
		for other := range ps.allChs {
			ps.activeCh = other
			break
		}
	}
	ps.chMu.Unlock()
}

func (ps *peerState) closeAllChannels(resetIdle bool) {
	ps.chMu.Lock()
	ps.closed = true
	chs := make([]contract.Channel, 0, len(ps.allChs))
	for ch := range ps.allChs {
		chs = append(chs, ch)
	}
	ps.allChs = make(map[contract.Channel]struct{})
	ps.activeCh = nil
	ps.chMu.Unlock()

	for _, ch := range chs {
		if resetIdle {
			_ = ch.Reset(resetCodeIdleTimeout)
		} else {
			_ = ch.Close()
		}
	}
}

func (ps *peerState) drainQueue() {
	for {
		select {
		case b := <-ps.txCh:
			if b != nil {
				b.Release()
			}
		default:
			return
		}
	}
}

// Plugin implements service.tun.
type Plugin struct {
	reloadMu sync.Mutex

	mu          sync.Mutex
	cfg         Config
	wintunPath  string
	codecs      []contract.ProtocolCodecPlugin
	logger      *slog.Logger
	host        contract.NetworkHost
	devFactory  DeviceFactory
	dev         TUNDevice
	localCIDRs  []netip.Prefix
	router      *routeTable
	started     bool
	stopped     bool
	runCtx      context.Context
	cancel      context.CancelFunc
	unpublish   func()
	unsubCat    func()
	unsubEvents func()

	idleTimeoutNano atomic.Int64

	peersMu    sync.Mutex
	peers      map[model.NodeID]*peerState
	endpointMu sync.Mutex

	txPackets        atomic.Uint64
	rxPackets        atomic.Uint64
	droppedMTU       atomic.Uint64
	droppedMalformed atomic.Uint64
	droppedNoRoute   atomic.Uint64
	droppedSpoofed   atomic.Uint64
	droppedQueueFull atomic.Uint64

	wg sync.WaitGroup
}

// New creates a new service.tun plugin instance backed by the native OS TUN driver.
func New() *Plugin {
	return NewWithDeviceFactory(OpenSystemTUN)
}

// NewWithDeviceFactory creates a service.tun instance using a custom DeviceFactory (e.g. MemoryTUNDevice in tests).
func NewWithDeviceFactory(factory DeviceFactory) *Plugin {
	if factory == nil {
		factory = OpenSystemTUN
	}
	return &Plugin{
		cfg:        *defaultConfig(),
		devFactory: factory,
		peers:      make(map[model.NodeID]*peerState),
	}
}

// SetDeviceFactory overrides the TUNDevice factory before Start is called.
func (p *Plugin) SetDeviceFactory(factory DeviceFactory) {
	if factory == nil {
		factory = OpenSystemTUN
	}
	p.mu.Lock()
	p.devFactory = factory
	p.mu.Unlock()
}

func (p *Plugin) Type() string {
	return TypeTUN
}

func (p *Plugin) BindNetworkHost(h contract.NetworkHost) {
	p.mu.Lock()
	p.host = h
	p.mu.Unlock()
}

func parseAndValidateConfig(ctx contract.ProvisionContext, rawCfg any) (Config, string, error) {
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
		return Config{}, "", fmt.Errorf("%s: unexpected config type %T", TypeTUN, rawCfg)
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return Config{}, "", err
	}

	wintunPath := string(cfg.WintunDLL)
	if wintunPath != "" && ctx.ResolvePath != nil {
		wintunPath = ctx.ResolvePath(cfg.WintunDLL)
	}
	return cloneConfig(cfg), wintunPath, nil
}

func cloneConfig(cfg Config) Config {
	out := cfg
	out.Addresses = slices.Clone(cfg.Addresses)
	if cfg.AutoSubnet != nil {
		cp := *cfg.AutoSubnet
		out.AutoSubnet = &cp
	}
	if cfg.AutoSetup != nil {
		v := *cfg.AutoSetup
		out.AutoSetup = &v
	}
	if len(cfg.Peers) > 0 {
		out.Peers = make([]PeerRouteConfig, len(cfg.Peers))
		for i, p := range cfg.Peers {
			out.Peers[i] = PeerRouteConfig{
				NodeID:       p.NodeID,
				PeerName:     p.PeerName,
				AllowedCIDRs: slices.Clone(p.AllowedCIDRs),
			}
		}
	}
	if cfg.Metadata != nil {
		out.Metadata = make(map[string]any, len(cfg.Metadata))
		for k, v := range cfg.Metadata {
			out.Metadata[k] = v
		}
	}
	return out
}

func buildServiceDescriptor(cfg Config, dev TUNDevice, localCIDRs []netip.Prefix) (model.ServiceDescriptor, []string) {
	addrStrings := make([]string, 0, len(localCIDRs))
	for _, c := range localCIDRs {
		addrStrings = append(addrStrings, c.String())
	}
	meta := make(map[string]any, len(cfg.Metadata)+4)
	for k, v := range cfg.Metadata {
		meta[k] = v
	}
	meta["interface"] = dev.Name()
	meta["mtu"] = dev.MTU()
	meta["addresses"] = addrStrings

	return model.ServiceDescriptor{
		ServiceID:      cfg.ServiceID,
		Kind:           cfg.Kind,
		Delivery:       model.DeliveryUnreliableMessage,
		AcceptedProtos: []string{model.ProtoRawDatagram},
		Metadata:       meta,
	}, addrStrings
}

func cidrListEqual(a, b schema.CIDRList) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Prefix() != b[i].Prefix() {
			return false
		}
	}
	return true
}

func autoSubnetEqual(a, b *schema.CIDR) bool {
	aValid := a != nil && a.IsValid()
	bValid := b != nil && b.IsValid()
	if aValid != bValid {
		return false
	}
	if !aValid {
		return true
	}
	return a.Prefix() == b.Prefix()
}

func structuralConfigDiff(oldCfg Config, oldWintun string, newCfg Config, newWintun string) string {
	switch {
	case oldCfg.InterfaceName != newCfg.InterfaceName:
		return "interface_name"
	case !cidrListEqual(oldCfg.Addresses, newCfg.Addresses):
		return "addresses"
	case !autoSubnetEqual(oldCfg.AutoSubnet, newCfg.AutoSubnet):
		return "auto_subnet"
	case oldCfg.MTU != newCfg.MTU:
		return "mtu"
	case oldCfg.autoSetupEnabled() != newCfg.autoSetupEnabled():
		return "auto_setup"
	case oldCfg.WintunDLL != newCfg.WintunDLL || oldWintun != newWintun:
		return "wintun_dll"
	case oldCfg.ServiceID != newCfg.ServiceID:
		return "service_id"
	case oldCfg.Kind != newCfg.Kind:
		return "kind"
	default:
		return ""
	}
}

func metadataEqual(a, b map[string]any) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return reflect.DeepEqual(a, b)
}

func (p *Plugin) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	cfg, wintunPath, err := parseAndValidateConfig(ctx, rawCfg)
	if err != nil {
		return err
	}

	logger := ctx.Logger
	if logger == nil {
		logger = slog.Default()
	}

	p.mu.Lock()
	p.cfg = cfg
	p.wintunPath = wintunPath
	p.codecs = slices.Clone(ctx.Codecs)
	p.logger = logger
	p.idleTimeoutNano.Store(int64(cfg.ChannelIdleTimeout.AsDuration()))
	p.mu.Unlock()
	return nil
}

// Reload applies live configuration updates in place without tearing down the TUN interface
// or dropping healthy peer channels. If structural device parameters change (interface_name,
// addresses, auto_subnet, mtu, auto_setup, wintun_dll, service_id, kind), Reload returns
// contract.ErrReloadRequiresRestart so the runtime cleanly restarts the service.
func (p *Plugin) Reload(ctx contract.ProvisionContext, rawCfg any) error {
	p.reloadMu.Lock()
	defer p.reloadMu.Unlock()

	newCfg, newWintunPath, err := parseAndValidateConfig(ctx, rawCfg)
	if err != nil {
		return err
	}

	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return fmt.Errorf("%s: instance stopped: %w", TypeTUN, contract.ErrReloadRequiresRestart)
	}
	if !p.started {
		p.cfg = newCfg
		p.wintunPath = newWintunPath
		if len(ctx.Codecs) > 0 {
			p.codecs = slices.Clone(ctx.Codecs)
		}
		if ctx.Logger != nil {
			p.logger = ctx.Logger
		}
		p.idleTimeoutNano.Store(int64(newCfg.ChannelIdleTimeout.AsDuration()))
		p.mu.Unlock()
		return nil
	}

	if changedField := structuralConfigDiff(p.cfg, p.wintunPath, newCfg, newWintunPath); changedField != "" {
		p.mu.Unlock()
		return fmt.Errorf("%s: structural field %q changed: %w", TypeTUN, changedField, contract.ErrReloadRequiresRestart)
	}

	oldCfg := p.cfg
	h := p.host
	dev := p.dev
	router := p.router
	localCIDRs := slices.Clone(p.localCIDRs)
	codecs := slices.Clone(p.codecs)
	logger := p.logger
	if ctx.Logger != nil {
		logger = ctx.Logger
	}
	p.mu.Unlock()

	// Republish updated service descriptor metadata BEFORE mutating state so any failure
	// leaves prior state intact (contract.Reloadable atomicity guarantee).
	metadataChanged := !metadataEqual(oldCfg.Metadata, newCfg.Metadata)
	if metadataChanged && h != nil && dev != nil {
		desc, _ := buildServiceDescriptor(newCfg, dev, localCIDRs)
		newUnpub, pubErr := h.PublishService(desc, codecs, p.acceptChannel)
		if pubErr != nil {
			return fmt.Errorf("%s: republish TUN service metadata: %w", TypeTUN, pubErr)
		}
		p.mu.Lock()
		if p.stopped {
			p.mu.Unlock()
			newUnpub()
			return contract.ErrClosed
		}
		p.unpublish = newUnpub
		p.mu.Unlock()
	}

	// Collect active session identities from NetworkHost to reconcile PeerName / auto_subnet rules.
	var activePeers []model.PeerIdentity
	if h != nil {
		localNodeID := h.Local().NodeID
		for _, s := range h.Sessions() {
			if s.Peer.NodeID != "" && s.Peer.NodeID != localNodeID {
				activePeers = append(activePeers, s.Peer)
			}
		}
	}
	if router != nil {
		router.UpdateStaticPeers(newCfg.Peers, activePeers)
	}

	idleChanged := oldCfg.ChannelIdleTimeout != newCfg.ChannelIdleTimeout

	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return contract.ErrClosed
	}
	p.cfg = cloneConfig(newCfg)
	p.wintunPath = newWintunPath
	p.logger = logger
	p.idleTimeoutNano.Store(int64(newCfg.ChannelIdleTimeout.AsDuration()))
	p.mu.Unlock()

	// Reconcile active peer states: close channels for removed/revoked peers and notify remaining peers
	// if channel_idle_timeout changed.
	var revokedPeers []model.NodeID
	p.peersMu.Lock()
	for peerID, ps := range p.peers {
		if router != nil && !router.PeerHasAllowedCIDRs(peerID) {
			revokedPeers = append(revokedPeers, peerID)
			continue
		}
		if idleChanged {
			select {
			case ps.reloadIdleCh <- struct{}{}:
			default:
			}
		}
	}
	p.peersMu.Unlock()

	for _, peerID := range revokedPeers {
		p.removePeerState(peerID, false)
	}

	if logger != nil {
		ifName := ""
		if dev != nil {
			ifName = dev.Name()
		}
		logger.Info("service.tun reloaded in place",
			"service_id", newCfg.ServiceID,
			"interface", ifName,
			"peers", len(newCfg.Peers),
			"revoked_peers", len(revokedPeers),
			"channel_idle_timeout", newCfg.ChannelIdleTimeout.AsDuration(),
			"metadata_updated", metadataChanged,
		)
	}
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
	wintunPath := p.wintunPath
	codecs := slices.Clone(p.codecs)
	logger := p.logger
	factory := p.devFactory
	p.mu.Unlock()

	localIdent := h.Local()
	var autoSub netip.Prefix
	if cfg.AutoSubnet != nil && cfg.AutoSubnet.IsValid() {
		autoSub = cfg.AutoSubnet.Prefix()
	}

	localCIDRs := make([]netip.Prefix, 0, len(cfg.Addresses)+1)
	for _, c := range cfg.Addresses {
		if c.IsValid() {
			localCIDRs = append(localCIDRs, c.Prefix())
		}
	}
	if len(localCIDRs) == 0 && autoSub.IsValid() {
		if localIdent.NodeID == "" {
			return fmt.Errorf("%s: cannot derive deterministic local IP from empty local NodeID", TypeTUN)
		}
		derived, err := DeriveDeterministicIP(autoSub, localIdent.NodeID)
		if err != nil {
			return fmt.Errorf("%s: derive deterministic local IP: %w", TypeTUN, err)
		}
		localCIDRs = append(localCIDRs, netip.PrefixFrom(derived, autoSub.Bits()))
	}

	router := newRouteTable(localCIDRs, autoSub, cfg.Peers)
	// Pre-register any already-active peers from host.Sessions().
	for _, s := range h.Sessions() {
		if s.Peer.NodeID != "" && s.Peer.NodeID != localIdent.NodeID {
			router.RegisterPeer(s.Peer)
		}
	}

	routes := router.AllPeerRoutes()
	if autoSub.IsValid() {
		routes = append(routes, autoSub.Masked())
	}

	dev, err := factory(DeviceOptions{
		Name:       cfg.InterfaceName,
		MTU:        cfg.MTU,
		LocalCIDRs: localCIDRs,
		Routes:     routes,
		AutoSetup:  cfg.autoSetupEnabled(),
		WintunDLL:  wintunPath,
		Logger:     logger,
	})
	if err != nil {
		return fmt.Errorf("%s: open TUN device: %w", TypeTUN, err)
	}

	runCtx, cancel := context.WithCancel(ctx)

	desc, addrStrings := buildServiceDescriptor(cfg, dev, localCIDRs)

	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		cancel()
		_ = dev.Close()
		return nil
	}
	p.dev = dev
	p.localCIDRs = localCIDRs
	p.router = router
	p.runCtx = runCtx
	p.cancel = cancel
	p.idleTimeoutNano.Store(int64(cfg.ChannelIdleTimeout.AsDuration()))
	p.started = true
	p.mu.Unlock()

	unpub, err := h.PublishService(desc, codecs, p.acceptChannel)
	if err != nil {
		p.mu.Lock()
		p.started = false
		p.dev = nil
		p.mu.Unlock()
		cancel()
		_ = dev.Close()
		return fmt.Errorf("%s: publish TUN service: %w", TypeTUN, err)
	}

	catCh, unsubCat := h.WatchServices(contract.ServiceFilter{
		ServiceID: cfg.ServiceID,
		Kind:      cfg.Kind,
	})
	evCh, unsubEv := h.SubscribeEvents(contract.EventSessionUp, contract.EventSessionDown)

	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		unpub()
		if unsubCat != nil {
			unsubCat()
		}
		if unsubEv != nil {
			unsubEv()
		}
		cancel()
		_ = dev.Close()
		return nil
	}
	p.unpublish = unpub
	p.unsubCat = unsubCat
	p.unsubEvents = unsubEv
	p.wg.Add(1)
	if catCh != nil {
		p.wg.Add(1)
	}
	if evCh != nil {
		p.wg.Add(1)
	}
	p.mu.Unlock()

	p.endpointMu.Lock()
	p.mu.Lock()
	canAnnounce := !p.stopped
	p.mu.Unlock()
	if canAnnounce {
		h.AnnounceLocalEndpoint("tun", model.EndpointDesc{
			Kind:      model.EndpointKindOpaque,
			Value:     dev.Name(),
			Transport: "tun",
			Attributes: map[string]string{
				"mtu":       strconv.Itoa(dev.MTU()),
				"addresses": strings.Join(addrStrings, ","),
			},
		})
	}
	p.endpointMu.Unlock()

	if logger != nil {
		logger.Info("service.tun started",
			"service_id", cfg.ServiceID, "interface", dev.Name(),
			"mtu", dev.MTU(), "addresses", addrStrings)
		if dev.MTU() > defaultSingleFragmentUDPMTU {
			logger.Warn("service.tun MTU exceeds single-fragment UDP DATAGRAM payload limit (1192 bytes); "+
				"default transport.udp max_datagram_bytes=1232 fragments DATAGRAM frames above 1192 bytes into 2 pieces; "+
				"consider mtu <= 1192 for IPv4-only UDP or higher max_datagram_bytes where path MTU allows",
				"service_id", cfg.ServiceID,
				"interface", dev.Name(),
				"mtu", dev.MTU(),
				"udp_single_fragment_mtu", defaultSingleFragmentUDPMTU,
				"default_udp_max_datagram_bytes", defaultUDPMaxDatagramBytes,
			)
		}
	}

	go p.tunReadLoop(runCtx, dev)
	if catCh != nil {
		go p.watchCatalogLoop(runCtx, catCh)
	}
	if evCh != nil {
		go p.watchEventsLoop(runCtx, evCh)
	}
	return nil
}

// LocalAddresses returns the resolved local CIDRs configured on the TUN interface.
func (p *Plugin) LocalAddresses() []netip.Prefix {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.localCIDRs)
}

// Device returns the active TUNDevice, or nil if not started.
func (p *Plugin) Device() TUNDevice {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.dev
}

// Stats returns a snapshot of packet forwarding and drop counters.
func (p *Plugin) Stats() StatsSnapshot {
	return StatsSnapshot{
		TxPackets:        p.txPackets.Load(),
		RxPackets:        p.rxPackets.Load(),
		DroppedMTU:       p.droppedMTU.Load(),
		DroppedMalformed: p.droppedMalformed.Load(),
		DroppedNoRoute:   p.droppedNoRoute.Load(),
		DroppedSpoofed:   p.droppedSpoofed.Load(),
		DroppedQueueFull: p.droppedQueueFull.Load(),
	}
}

func (p *Plugin) watchCatalogLoop(ctx context.Context, evCh <-chan contract.ServiceCatalogEvent) {
	defer p.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-evCh:
			if !ok {
				return
			}
			p.handleCatalogEvent(ev)
		}
	}
}

func (p *Plugin) handleCatalogEvent(ev contract.ServiceCatalogEvent) {
	p.mu.Lock()
	if p.stopped || p.host == nil || p.router == nil {
		p.mu.Unlock()
		return
	}
	h := p.host
	router := p.router
	logger := p.logger
	p.mu.Unlock()

	owner := ev.Service.OwnerNode
	if owner == "" || owner == h.Local().NodeID {
		return
	}

	switch ev.Type {
	case "up", "update":
		ident := p.resolvePeerIdentity(h, owner)
		if assigned := router.RegisterPeer(ident); len(assigned) > 0 && logger != nil {
			logger.Debug("service.tun registered remote peer routes",
				"peer", owner, "cidrs", assigned)
		}
	case "down":
		router.UnregisterDynamicPeer(owner)
		p.removePeerState(owner, false)
	}
}

func (p *Plugin) watchEventsLoop(ctx context.Context, evCh <-chan contract.RuntimeEvent) {
	defer p.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-evCh:
			if !ok {
				return
			}
			p.mu.Lock()
			if p.stopped || p.host == nil || p.router == nil {
				p.mu.Unlock()
				return
			}
			h := p.host
			router := p.router
			p.mu.Unlock()

			switch ev.Type {
			case contract.EventSessionUp:
				if ev.Peer != "" && ev.Peer != h.Local().NodeID {
					router.RegisterPeer(p.resolvePeerIdentity(h, ev.Peer))
				}
			case contract.EventSessionDown:
				if ev.Peer != "" {
					p.removePeerState(ev.Peer, false)
				}
			}
		}
	}
}

func (p *Plugin) resolvePeerIdentity(h contract.NetworkHost, nodeID model.NodeID) model.PeerIdentity {
	for _, s := range h.Sessions() {
		if s.Peer.NodeID == nodeID {
			return s.Peer
		}
	}
	return model.PeerIdentity{NodeID: nodeID}
}

func (p *Plugin) tunReadLoop(ctx context.Context, dev TUNDevice) {
	defer p.wg.Done()

	mtu := min(dev.MTU(), maxTUNMTU)
	bufSize := mtu + 128
	if bufSize < maxTUNMTU+128 {
		bufSize = maxTUNMTU + 128
	}
	buf := make([]byte, bufSize)

	for {
		n, err := dev.ReadPacket(buf)
		if err != nil {
			if errors.Is(err, io.ErrShortBuffer) {
				p.droppedMTU.Add(1)
				p.mu.Lock()
				logger := p.logger
				p.mu.Unlock()
				if logger != nil {
					logger.Debug("service.tun dropped oversized outbound packet (short read buffer)", "interface", dev.Name(), "mtu", mtu)
				}
				continue
			}
			if ctx.Err() == nil {
				p.mu.Lock()
				logger := p.logger
				p.mu.Unlock()
				if logger != nil {
					logger.Debug("service.tun ReadPacket stopped", "interface", dev.Name(), "err", err)
				}
			}
			return
		}
		if n <= 0 {
			continue
		}
		if n > mtu {
			p.droppedMTU.Add(1)
			p.mu.Lock()
			logger := p.logger
			p.mu.Unlock()
			if logger != nil {
				logger.Debug("service.tun dropped outbound packet exceeding MTU", "len", n, "mtu", mtu)
			}
			continue
		}

		pkt := buf[:n]
		_, _, dst, ok := parseIPPacket(pkt)
		if !ok {
			p.droppedMalformed.Add(1)
			continue
		}

		p.mu.Lock()
		router := p.router
		p.mu.Unlock()
		if router == nil {
			continue
		}

		peerID, found := router.LookupDst(dst)
		if !found {
			p.droppedNoRoute.Add(1)
			continue
		}
		p.enqueueToPeer(peerID, pkt)
	}
}

func (p *Plugin) getOrCreatePeerState(peerID model.NodeID) *peerState {
	p.peersMu.Lock()
	defer p.peersMu.Unlock()

	if ps, ok := p.peers[peerID]; ok {
		return ps
	}

	p.mu.Lock()
	if p.stopped || p.runCtx == nil {
		p.mu.Unlock()
		return nil
	}
	runCtx := p.runCtx
	p.wg.Add(1)
	p.mu.Unlock()

	ps := newPeerState(runCtx, peerID)
	p.peers[peerID] = ps
	go p.runPeerTxLoop(ps)
	return ps
}

func (p *Plugin) removePeerState(peerID model.NodeID, resetIdle bool) {
	p.peersMu.Lock()
	ps, ok := p.peers[peerID]
	if ok {
		delete(p.peers, peerID)
	}
	p.peersMu.Unlock()
	if !ok {
		return
	}
	ps.cancel()
	ps.closeAllChannels(resetIdle)
	ps.drainQueue()
}

func (p *Plugin) enqueueToPeer(peerID model.NodeID, pkt []byte) {
	ps := p.getOrCreatePeerState(peerID)
	if ps == nil {
		return
	}
	pbuf := model.AcquireBuffer(len(pkt))
	copy(pbuf.Bytes(), pkt)
	select {
	case ps.txCh <- pbuf:
	default:
		pbuf.Release()
		p.droppedQueueFull.Add(1)
	}
}

func (p *Plugin) runPeerTxLoop(ps *peerState) {
	defer p.wg.Done()
	defer func() {
		p.peersMu.Lock()
		if cur, ok := p.peers[ps.nodeID]; ok && cur == ps {
			delete(p.peers, ps.nodeID)
		}
		p.peersMu.Unlock()
		ps.cancel()
		ps.drainQueue()
	}()

	p.mu.Lock()
	svcID := p.cfg.ServiceID
	h := p.host
	codecs := slices.Clone(p.codecs)
	logger := p.logger
	p.mu.Unlock()

	idleTimeout := time.Duration(p.idleTimeoutNano.Load())
	var timer *time.Timer
	var timerCh <-chan time.Time
	stopTimer := func() {
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer = nil
			timerCh = nil
		}
	}
	if idleTimeout > 0 {
		timer = time.NewTimer(idleTimeout)
		timerCh = timer.C
	}
	defer func() {
		stopTimer()
	}()

	var nextDialAfter time.Time

	for {
		select {
		case <-ps.ctx.Done():
			ps.closeAllChannels(false)
			return
		case <-ps.reloadIdleCh:
			idleTimeout = time.Duration(p.idleTimeoutNano.Load())
			stopTimer()
			if idleTimeout > 0 {
				elapsed := time.Since(ps.lastActiveTime())
				if elapsed >= idleTimeout {
					ps.closeAllChannels(true)
					return
				}
				timer = time.NewTimer(idleTimeout - elapsed)
				timerCh = timer.C
			}
		case <-timerCh:
			idleTimeout = time.Duration(p.idleTimeoutNano.Load())
			if idleTimeout <= 0 {
				stopTimer()
				continue
			}
			elapsed := time.Since(ps.lastActiveTime())
			if elapsed >= idleTimeout {
				ps.closeAllChannels(true)
				return
			}
			timer.Reset(idleTimeout - elapsed)
		case pbuf := <-ps.txCh:
			if pbuf == nil {
				continue
			}
			ch := ps.currentChannel()
			if ch == nil {
				now := time.Now()
				if !nextDialAfter.IsZero() && now.Before(nextDialAfter) {
					pbuf.Release()
					continue
				}
				opened, err := h.OpenServiceChannel(ps.ctx, contract.OpenServiceRequest{
					ServiceID:      svcID,
					PreferredOwner: ps.nodeID,
					Codecs:         codecs,
				})
				if err != nil {
					pbuf.Release()
					nextDialAfter = time.Now().Add(dialFailureBackoff)
					if ps.ctx.Err() == nil && logger != nil {
						logger.Debug("service.tun OpenServiceChannel failed",
							"service_id", svcID, "peer", ps.nodeID, "err", err)
					}
					continue
				}
				nextDialAfter = time.Time{}
				p.mu.Lock()
				if p.stopped {
					p.mu.Unlock()
					_ = opened.Close()
					pbuf.Release()
					return
				}
				p.wg.Add(1)
				p.mu.Unlock()
				if !ps.attachChannel(opened, true) {
					p.wg.Done()
					_ = opened.Close()
					pbuf.Release()
					return
				}
				go func(c contract.Channel) {
					defer p.wg.Done()
					p.readFromChannel(ps, c)
				}(opened)
				ch = opened
			}

			ps.touch()
			if err := ch.SendEnvelope(ps.ctx, contract.Envelope{
				Proto:   model.ProtoRawDatagram,
				Payload: pbuf,
			}); err != nil {
				if errors.Is(err, contract.ErrFrameTooLarge) {
					p.droppedMTU.Add(1)
					if ps.ctx.Err() == nil && logger != nil {
						logger.Debug("service.tun dropped outbound packet exceeding carrier frame limit",
							"service_id", svcID, "peer", ps.nodeID, "err", err)
					}
					continue
				}
				ps.detachChannel(ch)
				_ = ch.Close()
				if ps.ctx.Err() == nil && logger != nil {
					logger.Debug("service.tun SendEnvelope failed",
						"service_id", svcID, "peer", ps.nodeID, "err", err)
				}
				continue
			}
			p.txPackets.Add(1)
		}
	}
}

func (p *Plugin) acceptChannel(_ context.Context, ch contract.Channel) {
	p.mu.Lock()
	if p.stopped || p.runCtx == nil || p.router == nil || p.dev == nil {
		p.mu.Unlock()
		_ = ch.Reset(resetCodeInternal)
		return
	}
	router := p.router
	logger := p.logger
	svcID := p.cfg.ServiceID
	p.wg.Add(1)
	p.mu.Unlock()
	defer p.wg.Done()

	peer := ch.Peer()
	if peer.NodeID == "" {
		_ = ch.Reset(resetCodeProtocolError)
		return
	}

	router.RegisterPeer(peer)
	if !router.PeerHasAllowedCIDRs(peer.NodeID) {
		if logger != nil {
			logger.Warn("service.tun rejected channel from peer with no allowed CIDRs",
				"service_id", svcID, "peer", peer.NodeID)
		}
		_ = ch.Reset(resetCodeForbidden)
		return
	}

	ps := p.getOrCreatePeerState(peer.NodeID)
	if ps == nil {
		_ = ch.Reset(resetCodeInternal)
		return
	}
	if !ps.attachChannel(ch, false) {
		_ = ch.Close()
		return
	}
	ps.touch()

	p.readFromChannel(ps, ch)
}

func (p *Plugin) readFromChannel(ps *peerState, ch contract.Channel) {
	defer func() {
		ps.detachChannel(ch)
		_ = ch.Close()
	}()

	p.mu.Lock()
	dev := p.dev
	router := p.router
	logger := p.logger
	svcID := p.cfg.ServiceID
	p.mu.Unlock()
	if dev == nil || router == nil {
		return
	}
	mtu := min(dev.MTU(), maxTUNMTU)

	for {
		env, err := ch.RecvEnvelope(ps.ctx)
		if err != nil {
			return
		}
		if env.Payload == nil {
			continue
		}

		pkt := env.Payload.Bytes()
		if len(pkt) == 0 || len(pkt) > mtu {
			p.droppedMTU.Add(1)
			env.Payload.Release()
			if logger != nil {
				logger.Debug("service.tun dropped inbound packet exceeding MTU",
					"service_id", svcID, "peer", ps.nodeID, "len", len(pkt), "mtu", mtu)
			}
			continue
		}

		ver, src, dst, ok := parseIPPacket(pkt)
		if !ok {
			p.droppedMalformed.Add(1)
			env.Payload.Release()
			if logger != nil {
				logger.Debug("service.tun dropped malformed IP packet from peer",
					"service_id", svcID, "peer", ps.nodeID, "len", len(pkt))
			}
			continue
		}

		if !router.CheckPeerSource(ps.nodeID, src) {
			p.droppedSpoofed.Add(1)
			env.Payload.Release()
			if logger != nil {
				logger.Warn("service.tun dropped packet with spoofed source IP",
					"service_id", svcID, "peer", ps.nodeID,
					"ip_version", ver, "src_ip", src.String(), "dst_ip", dst.String())
			}
			continue
		}

		_, werr := dev.WritePacket(pkt)
		env.Payload.Release()
		if werr != nil {
			if ps.ctx.Err() == nil && logger != nil {
				logger.Debug("service.tun WritePacket failed",
					"service_id", svcID, "peer", ps.nodeID, "err", werr)
			}
			continue
		}
		ps.touch()
		p.rxPackets.Add(1)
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
	unsubCat := p.unsubCat
	p.unsubCat = nil
	unsubEv := p.unsubEvents
	p.unsubEvents = nil
	cancel := p.cancel
	p.cancel = nil
	dev := p.dev
	p.dev = nil
	h := p.host
	logger := p.logger
	svcID := p.cfg.ServiceID
	p.mu.Unlock()

	if unpub != nil {
		unpub()
	}
	if unsubCat != nil {
		unsubCat()
	}
	if unsubEv != nil {
		unsubEv()
	}
	p.endpointMu.Lock()
	if revoker, ok := h.(interface{ RevokeLocalEndpoint(name string) }); ok {
		revoker.RevokeLocalEndpoint("tun")
	}
	p.endpointMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if dev != nil {
		_ = dev.Close()
	}

	p.peersMu.Lock()
	peerList := make([]*peerState, 0, len(p.peers))
	for k, ps := range p.peers {
		peerList = append(peerList, ps)
		delete(p.peers, k)
	}
	p.peersMu.Unlock()

	for _, ps := range peerList {
		ps.cancel()
		ps.closeAllChannels(false)
		ps.drainQueue()
	}

	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()

	var retErr error
	select {
	case <-done:
	case <-ctx.Done():
		retErr = ctx.Err()
	}

	if logger != nil {
		st := p.Stats()
		logger.Info("service.tun stopped",
			"service_id", svcID,
			"tx_packets", st.TxPackets, "rx_packets", st.RxPackets,
			"dropped_spoofed", st.DroppedSpoofed, "dropped_mtu", st.DroppedMTU,
			"dropped_no_route", st.DroppedNoRoute, "dropped_malformed", st.DroppedMalformed)
	}
	return retErr
}
