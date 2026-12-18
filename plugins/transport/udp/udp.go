package udp

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"strconv"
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
	PluginType = "transport.udp"

	defaultMaxDatagramBytes      = 1232
	minDatagramBytes             = 1200
	maxDatagramBytes             = 1472
	maxDatagramReadBytes         = 65536
	udpHeaderBytes               = 5
	cookieBytes                  = 16
	defaultPendingHandshakeTTL   = 10 * time.Second
	defaultPendingHandshakeLimit = 1024
	cookieRotateInterval         = 2 * time.Minute
	carrierQueueDepth            = 1024

	udpTypeData           byte = 0x01
	udpTypeCookieChallenge byte = 0x02
	udpTypeDataWithCookie byte = 0x03
	udpTypePrime          byte = 0x04
)

func init() {
	registry.Register(contract.PluginSpec{
		Type:                 PluginType,
		Category:             contract.CategoryTransport,
		Summary:              "UDP datagram transport with LinkToken demux, roaming, and cookie anti-DoS",
		LinkKinds:            contract.LinkKindPacket,
		RequiredOutboundCaps: contract.OutboundCaps{Packet: true},
		NewConfig:            func() any { return defaultListenerConfig() },
		NewPlugin:            func() contract.Plugin { return New() },
		Connectors: []contract.ConnectorSpec{
			{
				HandlerType:     PluginType,
				NewDialSpec:     func() any { return &DialSpec{} },
				NewLocalOptions: func() any { return defaultLocalOptions() },
			},
		},
	})
}

// ListenerConfig configures a transport.udp inbound listener.
type ListenerConfig struct {
	Socket                string          `json:"socket" jsonschema:"required,description=使用的共享套接字 id（packet_sockets[].id）"`
	MaxDatagramBytes      int             `json:"max_datagram_bytes,omitempty" jsonschema:"default=1232,minimum=1200,maximum=1472,description=单个 UDP 数据报最大字节数"`
	PendingHandshakeTTL   schema.Duration `json:"pending_handshake_ttl,omitempty" jsonschema:"default=10s,description=未完成握手的待定链路清理超时"`
	PendingHandshakeLimit int             `json:"pending_handshake_limit,omitempty" jsonschema:"default=1024,minimum=1,description=待握手链路数上限（超出后启用 Cookie 抗 DoS 模式）"`
}

func defaultListenerConfig() *ListenerConfig {
	return &ListenerConfig{
		MaxDatagramBytes:      defaultMaxDatagramBytes,
		PendingHandshakeTTL:   schema.Duration(defaultPendingHandshakeTTL),
		PendingHandshakeLimit: defaultPendingHandshakeLimit,
	}
}

// Validate validates ListenerConfig.
func (c *ListenerConfig) Validate() error {
	if c.Socket == "" {
		return errors.New("transport.udp: socket is required")
	}
	if c.MaxDatagramBytes < minDatagramBytes || c.MaxDatagramBytes > maxDatagramBytes {
		return fmt.Errorf("transport.udp: max_datagram_bytes must be between %d and %d, got %d", minDatagramBytes, maxDatagramBytes, c.MaxDatagramBytes)
	}
	if c.PendingHandshakeTTL <= 0 {
		return errors.New("transport.udp: pending_handshake_ttl must be positive")
	}
	if c.PendingHandshakeLimit < 1 {
		return errors.New("transport.udp: pending_handshake_limit must be >= 1")
	}
	return nil
}

// ReferencedSockets implements contract.SocketRefProvider for Stage 7 validation.
func (c *ListenerConfig) ReferencedSockets() []string {
	if c.Socket == "" {
		return nil
	}
	return []string{c.Socket}
}

// DialSpec describes remote parameters for dialing a transport.udp endpoint.
type DialSpec struct {
	Address string `json:"address" jsonschema:"required,description=目标 UDP host:port"`
}

// Validate validates DialSpec.
func (d *DialSpec) Validate() error {
	host, portStr, err := net.SplitHostPort(d.Address)
	if err != nil || host == "" {
		return fmt.Errorf("transport.udp: invalid address %q", d.Address)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return fmt.Errorf("transport.udp: invalid port in address %q", d.Address)
	}
	return nil
}

// TargetEndpoints implements contract.TargetEndpointProvider.
func (d DialSpec) TargetEndpoints() []model.EndpointDesc {
	if d.Address == "" {
		return nil
	}
	kind := model.EndpointKindHostPort
	if _, err := netip.ParseAddrPort(d.Address); err == nil {
		kind = model.EndpointKindIP
	}
	return []model.EndpointDesc{{
		Kind:      kind,
		Value:     d.Address,
		Transport: "udp",
	}}
}

// LocalOptions describes local dial options for transport.udp.
type LocalOptions struct {
	contract.CommonLocalOptions
	Socket           string `json:"socket,omitempty" jsonschema:"description=从哪个共享套接字发出（打洞时必须与反射地址查询使用同一套接字）；空=通过 outbound 新建独占套接字"`
	MaxDatagramBytes int    `json:"max_datagram_bytes,omitempty" jsonschema:"default=1232,minimum=1200,maximum=1472,description=单个 UDP 数据报最大字节数"`
}

func defaultLocalOptions() *LocalOptions {
	return &LocalOptions{
		MaxDatagramBytes: defaultMaxDatagramBytes,
	}
}

// Validate validates LocalOptions.
func (o *LocalOptions) Validate() error {
	if o.MaxDatagramBytes != 0 && (o.MaxDatagramBytes < minDatagramBytes || o.MaxDatagramBytes > maxDatagramBytes) {
		return fmt.Errorf("transport.udp: max_datagram_bytes must be between %d and %d, got %d", minDatagramBytes, maxDatagramBytes, o.MaxDatagramBytes)
	}
	return nil
}

// ReferencedSockets implements contract.SocketRefProvider for Stage 7 validation.
func (o *LocalOptions) ReferencedSockets() []string {
	if o.Socket == "" {
		return nil
	}
	return []string{o.Socket}
}

func packetClassifier(pkt []byte, _ contract.PacketAddr) bool {
	if len(pkt) < udpHeaderBytes {
		return false
	}
	typ := pkt[4]
	if typ < udpTypeData || typ > udpTypePrime {
		return false
	}
	tok := binary.BigEndian.Uint32(pkt[:4])
	return tok != 0 && tok != 0xFFFFFFFF
}

// Plugin implements TransportListener and ConnectorProvider for transport.udp.
type Plugin struct {
	mu         sync.RWMutex
	cfg        ListenerConfig
	instanceID string
	host       contract.NetworkHost
	logger     *slog.Logger
	hostLogger *slog.Logger

	listening bool
	table     *demuxTable
	lnEntry   *listenerState
	stopCtx   func() bool
}

// New creates a new transport.udp plugin instance.
func New() *Plugin {
	return &Plugin{
		cfg: *defaultListenerConfig(),
	}
}

func safeHostLogger(h contract.NetworkHost) (l *slog.Logger) {
	if h == nil {
		return nil
	}
	defer func() {
		if recover() != nil {
			l = nil
		}
	}()
	return h.Logger()
}

func (p *Plugin) getLogger() *slog.Logger {
	p.mu.RLock()
	l := p.logger
	hl := p.hostLogger
	p.mu.RUnlock()
	if l != nil {
		return l
	}
	if hl != nil {
		return hl
	}
	return slog.Default()
}

func (p *Plugin) Type() string {
	return PluginType
}

// BindNetworkHost binds the runtime NetworkHost.
func (p *Plugin) BindNetworkHost(h contract.NetworkHost) {
	hl := safeHostLogger(h)
	p.mu.Lock()
	p.host = h
	p.hostLogger = hl
	p.mu.Unlock()
}

// Provision configures the listener instance.
func (p *Plugin) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	var cfg ListenerConfig
	switch v := rawCfg.(type) {
	case *ListenerConfig:
		if v != nil {
			cfg = *v
		} else {
			cfg = *defaultListenerConfig()
		}
	case ListenerConfig:
		cfg = v
	default:
		return fmt.Errorf("transport.udp: unexpected config type %T", rawCfg)
	}
	if cfg.MaxDatagramBytes == 0 {
		cfg.MaxDatagramBytes = defaultMaxDatagramBytes
	}
	if cfg.PendingHandshakeTTL == 0 {
		cfg.PendingHandshakeTTL = schema.Duration(defaultPendingHandshakeTTL)
	}
	if cfg.PendingHandshakeLimit == 0 {
		cfg.PendingHandshakeLimit = defaultPendingHandshakeLimit
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	p.mu.Lock()
	p.cfg = cfg
	p.instanceID = ctx.InstanceID
	if ctx.Logger != nil {
		p.logger = ctx.Logger
	}
	p.mu.Unlock()
	return nil
}

// Listen subscribes to the configured SharedPacketSocket and demultiplexes inbound UDP links.
func (p *Plugin) Listen(ctx context.Context, handler contract.InboundRawLinkHandler) error {
	if handler == nil {
		return errors.New("transport.udp: nil inbound handler")
	}

	p.mu.Lock()
	if p.listening {
		p.mu.Unlock()
		return errors.New("transport.udp: listener already active")
	}
	cfg := p.cfg
	h := p.host
	sourceID := p.instanceID
	if sourceID == "" {
		sourceID = PluginType
	}
	p.mu.Unlock()

	logger := p.getLogger()

	if h == nil {
		return errors.New("transport.udp: NetworkHost is not bound")
	}
	sock, ok := h.PacketSocket(cfg.Socket)
	if !ok {
		err := fmt.Errorf("transport.udp: shared packet socket %q not found", cfg.Socket)
		logger.Error("transport.udp listen failed", "socket_id", cfg.Socket, "err", err)
		return err
	}

	tbl := getOrCreateDemuxTable(sock)
	tbl.setLogger(logger)
	ln := &listenerState{
		cfg:      cfg,
		sourceID: sourceID,
		socketID: cfg.Socket,
		ctx:      ctx,
		handler:  handler,
		logger:   logger,
	}

	if err := tbl.attachListener(ln); err != nil {
		logger.Error("transport.udp listen failed", "socket_id", cfg.Socket, "err", err)
		return err
	}
	if err := tbl.acquireSub(); err != nil {
		tbl.detachListener(ln)
		logger.Error("transport.udp subscribe packet socket failed", "socket_id", cfg.Socket, "err", err)
		return err
	}

	p.mu.Lock()
	if p.listening {
		p.mu.Unlock()
		tbl.detachListener(ln)
		tbl.releaseSub()
		return errors.New("transport.udp: listener already active")
	}
	p.listening = true
	p.table = tbl
	p.lnEntry = ln
	p.stopCtx = context.AfterFunc(ctx, func() {
		_ = p.Close()
	})
	p.mu.Unlock()

	logger.Info("transport.udp listener ready",
		"socket_id", cfg.Socket, "local", sock.LocalEndpoint().String(),
		"max_datagram_bytes", cfg.MaxDatagramBytes, "pending_handshake_limit", cfg.PendingHandshakeLimit)
	return nil
}

// Close detaches the listener from the shared socket demux table.
func (p *Plugin) Close() error {
	p.mu.Lock()
	if !p.listening {
		p.mu.Unlock()
		return nil
	}
	p.listening = false
	tbl := p.table
	ln := p.lnEntry
	stopCtx := p.stopCtx
	p.table = nil
	p.lnEntry = nil
	p.stopCtx = nil
	p.mu.Unlock()

	if stopCtx != nil {
		stopCtx()
	}
	if tbl != nil && ln != nil {
		tbl.detachListener(ln)
		tbl.releaseSub()
		p.getLogger().Info("transport.udp listener closed", "socket_id", ln.socketID)
	}
	return nil
}

// Connector returns the CandidateConnector for transport.udp.
func (p *Plugin) Connector(handlerType string) (contract.CandidateConnector, bool) {
	if handlerType != PluginType {
		return nil, false
	}
	return &connector{plugin: p}, true
}

type connector struct {
	plugin *Plugin
}

func (c *connector) Connect(ctx context.Context, _ model.NodeID, rawSpec any, rawLocal any) (contract.RawLink, error) {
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
		return nil, fmt.Errorf("transport.udp: unexpected dial spec type %T", rawSpec)
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}

	localOpts := *defaultLocalOptions()
	if rawLocal != nil {
		switch v := rawLocal.(type) {
		case *LocalOptions:
			if v != nil {
				localOpts = *v
			}
		case LocalOptions:
			localOpts = v
		default:
			return nil, fmt.Errorf("transport.udp: unexpected local options type %T", rawLocal)
		}
	}
	if localOpts.MaxDatagramBytes == 0 {
		localOpts.MaxDatagramBytes = defaultMaxDatagramBytes
	}
	if err := localOpts.Validate(); err != nil {
		return nil, err
	}

	c.plugin.mu.RLock()
	h := c.plugin.host
	c.plugin.mu.RUnlock()
	if h == nil {
		return nil, errors.New("transport.udp: NetworkHost is not bound")
	}

	targetKind := model.EndpointKindHostPort
	if _, err := netip.ParseAddrPort(spec.Address); err == nil {
		targetKind = model.EndpointKindIP
	}
	targetEP := model.EndpointDesc{
		Kind:      targetKind,
		Value:     spec.Address,
		Transport: "udp",
	}

	maxFrame := localOpts.MaxDatagramBytes - udpHeaderBytes
	caps := model.LinkCapabilities{
		NativeReliability: model.ReliabilityUnreliablePacket,
		MaxFrameBytes:     maxFrame,
		SupportsRoaming:   true,
		CostWeight:        100,
	}

	logger := c.plugin.getLogger()

	// Path A: SharedPacketSocket
	if localOpts.Socket != "" {
		sock, ok := h.PacketSocket(localOpts.Socket)
		if !ok {
			err := fmt.Errorf("transport.udp: shared packet socket %q not found", localOpts.Socket)
			logger.Debug("transport.udp outbound connect failed", "direction", "outbound", "remote", spec.Address, "socket_id", localOpts.Socket, "err", err)
			return nil, err
		}
		remoteAddr, err := sock.ResolveAddr(targetEP)
		if err != nil {
			logger.Debug("transport.udp resolve target failed", "direction", "outbound", "remote", spec.Address, "socket_id", localOpts.Socket, "err", err)
			return nil, err
		}
		tbl := getOrCreateDemuxTable(sock)
		tbl.setLoggerIfDefault(logger)
		if err := tbl.acquireSub(); err != nil {
			logger.Debug("transport.udp subscribe shared socket failed", "direction", "outbound", "remote", spec.Address, "socket_id", localOpts.Socket, "err", err)
			return nil, err
		}

		carrier, err := tbl.newOutboundCarrier(remoteAddr, maxFrame, localOpts.Socket, logger)
		if err != nil {
			tbl.releaseSub()
			logger.Debug("transport.udp create outbound carrier failed", "direction", "outbound", "remote", spec.Address, "socket_id", localOpts.Socket, "err", err)
			return nil, err
		}

		localEP := cloneEndpointWithSocketID(sock.LocalEndpoint(), localOpts.Socket)
		meta := model.NewLinkMeta(model.DirectionOutbound, PluginType, localEP, remoteAddr.Endpoint(), caps)
		carrier.meta.Store(meta)
		logger.Debug("transport.udp outbound link created",
			"direction", "outbound", "socket_id", localOpts.Socket, "local", localEP.String(), "immediate_remote", remoteAddr.Endpoint().String())
		return &rawLink{meta: meta, packet: carrier}, nil
	}

	// Path B: Exclusive PacketSocket created via OutboundPlugin
	ob, ok := h.Outbound(localOpts.Outbound)
	if !ok && localOpts.Outbound == "" {
		ob, ok = h.Outbound("direct")
	}
	if !ok {
		err := fmt.Errorf("transport.udp: outbound %q not found", localOpts.Outbound)
		logger.Debug("transport.udp outbound connect failed", "direction", "outbound", "remote", spec.Address, "err", err)
		return nil, err
	}
	pktSock, err := ob.ListenPacket(ctx, "")
	if err != nil {
		logger.Debug("transport.udp open exclusive packet socket failed", "direction", "outbound", "remote", spec.Address, "outbound", localOpts.Outbound, "err", err)
		return nil, err
	}
	remoteAddr, err := pktSock.ResolveAddr(targetEP)
	if err != nil {
		_ = pktSock.Close()
		logger.Debug("transport.udp resolve target failed", "direction", "outbound", "remote", spec.Address, "err", err)
		return nil, err
	}

	tok, err := randomLinkToken()
	if err != nil {
		_ = pktSock.Close()
		return nil, err
	}

	carrier := newExclusiveUDPCarrier(pktSock, tok, remoteAddr, maxFrame, logger)
	localEP := pktSock.LocalEndpoint()
	meta := model.NewLinkMeta(model.DirectionOutbound, PluginType, localEP, remoteAddr.Endpoint(), caps)
	carrier.meta.Store(meta)
	logger.Debug("transport.udp outbound link created",
		"direction", "outbound", "local", localEP.String(), "immediate_remote", remoteAddr.Endpoint().String())
	return &rawLink{meta: meta, packet: carrier}, nil
}

func cloneEndpointWithSocketID(ep model.EndpointDesc, socketID string) model.EndpointDesc {
	attrs := maps.Clone(ep.Attributes)
	if socketID != "" {
		if attrs == nil {
			attrs = make(map[string]string)
		}
		attrs["socket_id"] = socketID
	}
	ep.Attributes = attrs
	return ep
}

func randomLinkToken() (uint32, error) {
	var b [4]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		t := binary.BigEndian.Uint32(b[:])
		if t != 0 && t != 0xFFFFFFFF {
			return t, nil
		}
	}
}

type rawLink struct {
	meta   *model.LinkMeta
	packet contract.FrameCarrier
}

func (l *rawLink) Meta() *model.LinkMeta        { return l.meta }
func (l *rawLink) Stream() contract.RawStream   { return nil }
func (l *rawLink) Packet() contract.FrameCarrier { return l.packet }
func (l *rawLink) Close() error                 { return l.packet.Close() }

type listenerState struct {
	cfg      ListenerConfig
	sourceID string
	socketID string
	ctx      context.Context
	handler  contract.InboundRawLinkHandler
	logger   *slog.Logger
}

// observedPacketAddr structurally matches contract.ObservedPacketAddr (07 §1.2 改进 D)
// without requiring edits to core/contract.
type observedPacketAddr interface {
	Observations() []model.ObservedEndpoint
}

func appendInitialObservations(meta *model.LinkMeta, from contract.PacketAddr) {
	if meta == nil || from == nil {
		return
	}
	opa, ok := from.(observedPacketAddr)
	if !ok {
		return
	}
	for _, obs := range opa.Observations() {
		meta.AppendObservation(obs)
	}
}

func appendRoamingObservations(meta *model.LinkMeta, from contract.PacketAddr) (prevEff, newEff model.EndpointDesc, changed bool) {
	if meta == nil || from == nil {
		return model.EndpointDesc{}, model.EndpointDesc{}, false
	}
	opa, ok := from.(observedPacketAddr)
	if !ok {
		return model.EndpointDesc{}, model.EndpointDesc{}, false
	}
	obs := opa.Observations()
	if len(obs) == 0 {
		return model.EndpointDesc{}, model.EndpointDesc{}, false
	}
	var latestVerified *model.ObservedEndpoint
	for i := len(obs) - 1; i >= 0; i-- {
		if obs[i].Verified {
			latestVerified = &obs[i]
			break
		}
	}
	if latestVerified == nil {
		return model.EndpointDesc{}, model.EndpointDesc{}, false
	}
	prevEff = meta.EffectiveRemote()
	if prevEff.Kind == latestVerified.Endpoint.Kind &&
		prevEff.Value == latestVerified.Endpoint.Value &&
		prevEff.Transport == latestVerified.Endpoint.Transport {
		return prevEff, prevEff, false
	}
	for _, o := range obs {
		if o.Verified {
			meta.AppendObservation(o)
		}
	}
	return prevEff, meta.EffectiveRemote(), true
}

type pendingEntry struct {
	carrier   *udpCarrier
	createdAt time.Time
}

type cookieSecretManager struct {
	mu          sync.Mutex
	cur         [32]byte
	prev        [32]byte
	hasPrev     bool
	initialized bool
	lastRotated time.Time
	nowFunc     func() time.Time
}

func newCookieSecretManager() *cookieSecretManager {
	return &cookieSecretManager{
		nowFunc: time.Now,
	}
}

func (m *cookieSecretManager) ensureAndRotateLocked(now time.Time) {
	if !m.initialized {
		_, _ = rand.Read(m.cur[:])
		m.lastRotated = now
		m.initialized = true
		return
	}
	if now.Sub(m.lastRotated) >= cookieRotateInterval {
		m.prev = m.cur
		m.hasPrev = true
		_, _ = rand.Read(m.cur[:])
		m.lastRotated = now
	}
}

func computeCookie(secret [32]byte, token uint32, addrStr string) [cookieBytes]byte {
	var tokBuf [4]byte
	binary.BigEndian.PutUint32(tokBuf[:], token)
	mac := hmac.New(sha256.New, secret[:])
	mac.Write(tokBuf[:])
	mac.Write([]byte(addrStr))
	sum := mac.Sum(nil)
	var out [cookieBytes]byte
	copy(out[:], sum[:cookieBytes])
	return out
}

func (m *cookieSecretManager) issue(token uint32, addr contract.PacketAddr) [cookieBytes]byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureAndRotateLocked(m.nowFunc())
	return computeCookie(m.cur, token, addr.String())
}

func (m *cookieSecretManager) verify(token uint32, addr contract.PacketAddr, candidate []byte) bool {
	if len(candidate) != cookieBytes {
		return false
	}
	m.mu.Lock()
	m.ensureAndRotateLocked(m.nowFunc())
	cur := m.cur
	prev := m.prev
	hasPrev := m.hasPrev
	m.mu.Unlock()

	addrStr := addr.String()
	expectedCur := computeCookie(cur, token, addrStr)
	if hmac.Equal(candidate, expectedCur[:]) {
		return true
	}
	if hasPrev {
		expectedPrev := computeCookie(prev, token, addrStr)
		if hmac.Equal(candidate, expectedPrev[:]) {
			return true
		}
	}
	return false
}

type demuxTable struct {
	sock    contract.SharedPacketSocket
	cookies *cookieSecretManager

	logger  atomic.Pointer[slog.Logger]
	dosRL   *events.RateLimiter
	dropRL  *events.RateLimiter
	evictRL *events.RateLimiter

	mu           sync.RWMutex
	links        map[uint32]*udpCarrier
	pending      map[uint32]pendingEntry
	listener     *listenerState
	inCookieMode bool

	subMu   sync.Mutex
	subRefs int
	sub     contract.PacketSubscription
	subWG   sync.WaitGroup
}

func getOrCreateDemuxTable(sock contract.SharedPacketSocket) *demuxTable {
	return sock.Attachment(PluginType, func() any {
		t := &demuxTable{
			sock:    sock,
			cookies: newCookieSecretManager(),
			dosRL:   events.NewRateLimiter(events.DefaultRateLimitInterval),
			dropRL:  events.NewRateLimiter(events.DefaultRateLimitInterval),
			evictRL: events.NewRateLimiter(events.DefaultRateLimitInterval),
			links:   make(map[uint32]*udpCarrier),
			pending: make(map[uint32]pendingEntry),
		}
		return t
	}).(*demuxTable)
}

func (t *demuxTable) setLogger(l *slog.Logger) {
	if l != nil {
		t.logger.Store(l)
	}
}

func (t *demuxTable) setLoggerIfDefault(l *slog.Logger) {
	if l != nil {
		t.logger.CompareAndSwap(nil, l)
	}
}

func (t *demuxTable) getLogger() *slog.Logger {
	if l := t.logger.Load(); l != nil {
		return l
	}
	return slog.Default()
}

func (t *demuxTable) attachListener(ln *listenerState) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.listener != nil {
		return fmt.Errorf("transport.udp: listener already attached to shared socket %q", t.sock.ID())
	}
	t.listener = ln
	return nil
}

func (t *demuxTable) detachListener(ln *listenerState) {
	t.mu.Lock()
	var toClose []*udpCarrier
	if t.listener == ln {
		t.listener = nil
		t.inCookieMode = false
		for tok, pe := range t.pending {
			toClose = append(toClose, pe.carrier)
			delete(t.pending, tok)
			delete(t.links, tok)
		}
	}
	t.mu.Unlock()
	for _, c := range toClose {
		_ = c.Close()
	}
}

func (t *demuxTable) acquireSub() error {
	t.subMu.Lock()
	defer t.subMu.Unlock()
	if t.subRefs == 0 {
		sub, err := t.sock.Subscribe(PluginType, 0, packetClassifier)
		if err != nil {
			return err
		}
		t.sub = sub
		t.subWG.Add(1)
		go t.readLoop(sub)
	}
	t.subRefs++
	return nil
}

func (t *demuxTable) releaseSub() {
	t.subMu.Lock()
	if t.subRefs <= 0 {
		t.subMu.Unlock()
		return
	}
	t.subRefs--
	if t.subRefs > 0 {
		t.subMu.Unlock()
		return
	}
	sub := t.sub
	t.sub = nil
	t.subMu.Unlock()

	if sub != nil {
		_ = sub.Close()
	}
	t.subWG.Wait()
}

func (t *demuxTable) writePacket(pkt []byte, to contract.PacketAddr) error {
	t.subMu.Lock()
	sub := t.sub
	t.subMu.Unlock()
	if sub == nil {
		return contract.ErrClosed
	}
	_, err := sub.WriteTo(pkt, to)
	return err
}

func (t *demuxTable) newOutboundCarrier(remoteAddr contract.PacketAddr, maxFrame int, socketID string, logger *slog.Logger) (*udpCarrier, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var tok uint32
	for i := 0; i < 64; i++ {
		cand, err := randomLinkToken()
		if err != nil {
			return nil, err
		}
		if _, exists := t.links[cand]; !exists {
			tok = cand
			break
		}
	}
	if tok == 0 {
		return nil, errors.New("transport.udp: failed to allocate unique LinkToken")
	}
	c := newSharedUDPCarrier(t, tok, false, remoteAddr, maxFrame, socketID, logger)
	t.links[tok] = c
	return c, nil
}

func (t *demuxTable) removeCarrier(tok uint32, c *udpCarrier) {
	var exitedDoS bool
	var pendingCount int
	var socketID string
	t.mu.Lock()
	if cur, ok := t.links[tok]; ok && cur == c {
		delete(t.links, tok)
	}
	if pe, ok := t.pending[tok]; ok && pe.carrier == c {
		delete(t.pending, tok)
	}
	if t.inCookieMode && t.listener != nil && len(t.pending) < t.listener.cfg.PendingHandshakeLimit {
		t.inCookieMode = false
		exitedDoS = true
		pendingCount = len(t.pending)
		socketID = t.listener.socketID
	}
	t.mu.Unlock()
	if exitedDoS {
		t.getLogger().Info("transport.udp exited cookie anti-DoS mode",
			"socket_id", socketID, "pending", pendingCount)
	}
}

func (t *demuxTable) markConfirmed(tok uint32, c *udpCarrier) {
	var exitedDoS bool
	var pendingCount int
	var socketID string
	t.mu.Lock()
	if pe, ok := t.pending[tok]; ok && pe.carrier == c {
		delete(t.pending, tok)
	}
	if t.inCookieMode && t.listener != nil && len(t.pending) < t.listener.cfg.PendingHandshakeLimit {
		t.inCookieMode = false
		exitedDoS = true
		pendingCount = len(t.pending)
		socketID = t.listener.socketID
	}
	t.mu.Unlock()
	if exitedDoS {
		t.getLogger().Info("transport.udp exited cookie anti-DoS mode",
			"socket_id", socketID, "pending", pendingCount)
	}
}

func (t *demuxTable) isActiveSub(sub contract.PacketSubscription) bool {
	t.subMu.Lock()
	active := t.sub == sub
	t.subMu.Unlock()
	return active
}

func (t *demuxTable) readLoop(sub contract.PacketSubscription) {
	defer t.subWG.Done()
	buf := make([]byte, maxDatagramReadBytes)
	for {
		n, from, err := sub.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, contract.ErrClosed) || errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) || !t.isActiveSub(sub) {
				return
			}
			if emit, sup := t.dropRL.Allow(time.Now()); emit {
				t.getLogger().Debug("transport.udp shared socket read error",
					"socket_id", t.sock.ID(), "err", err, "suppressed", sup)
			}
			continue
		}
		t.handleDatagram(buf[:n], from, sub)
	}
}

func (t *demuxTable) logDropped(reason string, from contract.PacketAddr) {
	if emit, sup := t.dropRL.Allow(time.Now()); emit {
		remote := ""
		if from != nil {
			remote = from.String()
		}
		t.getLogger().Debug("transport.udp dropped datagram",
			"socket_id", t.sock.ID(), "remote", remote, "reason", reason, "suppressed", sup)
	}
}

func (t *demuxTable) handleDatagram(pkt []byte, from contract.PacketAddr, sub contract.PacketSubscription) {
	if len(pkt) < udpHeaderBytes {
		t.logDropped("short_header", from)
		return
	}
	tok := binary.BigEndian.Uint32(pkt[:4])
	if tok == 0 || tok == 0xFFFFFFFF {
		t.logDropped("reserved_token", from)
		return
	}
	typ := pkt[4]

	// PRIME packets are silently dropped by receivers (04 §6.1).
	if typ == udpTypePrime {
		t.logDropped("prime", from)
		return
	}

	t.mu.RLock()
	existing := t.links[tok]
	t.mu.RUnlock()

	if existing != nil {
		switch typ {
		case udpTypeData:
			existing.onDataReceived(pkt[udpHeaderBytes:], from)
		case udpTypeDataWithCookie:
			if len(pkt) < udpHeaderBytes+cookieBytes {
				t.logDropped("short_cookie_data", from)
				return
			}
			existing.onDataReceived(pkt[udpHeaderBytes+cookieBytes:], from)
		case udpTypeCookieChallenge:
			if len(pkt) != udpHeaderBytes+cookieBytes {
				t.logDropped("invalid_cookie_challenge", from)
				return
			}
			var cookie [cookieBytes]byte
			copy(cookie[:], pkt[udpHeaderBytes:udpHeaderBytes+cookieBytes])
			existing.onCookieChallenge(cookie)
		}
		return
	}

	// Unknown LinkToken: only inbound listener handles DATA or DATA_WITH_COOKIE.
	if typ != udpTypeData && typ != udpTypeDataWithCookie {
		t.logDropped("unknown_link_type", from)
		return
	}

	var framePayload []byte
	var cookieOK bool
	var exitedDoS bool

	t.mu.Lock()
	// Re-check under write lock
	if existing = t.links[tok]; existing != nil {
		t.mu.Unlock()
		switch typ {
		case udpTypeData:
			existing.onDataReceived(pkt[udpHeaderBytes:], from)
		case udpTypeDataWithCookie:
			if len(pkt) >= udpHeaderBytes+cookieBytes {
				existing.onDataReceived(pkt[udpHeaderBytes+cookieBytes:], from)
			}
		}
		return
	}
	ln := t.listener
	if ln == nil {
		t.mu.Unlock()
		t.logDropped("no_listener", from)
		return
	}

	// Evict expired pending handshakes before checking pending_handshake_limit.
	now := time.Now()
	ttl := ln.cfg.PendingHandshakeTTL.AsDuration()
	var expired []*udpCarrier
	if ttl > 0 {
		for pTok, pe := range t.pending {
			if now.Sub(pe.createdAt) >= ttl {
				delete(t.pending, pTok)
				if cur, ok := t.links[pTok]; ok && cur == pe.carrier {
					delete(t.links, pTok)
				}
				expired = append(expired, pe.carrier)
			}
		}
	}
	if t.inCookieMode && len(t.pending) < ln.cfg.PendingHandshakeLimit {
		t.inCookieMode = false
		exitedDoS = true
	}

	if typ == udpTypeDataWithCookie {
		if len(pkt) < udpHeaderBytes+cookieBytes {
			pendingAfter := len(t.pending)
			t.mu.Unlock()
			closeExpired(expired)
			if exitedDoS {
				ln.logger.Info("transport.udp exited cookie anti-DoS mode",
					"socket_id", ln.socketID, "pending", pendingAfter)
			}
			t.logDropped("short_cookie_data", from)
			return
		}
		if !t.cookies.verify(tok, from, pkt[udpHeaderBytes:udpHeaderBytes+cookieBytes]) {
			pendingAfter := len(t.pending)
			t.mu.Unlock()
			closeExpired(expired)
			if exitedDoS {
				ln.logger.Info("transport.udp exited cookie anti-DoS mode",
					"socket_id", ln.socketID, "pending", pendingAfter)
			}
			t.logDropped("invalid_cookie", from)
			return
		}
		cookieOK = true
		framePayload = pkt[udpHeaderBytes+cookieBytes:]
	} else {
		// DATA with unknown token: check anti-DoS pending limit.
		if len(t.pending) >= ln.cfg.PendingHandshakeLimit {
			enteredDoS := !t.inCookieMode
			t.inCookieMode = true
			pendingCount := len(t.pending)
			cookie := t.cookies.issue(tok, from)
			t.mu.Unlock()
			closeExpired(expired)
			if enteredDoS {
				ln.logger.Warn("transport.udp pending handshake limit reached; entering cookie anti-DoS mode",
					"socket_id", ln.socketID, "pending", pendingCount, "limit", ln.cfg.PendingHandshakeLimit, "remote", from.String())
			} else if emit, sup := t.dosRL.Allow(now); emit {
				ln.logger.Warn("transport.udp cookie anti-DoS mode active; issuing challenge",
					"socket_id", ln.socketID, "pending", pendingCount, "remote", from.String(), "suppressed", sup)
			}
			var challenge [udpHeaderBytes + cookieBytes]byte
			binary.BigEndian.PutUint32(challenge[:4], tok)
			challenge[4] = udpTypeCookieChallenge
			copy(challenge[5:], cookie[:])
			_, _ = sub.WriteTo(challenge[:], from)
			return
		}
		framePayload = pkt[udpHeaderBytes:]
	}

	maxFrame := ln.cfg.MaxDatagramBytes - udpHeaderBytes
	carrier := newSharedUDPCarrier(t, tok, true, from, maxFrame, ln.socketID, ln.logger)
	t.links[tok] = carrier
	if !cookieOK {
		t.pending[tok] = pendingEntry{carrier: carrier, createdAt: now}
	} else {
		// Track cookie-verified pending handshakes under TTL cleanup too if handshake never completes,
		// while allowing creation above pending_handshake_limit.
		t.pending[tok] = pendingEntry{carrier: carrier, createdAt: now}
	}
	pendingAfter := len(t.pending)
	t.mu.Unlock()

	if len(expired) > 0 {
		closeExpired(expired)
		if emit, sup := t.evictRL.Allow(now); emit {
			ln.logger.Debug("transport.udp evicted expired pending handshakes",
				"socket_id", ln.socketID, "count", len(expired), "suppressed", sup)
		}
	}
	if exitedDoS {
		ln.logger.Info("transport.udp exited cookie anti-DoS mode",
			"socket_id", ln.socketID, "pending", pendingAfter)
	}

	localEP := cloneEndpointWithSocketID(t.sock.LocalEndpoint(), ln.socketID)
	caps := model.LinkCapabilities{
		NativeReliability: model.ReliabilityUnreliablePacket,
		MaxFrameBytes:     maxFrame,
		SupportsRoaming:   true,
		CostWeight:        100,
	}
	meta := model.NewLinkMeta(model.DirectionInbound, ln.sourceID, localEP, from.Endpoint(), caps)
	appendInitialObservations(meta, from)
	carrier.meta.Store(meta)

	carrier.onDataReceived(framePayload, from)

	ln.logger.Debug("transport.udp accepted inbound link",
		"direction", "inbound", "socket_id", ln.socketID,
		"local", localEP.String(), "remote", meta.EffectiveRemote().String(),
		"immediate_remote", meta.ImmediateRemote().String(), "cookie_verified", cookieOK)

	link := &rawLink{meta: meta, packet: carrier}
	go ln.handler(ln.ctx, link)
}

func closeExpired(expired []*udpCarrier) {
	for _, c := range expired {
		_ = c.Close()
	}
}

type udpCarrier struct {
	token         uint32
	isInbound     bool
	maxFrameBytes int
	socketID      string
	logger        *slog.Logger
	dropRL        *events.RateLimiter
	meta          atomic.Pointer[model.LinkMeta]

	table  *demuxTable           // non-nil when backed by SharedPacketSocket
	excl   contract.PacketSocket // non-nil when backed by exclusive PacketSocket
	exclWG sync.WaitGroup

	remoteMu   sync.RWMutex
	remoteAddr contract.PacketAddr

	cookieMu           sync.Mutex
	hasCookie          bool
	cookie             [cookieBytes]byte
	awaitingFirstResp  bool
	lastHandshakeFrame []byte

	rxCh      chan *model.Buffer
	closedCh  chan struct{}
	closed    atomic.Bool
	closeOnce sync.Once

	dlMu     sync.Mutex
	deadline time.Time
	dlNotify chan struct{}
}

func newSharedUDPCarrier(t *demuxTable, tok uint32, isInbound bool, remote contract.PacketAddr, maxFrame int, socketID string, logger *slog.Logger) *udpCarrier {
	if logger == nil {
		logger = slog.Default()
	}
	return &udpCarrier{
		token:             tok,
		isInbound:         isInbound,
		maxFrameBytes:     maxFrame,
		socketID:          socketID,
		logger:            logger,
		dropRL:            events.NewRateLimiter(events.DefaultRateLimitInterval),
		table:             t,
		remoteAddr:        remote,
		awaitingFirstResp: !isInbound,
		rxCh:              make(chan *model.Buffer, carrierQueueDepth),
		closedCh:          make(chan struct{}),
		dlNotify:          make(chan struct{}, 1),
	}
}

func newExclusiveUDPCarrier(sock contract.PacketSocket, tok uint32, remote contract.PacketAddr, maxFrame int, logger *slog.Logger) *udpCarrier {
	if logger == nil {
		logger = slog.Default()
	}
	c := &udpCarrier{
		token:             tok,
		isInbound:         false,
		maxFrameBytes:     maxFrame,
		logger:            logger,
		dropRL:            events.NewRateLimiter(events.DefaultRateLimitInterval),
		excl:              sock,
		remoteAddr:        remote,
		awaitingFirstResp: true,
		rxCh:              make(chan *model.Buffer, carrierQueueDepth),
		closedCh:          make(chan struct{}),
		dlNotify:          make(chan struct{}, 1),
	}
	c.exclWG.Add(1)
	go c.exclusiveReadLoop()
	return c
}

func (c *udpCarrier) exclusiveReadLoop() {
	defer c.exclWG.Done()
	buf := make([]byte, maxDatagramReadBytes)
	for {
		n, from, err := c.excl.ReadFrom(buf)
		if err != nil {
			if c.closed.Load() || errors.Is(err, contract.ErrClosed) || errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
				return
			}
			if emit, sup := c.dropRL.Allow(time.Now()); emit && c.logger != nil {
				c.logger.Debug("transport.udp exclusive socket read error", "err", err, "suppressed", sup)
			}
			continue
		}
		if n < udpHeaderBytes {
			if emit, sup := c.dropRL.Allow(time.Now()); emit && c.logger != nil {
				c.logger.Debug("transport.udp dropped short datagram on exclusive socket",
					"reason", "short_header", "suppressed", sup)
			}
			continue
		}
		tok := binary.BigEndian.Uint32(buf[:4])
		if tok != c.token {
			if emit, sup := c.dropRL.Allow(time.Now()); emit && c.logger != nil {
				c.logger.Debug("transport.udp dropped mismatched datagram on exclusive socket",
					"reason", "token_mismatch", "suppressed", sup)
			}
			continue
		}
		switch buf[4] {
		case udpTypeData:
			c.onDataReceived(buf[udpHeaderBytes:n], from)
		case udpTypeDataWithCookie:
			if n >= udpHeaderBytes+cookieBytes {
				c.onDataReceived(buf[udpHeaderBytes+cookieBytes:n], from)
			}
		case udpTypeCookieChallenge:
			if n == udpHeaderBytes+cookieBytes {
				var cookie [cookieBytes]byte
				copy(cookie[:], buf[udpHeaderBytes:udpHeaderBytes+cookieBytes])
				c.onCookieChallenge(cookie)
			}
		case udpTypePrime:
			// Silently drop PRIME packets.
		}
	}
}

func (c *udpCarrier) MaxFrameBytes() int {
	return c.maxFrameBytes
}

func (c *udpCarrier) CommitOrigin(origin any) {
	if origin == nil {
		return
	}
	addr, ok := origin.(contract.PacketAddr)
	if !ok || addr == nil {
		return
	}
	c.remoteMu.Lock()
	prevAddr := c.remoteAddr
	c.remoteAddr = addr
	c.remoteMu.Unlock()
	if c.table != nil && c.isInbound {
		c.table.markConfirmed(c.token, c)
	}

	meta := c.meta.Load()
	prevEff, _, obsChanged := appendRoamingObservations(meta, addr)
	addrChanged := prevAddr != nil && prevAddr.String() != addr.String()

	if (addrChanged || obsChanged) && c.logger != nil {
		dir := "outbound"
		if c.isInbound {
			dir = "inbound"
		}
		effStr := addr.Endpoint().String()
		if meta != nil {
			effStr = meta.EffectiveRemote().String()
		}
		prevStr := ""
		if addrChanged {
			prevStr = prevAddr.String()
		} else if obsChanged {
			prevStr = prevEff.String()
		}
		c.logger.Info("transport.udp peer address roamed",
			"direction", dir,
			"socket_id", c.socketID,
			"remote", effStr,
			"immediate_remote", addr.String(),
			"previous_remote", prevStr,
			"observed_changed", obsChanged,
		)
	}
}

func (c *udpCarrier) getRemote() contract.PacketAddr {
	c.remoteMu.RLock()
	r := c.remoteAddr
	c.remoteMu.RUnlock()
	return r
}

func (c *udpCarrier) onDataReceived(payload []byte, from contract.PacketAddr) {
	if c.closed.Load() {
		return
	}
	if !c.isInbound {
		c.cookieMu.Lock()
		c.hasCookie = false
		c.awaitingFirstResp = false
		c.lastHandshakeFrame = nil
		c.cookieMu.Unlock()
	}
	buf := model.AcquireBuffer(len(payload))
	copy(buf.Bytes(), payload)
	buf.SetOrigin(from)

	select {
	case c.rxCh <- buf:
	default:
		// Bounded queue full: drop newest (UDP is unreliable) and release buffer.
		buf.Release()
		if emit, sup := c.dropRL.Allow(time.Now()); emit && c.logger != nil {
			remote := ""
			if from != nil {
				remote = from.String()
			}
			c.logger.Debug("transport.udp carrier receive queue full, dropped datagram",
				"socket_id", c.socketID, "remote", remote, "reason", "rx_queue_full", "suppressed", sup)
		}
	}
}

func (c *udpCarrier) onCookieChallenge(cookie [cookieBytes]byte) {
	if c.closed.Load() || c.isInbound {
		return
	}
	c.cookieMu.Lock()
	c.cookie = cookie
	c.hasCookie = true
	resend := make([]byte, len(c.lastHandshakeFrame))
	copy(resend, c.lastHandshakeFrame)
	c.cookieMu.Unlock()

	if len(resend) > 0 {
		_ = c.sendRawWithCookie(resend, cookie)
	}
}

func (c *udpCarrier) sendRawPacket(pkt []byte) error {
	to := c.getRemote()
	if c.table != nil {
		return c.table.writePacket(pkt, to)
	}
	_, err := c.excl.WriteTo(pkt, to)
	return err
}

func (c *udpCarrier) sendRawWithCookie(frame []byte, cookie [cookieBytes]byte) error {
	pkt := make([]byte, udpHeaderBytes+cookieBytes+len(frame))
	binary.BigEndian.PutUint32(pkt[:4], c.token)
	pkt[4] = udpTypeDataWithCookie
	copy(pkt[udpHeaderBytes:udpHeaderBytes+cookieBytes], cookie[:])
	copy(pkt[udpHeaderBytes+cookieBytes:], frame)
	return c.sendRawPacket(pkt)
}

func (c *udpCarrier) SendFrame(ctx context.Context, frame *model.Buffer) error {
	if frame == nil {
		return errors.New("transport.udp: nil frame")
	}
	defer frame.Release()

	if c.closed.Load() {
		return contract.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	payload := frame.Bytes()
	if len(payload) > c.maxFrameBytes {
		return contract.ErrFrameTooLarge
	}

	c.dlMu.Lock()
	dl := c.deadline
	c.dlMu.Unlock()
	if !dl.IsZero() && !dl.After(time.Now()) {
		return os.ErrDeadlineExceeded
	}

	if !c.isInbound {
		c.cookieMu.Lock()
		hasCookie := c.hasCookie
		cookie := c.cookie
		awaiting := c.awaitingFirstResp
		if awaiting {
			c.lastHandshakeFrame = append(c.lastHandshakeFrame[:0], payload...)
		}
		c.cookieMu.Unlock()

		if hasCookie {
			return c.sendRawWithCookie(payload, cookie)
		}
	}

	pkt := make([]byte, udpHeaderBytes+len(payload))
	binary.BigEndian.PutUint32(pkt[:4], c.token)
	pkt[4] = udpTypeData
	copy(pkt[udpHeaderBytes:], payload)
	return c.sendRawPacket(pkt)
}

func (c *udpCarrier) RecvFrame(ctx context.Context) (*model.Buffer, error) {
	for {
		if c.closed.Load() {
			return nil, contract.ErrClosed
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		select {
		case buf := <-c.rxCh:
			return buf, nil
		default:
		}

		c.dlMu.Lock()
		dl := c.deadline
		c.dlMu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(rem)
			timerCh = timer.C
		}

		select {
		case buf := <-c.rxCh:
			if timer != nil {
				timer.Stop()
			}
			return buf, nil
		case <-c.closedCh:
			if timer != nil {
				timer.Stop()
			}
			return nil, contract.ErrClosed
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return nil, ctx.Err()
		case <-timerCh:
			return nil, os.ErrDeadlineExceeded
		case <-c.dlNotify:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (c *udpCarrier) SetDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.deadline = t
	c.dlMu.Unlock()
	select {
	case c.dlNotify <- struct{}{}:
	default:
	}
	return nil
}

func (c *udpCarrier) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closedCh)
		if c.table != nil {
			c.table.removeCarrier(c.token, c)
			if !c.isInbound {
				c.table.releaseSub()
			}
		}
		if c.excl != nil {
			_ = c.excl.Close()
			c.exclWG.Wait()
		}
		for {
			select {
			case buf := <-c.rxCh:
				if buf != nil {
					buf.Release()
				}
			default:
				return
			}
		}
	})
	return nil
}
