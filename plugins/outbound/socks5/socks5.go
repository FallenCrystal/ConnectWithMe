package socks5

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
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

const PluginType = "outbound.socks5"

const (
	defaultConnectTimeout = 5 * time.Second
	maxUpstreamDepth      = 4
)

func init() {
	registry.Register(contract.PluginSpec{
		Type:         PluginType,
		Category:     contract.CategoryOutbound,
		Summary:      "SOCKS5 outbound supporting TCP CONNECT, UDP ASSOCIATE, and upstream proxy chains",
		OutboundCaps: contract.OutboundCaps{Stream: true, Packet: true},
		NewConfig:    func() any { return defaultConfig() },
		NewPlugin:    func() contract.Plugin { return New() },
	})
}

// Config configures outbound.socks5.
type Config struct {
	Server         string              `json:"server" jsonschema:"required,description=SOCKS5 服务器 host:port"`
	Username       string              `json:"username,omitempty" jsonschema:"description=可选：SOCKS5 认证用户名"`
	Password       schema.SecretString `json:"password,omitempty" jsonschema:"description=可选：SOCKS5 认证密码"`
	ConnectTimeout schema.Duration     `json:"connect_timeout,omitempty" jsonschema:"default=5s,description=连接与握手超时时间"`
	Upstream       string              `json:"upstream,omitempty" jsonschema:"description=连接 SOCKS 服务器本身使用的 outbound id（默认直连），可用于代理链"`
}

func defaultConfig() *Config {
	return &Config{
		ConnectTimeout: schema.Duration(defaultConnectTimeout),
	}
}

// Validate validates SOCKS5 configuration.
func (c *Config) Validate() error {
	if c.Server == "" {
		return errors.New("outbound.socks5: server is required")
	}
	host, portStr, err := net.SplitHostPort(c.Server)
	if err != nil || host == "" {
		return fmt.Errorf("outbound.socks5: invalid server host:port %q", c.Server)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return fmt.Errorf("outbound.socks5: invalid server port in %q", c.Server)
	}
	if c.ConnectTimeout < 0 {
		return fmt.Errorf("outbound.socks5: connect_timeout must be non-negative")
	}
	return nil
}

// ReferencedOutbounds implements contract.OutboundRefProvider for Stage 7 validation.
func (c *Config) ReferencedOutbounds() []contract.OutboundRef {
	if c.Upstream == "" {
		return nil
	}
	return []contract.OutboundRef{{
		ID:           c.Upstream,
		RequiredCaps: contract.OutboundCaps{Stream: true},
	}}
}

type depthKey struct{}

// Plugin implements contract.OutboundPlugin via a SOCKS5 proxy server.
type Plugin struct {
	mu         sync.RWMutex
	cfg        Config
	instanceID string
	host       contract.NetworkHost
	logger     *slog.Logger
	hostLogger *slog.Logger
}

// New creates a new outbound.socks5 instance.
func New() *Plugin {
	return &Plugin{
		cfg: *defaultConfig(),
	}
}

func (p *Plugin) Type() string {
	return PluginType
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

// BindNetworkHost binds the runtime host for lazy upstream outbound resolution.
func (p *Plugin) BindNetworkHost(h contract.NetworkHost) {
	hl := safeHostLogger(h)
	p.mu.Lock()
	p.host = h
	p.hostLogger = hl
	p.mu.Unlock()
}

func parseAndValidateConfig(rawCfg any) (Config, error) {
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
		return Config{}, fmt.Errorf("outbound.socks5: unexpected config type %T", rawCfg)
	}
	if cfg.ConnectTimeout == 0 {
		cfg.ConnectTimeout = schema.Duration(defaultConnectTimeout)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Provision stores and validates the plugin configuration.
func (p *Plugin) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	cfg, err := parseAndValidateConfig(rawCfg)
	if err != nil {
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

// Reload atomically validates and applies updated SOCKS5 settings for subsequent connections.
func (p *Plugin) Reload(ctx contract.ProvisionContext, rawCfg any) error {
	cfg, err := parseAndValidateConfig(rawCfg)
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.cfg = cfg
	if ctx.InstanceID != "" {
		p.instanceID = ctx.InstanceID
	}
	if ctx.Logger != nil {
		p.logger = ctx.Logger
	}
	logger := p.logger
	p.mu.Unlock()

	if logger != nil {
		// Never log cfg.Password plaintext; keep SecretString redaction guarantees intact.
		logger.Info("outbound.socks5 reloaded",
			"remote", cfg.Server,
			"upstream", cfg.Upstream,
			"has_auth", cfg.Username != "" || cfg.Password.Raw() != "",
		)
	}
	return nil
}

func (p *Plugin) snapshot() (Config, string, contract.NetworkHost, *slog.Logger) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	id := p.instanceID
	if id == "" {
		id = PluginType
	}
	l := p.logger
	if l == nil {
		l = p.hostLogger
	}
	if l == nil {
		l = slog.Default()
	}
	return p.cfg, id, p.host, l
}

func nextChainCtx(ctx context.Context) (context.Context, error) {
	depth, _ := ctx.Value(depthKey{}).(int)
	if depth >= maxUpstreamDepth {
		return nil, fmt.Errorf("outbound.socks5: upstream outbound chain depth exceeds maximum (%d)", maxUpstreamDepth)
	}
	return context.WithValue(ctx, depthKey{}, depth+1), nil
}

func dialUpstreamStream(ctx context.Context, host contract.NetworkHost, upstreamID, server string) (contract.RawStream, model.EndpointDesc, model.EndpointDesc, error) {
	nextCtx, err := nextChainCtx(ctx)
	if err != nil {
		return nil, model.EndpointDesc{}, model.EndpointDesc{}, err
	}
	ep := endpointForHostPort(server, "tcp")
	if upstreamID == "" {
		var d net.Dialer
		conn, err := d.DialContext(nextCtx, "tcp", server)
		if err != nil {
			return nil, model.EndpointDesc{}, model.EndpointDesc{}, err
		}
		localEP := model.EndpointDesc{Kind: model.EndpointKindIP, Value: conn.LocalAddr().String(), Transport: "tcp"}
		remoteEP := model.EndpointDesc{Kind: model.EndpointKindIP, Value: conn.RemoteAddr().String(), Transport: "tcp"}
		return conn, localEP, remoteEP, nil
	}
	if host == nil {
		return nil, model.EndpointDesc{}, model.EndpointDesc{}, fmt.Errorf("outbound.socks5: upstream %q configured without NetworkHost", upstreamID)
	}
	ob, ok := host.Outbound(upstreamID)
	if !ok {
		return nil, model.EndpointDesc{}, model.EndpointDesc{}, fmt.Errorf("outbound.socks5: upstream outbound %q not found", upstreamID)
	}
	return ob.DialStream(nextCtx, ep)
}

func listenUpstreamPacket(ctx context.Context, host contract.NetworkHost, upstreamID, bind string) (contract.PacketSocket, error) {
	nextCtx, err := nextChainCtx(ctx)
	if err != nil {
		return nil, err
	}
	if upstreamID == "" {
		if bind == "" {
			bind = "0.0.0.0:0"
		}
		ua, err := net.ResolveUDPAddr("udp", bind)
		if err != nil {
			return nil, err
		}
		conn, err := net.ListenUDP("udp", ua)
		if err != nil {
			return nil, err
		}
		return &directUDPAdapter{conn: conn}, nil
	}
	if host == nil {
		return nil, fmt.Errorf("outbound.socks5: upstream %q configured without NetworkHost", upstreamID)
	}
	ob, ok := host.Outbound(upstreamID)
	if !ok {
		return nil, fmt.Errorf("outbound.socks5: upstream outbound %q not found", upstreamID)
	}
	return ob.ListenPacket(nextCtx, bind)
}

// DialStream executes a SOCKS5 CONNECT command to target.
func (p *Plugin) DialStream(ctx context.Context, target model.EndpointDesc) (contract.RawStream, model.EndpointDesc, model.EndpointDesc, error) {
	if target.Kind != model.EndpointKindIP && target.Kind != model.EndpointKindHostPort {
		return nil, model.EndpointDesc{}, model.EndpointDesc{}, fmt.Errorf("outbound.socks5: unsupported target endpoint kind %q", target.Kind)
	}

	cfg, viaID, host, logger := p.snapshot()
	dialCtx := ctx
	var cancel context.CancelFunc
	if cfg.ConnectTimeout.AsDuration() > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, cfg.ConnectTimeout.AsDuration())
		defer cancel()
	}

	stream, localEP, _, err := dialUpstreamStream(dialCtx, host, cfg.Upstream, cfg.Server)
	if err != nil {
		logger.Debug("outbound.socks5 dial proxy server failed",
			"remote", target.String(), "proxy", cfg.Server, "upstream", cfg.Upstream, "err", err)
		return nil, model.EndpointDesc{}, model.EndpointDesc{}, err
	}

	if dl, ok := dialCtx.Deadline(); ok {
		_ = stream.SetDeadline(dl)
	}

	if err := socks5Handshake(stream, cfg.Username, cfg.Password.Raw()); err != nil {
		_ = stream.Close()
		logger.Warn("outbound.socks5 handshake failed",
			"proxy", cfg.Server, "remote", target.String(), "username", cfg.Username, "password", cfg.Password, "err", err)
		return nil, model.EndpointDesc{}, model.EndpointDesc{}, err
	}

	hostStr, port, err := splitTargetHostPort(target.Value)
	if err != nil {
		_ = stream.Close()
		return nil, model.EndpointDesc{}, model.EndpointDesc{}, err
	}

	if _, _, err := socks5Request(stream, 0x01, hostStr, port); err != nil {
		_ = stream.Close()
		logger.Debug("outbound.socks5 CONNECT failed",
			"proxy", cfg.Server, "remote", target.String(), "err", err)
		return nil, model.EndpointDesc{}, model.EndpointDesc{}, err
	}

	// Clear handshake deadline so subsequent stream I/O isn't prematurely aborted.
	_ = stream.SetDeadline(time.Time{})

	immediateRemote := model.EndpointDesc{
		Kind:       target.Kind,
		Value:      target.Value,
		Transport:  target.Transport,
		Attributes: maps.Clone(target.Attributes),
	}
	if immediateRemote.Attributes == nil {
		immediateRemote.Attributes = make(map[string]string)
	}
	immediateRemote.Attributes["via_outbound"] = viaID

	logger.Debug("outbound.socks5 CONNECT succeeded",
		"local", localEP.String(), "remote", immediateRemote.String(), "proxy", cfg.Server)
	return stream, localEP, immediateRemote, nil
}

// ListenPacket executes a SOCKS5 UDP ASSOCIATE and returns a PacketSocket wrapping the relay.
func (p *Plugin) ListenPacket(ctx context.Context, bind string) (contract.PacketSocket, error) {
	cfg, viaID, host, logger := p.snapshot()
	dialCtx := ctx
	var cancel context.CancelFunc
	if cfg.ConnectTimeout.AsDuration() > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, cfg.ConnectTimeout.AsDuration())
		defer cancel()
	}

	ctrlStream, _, serverRemote, err := dialUpstreamStream(dialCtx, host, cfg.Upstream, cfg.Server)
	if err != nil {
		logger.Warn("outbound.socks5 udp associate dial proxy failed",
			"proxy", cfg.Server, "upstream", cfg.Upstream, "err", err)
		return nil, err
	}

	if dl, ok := dialCtx.Deadline(); ok {
		_ = ctrlStream.SetDeadline(dl)
	}

	if err := socks5Handshake(ctrlStream, cfg.Username, cfg.Password.Raw()); err != nil {
		_ = ctrlStream.Close()
		logger.Warn("outbound.socks5 udp associate handshake failed",
			"proxy", cfg.Server, "username", cfg.Username, "password", cfg.Password, "err", err)
		return nil, err
	}

	bndHost, bndPort, err := socks5Request(ctrlStream, 0x03, "0.0.0.0", 0)
	if err != nil {
		_ = ctrlStream.Close()
		logger.Warn("outbound.socks5 udp associate failed",
			"proxy", cfg.Server, "err", err)
		return nil, fmt.Errorf("socks5: udp associate not supported by server: %w", err)
	}
	_ = ctrlStream.SetDeadline(time.Time{})

	// Per RFC 1928: if BND.ADDR is 0.0.0.0 / ::, substitute the SOCKS5 server's address.
	relayHost := bndHost
	if ip, err := netip.ParseAddr(relayHost); err == nil && ip.IsUnspecified() {
		if ap, ok := serverRemote.TryAddrPort(); ok {
			relayHost = ap.Addr().Unmap().String()
		} else if sh, _, err := net.SplitHostPort(cfg.Server); err == nil {
			relayHost = sh
		}
	}
	relayVal := net.JoinHostPort(relayHost, strconv.Itoa(int(bndPort)))
	relayEP := endpointForHostPort(relayVal, "udp")

	udpSock, err := listenUpstreamPacket(ctx, host, cfg.Upstream, bind)
	if err != nil {
		_ = ctrlStream.Close()
		logger.Warn("outbound.socks5 udp associate local socket failed",
			"proxy", cfg.Server, "local", bind, "err", err)
		return nil, err
	}

	relayPacketAddr, err := udpSock.ResolveAddr(relayEP)
	if err != nil {
		_ = udpSock.Close()
		_ = ctrlStream.Close()
		logger.Warn("outbound.socks5 resolve udp relay failed",
			"proxy", cfg.Server, "remote", relayVal, "err", err)
		return nil, fmt.Errorf("outbound.socks5: resolve udp relay %q: %w", relayVal, err)
	}

	localEP := model.EndpointDesc{
		Kind:       relayEP.Kind,
		Value:      relayEP.Value,
		Transport:  "udp",
		Attributes: map[string]string{"via_outbound": viaID},
	}

	ps := &socks5PacketSocket{
		ctrl:      ctrlStream,
		udp:       udpSock,
		relayAddr: relayPacketAddr,
		localEP:   localEP,
		logger:    logger,
		dropRL:    events.NewRateLimiter(events.DefaultRateLimitInterval),
		readBuf:   make([]byte, 65535+300),
	}

	logger.Debug("outbound.socks5 udp associate ready",
		"proxy", cfg.Server, "local", localEP.String())

	// Keep TCP control connection open for the lifetime of the UDP socket.
	// When the control connection closes, immediately tear down the UDP socket.
	go func() {
		var buf [32]byte
		for {
			if _, err := ctrlStream.Read(buf[:]); err != nil {
				if !ps.closedByLocal.Load() {
					logger.Warn("outbound.socks5 control connection closed; closing UDP socket",
						"proxy", cfg.Server, "local", localEP.String(), "err", err)
				} else {
					logger.Debug("outbound.socks5 control monitor stopped",
						"proxy", cfg.Server, "local", localEP.String())
				}
				_ = ps.Close()
				return
			}
		}
	}()

	return ps, nil
}

func socks5Handshake(rw io.ReadWriter, username, password string) error {
	var greeting []byte
	if username != "" || password != "" {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greeting = []byte{0x05, 0x01, 0x00}
	}
	if _, err := rw.Write(greeting); err != nil {
		return fmt.Errorf("outbound.socks5: write greeting: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(rw, resp[:]); err != nil {
		return fmt.Errorf("outbound.socks5: read method selection: %w", err)
	}
	if resp[0] != 0x05 {
		return fmt.Errorf("outbound.socks5: unexpected SOCKS version 0x%02x", resp[0])
	}
	switch resp[1] {
	case 0x00:
		return nil
	case 0x02:
		if len(username) > 255 || len(password) > 255 {
			return errors.New("outbound.socks5: username/password exceeds 255 bytes")
		}
		req := make([]byte, 0, 3+len(username)+len(password))
		req = append(req, 0x01, byte(len(username)))
		req = append(req, username...)
		req = append(req, byte(len(password)))
		req = append(req, password...)
		if _, err := rw.Write(req); err != nil {
			return fmt.Errorf("outbound.socks5: write auth: %w", err)
		}
		var aresp [2]byte
		if _, err := io.ReadFull(rw, aresp[:]); err != nil {
			return fmt.Errorf("outbound.socks5: read auth response: %w", err)
		}
		if aresp[1] != 0x00 {
			return fmt.Errorf("outbound.socks5: authentication failed (status=0x%02x)", aresp[1])
		}
		return nil
	default:
		return fmt.Errorf("outbound.socks5: no acceptable authentication method (0x%02x)", resp[1])
	}
}

func socks5Request(rw io.ReadWriter, cmd byte, host string, port uint16) (string, uint16, error) {
	addrBytes, err := encodeSOCKSAddr(host, port)
	if err != nil {
		return "", 0, err
	}
	req := make([]byte, 0, 3+len(addrBytes))
	req = append(req, 0x05, cmd, 0x00)
	req = append(req, addrBytes...)
	if _, err := rw.Write(req); err != nil {
		return "", 0, fmt.Errorf("outbound.socks5: write request: %w", err)
	}

	var hdr [4]byte
	if _, err := io.ReadFull(rw, hdr[:]); err != nil {
		return "", 0, fmt.Errorf("outbound.socks5: read reply header: %w", err)
	}
	if hdr[0] != 0x05 {
		return "", 0, fmt.Errorf("outbound.socks5: unexpected reply version 0x%02x", hdr[0])
	}
	bndHost, bndPort, err := readSOCKSAddr(rw, hdr[3])
	if err != nil {
		return "", 0, fmt.Errorf("outbound.socks5: read bind address: %w", err)
	}
	if hdr[1] != 0x00 {
		return "", 0, fmt.Errorf("outbound.socks5: request cmd=0x%02x failed with rep=0x%02x", cmd, hdr[1])
	}
	return bndHost, bndPort, nil
}

func encodeSOCKSAddr(host string, port uint16) ([]byte, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			a4 := ip.As4()
			out := make([]byte, 7)
			out[0] = 0x01
			copy(out[1:5], a4[:])
			binary.BigEndian.PutUint16(out[5:7], port)
			return out, nil
		}
		a16 := ip.As16()
		out := make([]byte, 19)
		out[0] = 0x04
		copy(out[1:17], a16[:])
		binary.BigEndian.PutUint16(out[17:19], port)
		return out, nil
	}
	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("outbound.socks5: invalid domain length for %q", host)
	}
	out := make([]byte, 4+len(host))
	out[0] = 0x03
	out[1] = byte(len(host))
	copy(out[2:2+len(host)], host)
	binary.BigEndian.PutUint16(out[2+len(host):], port)
	return out, nil
}

func readSOCKSAddr(r io.Reader, atyp byte) (string, uint16, error) {
	switch atyp {
	case 0x01:
		var b [6]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", 0, err
		}
		return netip.AddrFrom4([4]byte(b[:4])).String(), binary.BigEndian.Uint16(b[4:6]), nil
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", 0, err
		}
		b := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		return string(b[:l[0]]), binary.BigEndian.Uint16(b[l[0]:]), nil
	case 0x04:
		var b [18]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", 0, err
		}
		return netip.AddrFrom16([16]byte(b[:16])).String(), binary.BigEndian.Uint16(b[16:18]), nil
	default:
		return "", 0, fmt.Errorf("unsupported atyp 0x%02x", atyp)
	}
}

func parseSOCKSAddrSlice(b []byte) (PacketAddr, int, error) {
	if len(b) < 1 {
		return PacketAddr{}, 0, errors.New("short addr")
	}
	switch b[0] {
	case 0x01:
		if len(b) < 7 {
			return PacketAddr{}, 0, errors.New("short ipv4 addr")
		}
		ap := netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[1:5])), binary.BigEndian.Uint16(b[5:7]))
		return PacketAddr{AddrPort: ap, IsIP: true}, 7, nil
	case 0x03:
		if len(b) < 2 {
			return PacketAddr{}, 0, errors.New("short domain addr")
		}
		l := int(b[1])
		if len(b) < 2+l+2 {
			return PacketAddr{}, 0, errors.New("short domain payload")
		}
		host := string(b[2 : 2+l])
		port := binary.BigEndian.Uint16(b[2+l : 4+l])
		if ip, err := netip.ParseAddr(host); err == nil {
			return PacketAddr{AddrPort: netip.AddrPortFrom(ip.Unmap(), port), IsIP: true}, 4 + l, nil
		}
		return PacketAddr{Host: host, Port: port}, 4 + l, nil
	case 0x04:
		if len(b) < 19 {
			return PacketAddr{}, 0, errors.New("short ipv6 addr")
		}
		ap := netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[1:17])).Unmap(), binary.BigEndian.Uint16(b[17:19]))
		return PacketAddr{AddrPort: ap, IsIP: true}, 19, nil
	default:
		return PacketAddr{}, 0, fmt.Errorf("unsupported atyp 0x%02x", b[0])
	}
}

func splitTargetHostPort(val string) (string, uint16, error) {
	host, portStr, err := net.SplitHostPort(val)
	if err != nil {
		return "", 0, fmt.Errorf("outbound.socks5: invalid target %q: %w", val, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("outbound.socks5: invalid target port in %q", val)
	}
	return host, uint16(port), nil
}

func endpointForHostPort(val, transport string) model.EndpointDesc {
	if ap, err := netip.ParseAddrPort(val); err == nil {
		return model.EndpointDesc{
			Kind:      model.EndpointKindIP,
			Value:     netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String(),
			Transport: transport,
		}
	}
	return model.EndpointDesc{
		Kind:      model.EndpointKindHostPort,
		Value:     val,
		Transport: transport,
	}
}

// PacketAddr is a comparable value-type address for SOCKS5 UDP relay peers.
type PacketAddr struct {
	IsIP     bool
	AddrPort netip.AddrPort
	Host     string
	Port     uint16
}

func (a PacketAddr) String() string {
	if a.IsIP {
		return a.AddrPort.String()
	}
	return net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port)))
}

func (a PacketAddr) Endpoint() model.EndpointDesc {
	if a.IsIP {
		return model.EndpointDesc{
			Kind:      model.EndpointKindIP,
			Value:     a.AddrPort.String(),
			Transport: "udp",
		}
	}
	return model.EndpointDesc{
		Kind:      model.EndpointKindHostPort,
		Value:     a.String(),
		Transport: "udp",
	}
}

type socks5PacketSocket struct {
	ctrl      contract.RawStream
	udp       contract.PacketSocket
	relayAddr contract.PacketAddr
	localEP   model.EndpointDesc
	logger    *slog.Logger
	dropRL    *events.RateLimiter

	readMu        sync.Mutex
	readBuf       []byte
	closedByLocal atomic.Bool
	closeOnce     sync.Once
}

func (s *socks5PacketSocket) LocalEndpoint() model.EndpointDesc {
	return s.localEP
}

func (s *socks5PacketSocket) ResolveAddr(ep model.EndpointDesc) (contract.PacketAddr, error) {
	switch ep.Kind {
	case model.EndpointKindIP:
		ap, ok := ep.TryAddrPort()
		if !ok {
			return nil, fmt.Errorf("outbound.socks5: invalid ip:port endpoint %q", ep.Value)
		}
		return PacketAddr{IsIP: true, AddrPort: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}, nil
	case model.EndpointKindHostPort:
		host, port, err := splitTargetHostPort(ep.Value)
		if err != nil {
			return nil, err
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			return PacketAddr{IsIP: true, AddrPort: netip.AddrPortFrom(ip.Unmap(), port)}, nil
		}
		return PacketAddr{Host: host, Port: port}, nil
	default:
		return nil, fmt.Errorf("outbound.socks5: unsupported endpoint kind %q", ep.Kind)
	}
}

func (s *socks5PacketSocket) WriteTo(p []byte, to contract.PacketAddr) (int, error) {
	if to == nil {
		return 0, errors.New("outbound.socks5: nil destination address")
	}
	pa, ok := to.(PacketAddr)
	if !ok {
		resolved, err := s.ResolveAddr(to.Endpoint())
		if err != nil {
			return 0, err
		}
		pa = resolved.(PacketAddr)
	}
	var host string
	var port uint16
	if pa.IsIP {
		host = pa.AddrPort.Addr().String()
		port = pa.AddrPort.Port()
	} else {
		host = pa.Host
		port = pa.Port
	}
	addrEnc, err := encodeSOCKSAddr(host, port)
	if err != nil {
		return 0, err
	}
	pkt := make([]byte, 3+len(addrEnc)+len(p))
	// RSV=0x0000, FRAG=0x00
	copy(pkt[3:], addrEnc)
	copy(pkt[3+len(addrEnc):], p)
	if _, err := s.udp.WriteTo(pkt, s.relayAddr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *socks5PacketSocket) ReadFrom(p []byte) (int, contract.PacketAddr, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()

	for {
		n, _, err := s.udp.ReadFrom(s.readBuf)
		if err != nil {
			return 0, nil, err
		}
		if n < 4 || s.readBuf[0] != 0x00 || s.readBuf[1] != 0x00 {
			if emit, sup := s.dropRL.Allow(time.Now()); emit && s.logger != nil {
				s.logger.Debug("outbound.socks5 dropped malformed UDP datagram",
					"local", s.localEP.String(), "reason", "invalid_header", "suppressed", sup)
			}
			continue
		}
		if s.readBuf[2] != 0x00 {
			// Drop fragmented SOCKS5 UDP datagrams per 05 §1.2.
			if emit, sup := s.dropRL.Allow(time.Now()); emit && s.logger != nil {
				s.logger.Debug("outbound.socks5 dropped fragmented UDP datagram",
					"local", s.localEP.String(), "reason", "fragmented", "suppressed", sup)
			}
			continue
		}
		from, hdrLen, err := parseSOCKSAddrSlice(s.readBuf[3:n])
		if err != nil {
			if emit, sup := s.dropRL.Allow(time.Now()); emit && s.logger != nil {
				s.logger.Debug("outbound.socks5 dropped UDP datagram with invalid address header",
					"local", s.localEP.String(), "reason", "invalid_addr", "suppressed", sup, "err", err)
			}
			continue
		}
		payload := s.readBuf[3+hdrLen : n]
		copied := copy(p, payload)
		return copied, from, nil
	}
}

func (s *socks5PacketSocket) SetReadDeadline(t time.Time) error {
	return s.udp.SetReadDeadline(t)
}

func (s *socks5PacketSocket) Close() error {
	var err error
	s.closedByLocal.Store(true)
	s.closeOnce.Do(func() {
		err1 := s.udp.Close()
		err2 := s.ctrl.Close()
		err = errors.Join(err1, err2)
	})
	return err
}

// directUDPAdapter adapts a *net.UDPConn as a contract.PacketSocket when socks5.Upstream == "".
type directUDPAdapter struct {
	conn *net.UDPConn
}

func (d *directUDPAdapter) LocalEndpoint() model.EndpointDesc {
	ua := d.conn.LocalAddr().(*net.UDPAddr)
	ip, _ := netip.AddrFromSlice(ua.IP)
	return model.EndpointDesc{
		Kind:      model.EndpointKindIP,
		Value:     netip.AddrPortFrom(ip.Unmap(), uint16(ua.Port)).String(),
		Transport: "udp",
	}
}

func (d *directUDPAdapter) ResolveAddr(ep model.EndpointDesc) (contract.PacketAddr, error) {
	switch ep.Kind {
	case model.EndpointKindIP:
		ap, ok := ep.TryAddrPort()
		if !ok {
			return nil, fmt.Errorf("outbound.socks5: invalid ip:port %q", ep.Value)
		}
		return PacketAddr{IsIP: true, AddrPort: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}, nil
	case model.EndpointKindHostPort:
		ua, err := net.ResolveUDPAddr("udp", ep.Value)
		if err != nil {
			return nil, err
		}
		ip, ok := netip.AddrFromSlice(ua.IP)
		if !ok {
			return nil, fmt.Errorf("outbound.socks5: invalid resolved IP for %q", ep.Value)
		}
		return PacketAddr{IsIP: true, AddrPort: netip.AddrPortFrom(ip.Unmap(), uint16(ua.Port))}, nil
	default:
		return nil, fmt.Errorf("outbound.socks5: unsupported endpoint kind %q", ep.Kind)
	}
}

func (d *directUDPAdapter) ReadFrom(p []byte) (int, contract.PacketAddr, error) {
	n, ap, err := d.conn.ReadFromUDPAddrPort(p)
	if err != nil {
		return n, nil, err
	}
	return n, PacketAddr{IsIP: true, AddrPort: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}, nil
}

func (d *directUDPAdapter) WriteTo(p []byte, to contract.PacketAddr) (int, error) {
	pa, ok := to.(PacketAddr)
	if !ok || !pa.IsIP {
		resolved, err := d.ResolveAddr(to.Endpoint())
		if err != nil {
			return 0, err
		}
		pa = resolved.(PacketAddr)
	}
	return d.conn.WriteToUDPAddrPort(p, pa.AddrPort)
}

func (d *directUDPAdapter) SetReadDeadline(t time.Time) error {
	return d.conn.SetReadDeadline(t)
}

func (d *directUDPAdapter) Close() error {
	return d.conn.Close()
}
