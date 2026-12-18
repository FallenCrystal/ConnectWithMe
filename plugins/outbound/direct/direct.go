package direct

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
)

const PluginType = "outbound.direct"

const defaultSocketBuffer = schema.ByteSize(4 * 1024 * 1024)

func init() {
	registry.Register(contract.PluginSpec{
		Type:         PluginType,
		Category:     contract.CategoryOutbound,
		Summary:      "Direct TCP/UDP outbound using local OS sockets",
		SlotDefault:  true,
		OutboundCaps: contract.OutboundCaps{Stream: true, Packet: true},
		NewConfig:    func() any { return defaultConfig() },
		NewPlugin:    func() contract.Plugin { return New() },
	})
}

// Config configures outbound.direct.
type Config struct {
	LocalBindIP  string          `json:"local_bind_ip,omitempty" jsonschema:"description=可选：出站 TCP 使用的本地源 IP"`
	SocketBuffer schema.ByteSize `json:"socket_buffer,omitempty" jsonschema:"default=4MiB,description=UDP 套接字收发缓冲区大小（尽力设置，失败只记 warn）"`
}

func defaultConfig() *Config {
	return &Config{
		SocketBuffer: defaultSocketBuffer,
	}
}

// Validate checks cross-field configuration constraints.
func (c *Config) Validate() error {
	if c.LocalBindIP != "" {
		if _, err := netip.ParseAddr(c.LocalBindIP); err != nil {
			return fmt.Errorf("outbound.direct: invalid local_bind_ip %q: %w", c.LocalBindIP, err)
		}
	}
	if c.SocketBuffer < 0 {
		return fmt.Errorf("outbound.direct: socket_buffer must be non-negative, got %d", c.SocketBuffer)
	}
	return nil
}

// Plugin implements contract.OutboundPlugin for direct OS networking.
type Plugin struct {
	mu           sync.RWMutex
	cfg          Config
	localBindIP  netip.Addr
	logger       *slog.Logger
}

// New creates an unprovisioned outbound.direct instance with default settings.
func New() *Plugin {
	return &Plugin{
		cfg:    *defaultConfig(),
		logger: slog.Default(),
	}
}

func (p *Plugin) Type() string {
	return PluginType
}

func parseAndValidateConfig(rawCfg any) (Config, netip.Addr, error) {
	var cfg Config
	switch v := rawCfg.(type) {
	case nil:
		cfg = *defaultConfig()
	case *Config:
		if v != nil {
			cfg = *v
		} else {
			cfg = *defaultConfig()
		}
	case Config:
		cfg = v
	default:
		return Config{}, netip.Addr{}, fmt.Errorf("outbound.direct: unexpected config type %T", rawCfg)
	}
	if cfg.SocketBuffer == 0 {
		cfg.SocketBuffer = defaultSocketBuffer
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, netip.Addr{}, err
	}

	var bindIP netip.Addr
	if cfg.LocalBindIP != "" {
		bindIP = netip.MustParseAddr(cfg.LocalBindIP)
	}
	return cfg, bindIP, nil
}

// Provision configures outbound.direct.
func (p *Plugin) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	cfg, bindIP, err := parseAndValidateConfig(rawCfg)
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.cfg = cfg
	p.localBindIP = bindIP
	if ctx.Logger != nil {
		p.logger = ctx.Logger
	}
	p.mu.Unlock()
	return nil
}

// Reload atomically validates and applies updated outbound.direct settings for subsequent dials and sockets.
func (p *Plugin) Reload(ctx contract.ProvisionContext, rawCfg any) error {
	cfg, bindIP, err := parseAndValidateConfig(rawCfg)
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.cfg = cfg
	p.localBindIP = bindIP
	if ctx.Logger != nil {
		p.logger = ctx.Logger
	}
	logger := p.logger
	p.mu.Unlock()

	if logger != nil {
		logger.Info("outbound.direct reloaded", "local_bind_ip", cfg.LocalBindIP, "socket_buffer", cfg.SocketBuffer.String())
	}
	return nil
}

// DialStream dials a direct TCP stream to target (Kind ip or hostport).
func (p *Plugin) DialStream(ctx context.Context, target model.EndpointDesc) (contract.RawStream, model.EndpointDesc, model.EndpointDesc, error) {
	if target.Kind != model.EndpointKindIP && target.Kind != model.EndpointKindHostPort {
		return nil, model.EndpointDesc{}, model.EndpointDesc{}, fmt.Errorf("outbound.direct: unsupported target endpoint kind %q", target.Kind)
	}

	p.mu.RLock()
	bindIP := p.localBindIP
	logger := p.logger
	p.mu.RUnlock()

	var dialer net.Dialer
	if bindIP.IsValid() {
		dialer.LocalAddr = &net.TCPAddr{IP: bindIP.AsSlice()}
	}

	conn, err := dialer.DialContext(ctx, "tcp", target.Value)
	if err != nil {
		if logger != nil {
			logger.Debug("outbound.direct dial stream failed", "remote", target.String(), "err", err)
		}
		return nil, model.EndpointDesc{}, model.EndpointDesc{}, err
	}

	localEP := model.EndpointDesc{
		Kind:      model.EndpointKindIP,
		Value:     conn.LocalAddr().String(),
		Transport: "tcp",
	}
	remoteEP := model.EndpointDesc{
		Kind:      model.EndpointKindIP,
		Value:     conn.RemoteAddr().String(),
		Transport: "tcp",
	}
	if logger != nil {
		logger.Debug("outbound.direct dialed stream", "local", localEP.String(), "immediate_remote", remoteEP.String(), "remote", target.String())
	}
	return conn, localEP, remoteEP, nil
}

// ListenPacket creates a direct UDP PacketSocket bound to bind (or an ephemeral port if empty).
func (p *Plugin) ListenPacket(ctx context.Context, bind string) (contract.PacketSocket, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	p.mu.RLock()
	cfg := p.cfg
	bindIP := p.localBindIP
	logger := p.logger
	p.mu.RUnlock()

	if bind == "" {
		if bindIP.IsValid() {
			bind = net.JoinHostPort(bindIP.String(), "0")
		} else {
			bind = ":0"
		}
	}

	listenNet, normBind := selectListenUDPNetwork(bind)
	udpAddr, err := net.ResolveUDPAddr(listenNet, normBind)
	if err != nil {
		if logger != nil {
			logger.Debug("outbound.direct resolve udp bind failed", "local", bind, "network", listenNet, "err", err)
		}
		return nil, fmt.Errorf("outbound.direct: resolve udp bind %q: %w", bind, err)
	}
	conn, err := net.ListenUDP(listenNet, udpAddr)
	if err != nil {
		if logger != nil {
			logger.Debug("outbound.direct listen udp failed", "local", bind, "network", listenNet, "err", err)
		}
		return nil, fmt.Errorf("outbound.direct: listen udp %q: %w", bind, err)
	}

	if err := disableUDPConnReset(conn); err != nil && logger != nil {
		logger.Warn("failed to disable UDP SIO_UDP_CONNRESET", "local", bind, "err", err)
	}

	if cfg.SocketBuffer > 0 {
		bufBytes := int(cfg.SocketBuffer)
		if err := conn.SetReadBuffer(bufBytes); err != nil && logger != nil {
			logger.Warn("failed to set UDP read buffer size", "size", bufBytes, "err", err)
		}
		if err := conn.SetWriteBuffer(bufBytes); err != nil && logger != nil {
			logger.Warn("failed to set UDP write buffer size", "size", bufBytes, "err", err)
		}
	}

	localAP := addrPortFromNetAddr(conn.LocalAddr())
	family := detectSocketFamily(conn, listenNet, localAP)
	localEP := model.EndpointDesc{Kind: model.EndpointKindIP, Value: localAP.String(), Transport: "udp"}
	if logger != nil {
		logger.Debug("outbound.direct listening udp packet socket", "local", localEP.String(), "family", family.String())
	}
	return &udpPacketSocket{
		conn:           conn,
		localEP:        localEP,
		family:         family,
		resolveUDPAddr: net.ResolveUDPAddr,
	}, nil
}

// PacketAddr is a comparable value-type wrapper around netip.AddrPort.
type PacketAddr struct {
	AddrPort netip.AddrPort
}

func (a PacketAddr) String() string {
	return a.AddrPort.String()
}

func (a PacketAddr) Endpoint() model.EndpointDesc {
	return model.EndpointDesc{
		Kind:      model.EndpointKindIP,
		Value:     a.AddrPort.String(),
		Transport: "udp",
	}
}

type udpSocketFamily uint8

const (
	socketFamilyDualStack udpSocketFamily = iota
	socketFamilyIPv4
	socketFamilyIPv6
)

func (f udpSocketFamily) resolveNetwork() string {
	switch f {
	case socketFamilyIPv4:
		return "udp4"
	case socketFamilyIPv6:
		return "udp6"
	default:
		return "udp"
	}
}

func (f udpSocketFamily) String() string {
	switch f {
	case socketFamilyIPv4:
		return "udp4"
	case socketFamilyIPv6:
		return "udp6"
	default:
		return "dual"
	}
}

func (f udpSocketFamily) accepts(addr netip.Addr) bool {
	switch f {
	case socketFamilyIPv4:
		return addr.Is4()
	case socketFamilyIPv6:
		return addr.Is6()
	default:
		return addr.IsValid()
	}
}

func selectListenUDPNetwork(bind string) (network string, normBind string) {
	host, port, err := net.SplitHostPort(bind)
	if err != nil || host == "" {
		return "udp", bind
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		// Hostname (e.g. "localhost"): let the OS resolver choose and detect family after bind.
		return "udp", bind
	}
	if ip.Is4In6() {
		return "udp4", net.JoinHostPort(ip.Unmap().String(), port)
	}
	if ip.Is4() {
		return "udp4", bind
	}
	if ip.Is6() && !ip.IsUnspecified() {
		return "udp6", bind
	}
	// Wildcard IPv6 ("[::]:port"): request dual-stack ("udp") and inspect IPV6_V6ONLY after bind.
	return "udp", bind
}

func detectSocketFamily(conn *net.UDPConn, listenNet string, localAP netip.AddrPort) udpSocketFamily {
	switch listenNet {
	case "udp4":
		return socketFamilyIPv4
	case "udp6":
		return socketFamilyIPv6
	}
	addr := localAP.Addr()
	if addr.Is4() {
		return socketFamilyIPv4
	}
	if addr.Is6() {
		if !addr.IsUnspecified() {
			return socketFamilyIPv6
		}
		if v6only, err := isSocketIPv6Only(conn); err == nil && v6only {
			return socketFamilyIPv6
		}
		return socketFamilyDualStack
	}
	return socketFamilyDualStack
}

type udpPacketSocket struct {
	conn           *net.UDPConn
	localEP        model.EndpointDesc
	family         udpSocketFamily
	resolveUDPAddr func(network, address string) (*net.UDPAddr, error)
}

func (s *udpPacketSocket) ReadFrom(p []byte) (int, contract.PacketAddr, error) {
	n, from, err := s.conn.ReadFromUDPAddrPort(p)
	if err != nil {
		return n, nil, err
	}
	ap := netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	return n, PacketAddr{AddrPort: ap}, nil
}

func (s *udpPacketSocket) WriteTo(p []byte, to contract.PacketAddr) (int, error) {
	if to == nil {
		return 0, fmt.Errorf("outbound.direct: nil destination address")
	}
	pa, ok := to.(PacketAddr)
	if !ok {
		var err error
		resolved, err := s.ResolveAddr(to.Endpoint())
		if err != nil {
			return 0, err
		}
		pa = resolved.(PacketAddr)
	}
	return s.conn.WriteToUDPAddrPort(p, pa.AddrPort)
}

func (s *udpPacketSocket) ResolveAddr(ep model.EndpointDesc) (contract.PacketAddr, error) {
	switch ep.Kind {
	case model.EndpointKindIP:
		ap, ok := ep.TryAddrPort()
		if !ok {
			return nil, fmt.Errorf("outbound.direct: invalid ip:port endpoint %q", ep.Value)
		}
		addr := ap.Addr().Unmap()
		if !s.family.accepts(addr) {
			return nil, fmt.Errorf("outbound.direct: endpoint %q incompatible with %s UDP socket %s", ep.Value, s.family.String(), s.localEP.Value)
		}
		return PacketAddr{AddrPort: netip.AddrPortFrom(addr, ap.Port())}, nil
	case model.EndpointKindHostPort:
		resolveFn := s.resolveUDPAddr
		if resolveFn == nil {
			resolveFn = net.ResolveUDPAddr
		}
		ua, err := resolveFn(s.family.resolveNetwork(), ep.Value)
		if err != nil {
			return nil, fmt.Errorf("outbound.direct: resolve udp endpoint %q (%s): %w", ep.Value, s.family.resolveNetwork(), err)
		}
		ip, ok := netip.AddrFromSlice(ua.IP)
		if !ok {
			return nil, fmt.Errorf("outbound.direct: invalid resolved IP for %q", ep.Value)
		}
		ip = ip.Unmap()
		if ua.Zone != "" {
			ip = ip.WithZone(ua.Zone)
		}
		if !s.family.accepts(ip) {
			return nil, fmt.Errorf("outbound.direct: resolved endpoint %q (%s) incompatible with %s UDP socket %s", ep.Value, ip.String(), s.family.String(), s.localEP.Value)
		}
		return PacketAddr{AddrPort: netip.AddrPortFrom(ip, uint16(ua.Port))}, nil
	default:
		return nil, fmt.Errorf("outbound.direct: unsupported endpoint kind %q", ep.Kind)
	}
}

func (s *udpPacketSocket) LocalEndpoint() model.EndpointDesc {
	return s.localEP
}

func (s *udpPacketSocket) SetReadDeadline(t time.Time) error {
	return s.conn.SetReadDeadline(t)
}

func (s *udpPacketSocket) Close() error {
	return s.conn.Close()
}

func addrPortFromNetAddr(addr net.Addr) netip.AddrPort {
	if ua, ok := addr.(*net.UDPAddr); ok {
		if ip, ok2 := netip.AddrFromSlice(ua.IP); ok2 {
			ip = ip.Unmap()
			if ua.Zone != "" {
				ip = ip.WithZone(ua.Zone)
			}
			return netip.AddrPortFrom(ip, uint16(ua.Port))
		}
	}
	if ap, err := netip.ParseAddrPort(addr.String()); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return netip.AddrPort{}
}
