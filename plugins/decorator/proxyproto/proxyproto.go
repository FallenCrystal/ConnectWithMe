package proxyproto

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
)

const (
	PluginType = "decorator.proxy_protocol"

	ActionReject = "reject"
	ActionIgnore = "ignore"

	defaultReadTimeout = 3 * time.Second
	maxV1LineBytes     = 108 // HAProxy v1 max line length is 107 bytes + safety
	maxV2AddrLen       = 4096
)

var (
	v1Prefix = []byte("PROXY ")
	v2Sig    = [12]byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}
)

func init() {
	registry.Register(contract.PluginSpec{
		Type:      PluginType,
		Category:  contract.CategoryDecorator,
		Summary:   "HAProxy PROXY Protocol v1/v2 source extraction decorator",
		LinkKinds: contract.LinkKindStream,
		NewConfig: func() any { return defaultConfig() },
		NewPlugin: func() contract.Plugin { return New() },
	})
}

// Config configures decorator.proxy_protocol.
type Config struct {
	TrustedCIDRs    schema.CIDRList `json:"trusted_cidrs" jsonschema:"required,description=允许发送 PROXY 头的受信任前跳网段"`
	UntrustedAction string          `json:"untrusted_action,omitempty" jsonschema:"enum=reject,enum=ignore,default=reject,description=前跳不受信任时的处理方式（reject 或 ignore）"`
	RequireHeader   bool            `json:"require_header,omitempty" jsonschema:"default=true,description=前跳受信任但未发送 PROXY 头时是否拒绝"`
	ReadTimeout     schema.Duration `json:"read_timeout,omitempty" jsonschema:"default=3s,description=读取 PROXY 头的超时时间"`
}

func defaultConfig() *Config {
	return &Config{
		UntrustedAction: ActionReject,
		RequireHeader:   true,
		ReadTimeout:     schema.Duration(defaultReadTimeout),
	}
}

// Validate checks configuration constraints.
func (c *Config) Validate() error {
	if len(c.TrustedCIDRs) == 0 {
		return errors.New("decorator.proxy_protocol: trusted_cidrs must not be empty")
	}
	for i, cidr := range c.TrustedCIDRs {
		if !cidr.IsValid() {
			return fmt.Errorf("decorator.proxy_protocol: invalid CIDR in trusted_cidrs[%d]", i)
		}
	}
	switch c.UntrustedAction {
	case "", ActionReject, ActionIgnore:
	default:
		return fmt.Errorf("decorator.proxy_protocol: invalid untrusted_action %q", c.UntrustedAction)
	}
	if c.ReadTimeout < 0 {
		return errors.New("decorator.proxy_protocol: read_timeout must be non-negative")
	}
	return nil
}

// Plugin implements contract.LinkDecoratorPlugin for HAProxy PROXY v1/v2.
type Plugin struct {
	mu     sync.RWMutex
	cfg    Config
	logger *slog.Logger
}

// New creates a new decorator.proxy_protocol instance.
func New() *Plugin {
	return &Plugin{
		cfg:    *defaultConfig(),
		logger: slog.Default(),
	}
}

func (p *Plugin) Type() string {
	return PluginType
}

func parseAndValidateConfig(rawCfg any) (Config, error) {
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
		return Config{}, fmt.Errorf("decorator.proxy_protocol: unexpected config type %T", rawCfg)
	}
	if cfg.UntrustedAction == "" {
		cfg.UntrustedAction = ActionReject
	}
	cfg.TrustedCIDRs = slices.Clone(cfg.TrustedCIDRs)
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Provision stores and validates configuration.
func (p *Plugin) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	cfg, err := parseAndValidateConfig(rawCfg)
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.cfg = cfg
	if ctx.Logger != nil {
		p.logger = ctx.Logger
	}
	p.mu.Unlock()
	return nil
}

// Reload atomically validates and applies updated PROXY protocol decorator settings.
func (p *Plugin) Reload(ctx contract.ProvisionContext, rawCfg any) error {
	cfg, err := parseAndValidateConfig(rawCfg)
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.cfg = cfg
	if ctx.Logger != nil {
		p.logger = ctx.Logger
	}
	logger := p.logger
	p.mu.Unlock()

	if logger != nil {
		logger.Info("decorator.proxy_protocol reloaded",
			"trusted_cidrs_count", len(cfg.TrustedCIDRs),
			"untrusted_action", cfg.UntrustedAction,
			"require_header", cfg.RequireHeader,
		)
	}
	return nil
}

// Decorate inspects and strips HAProxy PROXY v1/v2 headers from trusted inbound streams.
func (p *Plugin) Decorate(ctx context.Context, link contract.RawLink) (contract.RawLink, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if link == nil || link.Meta() == nil {
		return nil, errors.New("decorator.proxy_protocol: nil link or metadata")
	}
	if link.Meta().Direction() == model.DirectionOutbound {
		return nil, errors.New("decorator.proxy_protocol: outbound links are not supported")
	}
	stream := link.Stream()
	if stream == nil {
		return nil, errors.New("decorator.proxy_protocol: requires a stream link")
	}

	p.mu.RLock()
	cfg := p.cfg
	logger := p.logger
	p.mu.RUnlock()
	if logger == nil {
		logger = slog.Default()
	}

	effRemote := link.Meta().EffectiveRemote()
	immRemote := link.Meta().ImmediateRemote()
	remoteAddr, ok := effRemote.TryAddr()
	if !ok || !cidrsContains(cfg.TrustedCIDRs, remoteAddr) {
		if cfg.UntrustedAction == ActionIgnore {
			logger.Warn("decorator.proxy_protocol ignored untrusted proxy source",
				"remote", effRemote.String(), "immediate_remote", immRemote.String(), "reason", "untrusted_source")
			return link, nil
		}
		logger.Warn("decorator.proxy_protocol rejected untrusted proxy source",
			"remote", effRemote.String(), "immediate_remote", immRemote.String(), "reason", "untrusted_source")
		return nil, contract.ErrUntrustedProxySource
	}

	if cfg.ReadTimeout > 0 {
		_ = stream.SetReadDeadline(time.Now().Add(cfg.ReadTimeout.AsDuration()))
		defer func() {
			_ = stream.SetReadDeadline(time.Time{})
		}()
	}
	if ctx.Done() != nil {
		stop := context.AfterFunc(ctx, func() {
			_ = stream.SetReadDeadline(time.Unix(1, 0))
		})
		defer stop()
	}

	br := bufio.NewReader(stream)

	kind, err := sniffProxyHeader(br)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		logger.Warn("decorator.proxy_protocol sniff header failed",
			"remote", effRemote.String(), "immediate_remote", immRemote.String(), "err", err)
		return nil, fmt.Errorf("decorator.proxy_protocol: sniff header: %w", err)
	}

	switch kind {
	case proxyKindNone:
		if cfg.RequireHeader {
			logger.Warn("decorator.proxy_protocol missing required PROXY header from trusted hop",
				"remote", effRemote.String(), "immediate_remote", immRemote.String(), "reason", "missing_header")
			return nil, errors.New("decorator.proxy_protocol: missing PROXY header from trusted hop")
		}
		logger.Debug("decorator.proxy_protocol no PROXY header present; passing through",
			"remote", effRemote.String(), "immediate_remote", immRemote.String())
		return wrapLink(link, br, stream), nil

	case proxyKindV1:
		obs, hasObs, err := parseV1(br, link.Meta().ImmediateRemote().Transport)
		if err != nil {
			logger.Warn("decorator.proxy_protocol invalid PROXY v1 header",
				"remote", effRemote.String(), "immediate_remote", immRemote.String(), "err", err)
			return nil, err
		}
		if hasObs {
			link.Meta().AppendObservation(obs)
			logger.Debug("decorator.proxy_protocol verified source endpoint",
				"version", "v1", "remote", obs.Endpoint.String(), "immediate_remote", immRemote.String())
		} else {
			logger.Debug("decorator.proxy_protocol non-routable PROXY v1 header",
				"version", "v1", "remote", effRemote.String())
		}
		return wrapLink(link, br, stream), nil

	case proxyKindV2:
		obs, hasObs, err := parseV2(br, link.Meta().ImmediateRemote().Transport)
		if err != nil {
			logger.Warn("decorator.proxy_protocol invalid PROXY v2 header",
				"remote", effRemote.String(), "immediate_remote", immRemote.String(), "err", err)
			return nil, err
		}
		if hasObs {
			link.Meta().AppendObservation(obs)
			logger.Debug("decorator.proxy_protocol verified source endpoint",
				"version", "v2", "remote", obs.Endpoint.String(), "immediate_remote", immRemote.String())
		} else {
			logger.Debug("decorator.proxy_protocol non-routable PROXY v2 header",
				"version", "v2", "remote", effRemote.String())
		}
		return wrapLink(link, br, stream), nil

	default:
		return nil, errors.New("decorator.proxy_protocol: unknown sniff result")
	}
}

type proxyHeaderKind int

const (
	proxyKindNone proxyHeaderKind = iota
	proxyKindV1
	proxyKindV2
)

func sniffProxyHeader(br *bufio.Reader) (proxyHeaderKind, error) {
	b1, err := br.Peek(1)
	if err != nil {
		return proxyKindNone, err
	}
	switch b1[0] {
	case 'P':
		for n := 2; n <= len(v1Prefix); n++ {
			b, err := br.Peek(n)
			if len(b) < n {
				if err != nil && !errors.Is(err, io.EOF) {
					return proxyKindNone, err
				}
				return proxyKindNone, nil
			}
			if b[n-1] != v1Prefix[n-1] {
				return proxyKindNone, nil
			}
		}
		return proxyKindV1, nil

	case 0x0D:
		for n := 2; n <= len(v2Sig); n++ {
			b, err := br.Peek(n)
			if len(b) < n {
				if err != nil && !errors.Is(err, io.EOF) {
					return proxyKindNone, err
				}
				return proxyKindNone, nil
			}
			if b[n-1] != v2Sig[n-1] {
				return proxyKindNone, nil
			}
		}
		return proxyKindV2, nil

	default:
		return proxyKindNone, nil
	}
}

func parseV1(br *bufio.Reader, transport string) (model.ObservedEndpoint, bool, error) {
	var line []byte
	for {
		b, err := br.ReadByte()
		if err != nil {
			return model.ObservedEndpoint{}, false, fmt.Errorf("decorator.proxy_protocol: read v1 header: %w", err)
		}
		line = append(line, b)
		if b == '\n' {
			break
		}
		if len(line) >= maxV1LineBytes {
			return model.ObservedEndpoint{}, false, errors.New("decorator.proxy_protocol: v1 header exceeds maximum length")
		}
	}
	if len(line) < 2 || line[len(line)-2] != '\r' {
		return model.ObservedEndpoint{}, false, errors.New("decorator.proxy_protocol: v1 header missing CRLF")
	}
	text := string(line[:len(line)-2])
	fields := strings.Split(text, " ")
	if len(fields) < 2 || fields[0] != "PROXY" {
		return model.ObservedEndpoint{}, false, errors.New("decorator.proxy_protocol: malformed v1 header")
	}

	proto := fields[1]
	if proto == "UNKNOWN" {
		return model.ObservedEndpoint{}, false, nil
	}
	if (proto != "TCP4" && proto != "TCP6") || len(fields) != 6 {
		return model.ObservedEndpoint{}, false, fmt.Errorf("decorator.proxy_protocol: invalid v1 header %q", text)
	}

	srcIP, err := netip.ParseAddr(fields[2])
	if err != nil {
		return model.ObservedEndpoint{}, false, fmt.Errorf("decorator.proxy_protocol: invalid v1 src ip %q: %w", fields[2], err)
	}
	dstIP, err := netip.ParseAddr(fields[3])
	if err != nil {
		return model.ObservedEndpoint{}, false, fmt.Errorf("decorator.proxy_protocol: invalid v1 dst ip %q: %w", fields[3], err)
	}
	if proto == "TCP4" && (!srcIP.Is4() || !dstIP.Is4()) {
		return model.ObservedEndpoint{}, false, errors.New("decorator.proxy_protocol: v1 TCP4 with non-IPv4 address")
	}
	if proto == "TCP6" && (!srcIP.Is6() || !dstIP.Is6()) {
		return model.ObservedEndpoint{}, false, errors.New("decorator.proxy_protocol: v1 TCP6 with non-IPv6 address")
	}

	srcPort, err := strconv.ParseUint(fields[4], 10, 16)
	if err != nil {
		return model.ObservedEndpoint{}, false, fmt.Errorf("decorator.proxy_protocol: invalid v1 src port %q: %w", fields[4], err)
	}
	if _, err := strconv.ParseUint(fields[5], 10, 16); err != nil {
		return model.ObservedEndpoint{}, false, fmt.Errorf("decorator.proxy_protocol: invalid v1 dst port %q: %w", fields[5], err)
	}

	ap := netip.AddrPortFrom(srcIP.Unmap(), uint16(srcPort))
	return model.ObservedEndpoint{
		Endpoint: model.EndpointDesc{
			Kind:      model.EndpointKindIP,
			Value:     ap.String(),
			Transport: transport,
		},
		Verified:       true,
		VerifierPlugin: PluginType,
		ObservedAt:     time.Now(),
	}, true, nil
}

func parseV2(br *bufio.Reader, transport string) (model.ObservedEndpoint, bool, error) {
	var hdr [16]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return model.ObservedEndpoint{}, false, fmt.Errorf("decorator.proxy_protocol: read v2 header: %w", err)
	}
	if !bytes.Equal(hdr[:12], v2Sig[:]) {
		return model.ObservedEndpoint{}, false, errors.New("decorator.proxy_protocol: invalid v2 signature")
	}

	ver := hdr[12] >> 4
	cmd := hdr[12] & 0x0F
	if ver != 2 {
		return model.ObservedEndpoint{}, false, fmt.Errorf("decorator.proxy_protocol: unsupported v2 version %d", ver)
	}
	fam := hdr[13] >> 4
	addrLen := int(binary.BigEndian.Uint16(hdr[14:16]))
	if addrLen > maxV2AddrLen {
		return model.ObservedEndpoint{}, false, fmt.Errorf("decorator.proxy_protocol: v2 addr len %d too large", addrLen)
	}

	var addrBuf []byte
	if addrLen > 0 {
		addrBuf = make([]byte, addrLen)
		if _, err := io.ReadFull(br, addrBuf); err != nil {
			return model.ObservedEndpoint{}, false, fmt.Errorf("decorator.proxy_protocol: read v2 payload: %w", err)
		}
	}

	switch cmd {
	case 0x00: // LOCAL
		return model.ObservedEndpoint{}, false, nil
	case 0x01: // PROXY
	default:
		return model.ObservedEndpoint{}, false, fmt.Errorf("decorator.proxy_protocol: unsupported v2 command 0x%x", cmd)
	}

	switch fam {
	case 0x00: // AF_UNSPEC (UNKNOWN)
		return model.ObservedEndpoint{}, false, nil
	case 0x01: // AF_INET (IPv4: 4+4+2+2 = 12 bytes)
		if len(addrBuf) < 12 {
			return model.ObservedEndpoint{}, false, errors.New("decorator.proxy_protocol: truncated v2 IPv4 addresses")
		}
		var ip4 [4]byte
		copy(ip4[:], addrBuf[0:4])
		srcPort := binary.BigEndian.Uint16(addrBuf[8:10])
		ap := netip.AddrPortFrom(netip.AddrFrom4(ip4), srcPort)
		return model.ObservedEndpoint{
			Endpoint: model.EndpointDesc{
				Kind:      model.EndpointKindIP,
				Value:     ap.String(),
				Transport: transport,
			},
			Verified:       true,
			VerifierPlugin: PluginType,
			ObservedAt:     time.Now(),
		}, true, nil
	case 0x02: // AF_INET6 (IPv6: 16+16+2+2 = 36 bytes)
		if len(addrBuf) < 36 {
			return model.ObservedEndpoint{}, false, errors.New("decorator.proxy_protocol: truncated v2 IPv6 addresses")
		}
		var ip16 [16]byte
		copy(ip16[:], addrBuf[0:16])
		srcPort := binary.BigEndian.Uint16(addrBuf[32:34])
		ap := netip.AddrPortFrom(netip.AddrFrom16(ip16).Unmap(), srcPort)
		return model.ObservedEndpoint{
			Endpoint: model.EndpointDesc{
				Kind:      model.EndpointKindIP,
				Value:     ap.String(),
				Transport: transport,
			},
			Verified:       true,
			VerifierPlugin: PluginType,
			ObservedAt:     time.Now(),
		}, true, nil
	case 0x03: // AF_UNIX
		return model.ObservedEndpoint{}, false, nil
	default:
		return model.ObservedEndpoint{}, false, fmt.Errorf("decorator.proxy_protocol: unsupported v2 address family 0x%x", fam)
	}
}

func cidrsContains(list schema.CIDRList, addr netip.Addr) bool {
	if list.Contains(addr) {
		return true
	}
	if addr.Is4In6() {
		return list.Contains(addr.Unmap())
	}
	return false
}

func wrapLink(orig contract.RawLink, br *bufio.Reader, stream contract.RawStream) contract.RawLink {
	return &bufferedLink{
		meta: orig.Meta(),
		orig: orig,
		stream: &bufferedStream{
			br:        br,
			RawStream: stream,
		},
	}
}

type bufferedLink struct {
	meta   *model.LinkMeta
	orig   contract.RawLink
	stream contract.RawStream
}

func (l *bufferedLink) Meta() *model.LinkMeta         { return l.meta }
func (l *bufferedLink) Stream() contract.RawStream    { return l.stream }
func (l *bufferedLink) Packet() contract.FrameCarrier { return nil }
func (l *bufferedLink) Close() error                  { return l.orig.Close() }

type bufferedStream struct {
	br *bufio.Reader
	contract.RawStream
}

func (s *bufferedStream) Read(p []byte) (int, error) {
	return s.br.Read(p)
}
