package httpforwarded

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
)

const (
	PluginType = "decorator.http_forwarded"

	ActionReject = "reject"
	ActionIgnore = "ignore"

	claimHTTPHeaders = "transport.ws.http_headers"
)

var defaultHeaderPriority = []string{"Forwarded", "X-Forwarded-For", "X-Real-IP"}

func init() {
	registry.Register(contract.PluginSpec{
		Type:      PluginType,
		Category:  contract.CategoryDecorator,
		Summary:   "HTTP Forwarded / X-Forwarded-For / X-Real-IP source extraction decorator",
		LinkKinds: contract.LinkKindStream | contract.LinkKindPacket,
		NewConfig: func() any { return defaultConfig() },
		NewPlugin: func() contract.Plugin { return New() },
	})
}

// Config configures decorator.http_forwarded.
type Config struct {
	TrustedCIDRs    schema.CIDRList `json:"trusted_cidrs" jsonschema:"required,description=允许发送转发头的受信任代理网段"`
	HeaderPriority  []string        `json:"header_priority,omitempty" jsonschema:"description=按优先级检查的 HTTP 头列表（默认 Forwarded / X-Forwarded-For / X-Real-IP）"`
	UntrustedAction string          `json:"untrusted_action,omitempty" jsonschema:"enum=reject,enum=ignore,default=ignore,description=前跳不受信任时的处理方式（reject 或 ignore）"`
}

func defaultConfig() *Config {
	prio := make([]string, len(defaultHeaderPriority))
	copy(prio, defaultHeaderPriority)
	return &Config{
		HeaderPriority:  prio,
		UntrustedAction: ActionIgnore,
	}
}

// Validate validates Config.
func (c *Config) Validate() error {
	if len(c.TrustedCIDRs) == 0 {
		return errors.New("decorator.http_forwarded: trusted_cidrs must not be empty")
	}
	for i, cidr := range c.TrustedCIDRs {
		if !cidr.IsValid() {
			return fmt.Errorf("decorator.http_forwarded: invalid CIDR in trusted_cidrs[%d]", i)
		}
	}
	switch c.UntrustedAction {
	case "", ActionReject, ActionIgnore:
	default:
		return fmt.Errorf("decorator.http_forwarded: invalid untrusted_action %q", c.UntrustedAction)
	}
	for i, h := range c.HeaderPriority {
		if strings.TrimSpace(h) == "" {
			return fmt.Errorf("decorator.http_forwarded: header_priority[%d] must not be empty", i)
		}
	}
	return nil
}

// Plugin implements contract.LinkDecoratorPlugin for HTTP forwarding headers.
type Plugin struct {
	mu     sync.RWMutex
	cfg    Config
	logger *slog.Logger
}

// New creates a new decorator.http_forwarded instance.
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
		return Config{}, fmt.Errorf("decorator.http_forwarded: unexpected config type %T", rawCfg)
	}
	if len(cfg.HeaderPriority) == 0 {
		cfg.HeaderPriority = append([]string(nil), defaultHeaderPriority...)
	} else {
		cfg.HeaderPriority = slices.Clone(cfg.HeaderPriority)
	}
	cfg.TrustedCIDRs = slices.Clone(cfg.TrustedCIDRs)
	if cfg.UntrustedAction == "" {
		cfg.UntrustedAction = ActionIgnore
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Provision validates and stores Config.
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

// Reload atomically validates and applies updated HTTP forwarding header settings.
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
		logger.Info("decorator.http_forwarded reloaded",
			"trusted_cidrs_count", len(cfg.TrustedCIDRs),
			"untrusted_action", cfg.UntrustedAction,
			"header_priority", cfg.HeaderPriority,
		)
	}
	return nil
}

// Decorate inspects transport.ws.http_headers when present, verifies the effective hop
// against trusted_cidrs, and resolves the client IP right-to-left.
func (p *Plugin) Decorate(ctx context.Context, link contract.RawLink) (contract.RawLink, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if link == nil || link.Meta() == nil {
		return nil, errors.New("decorator.http_forwarded: nil link or metadata")
	}
	if link.Meta().Direction() == model.DirectionOutbound {
		return nil, errors.New("decorator.http_forwarded: outbound links are not supported")
	}

	rawClaim, ok := link.Meta().Claim(claimHTTPHeaders)
	if !ok {
		return link, nil
	}
	headers := normalizeHeaders(rawClaim)
	if headers == nil {
		return link, nil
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
		if cfg.UntrustedAction == ActionReject {
			logger.Warn("decorator.http_forwarded rejected untrusted proxy source",
				"remote", effRemote.String(), "immediate_remote", immRemote.String(), "reason", "untrusted_source")
			return nil, contract.ErrUntrustedProxySource
		}
		logger.Warn("decorator.http_forwarded ignored forwarding headers from untrusted source",
			"remote", effRemote.String(), "immediate_remote", immRemote.String(), "reason", "untrusted_source")
		return link, nil
	}

	var chain []hopNode
	var matchedHdr string
	for _, hdrName := range cfg.HeaderPriority {
		chain = extractHeaderChain(headers, hdrName)
		if len(chain) > 0 {
			matchedHdr = hdrName
			break
		}
	}
	if len(chain) == 0 {
		return link, nil
	}

	// Walk right-to-left, skipping trusted proxies, picking the first untrusted IP.
	// Stop immediately on any opaque/unknown/unparseable hop without crossing it.
	// If all hops are valid and trusted, pick the leftmost IP (chain[0]).
	var chosen netip.Addr
	allValidAndTrusted := true
	for i := len(chain) - 1; i >= 0; i-- {
		if !chain[i].valid {
			allValidAndTrusted = false
			break
		}
		if !cidrsContains(cfg.TrustedCIDRs, chain[i].addr) {
			chosen = chain[i].addr
			allValidAndTrusted = false
			break
		}
	}
	if allValidAndTrusted {
		chosen = chain[0].addr
	}
	if !chosen.IsValid() {
		logger.Debug("decorator.http_forwarded could not extract valid client IP from header",
			"remote", effRemote.String(), "header", matchedHdr, "reason", "unparseable_chain")
		return link, nil
	}

	obs := model.ObservedEndpoint{
		Endpoint: model.EndpointDesc{
			Kind:      model.EndpointKindIP,
			Value:     chosen.Unmap().String(),
			Transport: immRemote.Transport,
		},
		Verified:       true,
		VerifierPlugin: PluginType,
		ObservedAt:     time.Now(),
	}
	link.Meta().AppendObservation(obs)
	logger.Debug("decorator.http_forwarded verified source endpoint",
		"remote", obs.Endpoint.String(), "immediate_remote", immRemote.String(), "header", matchedHdr)
	return link, nil
}

type hopNode struct {
	addr  netip.Addr
	valid bool
}

func normalizeHeaders(raw any) http.Header {
	switch h := raw.(type) {
	case http.Header:
		return h
	case map[string][]string:
		out := make(http.Header, len(h))
		for k, vals := range h {
			for _, v := range vals {
				out.Add(k, v)
			}
		}
		return out
	case map[string]string:
		out := make(http.Header, len(h))
		for k, v := range h {
			out.Set(k, v)
		}
		return out
	default:
		return nil
	}
}

func extractHeaderChain(headers http.Header, name string) []hopNode {
	vals := headers.Values(name)
	if len(vals) == 0 {
		return nil
	}
	canonical := http.CanonicalHeaderKey(name)
	var hops []hopNode
	switch canonical {
	case "Forwarded":
		for _, v := range vals {
			for _, elem := range splitQuoted(v, ',') {
				var foundFor bool
				var parsed hopNode
				for _, param := range splitQuoted(elem, ';') {
					param = strings.TrimSpace(param)
					if len(param) < 4 || !strings.EqualFold(param[:4], "for=") {
						continue
					}
					foundFor = true
					node := strings.TrimSpace(param[4:])
					if ip, ok := parseForwardedNode(node); ok {
						parsed = hopNode{addr: ip, valid: true}
					} else {
						parsed = hopNode{valid: false}
					}
					break
				}
				if foundFor {
					hops = append(hops, parsed)
				} else {
					hops = append(hops, hopNode{valid: false})
				}
			}
		}
	default:
		for _, v := range vals {
			for _, part := range strings.Split(v, ",") {
				if ip, ok := parseForwardedNode(part); ok {
					hops = append(hops, hopNode{addr: ip, valid: true})
				} else {
					hops = append(hops, hopNode{valid: false})
				}
			}
		}
	}
	return hops
}

func splitQuoted(s string, sep byte) []string {
	var parts []string
	inQuote := false
	escaped := false
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuote {
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if c == sep && !inQuote {
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	parts = append(parts, s[start:])
	return parts
}

func parseForwardedNode(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
		s = strings.TrimSpace(s)
	}
	if s == "" || strings.EqualFold(s, "unknown") || strings.HasPrefix(s, "_") {
		return netip.Addr{}, false
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap(), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), true
	}
	return netip.Addr{}, false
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
