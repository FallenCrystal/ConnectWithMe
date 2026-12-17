package ipacl

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
)

const (
	PluginType = "decorator.ip_acl"

	NonIPPolicyAllow = "allow"
	NonIPPolicyDeny  = "deny"
)

func init() {
	registry.Register(contract.PluginSpec{
		Type:      PluginType,
		Category:  contract.CategoryDecorator,
		Summary:   "IP CIDR allow/deny access control decorator",
		LinkKinds: contract.LinkKindStream | contract.LinkKindPacket,
		NewConfig: func() any { return defaultConfig() },
		NewPlugin: func() contract.Plugin { return New() },
	})
}

// Config configures decorator.ip_acl.
type Config struct {
	AllowCIDRs  schema.CIDRList `json:"allow_cidrs,omitempty" jsonschema:"description=允许接入的 IP 网段列表（为空表示默认放行，除非命中 deny_cidrs）"`
	DenyCIDRs   schema.CIDRList `json:"deny_cidrs,omitempty" jsonschema:"description=拒绝接入的 IP 网段列表（优先级高于 allow_cidrs）"`
	NonIPPolicy string          `json:"non_ip_policy,omitempty" jsonschema:"enum=allow,enum=deny,default=deny,description=当 EffectiveRemote 不是 IP 地址时的处理策略（allow 或 deny）"`
}

func defaultConfig() *Config {
	return &Config{
		NonIPPolicy: NonIPPolicyDeny,
	}
}

// Validate checks configuration validity.
func (c *Config) Validate() error {
	switch c.NonIPPolicy {
	case "", NonIPPolicyAllow, NonIPPolicyDeny:
	default:
		return fmt.Errorf("decorator.ip_acl: invalid non_ip_policy %q (must be allow or deny)", c.NonIPPolicy)
	}
	for i, cidr := range c.AllowCIDRs {
		if !cidr.IsValid() {
			return fmt.Errorf("decorator.ip_acl: invalid CIDR in allow_cidrs[%d]", i)
		}
	}
	for i, cidr := range c.DenyCIDRs {
		if !cidr.IsValid() {
			return fmt.Errorf("decorator.ip_acl: invalid CIDR in deny_cidrs[%d]", i)
		}
	}
	return nil
}

// Plugin implements contract.LinkDecoratorPlugin for IP ACL filtering.
type Plugin struct {
	mu  sync.RWMutex
	cfg Config
}

// New creates a new decorator.ip_acl instance.
func New() *Plugin {
	return &Plugin{
		cfg: *defaultConfig(),
	}
}

func (p *Plugin) Type() string {
	return PluginType
}

// Provision stores and validates configuration.
func (p *Plugin) Provision(_ contract.ProvisionContext, rawCfg any) error {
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
		return fmt.Errorf("decorator.ip_acl: unexpected config type %T", rawCfg)
	}
	if cfg.NonIPPolicy == "" {
		cfg.NonIPPolicy = NonIPPolicyDeny
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	p.mu.Lock()
	p.cfg = cfg
	p.mu.Unlock()
	return nil
}

// Decorate evaluates EffectiveRemote() against deny_cidrs, allow_cidrs, and non_ip_policy.
func (p *Plugin) Decorate(ctx context.Context, link contract.RawLink) (contract.RawLink, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if link == nil || link.Meta() == nil {
		return nil, errors.New("decorator.ip_acl: nil link or metadata")
	}

	p.mu.RLock()
	cfg := p.cfg
	p.mu.RUnlock()

	remote := link.Meta().EffectiveRemote()
	addr, ok := remote.TryAddr()
	if !ok {
		if cfg.NonIPPolicy == NonIPPolicyAllow {
			return link, nil
		}
		return nil, fmt.Errorf("decorator.ip_acl: non-IP remote %q denied by non_ip_policy", remote.String())
	}

	if cidrsContains(cfg.DenyCIDRs, addr) {
		return nil, fmt.Errorf("decorator.ip_acl: remote %s matched deny_cidrs", addr)
	}
	if len(cfg.AllowCIDRs) > 0 && !cidrsContains(cfg.AllowCIDRs, addr) {
		return nil, fmt.Errorf("decorator.ip_acl: remote %s not in allow_cidrs", addr)
	}
	return link, nil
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
