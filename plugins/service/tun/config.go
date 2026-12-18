package tun

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
)

const (
	TypeTUN = "service.tun"

	defaultServiceID            model.ServiceID = "tun.l3"
	defaultKindTUN                              = "l3.tun"
	defaultMTU                                  = 1280
	defaultSingleFragmentUDPMTU                 = 1192 // 1232B UDP - 5B UDP hdr - 25B Noise - 10B DATAGRAM hdr
	defaultUDPMaxDatagramBytes                  = 1232
	minIPv4MTU                                  = 576
	minIPv6MTU                                  = 1280
	maxTUNMTU                                   = 4096
	defaultChannelIdleTimeout                   = 5 * time.Minute
	peerTxQueueDepth                            = 64

	resetCodeProtocolError uint32 = 2
	resetCodeIdleTimeout   uint32 = 4
	resetCodeInternal      uint32 = 7
	resetCodeForbidden     uint32 = 0x101
)

var errHostNotBound = errors.New("service.tun: NetworkHost is not bound")

func init() {
	registry.Register(contract.PluginSpec{
		Type:              TypeTUN,
		Category:          contract.CategoryService,
		Summary:           "Cross-platform pure-Go L3 virtual NIC (TUN) carrying IPv4/IPv6 packets over unreliable_message channels",
		RequiresPrivilege: true,
		NewConfig:         func() any { return defaultConfig() },
		NewPlugin:         func() contract.Plugin { return New() },
	})
}

// PeerRouteConfig maps an authenticated peer (by NodeID or DisplayName) to its allowed L3 IP/CIDR ranges.
type PeerRouteConfig struct {
	NodeID       model.NodeID    `json:"node_id,omitempty" jsonschema:"description=对端节点的密码学派生 NodeID（与 peer_name 二选一）"`
	PeerName     string          `json:"peer_name,omitempty" jsonschema:"description=可选：按对端已认证的展示名（DisplayName）匹配对端（当未指定 node_id 时生效）"`
	AllowedCIDRs schema.CIDRList `json:"allowed_cidrs" jsonschema:"required,description=允许该对端拥有及路由的 IP/CIDR 列表（同时用于目标路由和源 IP 防伪造校验）"`
}

// Config configures a service.tun plugin instance.
type Config struct {
	ServiceID          model.ServiceID   `json:"service_id,omitempty" jsonschema:"default=tun.l3,description=虚拟网卡服务在目录中发布的逻辑服务 ID（同一 L3 网络内各节点须一致）"`
	Kind               string            `json:"kind,omitempty" jsonschema:"default=l3.tun,description=服务语义分类（默认 l3.tun）"`
	InterfaceName      string            `json:"interface_name,omitempty" jsonschema:"description=可选：期望创建的本地虚拟网卡名称（Linux 如 cwm0，macOS 如 utun，Windows 如 CWM）"`
	Addresses          schema.CIDRList   `json:"addresses,omitempty" jsonschema:"description=本机虚拟网卡的 IP/前缀列表（如 10.99.0.1/24 或 fd00::1/64）；省略且配置了 auto_subnet 时按本节点 NodeID 确定性派生"`
	AutoSubnet         *schema.CIDR      `json:"auto_subnet,omitempty" jsonschema:"description=可选：用于按节点 NodeID 确定性派生私网 IP 的网段（如 10.99.0.0/16 或 fd00:4357:4d00::/64）"`
	MTU                int               `json:"mtu,omitempty" jsonschema:"default=1280,minimum=576,maximum=4096,description=虚拟网卡 MTU（字节，默认 1280；承载 IPv6 时须 >= 1280，受数据报 4KiB 上限约束）"`
	AutoSetup          *bool             `json:"auto_setup,omitempty" jsonschema:"default=true,description=打开系统 TUN 设备后是否自动配置 IP、MTU、启用接口并下发路由（默认 true）"`
	Peers              []PeerRouteConfig `json:"peers,omitempty" jsonschema:"description=静态对端路由与源 IP 防伪造白名单映射列表"`
	ChannelIdleTimeout schema.Duration   `json:"channel_idle_timeout,omitempty" jsonschema:"default=5m,description=对端 L3 通道无流量时的空闲超时时间（0 表示不回收）"`
	WintunDLL          schema.FilePath   `json:"wintun_dll,omitempty" jsonschema:"description=可选（仅 Windows）：wintun.dll 文件路径，默认按系统搜索路径加载 wintun.dll"`
	Metadata           map[string]any    `json:"metadata,omitempty" jsonschema:"description=可选：附加到服务目录的业务元数据"`
}

func boolPtr(v bool) *bool { return &v }

func defaultConfig() *Config {
	return &Config{
		ServiceID:          defaultServiceID,
		Kind:               defaultKindTUN,
		MTU:                defaultMTU,
		AutoSetup:          boolPtr(true),
		ChannelIdleTimeout: schema.Duration(defaultChannelIdleTimeout),
	}
}

func (c *Config) applyDefaults() {
	if c.ServiceID == "" {
		c.ServiceID = defaultServiceID
	}
	if strings.TrimSpace(c.Kind) == "" {
		c.Kind = defaultKindTUN
	}
	if c.MTU == 0 {
		c.MTU = defaultMTU
	}
	if c.AutoSetup == nil {
		c.AutoSetup = boolPtr(true)
	}
	if c.ChannelIdleTimeout == 0 {
		c.ChannelIdleTimeout = schema.Duration(defaultChannelIdleTimeout)
	}
}

func (c *Config) autoSetupEnabled() bool {
	if c.AutoSetup == nil {
		return true
	}
	return *c.AutoSetup
}

// Validate validates Config fields and cross-field constraints.
func (c *Config) Validate() error {
	cfg := *c
	cfg.applyDefaults()

	if err := model.ValidateServiceID(cfg.ServiceID); err != nil {
		return fmt.Errorf("%s: %w", TypeTUN, err)
	}
	if cfg.MTU < minIPv4MTU || cfg.MTU > maxTUNMTU {
		return fmt.Errorf("%s: mtu %d out of range [%d, %d]", TypeTUN, cfg.MTU, minIPv4MTU, maxTUNMTU)
	}
	if cfg.ChannelIdleTimeout < 0 {
		return fmt.Errorf("%s: channel_idle_timeout must be non-negative", TypeTUN)
	}

	hasAutoSubnet := cfg.AutoSubnet != nil && cfg.AutoSubnet.IsValid()
	if len(cfg.Addresses) == 0 && !hasAutoSubnet {
		return fmt.Errorf("%s: at least one of addresses or auto_subnet must be configured", TypeTUN)
	}

	usesIPv6 := false
	for i, addr := range cfg.Addresses {
		if !addr.IsValid() {
			return fmt.Errorf("%s: addresses[%d] is not a valid CIDR", TypeTUN, i)
		}
		if addr.Prefix().Addr().Is6() {
			usesIPv6 = true
		}
	}

	if cfg.AutoSubnet != nil {
		if !cfg.AutoSubnet.IsValid() {
			return fmt.Errorf("%s: auto_subnet is not a valid CIDR", TypeTUN)
		}
		p := cfg.AutoSubnet.Prefix()
		if p.Addr().Is4() {
			if p.Bits() > 30 {
				return fmt.Errorf("%s: IPv4 auto_subnet %s must have prefix length <= 30", TypeTUN, p)
			}
		} else {
			usesIPv6 = true
			if p.Bits() > 126 {
				return fmt.Errorf("%s: IPv6 auto_subnet %s must have prefix length <= 126", TypeTUN, p)
			}
		}
	}

	for i, peer := range cfg.Peers {
		if peer.NodeID == "" && strings.TrimSpace(peer.PeerName) == "" {
			return fmt.Errorf("%s: peers[%d] must specify node_id or peer_name", TypeTUN, i)
		}
		if peer.NodeID != "" {
			if err := model.ValidateNodeID(peer.NodeID); err != nil {
				return fmt.Errorf("%s: peers[%d]: %w", TypeTUN, i, err)
			}
		}
		if len(peer.AllowedCIDRs) == 0 {
			return fmt.Errorf("%s: peers[%d] must specify at least one entry in allowed_cidrs", TypeTUN, i)
		}
		for j, cidr := range peer.AllowedCIDRs {
			if !cidr.IsValid() {
				return fmt.Errorf("%s: peers[%d].allowed_cidrs[%d] is not a valid CIDR", TypeTUN, i, j)
			}
			if cidr.Prefix().Addr().Is6() {
				usesIPv6 = true
			}
		}
	}

	if usesIPv6 && cfg.MTU < minIPv6MTU {
		return fmt.Errorf("%s: IPv6 addresses/routes require mtu >= %d (got %d)", TypeTUN, minIPv6MTU, cfg.MTU)
	}

	return nil
}
