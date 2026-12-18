package lanbeacon

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
)

const (
	TypeLANBeacon = "service.lan_beacon"

	ProtocolAuto = "auto"
	ProtocolTCP  = "tcp"
	ProtocolUDP  = "udp"

	defaultBindAddress    = "127.0.0.1:0"
	defaultBeaconInterval = 1500 * time.Millisecond
	defaultUDPIdleTimeout = 60 * time.Second
	defaultMulticastTTL   = 1
	defaultMaxUDPClients  = 1024
	defaultMaxBeaconBytes = 8192
	maxUDPPayloadBytes    = 65507
	maxUDPPacketSize      = 65535
	udpClientQueueDepth   = 64

	resetCodeIdleTimeout uint32 = 4
	resetCodeInternal    uint32 = 7
)

var errHostNotBound = errors.New("service.lan_beacon: NetworkHost is not bound")

func init() {
	registry.Register(contract.PluginSpec{
		Type:      TypeLANBeacon,
		Category:  contract.CategoryService,
		Summary:   "Watch remote CWM services, dynamically bind local TCP/UDP ports, and emit UDP LAN discovery beacons",
		NewConfig: func() any { return defaultConfig() },
		NewPlugin: func() contract.Plugin { return New() },
	})
}

// Config configures a service.lan_beacon plugin instance.
type Config struct {
	ServiceID          model.ServiceID   `json:"service_id,omitempty" jsonschema:"description=可选：精确匹配的远程服务 ID"`
	ServicePrefix      string            `json:"service_prefix,omitempty" jsonschema:"description=可选：按前缀匹配的远程服务 ID"`
	Kind               string            `json:"kind,omitempty" jsonschema:"description=可选：按服务语义分类（Kind）过滤，例如 tcp.forward 或 udp.forward"`
	OwnerNode          model.NodeID      `json:"owner_node,omitempty" jsonschema:"description=可选：仅匹配指定提供方 NodeID 的服务"`
	MetadataMatch      map[string]string `json:"metadata_match,omitempty" jsonschema:"description=可选：要求服务 Metadata 中所有指定键值均匹配（按字符串值比较）"`
	IgnoreLocal        *bool             `json:"ignore_local,omitempty" jsonschema:"default=true,description=是否忽略本节点自身发布的服务（默认 true）"`
	ListenProtocol     string            `json:"listen_protocol,omitempty" jsonschema:"enum=auto,enum=tcp,enum=udp,default=auto,description=本地监听协议（auto 根据服务 Delivery/Kind 自动选择 tcp 或 udp）"`
	BindAddress        string            `json:"bind_address,omitempty" jsonschema:"default=127.0.0.1:0,description=为每个匹配服务动态绑定的本地监听地址，如 127.0.0.1:0 或 0.0.0.0:0"`
	UDPIdleTimeout     schema.Duration   `json:"udp_idle_timeout,omitempty" jsonschema:"default=60s,description=本地 UDP 客户端会话空闲回收超时时间"`
	BeaconTarget       string            `json:"beacon_target" jsonschema:"required,description=UDP 局域网发现信标目标地址，如 255.255.255.255:4445、224.0.2.60:4445 或 127.0.0.1:<port>"`
	BeaconBind         string            `json:"beacon_bind,omitempty" jsonschema:"description=可选：发送 UDP 信标所绑定的本地源地址（留空由系统自动选择）"`
	BeaconInterval     schema.Duration   `json:"beacon_interval,omitempty" jsonschema:"default=1.5s,description=周期性发送 UDP 发现信标的间隔"`
	PayloadTemplate    string            `json:"payload_template,omitempty" jsonschema:"description=文本格式信标模板，支持 {{port}}、{{host}}、{{addr}}、{{service_id}}、{{owner_node}}、{{kind}}、{{protocol}}、{{meta.<key>}} 占位符（与 payload_hex_template 二选一）"`
	PayloadHexTemplate string            `json:"payload_hex_template,omitempty" jsonschema:"description=二进制十六进制信标模板，支持 {{port_u16be}}、{{port_u16le}}、{{port_ascii_hex}}、{{service_id_hex}}、{{owner_node_hex}}、{{meta_hex.<key>}} 等变量（与 payload_template 二选一）"`
	MulticastTTL       int               `json:"multicast_ttl,omitempty" jsonschema:"default=1,minimum=1,maximum=255,description=当 beacon_target 为组播地址时的 IP TTL 跳数（默认 1，仅限局域网）"`
	MaxUDPClients      int               `json:"max_udp_clients,omitempty" jsonschema:"default=1024,minimum=1,maximum=65535,description=单个本地 UDP 监听器允许的最大并发客户端会话数（防止伪造源地址耗尽资源）"`
	MaxBeaconBytes     int               `json:"max_beacon_bytes,omitempty" jsonschema:"default=8192,minimum=1,maximum=65507,description=渲染后单条 UDP 发现信标载荷的最大字节数（上限 65507）"`
}

func boolPtr(v bool) *bool { return &v }

func defaultConfig() *Config {
	return &Config{
		IgnoreLocal:    boolPtr(true),
		ListenProtocol: ProtocolAuto,
		BindAddress:    defaultBindAddress,
		UDPIdleTimeout: schema.Duration(defaultUDPIdleTimeout),
		BeaconInterval: schema.Duration(defaultBeaconInterval),
		MulticastTTL:   defaultMulticastTTL,
		MaxUDPClients:  defaultMaxUDPClients,
		MaxBeaconBytes: defaultMaxBeaconBytes,
	}
}

func (c *Config) applyDefaults() {
	if c.IgnoreLocal == nil {
		c.IgnoreLocal = boolPtr(true)
	}
	if strings.TrimSpace(c.ListenProtocol) == "" {
		c.ListenProtocol = ProtocolAuto
	}
	if strings.TrimSpace(c.BindAddress) == "" {
		c.BindAddress = defaultBindAddress
	}
	if c.UDPIdleTimeout == 0 {
		c.UDPIdleTimeout = schema.Duration(defaultUDPIdleTimeout)
	}
	if c.BeaconInterval == 0 {
		c.BeaconInterval = schema.Duration(defaultBeaconInterval)
	}
	if c.MulticastTTL == 0 {
		c.MulticastTTL = defaultMulticastTTL
	}
	if c.MaxUDPClients == 0 {
		c.MaxUDPClients = defaultMaxUDPClients
	}
	if c.MaxBeaconBytes == 0 {
		c.MaxBeaconBytes = defaultMaxBeaconBytes
	}
}

func (c *Config) ignoreLocalEnabled() bool {
	if c.IgnoreLocal == nil {
		return true
	}
	return *c.IgnoreLocal
}

// Validate validates Config fields and cross-field constraints.
func (c *Config) Validate() error {
	cfg := *c
	cfg.applyDefaults()

	if cfg.ServiceID != "" {
		if err := model.ValidateServiceID(cfg.ServiceID); err != nil {
			return fmt.Errorf("%s: %w", TypeLANBeacon, err)
		}
	}
	if cfg.OwnerNode != "" {
		if err := model.ValidateNodeID(cfg.OwnerNode); err != nil {
			return fmt.Errorf("%s: %w", TypeLANBeacon, err)
		}
	}

	switch cfg.ListenProtocol {
	case ProtocolAuto, ProtocolTCP, ProtocolUDP:
	default:
		return fmt.Errorf("%s: invalid listen_protocol %q", TypeLANBeacon, cfg.ListenProtocol)
	}

	if _, portStr, err := net.SplitHostPort(cfg.BindAddress); err != nil {
		return fmt.Errorf("%s: invalid bind_address %q: %w", TypeLANBeacon, cfg.BindAddress, err)
	} else {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 0 || port > 65535 {
			return fmt.Errorf("%s: invalid bind_address port in %q", TypeLANBeacon, cfg.BindAddress)
		}
	}

	if host, portStr, err := net.SplitHostPort(cfg.BeaconTarget); err != nil || host == "" {
		return fmt.Errorf("%s: invalid beacon_target %q", TypeLANBeacon, cfg.BeaconTarget)
	} else {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("%s: invalid beacon_target port in %q", TypeLANBeacon, cfg.BeaconTarget)
		}
	}

	if cfg.BeaconBind != "" {
		if _, portStr, err := net.SplitHostPort(cfg.BeaconBind); err != nil {
			return fmt.Errorf("%s: invalid beacon_bind %q: %w", TypeLANBeacon, cfg.BeaconBind, err)
		} else {
			port, err := strconv.Atoi(portStr)
			if err != nil || port < 0 || port > 65535 {
				return fmt.Errorf("%s: invalid beacon_bind port in %q", TypeLANBeacon, cfg.BeaconBind)
			}
		}
	}

	if cfg.BeaconInterval.AsDuration() <= 0 {
		return fmt.Errorf("%s: beacon_interval must be positive", TypeLANBeacon)
	}
	if cfg.UDPIdleTimeout < 0 {
		return fmt.Errorf("%s: udp_idle_timeout must be non-negative", TypeLANBeacon)
	}
	if cfg.MulticastTTL < 1 || cfg.MulticastTTL > 255 {
		return fmt.Errorf("%s: multicast_ttl %d out of range [1, 255]", TypeLANBeacon, cfg.MulticastTTL)
	}
	if cfg.MaxUDPClients < 1 || cfg.MaxUDPClients > 65535 {
		return fmt.Errorf("%s: max_udp_clients %d out of range [1, 65535]", TypeLANBeacon, cfg.MaxUDPClients)
	}
	if cfg.MaxBeaconBytes < 1 || cfg.MaxBeaconBytes > maxUDPPayloadBytes {
		return fmt.Errorf("%s: max_beacon_bytes %d out of range [1, %d]", TypeLANBeacon, cfg.MaxBeaconBytes, maxUDPPayloadBytes)
	}

	hasText := cfg.PayloadTemplate != ""
	hasHex := strings.TrimSpace(cfg.PayloadHexTemplate) != ""
	if hasText == hasHex {
		return fmt.Errorf("%s: exactly one of payload_template or payload_hex_template must be configured", TypeLANBeacon)
	}
	if hasHex {
		if err := validateHexTemplate(cfg.PayloadHexTemplate); err != nil {
			return fmt.Errorf("%s: invalid payload_hex_template: %w", TypeLANBeacon, err)
		}
	}
	return nil
}

func (c *Config) matchesService(desc model.ServiceDescriptor, localNode model.NodeID) bool {
	if c.ignoreLocalEnabled() && localNode != "" && desc.OwnerNode == localNode {
		return false
	}
	if c.ServiceID != "" && desc.ServiceID != c.ServiceID {
		return false
	}
	if c.ServicePrefix != "" && !strings.HasPrefix(string(desc.ServiceID), c.ServicePrefix) {
		return false
	}
	if c.Kind != "" && desc.Kind != c.Kind {
		return false
	}
	if c.OwnerNode != "" && desc.OwnerNode != c.OwnerNode {
		return false
	}
	for k, expected := range c.MetadataMatch {
		if desc.Metadata == nil {
			return false
		}
		raw, ok := desc.Metadata[k]
		if !ok || formatMetaValue(raw) != expected {
			return false
		}
	}
	return true
}

func (c *Config) resolveProtocol(desc model.ServiceDescriptor) string {
	switch c.ListenProtocol {
	case ProtocolTCP:
		return ProtocolTCP
	case ProtocolUDP:
		return ProtocolUDP
	default:
		if desc.Delivery == model.DeliveryUnreliableMessage {
			return ProtocolUDP
		}
		if strings.HasPrefix(strings.ToLower(desc.Kind), "udp.") {
			return ProtocolUDP
		}
		if desc.Metadata != nil {
			if p, ok := desc.Metadata["protocol"].(string); ok && strings.EqualFold(p, "udp") {
				return ProtocolUDP
			}
		}
		return ProtocolTCP
	}
}
