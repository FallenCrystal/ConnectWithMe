package stun

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
)

const (
	// PluginType is the registered plugin type identifier for STUN UDP reflexive discovery.
	PluginType = "discovery.stun"

	defaultRefreshInterval  = 30 * time.Second
	defaultRequestTimeout   = 3 * time.Second
	defaultMaxRetries       = 2
	defaultPriority         = 60
	defaultCostWeight       = 100
	defaultPublishTransport = "transport.udp"
	stunSubPriority         = 100
)

// Config configures discovery.stun.
type Config struct {
	Socket             string               `json:"socket" jsonschema:"required,minLength=1,description=订阅的共享数据报套接字 ID（packet_sockets[].id）"`
	Servers            []string             `json:"servers" jsonschema:"required,minItems=1,description=STUN 服务器 host:port 列表（按顺序故障转移）"`
	RefreshInterval    schema.Duration      `json:"refresh_interval,omitempty" jsonschema:"default=30s,description=定期重新探测外部反射地址的刷新间隔"`
	RequestTimeout     schema.Duration      `json:"request_timeout,omitempty" jsonschema:"default=3s,description=单次 STUN Binding Request 响应超时时间"`
	MaxRetries         int                  `json:"max_retries,omitempty" jsonschema:"default=2,minimum=0,maximum=10,description=单个 STUN 服务器超时后的最大重试次数"`
	Priority           int                  `json:"priority,omitempty" jsonschema:"default=60,description=发布的 UDP 反射候选优先级"`
	CostWeight         int                  `json:"cost_weight,omitempty" jsonschema:"default=100,minimum=0,description=发布的反射候选代价权重（0 表示使用默认 100）"`
	PublishTransport   string               `json:"publish_transport,omitempty" jsonschema:"default=transport.udp,minLength=1,description=发布候选所使用的 HandlerType（默认 transport.udp）"`
	Scope              model.CandidateScope `json:"scope,omitempty" jsonschema:"enum=network,enum=host_only,enum=direct_peers,default=network,description=候选发布范围（默认 network）"`
	TTLMs              int64                `json:"ttl_ms,omitempty" jsonschema:"minimum=0,description=候选有效毫秒数（0 表示随会话存活）"`
	Tags               []string             `json:"tags,omitempty" jsonschema:"description=附加到发布候选的额外标签列表"`
	DetectNATType      bool                 `json:"detect_nat_type,omitempty" jsonschema:"default=true,description=配置至少 2 个不同 STUN 服务器时，通过对比不同服务器的映射结果探测 NAT 映射行为（nat:eim / nat:edm / nat:unknown）"`
	PublishOnSymmetric bool                 `json:"publish_on_symmetric,omitempty" jsonschema:"default=true,description=检测到对称 NAT（nat:edm）时是否仍发布 STUN 反射候选（设为 false 则跳过并撤回不可用候选）"`
}

// DefaultConfig returns Config populated with authoritative defaults.
func DefaultConfig() *Config {
	return &Config{
		RefreshInterval:    schema.Duration(defaultRefreshInterval),
		RequestTimeout:     schema.Duration(defaultRequestTimeout),
		MaxRetries:         defaultMaxRetries,
		Priority:           defaultPriority,
		CostWeight:         defaultCostWeight,
		PublishTransport:   defaultPublishTransport,
		Scope:              model.ScopeNetwork,
		DetectNATType:      true,
		PublishOnSymmetric: true,
	}
}

// Validate performs semantic validation on Config.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("discovery.stun: nil config")
	}
	if strings.TrimSpace(c.Socket) == "" {
		return errors.New("discovery.stun: socket is required")
	}
	if len(c.Servers) == 0 {
		return errors.New("discovery.stun: at least one STUN server is required")
	}
	for i, srv := range c.Servers {
		if err := validateHostPort(srv); err != nil {
			return fmt.Errorf("discovery.stun: servers[%d]: %w", i, err)
		}
	}
	if c.RefreshInterval <= 0 {
		return fmt.Errorf("discovery.stun: refresh_interval must be positive, got %v", c.RefreshInterval)
	}
	if c.RequestTimeout <= 0 {
		return fmt.Errorf("discovery.stun: request_timeout must be positive, got %v", c.RequestTimeout)
	}
	if c.MaxRetries < 0 || c.MaxRetries > 10 {
		return fmt.Errorf("discovery.stun: max_retries must be between 0 and 10, got %d", c.MaxRetries)
	}
	if c.CostWeight < 0 {
		return fmt.Errorf("discovery.stun: cost_weight must be >= 0, got %d", c.CostWeight)
	}
	if strings.TrimSpace(c.PublishTransport) == "" {
		return errors.New("discovery.stun: publish_transport is required")
	}
	switch c.Scope {
	case "", model.ScopeNetwork, model.ScopeHostOnly, model.ScopeDirectPeers:
	default:
		return fmt.Errorf("discovery.stun: invalid scope %q", c.Scope)
	}
	if c.TTLMs < 0 {
		return fmt.Errorf("discovery.stun: ttl_ms must be >= 0, got %d", c.TTLMs)
	}
	return nil
}

// ReferencedSockets implements contract.SocketRefProvider for Stage 7 validation.
func (c *Config) ReferencedSockets() []string {
	if c == nil || c.Socket == "" {
		return nil
	}
	return []string{c.Socket}
}

func validateHostPort(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || strings.TrimSpace(host) == "" {
		return fmt.Errorf("invalid host:port %q", addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return fmt.Errorf("invalid port in %q", addr)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return fmt.Errorf("zoned IP address %q is not allowed", addr)
		}
		unmapped := ip.Unmap()
		if unmapped.IsUnspecified() || unmapped.IsMulticast() || (unmapped.Is4() && unmapped.As4()[0] == 0) {
			return fmt.Errorf("non-routable IP address %q is not allowed", addr)
		}
	}
	return nil
}
