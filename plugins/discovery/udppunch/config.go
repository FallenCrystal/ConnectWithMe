package udppunch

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
	// PluginType is the registered plugin type and connector HandlerType for coordinated UDP hole punching.
	PluginType = "discovery.udp_punch"
	// PunchNamespace is the NetworkHost signaling namespace used for hole-punch coordination.
	PunchNamespace = "punch.v1"

	transportUDPType = "transport.udp"

	defaultMaxRetries         = 3
	defaultPrimeBurstCount    = 5
	defaultPrimeBurstInterval = 50 * time.Millisecond
	defaultSyncDelay          = 50 * time.Millisecond
	defaultSignalTimeout      = 3 * time.Second
	defaultPunchTimeout       = 10 * time.Second
	defaultMaxDatagramBytes   = 1232
	minDatagramBytes          = 1200
	maxDatagramBytes          = 1472
	defaultPriority           = 70
	defaultCostWeight         = 100
	maxSignaledAddresses      = 8
	maxConcurrentProposals    = 32
	primeWriteSubPriority     = -1000
)

// DefaultDenyRemoteCIDRs returns the authoritative 02 §3.4 remote address blocklist
// (loopback, 0.0.0.0/8, link-local, and multicast ranges) applied to remote/signaled punch targets.
func DefaultDenyRemoteCIDRs() schema.CIDRList {
	raw := []string{
		"127.0.0.0/8",
		"::1/128",
		"0.0.0.0/8",
		"169.254.0.0/16",
		"fe80::/10",
		"224.0.0.0/4",
		"ff00::/8",
	}
	out := make(schema.CIDRList, 0, len(raw))
	for _, s := range raw {
		c, err := schema.ParseCIDR(s)
		if err == nil {
			out = append(out, c)
		}
	}
	return out
}

// Config configures discovery.udp_punch.
type Config struct {
	Socket             string               `json:"socket" jsonschema:"required,minLength=1,description=用于发送 PRIME 预热包和拨号 transport.udp 的共享数据报套接字 ID（packet_sockets[].id）"`
	EnablePunch        bool                 `json:"enable_punch,omitempty" jsonschema:"default=true,description=是否启用双向协调 UDP 打洞"`
	PublishCandidate   bool                 `json:"publish_candidate,omitempty" jsonschema:"default=true,description=是否基于本套接字已知的外部 UDP 端点自动发布 discovery.udp_punch 候选"`
	AnnounceAddresses  []string             `json:"announce_addresses,omitempty" jsonschema:"description=可选：手动声明用于打洞协商的本机外部 UDP host:port 地址列表"`
	DenyRemoteCIDRs    schema.CIDRList      `json:"deny_remote_cidrs,omitempty" jsonschema:"description=拒绝发送 PRIME 包或拨号的对端远程地址网段列表（默认按 02 §3.4 拒绝回环、链路本地、组播与未指定地址；显式设为空数组可允许本地测试）"`
	MaxRetries         int                  `json:"max_retries,omitempty" jsonschema:"default=3,minimum=0,maximum=10,description=打洞协商与建连的最大重试次数"`
	PrimeBurstCount    int                  `json:"prime_burst_count,omitempty" jsonschema:"default=5,minimum=1,maximum=32,description=每轮打洞向对端发送的 PRIME 预热包数量"`
	PrimeBurstInterval schema.Duration      `json:"prime_burst_interval,omitempty" jsonschema:"default=50ms,description=相邻 PRIME 预热包之间的发送间隔"`
	SyncDelay          schema.Duration      `json:"sync_delay,omitempty" jsonschema:"default=50ms,description=发起方收到就绪信号后等待响应方打开 NAT 映射的同步延迟"`
	SignalTimeout      schema.Duration      `json:"signal_timeout,omitempty" jsonschema:"default=3s,description=等待对端打洞协商信令应答的超时时间"`
	PunchTimeout       schema.Duration      `json:"punch_timeout,omitempty" jsonschema:"default=10s,description=单次完整打洞协商与链路绑定的总超时时间"`
	MaxDatagramBytes   int                  `json:"max_datagram_bytes,omitempty" jsonschema:"default=1232,minimum=1200,maximum=1472,description=发起方经 transport.udp 拨号时使用的最大数据报字节数"`
	Priority           int                  `json:"priority,omitempty" jsonschema:"default=70,description=自动发布的 discovery.udp_punch 候选优先级"`
	CostWeight         int                  `json:"cost_weight,omitempty" jsonschema:"default=100,minimum=0,description=自动发布的打洞候选代价权重（0 表示使用默认 100）"`
	Scope              model.CandidateScope `json:"scope,omitempty" jsonschema:"enum=network,enum=host_only,enum=direct_peers,default=network,description=候选发布范围（默认 network）"`
	Tags               []string             `json:"tags,omitempty" jsonschema:"description=附加到自动发布候选的额外标签列表"`
}

// DefaultConfig returns Config populated with authoritative defaults.
func DefaultConfig() *Config {
	return &Config{
		EnablePunch:        true,
		PublishCandidate:   true,
		DenyRemoteCIDRs:    DefaultDenyRemoteCIDRs(),
		MaxRetries:         defaultMaxRetries,
		PrimeBurstCount:    defaultPrimeBurstCount,
		PrimeBurstInterval: schema.Duration(defaultPrimeBurstInterval),
		SyncDelay:          schema.Duration(defaultSyncDelay),
		SignalTimeout:      schema.Duration(defaultSignalTimeout),
		PunchTimeout:       schema.Duration(defaultPunchTimeout),
		MaxDatagramBytes:   defaultMaxDatagramBytes,
		Priority:           defaultPriority,
		CostWeight:         defaultCostWeight,
		Scope:              model.ScopeNetwork,
	}
}

// Validate performs semantic validation on Config.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("discovery.udp_punch: nil config")
	}
	if strings.TrimSpace(c.Socket) == "" {
		return errors.New("discovery.udp_punch: socket is required")
	}
	for i, addr := range c.AnnounceAddresses {
		if err := validateUDPEndpoint(addr); err != nil {
			return fmt.Errorf("discovery.udp_punch: announce_addresses[%d]: %w", i, err)
		}
	}
	for i, cidr := range c.DenyRemoteCIDRs {
		if !cidr.IsValid() {
			return fmt.Errorf("discovery.udp_punch: deny_remote_cidrs[%d] is invalid", i)
		}
	}
	if c.MaxRetries < 0 || c.MaxRetries > 10 {
		return fmt.Errorf("discovery.udp_punch: max_retries must be between 0 and 10, got %d", c.MaxRetries)
	}
	if c.PrimeBurstCount < 1 || c.PrimeBurstCount > 32 {
		return fmt.Errorf("discovery.udp_punch: prime_burst_count must be between 1 and 32, got %d", c.PrimeBurstCount)
	}
	if c.PrimeBurstInterval < 0 {
		return fmt.Errorf("discovery.udp_punch: prime_burst_interval must be >= 0, got %v", c.PrimeBurstInterval)
	}
	if c.SyncDelay < 0 {
		return fmt.Errorf("discovery.udp_punch: sync_delay must be >= 0, got %v", c.SyncDelay)
	}
	if c.SignalTimeout <= 0 {
		return fmt.Errorf("discovery.udp_punch: signal_timeout must be positive, got %v", c.SignalTimeout)
	}
	if c.PunchTimeout <= 0 {
		return fmt.Errorf("discovery.udp_punch: punch_timeout must be positive, got %v", c.PunchTimeout)
	}
	if c.MaxDatagramBytes < minDatagramBytes || c.MaxDatagramBytes > maxDatagramBytes {
		return fmt.Errorf("discovery.udp_punch: max_datagram_bytes must be between %d and %d, got %d", minDatagramBytes, maxDatagramBytes, c.MaxDatagramBytes)
	}
	if c.CostWeight < 0 {
		return fmt.Errorf("discovery.udp_punch: cost_weight must be >= 0, got %d", c.CostWeight)
	}
	switch c.Scope {
	case "", model.ScopeNetwork, model.ScopeHostOnly, model.ScopeDirectPeers:
	default:
		return fmt.Errorf("discovery.udp_punch: invalid scope %q", c.Scope)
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

// DialSpec describes remote parameters for dialing a peer via discovery.udp_punch.
// Both address (single primary, compatible with discovery.stun publish_transport) and
// addresses (multiple candidate endpoints) are supported.
type DialSpec struct {
	Address   string   `json:"address,omitempty" jsonschema:"description=对端主要的外部 UDP host:port 地址"`
	Addresses []string `json:"addresses,omitempty" jsonschema:"description=对端备选的外部 UDP host:port 地址列表"`
}

// Validate validates DialSpec.
func (d *DialSpec) Validate() error {
	if d == nil {
		return errors.New("discovery.udp_punch: nil dial spec")
	}
	if d.Address != "" {
		if err := validateUDPEndpoint(d.Address); err != nil {
			return fmt.Errorf("discovery.udp_punch: dial spec address: %w", err)
		}
	}
	for i, addr := range d.Addresses {
		if err := validateUDPEndpoint(addr); err != nil {
			return fmt.Errorf("discovery.udp_punch: dial spec addresses[%d]: %w", i, err)
		}
	}
	return nil
}

// AllAddresses returns deduplicated candidate UDP addresses from DialSpec.
func (d DialSpec) AllAddresses() []string {
	var out []string
	if d.Address != "" {
		out = appendUniqueValidAddr(out, d.Address)
	}
	for _, a := range d.Addresses {
		out = appendUniqueValidAddr(out, a)
	}
	return out
}

// TargetEndpoints implements contract.TargetEndpointProvider so candidate_policy.deny_remote_cidrs
// inspects remote punch endpoints without hardcoding plugin types in core.
func (d DialSpec) TargetEndpoints() []model.EndpointDesc {
	addrs := d.AllAddresses()
	if len(addrs) == 0 {
		return nil
	}
	eps := make([]model.EndpointDesc, 0, len(addrs))
	for _, addr := range addrs {
		eps = append(eps, endpointForHostPort(addr))
	}
	return eps
}

// LocalOptions describes local-only dial options for discovery.udp_punch.
type LocalOptions struct {
	Socket           string `json:"socket,omitempty" jsonschema:"description=可选：覆盖插件默认使用的共享数据报套接字 ID"`
	MaxDatagramBytes int    `json:"max_datagram_bytes,omitempty" jsonschema:"default=1232,minimum=1200,maximum=1472,description=发起方经 transport.udp 拨号时使用的最大数据报字节数"`
}

// DefaultLocalOptions returns LocalOptions populated with defaults.
func DefaultLocalOptions() *LocalOptions {
	return &LocalOptions{
		MaxDatagramBytes: defaultMaxDatagramBytes,
	}
}

// Validate validates LocalOptions.
func (o *LocalOptions) Validate() error {
	if o == nil {
		return nil
	}
	if o.MaxDatagramBytes != 0 && (o.MaxDatagramBytes < minDatagramBytes || o.MaxDatagramBytes > maxDatagramBytes) {
		return fmt.Errorf("discovery.udp_punch: local_options.max_datagram_bytes must be between %d and %d, got %d", minDatagramBytes, maxDatagramBytes, o.MaxDatagramBytes)
	}
	return nil
}

// ReferencedSockets implements contract.SocketRefProvider for Stage 7 validation.
func (o *LocalOptions) ReferencedSockets() []string {
	if o == nil || o.Socket == "" {
		return nil
	}
	return []string{o.Socket}
}

func isDisallowedStaticIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return true
	}
	unmapped := ip.Unmap()
	if !unmapped.IsValid() || unmapped.IsUnspecified() || unmapped.IsMulticast() {
		return true
	}
	// Reject entire 0.0.0.0/8 ("this network") block.
	if unmapped.Is4() && unmapped.As4()[0] == 0 {
		return true
	}
	return false
}

func isDeniedRemoteIP(ip netip.Addr, deny schema.CIDRList) bool {
	if isDisallowedStaticIP(ip) {
		return true
	}
	if len(deny) == 0 {
		return false
	}
	norm := ip.Unmap().WithZone("")
	return deny.Contains(norm)
}

func validateUDPEndpoint(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || strings.TrimSpace(host) == "" {
		return fmt.Errorf("invalid UDP host:port %q", addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return fmt.Errorf("invalid UDP port in %q", addr)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if isDisallowedStaticIP(ip) {
			return fmt.Errorf("disallowed UDP IP address %q", addr)
		}
	}
	return nil
}

func normalizeUDPEndpoint(addr string) (string, bool) {
	if err := validateUDPEndpoint(addr); err != nil {
		return "", false
	}
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		if ap.Addr().Zone() != "" {
			return "", false
		}
		norm := netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		if !norm.IsValid() || norm.Port() == 0 || isDisallowedStaticIP(norm.Addr()) {
			return "", false
		}
		return norm.String(), true
	}
	return addr, true
}

func filterRemoteAddresses(addrs []string, deny schema.CIDRList) []string {
	var out []string
	for _, raw := range addrs {
		norm, ok := normalizeUDPEndpoint(raw)
		if !ok {
			continue
		}
		if ap, err := netip.ParseAddrPort(norm); err == nil {
			if isDeniedRemoteIP(ap.Addr(), deny) {
				continue
			}
		}
		out = appendUniqueValidAddr(out, norm)
	}
	return out
}

func appendUniqueValidAddr(list []string, raw string) []string {
	norm, ok := normalizeUDPEndpoint(raw)
	if !ok {
		return list
	}
	for _, existing := range list {
		if existing == norm {
			return list
		}
	}
	if len(list) >= maxSignaledAddresses {
		return list
	}
	return append(list, norm)
}

func endpointForHostPort(addr string) model.EndpointDesc {
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return model.EndpointDesc{
			Kind:      model.EndpointKindIP,
			Value:     netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String(),
			Transport: "udp",
		}
	}
	return model.EndpointDesc{
		Kind:      model.EndpointKindHostPort,
		Value:     addr,
		Transport: "udp",
	}
}
