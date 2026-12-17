package hostrelay

import (
	"errors"
	"fmt"
	"time"

	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
)

const (
	PluginType     = "discovery.host_relay"
	RelayNamespace = "relay.v1"

	RelayExtFrameID model.ExtFrameID = 0x0001

	defaultRelayMTU         = 1150
	minRelayMTU             = 512
	maxRelayMTU             = 1194
	defaultRelayIdleTimeout = 60 * time.Second
	defaultRelayCostWeight  = 250
	defaultRelayPriority    = 0
)

// Config configures discovery.host_relay per 05 §0.1 and §5.3.
type Config struct {
	EnableRelayServer bool            `json:"enable_relay_server,omitempty" jsonschema:"default=true,description=是否允许本节点作为锚点为其他对端提供中继转发"`
	EnableRelayClient bool            `json:"enable_relay_client,omitempty" jsonschema:"default=true,description=是否允许本节点通过锚点中继拨出或接受中继入站链路"`
	MaxRelayBandwidth schema.ByteSize `json:"max_relay_bandwidth,omitempty" jsonschema:"default=0B,description=中继转发总带宽上限（字节/秒，0 表示不限速）"`
	RelayMTU          int             `json:"relay_mtu,omitempty" jsonschema:"default=1150,minimum=512,maximum=1194,description=中继虚拟链路最大帧字节数（512–1194）"`
	RelayIdleTimeout  schema.Duration `json:"relay_idle_timeout,omitempty" jsonschema:"default=60s,description=中继电路空闲超时自动拆除时间"`
	RelayCostWeight   int             `json:"relay_cost_weight,omitempty" jsonschema:"default=250,minimum=1,description=中继链路的选路代价权重"`
	RelayPriority     int             `json:"relay_priority,omitempty" jsonschema:"default=0,description=发布中继候选的优先级"`
}

// DefaultConfig returns Config populated with 05 §0.1 authoritative defaults.
func DefaultConfig() *Config {
	return &Config{
		EnableRelayServer: true,
		EnableRelayClient: true,
		MaxRelayBandwidth: 0,
		RelayMTU:          defaultRelayMTU,
		RelayIdleTimeout:  schema.Duration(defaultRelayIdleTimeout),
		RelayCostWeight:   defaultRelayCostWeight,
		RelayPriority:     defaultRelayPriority,
	}
}

// Validate checks bounds on Config.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("discovery.host_relay: nil config")
	}
	if c.MaxRelayBandwidth < 0 {
		return fmt.Errorf("discovery.host_relay: max_relay_bandwidth must be >= 0, got %d", c.MaxRelayBandwidth)
	}
	if c.RelayMTU < minRelayMTU || c.RelayMTU > maxRelayMTU {
		return fmt.Errorf("discovery.host_relay: relay_mtu must be between %d and %d, got %d", minRelayMTU, maxRelayMTU, c.RelayMTU)
	}
	if c.RelayIdleTimeout <= 0 {
		return fmt.Errorf("discovery.host_relay: relay_idle_timeout must be positive, got %v", c.RelayIdleTimeout)
	}
	if c.RelayCostWeight < 1 {
		return fmt.Errorf("discovery.host_relay: relay_cost_weight must be >= 1, got %d", c.RelayCostWeight)
	}
	return nil
}

// DialSpec describes remote parameters for dialing a peer via a relay host.
type DialSpec struct {
	Via model.NodeID `json:"via" jsonschema:"required,description=充当中继的锚点节点 NodeID"`
}

// Validate validates DialSpec.
func (d *DialSpec) Validate() error {
	if d == nil || d.Via == "" {
		return errors.New("discovery.host_relay: via is required")
	}
	return model.ValidateNodeID(d.Via)
}

// TargetEndpoints implements contract.TargetEndpointProvider.
func (d DialSpec) TargetEndpoints() []model.EndpointDesc {
	if d.Via == "" {
		return nil
	}
	return []model.EndpointDesc{{
		Kind:      model.EndpointKindRelay,
		Value:     "relay://" + string(d.Via),
		Transport: "relay",
	}}
}

// LocalOptions describes local dial options for discovery.host_relay (empty per 05 §5.3).
type LocalOptions struct{}
