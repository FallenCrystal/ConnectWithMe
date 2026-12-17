package reflexive

// Config configures discovery.peer_reflexive.
type Config struct {
	PublishUDPReflexive bool `json:"publish_udp_reflexive,omitempty" jsonschema:"default=true,description=是否将锚点上报的 UDP 反射端点发布为 transport.udp 候选"`
	Priority            int  `json:"priority,omitempty" jsonschema:"default=50,description=发布的 UDP 反射候选优先级"`
}

// DefaultConfig returns Config populated with 05 §0.1 defaults.
func DefaultConfig() *Config {
	return &Config{
		PublishUDPReflexive: true,
		Priority:            50,
	}
}
