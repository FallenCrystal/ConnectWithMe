package multipath

import (
	"errors"
	"fmt"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
)

const (
	// PluginType is the registered plugin type identifier for mux.multipath.
	PluginType = "mux.multipath"
	// ProtocolID is the wire protocol identifier negotiated during handshake.
	ProtocolID = "mux.multipath/1"

	defaultProbeInterval         = 1 * time.Second
	defaultProbeWarmupInterval   = 200 * time.Millisecond
	defaultProbeWarmupCount      = 10
	defaultProbeLossWindow       = 64
	defaultLinkSuspectTimeout    = 2500 * time.Millisecond
	defaultLinkDeadTimeout       = 10 * time.Second
	defaultDrainTimeout          = 10 * time.Second
	defaultMaxStreamFramePayload = 16384
	defaultChannelSendBuffer     = 4 * 1024 * 1024
	defaultChannelRecvWindow     = 4 * 1024 * 1024
	defaultARQWindowPackets      = 256
	defaultDatagramQueueLimit    = 64
	defaultMaxConcurrentChannels = 4096

	controlChannelWindow = 1024 * 1024 // 1 MiB protocol constant (04 §5.2, 05 §0.2)
	defaultMinProbeSamples = 5
)

func init() {
	registry.Register(contract.PluginSpec{
		Type:        PluginType,
		Category:    contract.CategoryMux,
		Summary:     "Multipath session multiplexer with per-link KCP ARQ and lossless channel migration",
		SlotDefault: true,
		NewConfig:   func() any { return NewConfig() },
		NewPlugin:   func() contract.Plugin { return New() },
	})
}

// Config configures mux.multipath per 05 §0.1 and §6.1.
type Config struct {
	ProbeInterval         schema.Duration `json:"probe_interval,omitempty" jsonschema:"default=1s,description=稳态链路探测周期（200ms–10s）"`
	ProbeWarmupInterval   schema.Duration `json:"probe_warmup_interval,omitempty" jsonschema:"default=200ms,description=新链路预热期探测周期"`
	ProbeWarmupCount      int             `json:"probe_warmup_count,omitempty" jsonschema:"default=10,minimum=1,description=新链路预热期发送的快速探测次数"`
	ProbeLossWindow       int             `json:"probe_loss_window,omitempty" jsonschema:"default=64,minimum=16,maximum=256,description=探测丢包率滑动窗口大小（16–256）"`
	LinkSuspectTimeout    schema.Duration `json:"link_suspect_timeout,omitempty" jsonschema:"default=2.5s,description=无收包进入 LinkSuspect 的超时时间"`
	LinkDeadTimeout       schema.Duration `json:"link_dead_timeout,omitempty" jsonschema:"default=10s,description=无收包进入 LinkDead 的超时时间"`
	DrainTimeout          schema.Duration `json:"drain_timeout,omitempty" jsonschema:"default=10s,description=被裁剪链路排空超时时间"`
	MaxStreamFramePayload int             `json:"max_stream_frame_payload,omitempty" jsonschema:"default=16384,minimum=1024,maximum=60000,description=单条 STREAM_DATA 帧最大净荷字节数（1024–60000）"`
	ChannelSendBuffer     schema.ByteSize `json:"channel_send_buffer,omitempty" jsonschema:"default=4MiB,description=每通道发送背压缓冲区上限"`
	ChannelRecvWindow     schema.ByteSize `json:"channel_recv_window,omitempty" jsonschema:"default=4MiB,description=业务通道初始接收窗口大小"`
	ARQWindowPackets      int             `json:"arq_window_packets,omitempty" jsonschema:"default=256,minimum=32,maximum=4096,description=不可靠链路上 KCP 收发窗口包数（32–4096）"`
	DatagramQueueLimit    int             `json:"datagram_queue_limit,omitempty" jsonschema:"default=64,minimum=1,description=链路数据报发送队列深度上限"`
	MaxConcurrentChannels int             `json:"max_concurrent_channels,omitempty" jsonschema:"default=4096,minimum=1,description=单会话允许的最大并发业务通道数"`
}

// NewConfig returns a Config populated with authoritative defaults from 05 §0.1.
func NewConfig() *Config {
	return &Config{
		ProbeInterval:         schema.Duration(defaultProbeInterval),
		ProbeWarmupInterval:   schema.Duration(defaultProbeWarmupInterval),
		ProbeWarmupCount:      defaultProbeWarmupCount,
		ProbeLossWindow:       defaultProbeLossWindow,
		LinkSuspectTimeout:    schema.Duration(defaultLinkSuspectTimeout),
		LinkDeadTimeout:       schema.Duration(defaultLinkDeadTimeout),
		DrainTimeout:          schema.Duration(defaultDrainTimeout),
		MaxStreamFramePayload: defaultMaxStreamFramePayload,
		ChannelSendBuffer:     schema.ByteSize(defaultChannelSendBuffer),
		ChannelRecvWindow:     schema.ByteSize(defaultChannelRecvWindow),
		ARQWindowPackets:      defaultARQWindowPackets,
		DatagramQueueLimit:    defaultDatagramQueueLimit,
		MaxConcurrentChannels: defaultMaxConcurrentChannels,
	}
}

// MinReliableCarrierBytes implements contract.MuxPayloadRequirementProvider (04 §1.1).
func (c *Config) MinReliableCarrierBytes() int {
	maxPayload := c.MaxStreamFramePayload
	if maxPayload <= 0 {
		maxPayload = defaultMaxStreamFramePayload
	}
	return maxPayload + 41
}

// Validate checks configuration bounds and cross-field constraints per 05 §0.1.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("mux.multipath: nil config")
	}
	if d := c.ProbeInterval.AsDuration(); d < 200*time.Millisecond || d > 10*time.Second {
		return fmt.Errorf("mux.multipath: probe_interval %v must be within [200ms, 10s]", d)
	}
	if d := c.ProbeWarmupInterval.AsDuration(); d <= 0 {
		return fmt.Errorf("mux.multipath: probe_warmup_interval %v must be > 0", d)
	}
	if c.ProbeWarmupCount < 1 {
		return fmt.Errorf("mux.multipath: probe_warmup_count %d must be >= 1", c.ProbeWarmupCount)
	}
	if c.ProbeLossWindow < 16 || c.ProbeLossWindow > 256 {
		return fmt.Errorf("mux.multipath: probe_loss_window %d must be within [16, 256]", c.ProbeLossWindow)
	}
	suspect := c.LinkSuspectTimeout.AsDuration()
	dead := c.LinkDeadTimeout.AsDuration()
	if suspect <= 0 {
		return fmt.Errorf("mux.multipath: link_suspect_timeout %v must be > 0", suspect)
	}
	if dead <= 0 {
		return fmt.Errorf("mux.multipath: link_dead_timeout %v must be > 0", dead)
	}
	if suspect >= dead {
		return fmt.Errorf("mux.multipath: link_suspect_timeout (%v) must be < link_dead_timeout (%v)", suspect, dead)
	}
	if c.DrainTimeout.AsDuration() <= 0 {
		return fmt.Errorf("mux.multipath: drain_timeout %v must be > 0", c.DrainTimeout.AsDuration())
	}
	if c.MaxStreamFramePayload < 1024 || c.MaxStreamFramePayload > 60000 {
		return fmt.Errorf("mux.multipath: max_stream_frame_payload %d must be within [1024, 60000]", c.MaxStreamFramePayload)
	}
	if c.ChannelSendBuffer <= 0 {
		return fmt.Errorf("mux.multipath: channel_send_buffer %d must be > 0", c.ChannelSendBuffer)
	}
	if c.ChannelRecvWindow <= 0 {
		return fmt.Errorf("mux.multipath: channel_recv_window %d must be > 0", c.ChannelRecvWindow)
	}
	if c.ARQWindowPackets < 32 || c.ARQWindowPackets > 4096 {
		return fmt.Errorf("mux.multipath: arq_window_packets %d must be within [32, 4096]", c.ARQWindowPackets)
	}
	if c.DatagramQueueLimit < 1 {
		return fmt.Errorf("mux.multipath: datagram_queue_limit %d must be >= 1", c.DatagramQueueLimit)
	}
	if c.MaxConcurrentChannels < 1 {
		return fmt.Errorf("mux.multipath: max_concurrent_channels %d must be >= 1", c.MaxConcurrentChannels)
	}
	return nil
}

func applyProvisionDefaults(cfg Config) Config {
	def := NewConfig()
	if cfg.ProbeInterval == 0 {
		cfg.ProbeInterval = def.ProbeInterval
	}
	if cfg.ProbeWarmupInterval == 0 {
		cfg.ProbeWarmupInterval = def.ProbeWarmupInterval
	}
	if cfg.ProbeWarmupCount == 0 {
		cfg.ProbeWarmupCount = def.ProbeWarmupCount
	}
	if cfg.ProbeLossWindow == 0 {
		cfg.ProbeLossWindow = def.ProbeLossWindow
	}
	if cfg.LinkSuspectTimeout == 0 {
		cfg.LinkSuspectTimeout = def.LinkSuspectTimeout
	}
	if cfg.LinkDeadTimeout == 0 {
		cfg.LinkDeadTimeout = def.LinkDeadTimeout
	}
	if cfg.DrainTimeout == 0 {
		cfg.DrainTimeout = def.DrainTimeout
	}
	if cfg.MaxStreamFramePayload == 0 {
		cfg.MaxStreamFramePayload = def.MaxStreamFramePayload
	}
	if cfg.ChannelSendBuffer == 0 {
		cfg.ChannelSendBuffer = def.ChannelSendBuffer
	}
	if cfg.ChannelRecvWindow == 0 {
		cfg.ChannelRecvWindow = def.ChannelRecvWindow
	}
	if cfg.ARQWindowPackets == 0 {
		cfg.ARQWindowPackets = def.ARQWindowPackets
	}
	if cfg.DatagramQueueLimit == 0 {
		cfg.DatagramQueueLimit = def.DatagramQueueLimit
	}
	if cfg.MaxConcurrentChannels == 0 {
		cfg.MaxConcurrentChannels = def.MaxConcurrentChannels
	}
	return cfg
}
