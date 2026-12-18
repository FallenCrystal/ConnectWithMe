package dynprobe

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
)

const (
	TypeDynamicProbe = "service.dynamic_probe"

	StrategyTCPConnect = "tcp_connect"
	StrategyUDPProbe   = "udp_probe"

	defaultKindTCP = "tcp.forward"
	defaultKindUDP = "udp.forward"

	defaultHost             = "127.0.0.1"
	defaultProbeInterval    = 3 * time.Second
	defaultProbeTimeout     = 500 * time.Millisecond
	defaultFailureThreshold = 2
	defaultMaxConcurrency   = 16
	defaultReadLimit        = 4096
	defaultDialTimeout      = 5 * time.Second
	defaultIdleTimeout      = 60 * time.Second
	maxUDPPacketSize        = 65535

	resetCodeIdleTimeout       uint32 = 4
	resetCodeTargetUnreachable uint32 = 5
	resetCodeInternal          uint32 = 7
)

var errHostNotBound = errors.New("service.dynamic_probe: NetworkHost is not bound")

func init() {
	registry.Register(contract.PluginSpec{
		Type:      TypeDynamicProbe,
		Category:  contract.CategoryService,
		Summary:   "Periodically probe local TCP/UDP endpoints and dynamically publish/revoke CWM services",
		NewConfig: func() any { return defaultConfig() },
		NewPlugin: func() contract.Plugin { return New() },
	})
}

// Config configures a service.dynamic_probe plugin instance.
type Config struct {
	ServiceID        model.ServiceID `json:"service_id" jsonschema:"required,description=动态发现后发布的逻辑服务 ID"`
	ProbeName        string          `json:"probe_name,omitempty" jsonschema:"description=探测任务展示名称，写入发布元数据的 probe_name 字段（默认与 service_id 相同）"`
	Kind             string          `json:"kind,omitempty" jsonschema:"description=发布服务语义分类（留空时 tcp_connect 默认 tcp.forward，udp_probe 默认 udp.forward）"`
	Strategy         string          `json:"strategy" jsonschema:"required,enum=tcp_connect,enum=udp_probe,description=本地服务探测策略（tcp_connect 或 udp_probe）"`
	Host             string          `json:"host,omitempty" jsonschema:"default=127.0.0.1,description=探测目标主机地址（默认 127.0.0.1）"`
	Port             int             `json:"port,omitempty" jsonschema:"minimum=0,maximum=65535,description=单个探测端口（与 port_range 二选一）"`
	PortRange        string          `json:"port_range,omitempty" jsonschema:"pattern=^[0-9]{1\\,5}\\.\\.[0-9]{1\\,5}$,description=端口范围 start..end，例如 25565..25575（与 port 二选一）"`
	ProbeInterval    schema.Duration `json:"probe_interval,omitempty" jsonschema:"default=3s,description=周期性探测间隔"`
	ProbeTimeout     schema.Duration `json:"probe_timeout,omitempty" jsonschema:"default=500ms,description=单次端口探测超时时间"`
	FailureThreshold int             `json:"failure_threshold,omitempty" jsonschema:"default=2,minimum=1,maximum=100,description=连续探测失败多少次后判定当前目标离线并撤销服务"`
	MaxConcurrency   int             `json:"max_concurrency,omitempty" jsonschema:"default=16,minimum=1,maximum=256,description=扫描端口范围时的最大并发探测数"`
	SendText         string          `json:"send_text,omitempty" jsonschema:"description=可选：探测时发送的文本载荷（与 send_hex 二选一）"`
	SendHex          string          `json:"send_hex,omitempty" jsonschema:"description=可选：探测时发送的十六进制载荷（与 send_text 二选一）"`
	ExpectRegex      string          `json:"expect_regex,omitempty" jsonschema:"description=可选：响应内容须匹配的正则表达式（用于 banner 或 UDP 响应校验）"`
	ExpectHexPrefix  string          `json:"expect_hex_prefix,omitempty" jsonschema:"description=可选：响应内容须匹配的十六进制字节前缀"`
	ReadLimit        int             `json:"read_limit,omitempty" jsonschema:"default=4096,minimum=1,maximum=65535,description=探测响应最大读取字节数"`
	DialTimeout      schema.Duration `json:"dial_timeout,omitempty" jsonschema:"default=5s,description=转发入站 TCP 通道连接目标的超时时间"`
	IdleTimeout      schema.Duration `json:"idle_timeout,omitempty" jsonschema:"default=60s,description=转发入站 UDP 通道的空闲回收超时时间"`
	Metadata         map[string]any  `json:"metadata,omitempty" jsonschema:"description=可选：附加到发布服务目录的静态业务元数据"`
}

func defaultConfig() *Config {
	return &Config{
		Host:             defaultHost,
		ProbeInterval:    schema.Duration(defaultProbeInterval),
		ProbeTimeout:     schema.Duration(defaultProbeTimeout),
		FailureThreshold: defaultFailureThreshold,
		MaxConcurrency:   defaultMaxConcurrency,
		ReadLimit:        defaultReadLimit,
		DialTimeout:      schema.Duration(defaultDialTimeout),
		IdleTimeout:      schema.Duration(defaultIdleTimeout),
	}
}

type parsedConfig struct {
	raw             Config
	probeName       string
	kind            string
	protocol        string
	startPort       int
	endPort         int
	sendPayload     []byte
	hasSendPayload  bool
	expectRegex     *regexp.Regexp
	expectHexPrefix []byte
}

func (c *Config) applyDefaults() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = defaultHost
	}
	if c.ProbeInterval == 0 {
		c.ProbeInterval = schema.Duration(defaultProbeInterval)
	}
	if c.ProbeTimeout == 0 {
		c.ProbeTimeout = schema.Duration(defaultProbeTimeout)
	}
	if c.FailureThreshold == 0 {
		c.FailureThreshold = defaultFailureThreshold
	}
	if c.MaxConcurrency == 0 {
		c.MaxConcurrency = defaultMaxConcurrency
	}
	if c.ReadLimit == 0 {
		c.ReadLimit = defaultReadLimit
	}
	if c.DialTimeout == 0 {
		c.DialTimeout = schema.Duration(defaultDialTimeout)
	}
	if c.IdleTimeout == 0 {
		c.IdleTimeout = schema.Duration(defaultIdleTimeout)
	}
}

// Validate validates Config fields and cross-field constraints.
func (c *Config) Validate() error {
	_, err := c.parse()
	return err
}

func (c *Config) parse() (*parsedConfig, error) {
	cfg := *c
	cfg.applyDefaults()

	if err := model.ValidateServiceID(cfg.ServiceID); err != nil {
		return nil, fmt.Errorf("%s: %w", TypeDynamicProbe, err)
	}

	var proto, defaultKind string
	switch cfg.Strategy {
	case StrategyTCPConnect:
		proto = "tcp"
		defaultKind = defaultKindTCP
	case StrategyUDPProbe:
		proto = "udp"
		defaultKind = defaultKindUDP
	default:
		return nil, fmt.Errorf("%s: unsupported strategy %q (must be %q or %q)", TypeDynamicProbe, cfg.Strategy, StrategyTCPConnect, StrategyUDPProbe)
	}

	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		return nil, fmt.Errorf("%s: host must not be empty", TypeDynamicProbe)
	}
	// Ensure host can be formatted into host:port cleanly.
	if _, _, err := net.SplitHostPort(net.JoinHostPort(host, "80")); err != nil {
		return nil, fmt.Errorf("%s: invalid host %q: %w", TypeDynamicProbe, cfg.Host, err)
	}
	cfg.Host = host

	hasPort := cfg.Port != 0
	hasRange := strings.TrimSpace(cfg.PortRange) != ""
	if hasPort == hasRange {
		return nil, fmt.Errorf("%s: exactly one of port or port_range must be set", TypeDynamicProbe)
	}

	var startPort, endPort int
	if hasPort {
		if cfg.Port < 1 || cfg.Port > 65535 {
			return nil, fmt.Errorf("%s: port %d out of range [1, 65535]", TypeDynamicProbe, cfg.Port)
		}
		startPort, endPort = cfg.Port, cfg.Port
	} else {
		var err error
		startPort, endPort, err = parsePortRange(cfg.PortRange)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", TypeDynamicProbe, err)
		}
	}

	if cfg.ProbeInterval.AsDuration() <= 0 {
		return nil, fmt.Errorf("%s: probe_interval must be positive", TypeDynamicProbe)
	}
	if cfg.ProbeTimeout.AsDuration() <= 0 {
		return nil, fmt.Errorf("%s: probe_timeout must be positive", TypeDynamicProbe)
	}
	if cfg.FailureThreshold < 1 || cfg.FailureThreshold > 100 {
		return nil, fmt.Errorf("%s: failure_threshold %d out of range [1, 100]", TypeDynamicProbe, cfg.FailureThreshold)
	}
	if cfg.MaxConcurrency < 1 || cfg.MaxConcurrency > 256 {
		return nil, fmt.Errorf("%s: max_concurrency %d out of range [1, 256]", TypeDynamicProbe, cfg.MaxConcurrency)
	}
	if cfg.ReadLimit < 1 || cfg.ReadLimit > 65535 {
		return nil, fmt.Errorf("%s: read_limit %d out of range [1, 65535]", TypeDynamicProbe, cfg.ReadLimit)
	}
	if cfg.DialTimeout < 0 {
		return nil, fmt.Errorf("%s: dial_timeout must be non-negative", TypeDynamicProbe)
	}
	if cfg.IdleTimeout < 0 {
		return nil, fmt.Errorf("%s: idle_timeout must be non-negative", TypeDynamicProbe)
	}

	if cfg.SendText != "" && strings.TrimSpace(cfg.SendHex) != "" {
		return nil, fmt.Errorf("%s: send_text and send_hex are mutually exclusive", TypeDynamicProbe)
	}

	var sendPayload []byte
	var hasSend bool
	if cfg.SendText != "" {
		sendPayload = []byte(cfg.SendText)
		hasSend = true
	} else if s := strings.TrimSpace(cfg.SendHex); s != "" {
		b, err := decodeCleanHex(s)
		if err != nil {
			return nil, fmt.Errorf("%s: invalid send_hex: %w", TypeDynamicProbe, err)
		}
		sendPayload = b
		hasSend = true
	}

	var expectHexPrefix []byte
	if s := strings.TrimSpace(cfg.ExpectHexPrefix); s != "" {
		b, err := decodeCleanHex(s)
		if err != nil {
			return nil, fmt.Errorf("%s: invalid expect_hex_prefix: %w", TypeDynamicProbe, err)
		}
		if len(b) == 0 {
			return nil, fmt.Errorf("%s: expect_hex_prefix must not be empty", TypeDynamicProbe)
		}
		expectHexPrefix = b
	}

	var expectRe *regexp.Regexp
	if cfg.ExpectRegex != "" {
		re, err := regexp.Compile(cfg.ExpectRegex)
		if err != nil {
			return nil, fmt.Errorf("%s: invalid expect_regex: %w", TypeDynamicProbe, err)
		}
		expectRe = re
	}

	probeName := strings.TrimSpace(cfg.ProbeName)
	if probeName == "" {
		probeName = string(cfg.ServiceID)
	}
	kind := strings.TrimSpace(cfg.Kind)
	if kind == "" {
		kind = defaultKind
	}

	return &parsedConfig{
		raw:             cfg,
		probeName:       probeName,
		kind:            kind,
		protocol:        proto,
		startPort:       startPort,
		endPort:         endPort,
		sendPayload:     sendPayload,
		hasSendPayload:  hasSend,
		expectRegex:     expectRe,
		expectHexPrefix: expectHexPrefix,
	}, nil
}

func parsePortRange(raw string) (int, int, error) {
	s := strings.TrimSpace(raw)
	left, right, ok := strings.Cut(s, "..")
	if !ok || left == "" || right == "" || strings.Contains(right, "..") {
		return 0, 0, fmt.Errorf("invalid port_range %q: expected start..end", raw)
	}
	start, err := strconv.Atoi(left)
	if err != nil || start < 1 || start > 65535 {
		return 0, 0, fmt.Errorf("invalid start port in port_range %q", raw)
	}
	end, err := strconv.Atoi(right)
	if err != nil || end < 1 || end > 65535 {
		return 0, 0, fmt.Errorf("invalid end port in port_range %q", raw)
	}
	if start > end {
		return 0, 0, fmt.Errorf("invalid port_range %q: start (%d) > end (%d)", raw, start, end)
	}
	return start, end, nil
}

func decodeCleanHex(s string) ([]byte, error) {
	cleaned := strings.Join(strings.Fields(s), "")
	cleaned = strings.TrimPrefix(cleaned, "0x")
	cleaned = strings.TrimPrefix(cleaned, "0X")
	if cleaned == "" {
		return nil, errors.New("empty hex string")
	}
	return hex.DecodeString(cleaned)
}
