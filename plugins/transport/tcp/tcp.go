package tcp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
)

const (
	PluginType         = "transport.tcp"
	maxFrameBytes      = 65535
	defaultKeepAlive   = 15 * time.Second
	defaultDialTimeout = 5 * time.Second
)

func init() {
	registry.Register(contract.PluginSpec{
		Type:                 PluginType,
		Category:             contract.CategoryTransport,
		Summary:              "Raw TCP stream transport",
		LinkKinds:            contract.LinkKindStream,
		RequiredOutboundCaps: contract.OutboundCaps{Stream: true},
		NewConfig:            func() any { return defaultListenerConfig() },
		NewPlugin:            func() contract.Plugin { return New() },
		Connectors: []contract.ConnectorSpec{
			{
				HandlerType:     PluginType,
				NewDialSpec:     func() any { return &DialSpec{} },
				NewLocalOptions: func() any { return defaultLocalOptions() },
			},
		},
	})
}

// ListenerConfig configures a transport.tcp inbound listener.
type ListenerConfig struct {
	Listen    string          `json:"listen" jsonschema:"required,description=监听地址，如 127.0.0.1:17001 或 [::]:17001"`
	NoDelay   bool            `json:"no_delay,omitempty" jsonschema:"default=true,description=是否启用 TCP_NODELAY 禁用 Nagle 算法"`
	KeepAlive schema.Duration `json:"keep_alive,omitempty" jsonschema:"default=15s,description=TCP KeepAlive 探测周期"`
}

func defaultListenerConfig() *ListenerConfig {
	return &ListenerConfig{
		NoDelay:   true,
		KeepAlive: schema.Duration(defaultKeepAlive),
	}
}

// Validate validates ListenerConfig.
func (c *ListenerConfig) Validate() error {
	host, portStr, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("transport.tcp: invalid listen address %q: %w", c.Listen, err)
	}
	_ = host
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("transport.tcp: invalid listen port in %q", c.Listen)
	}
	if c.KeepAlive < 0 {
		return errors.New("transport.tcp: keep_alive must be non-negative")
	}
	return nil
}

// MaxReliableFrameBytes implements contract.ReliableFrameCapacityProvider.
func (c *ListenerConfig) MaxReliableFrameBytes() (int, bool) {
	return maxFrameBytes, true
}

// DialSpec describes remote parameters for dialing a transport.tcp endpoint.
type DialSpec struct {
	Address string `json:"address" jsonschema:"required,description=目标 host:port（IP 或域名）"`
}

// Validate validates DialSpec.
func (d *DialSpec) Validate() error {
	host, portStr, err := net.SplitHostPort(d.Address)
	if err != nil || host == "" {
		return fmt.Errorf("transport.tcp: invalid address %q", d.Address)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return fmt.Errorf("transport.tcp: invalid port in address %q", d.Address)
	}
	return nil
}

// TargetEndpoints implements contract.TargetEndpointProvider.
func (d DialSpec) TargetEndpoints() []model.EndpointDesc {
	if d.Address == "" {
		return nil
	}
	kind := model.EndpointKindHostPort
	if _, err := netip.ParseAddrPort(d.Address); err == nil {
		kind = model.EndpointKindIP
	}
	return []model.EndpointDesc{{
		Kind:      kind,
		Value:     d.Address,
		Transport: "tcp",
	}}
}

// LocalOptions describes local dial options for transport.tcp.
type LocalOptions struct {
	contract.CommonLocalOptions
	DialTimeout schema.Duration `json:"dial_timeout,omitempty" jsonschema:"default=5s,description=TCP 拨号超时时间"`
	NoDelay     bool            `json:"no_delay,omitempty" jsonschema:"default=true,description=是否启用 TCP_NODELAY 禁用 Nagle 算法"`
}

func defaultLocalOptions() *LocalOptions {
	return &LocalOptions{
		DialTimeout: schema.Duration(defaultDialTimeout),
		NoDelay:     true,
	}
}

// Plugin implements TransportListener and ConnectorProvider for transport.tcp.
type Plugin struct {
	mu         sync.RWMutex
	cfg        ListenerConfig
	instanceID string
	host       contract.NetworkHost
	logger     *slog.Logger
	hostLogger *slog.Logger

	ln        net.Listener
	closeOnce sync.Once
	closedCh  chan struct{}
	wg        sync.WaitGroup
}

// New creates a new transport.tcp plugin instance.
func New() *Plugin {
	return &Plugin{
		cfg:      *defaultListenerConfig(),
		closedCh: make(chan struct{}),
	}
}

func safeHostLogger(h contract.NetworkHost) (l *slog.Logger) {
	if h == nil {
		return nil
	}
	defer func() {
		if recover() != nil {
			l = nil
		}
	}()
	return h.Logger()
}

func (p *Plugin) getLogger() *slog.Logger {
	p.mu.RLock()
	l := p.logger
	hl := p.hostLogger
	p.mu.RUnlock()
	if l != nil {
		return l
	}
	if hl != nil {
		return hl
	}
	return slog.Default()
}

func (p *Plugin) Type() string {
	return PluginType
}

// BindNetworkHost binds the runtime NetworkHost.
func (p *Plugin) BindNetworkHost(h contract.NetworkHost) {
	hl := safeHostLogger(h)
	p.mu.Lock()
	p.host = h
	p.hostLogger = hl
	p.mu.Unlock()
}

// Provision stores and validates the listener configuration.
func (p *Plugin) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	var cfg ListenerConfig
	switch v := rawCfg.(type) {
	case *ListenerConfig:
		if v != nil {
			cfg = *v
		} else {
			cfg = *defaultListenerConfig()
		}
	case ListenerConfig:
		cfg = v
	default:
		return fmt.Errorf("transport.tcp: unexpected config type %T", rawCfg)
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	p.mu.Lock()
	p.cfg = cfg
	p.instanceID = ctx.InstanceID
	if ctx.Logger != nil {
		p.logger = ctx.Logger
	}
	p.mu.Unlock()
	return nil
}

// Listen starts accepting TCP connections without blocking.
func (p *Plugin) Listen(ctx context.Context, handler contract.InboundRawLinkHandler) error {
	if handler == nil {
		return errors.New("transport.tcp: nil inbound handler")
	}

	p.mu.Lock()
	if p.ln != nil {
		p.mu.Unlock()
		return errors.New("transport.tcp: listener already started")
	}
	cfg := p.cfg
	sourceID := p.instanceID
	if sourceID == "" {
		sourceID = PluginType
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		p.mu.Unlock()
		p.getLogger().Error("transport.tcp listen failed", "local", cfg.Listen, "err", err)
		return err
	}
	p.ln = ln
	p.mu.Unlock()

	logger := p.getLogger()
	listenAddr := ln.Addr().String()
	logger.Info("transport.tcp listener ready", "local", listenAddr)

	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		stopCtx := context.AfterFunc(ctx, func() {
			_ = ln.Close()
		})
		defer stopCtx()

		for {
			conn, err := ln.Accept()
			if err != nil {
				select {
				case <-p.closedCh:
				default:
					if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
						logger.Warn("transport.tcp accept failed", "local", listenAddr, "err", err)
					}
				}
				return
			}
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(cfg.NoDelay)
				if ka := cfg.KeepAlive.AsDuration(); ka > 0 {
					_ = tc.SetKeepAlive(true)
					_ = tc.SetKeepAlivePeriod(ka)
				} else {
					_ = tc.SetKeepAlive(false)
				}
			}

			localEP := model.EndpointDesc{
				Kind:      model.EndpointKindIP,
				Value:     conn.LocalAddr().String(),
				Transport: "tcp",
			}
			remoteEP := model.EndpointDesc{
				Kind:      model.EndpointKindIP,
				Value:     conn.RemoteAddr().String(),
				Transport: "tcp",
			}
			caps := model.LinkCapabilities{
				NativeReliability: model.ReliabilityOrderedStream,
				MaxFrameBytes:     maxFrameBytes,
				CostWeight:        100,
			}
			meta := model.NewLinkMeta(model.DirectionInbound, sourceID, localEP, remoteEP, caps)
			logger.Debug("transport.tcp accepted inbound link",
				"direction", "inbound", "local", localEP.String(), "immediate_remote", remoteEP.String())
			link := &rawLink{meta: meta, stream: conn}
			go handler(ctx, link)
		}
	}()

	return nil
}

// Addr returns the listener's bound address, or nil if not listening.
func (p *Plugin) Addr() net.Addr {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.ln == nil {
		return nil
	}
	return p.ln.Addr()
}

// Close closes the TCP listener and waits for the accept loop to exit.
func (p *Plugin) Close() error {
	var err error
	var closedAddr string
	p.closeOnce.Do(func() {
		close(p.closedCh)
		p.mu.RLock()
		ln := p.ln
		p.mu.RUnlock()
		if ln != nil {
			closedAddr = ln.Addr().String()
			err = ln.Close()
		}
	})
	p.wg.Wait()
	if closedAddr != "" {
		p.getLogger().Info("transport.tcp listener closed", "local", closedAddr)
	}
	return err
}

// Connector returns the CandidateConnector for transport.tcp.
func (p *Plugin) Connector(handlerType string) (contract.CandidateConnector, bool) {
	if handlerType != PluginType {
		return nil, false
	}
	return &connector{plugin: p}, true
}

type connector struct {
	plugin *Plugin
}

func (c *connector) Connect(ctx context.Context, _ model.NodeID, rawSpec any, rawLocal any) (contract.RawLink, error) {
	var spec DialSpec
	switch v := rawSpec.(type) {
	case *DialSpec:
		if v != nil {
			spec = *v
		}
	case DialSpec:
		spec = v
	default:
		return nil, fmt.Errorf("transport.tcp: unexpected dial spec type %T", rawSpec)
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}

	localOpts := *defaultLocalOptions()
	if rawLocal != nil {
		switch v := rawLocal.(type) {
		case *LocalOptions:
			if v != nil {
				localOpts = *v
			}
		case LocalOptions:
			localOpts = v
		default:
			return nil, fmt.Errorf("transport.tcp: unexpected local options type %T", rawLocal)
		}
	}

	c.plugin.mu.RLock()
	h := c.plugin.host
	c.plugin.mu.RUnlock()
	if h == nil {
		return nil, errors.New("transport.tcp: NetworkHost is not bound")
	}

	ob, ok := h.Outbound(localOpts.Outbound)
	if !ok && localOpts.Outbound == "" {
		ob, ok = h.Outbound("direct")
	}
	if !ok {
		return nil, fmt.Errorf("transport.tcp: outbound %q not found", localOpts.Outbound)
	}

	dialCtx := ctx
	var cancel context.CancelFunc
	if d := localOpts.DialTimeout.AsDuration(); d > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, d)
		defer cancel()
	}

	targetKind := model.EndpointKindHostPort
	if _, err := netip.ParseAddrPort(spec.Address); err == nil {
		targetKind = model.EndpointKindIP
	}
	target := model.EndpointDesc{
		Kind:      targetKind,
		Value:     spec.Address,
		Transport: "tcp",
	}

	stream, localEP, immediateRemote, err := ob.DialStream(dialCtx, target)
	if err != nil {
		c.plugin.getLogger().Debug("transport.tcp outbound dial failed",
			"direction", "outbound", "remote", spec.Address, "outbound", localOpts.Outbound, "err", err)
		return nil, err
	}

	if tc, ok := stream.(interface{ SetNoDelay(bool) error }); ok {
		_ = tc.SetNoDelay(localOpts.NoDelay)
	}

	caps := model.LinkCapabilities{
		NativeReliability: model.ReliabilityOrderedStream,
		MaxFrameBytes:     maxFrameBytes,
		CostWeight:        100,
	}
	meta := model.NewLinkMeta(model.DirectionOutbound, PluginType, localEP, immediateRemote, caps)
	c.plugin.getLogger().Debug("transport.tcp outbound link connected",
		"direction", "outbound", "local", localEP.String(), "immediate_remote", immediateRemote.String(), "remote", spec.Address)
	return &rawLink{meta: meta, stream: stream}, nil
}

type rawLink struct {
	meta   *model.LinkMeta
	stream contract.RawStream
}

func (l *rawLink) Meta() *model.LinkMeta        { return l.meta }
func (l *rawLink) Stream() contract.RawStream   { return l.stream }
func (l *rawLink) Packet() contract.FrameCarrier { return nil }
func (l *rawLink) Close() error                 { return l.stream.Close() }
