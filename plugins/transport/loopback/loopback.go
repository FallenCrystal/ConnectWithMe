package loopback

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"sync"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
)

const (
	PluginType        = "transport.loopback"
	defaultQueueDepth = 256
	maxFrameBytes     = 65535
)

var channelNameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)

func init() {
	registry.Register(contract.PluginSpec{
		Type:                 PluginType,
		Category:             contract.CategoryTransport,
		Summary:              "In-process memory packet transport across networks",
		LinkKinds:            contract.LinkKindPacket,
		RequiredOutboundCaps: contract.OutboundCaps{},
		NewConfig:            func() any { return defaultListenerConfig() },
		NewPlugin:            func() contract.Plugin { return New() },
		Connectors: []contract.ConnectorSpec{
			{
				HandlerType:     PluginType,
				NewDialSpec:     func() any { return &DialSpec{} },
				NewLocalOptions: func() any { return &LocalOptions{} },
			},
		},
	})
}

// ListenerConfig configures a transport.loopback inbound listener.
type ListenerConfig struct {
	ChannelName string `json:"channel_name" jsonschema:"required,pattern=^[a-zA-Z0-9._-]{1\\,64}$,description=进程内命名通道标识"`
	QueueDepth  int    `json:"queue_depth,omitempty" jsonschema:"default=256,minimum=16,description=每个方向的帧缓冲队列深度"`
}

func defaultListenerConfig() *ListenerConfig {
	return &ListenerConfig{
		QueueDepth: defaultQueueDepth,
	}
}

// Validate validates ListenerConfig.
func (c *ListenerConfig) Validate() error {
	if !channelNameRe.MatchString(c.ChannelName) {
		return fmt.Errorf("transport.loopback: invalid channel_name %q", c.ChannelName)
	}
	if c.QueueDepth < 16 {
		return fmt.Errorf("transport.loopback: queue_depth must be >= 16, got %d", c.QueueDepth)
	}
	return nil
}

// MaxReliableFrameBytes implements contract.ReliableFrameCapacityProvider.
func (c *ListenerConfig) MaxReliableFrameBytes() (int, bool) {
	return maxFrameBytes, true
}

// DialSpec describes remote parameters for dialing a transport.loopback endpoint.
type DialSpec struct {
	ChannelName string `json:"channel_name" jsonschema:"required,pattern=^[a-zA-Z0-9._-]{1\\,64}$,description=目标进程内命名通道标识"`
}

// Validate validates DialSpec.
func (d *DialSpec) Validate() error {
	if !channelNameRe.MatchString(d.ChannelName) {
		return fmt.Errorf("transport.loopback: invalid channel_name %q", d.ChannelName)
	}
	return nil
}

// LocalOptions describes local dial options for transport.loopback.
type LocalOptions struct {
	contract.CommonLocalOptions
}

type listenerEntry struct {
	channelName string
	queueDepth  int
	instanceID  string
	ctx         context.Context
	handler     contract.InboundRawLinkHandler
}

type endpointTable struct {
	mu        sync.RWMutex
	listeners map[string]*listenerEntry
}

func newEndpointTable() *endpointTable {
	return &endpointTable{
		listeners: make(map[string]*listenerEntry),
	}
}

// Plugin implements TransportListener and ConnectorProvider for transport.loopback.
type Plugin struct {
	mu         sync.RWMutex
	cfg        ListenerConfig
	instanceID string
	host       contract.NetworkHost
	logger     *slog.Logger
	hostLogger *slog.Logger
	entry      *listenerEntry
}

// New creates a new transport.loopback plugin instance.
func New() *Plugin {
	return &Plugin{
		cfg: *defaultListenerConfig(),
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

// Provision configures the listener instance.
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
		return fmt.Errorf("transport.loopback: unexpected config type %T", rawCfg)
	}
	if cfg.QueueDepth == 0 {
		cfg.QueueDepth = defaultQueueDepth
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

func (p *Plugin) getTable() (*endpointTable, error) {
	p.mu.RLock()
	h := p.host
	p.mu.RUnlock()
	if h == nil {
		return nil, errors.New("transport.loopback: NetworkHost is not bound")
	}
	tbl := h.EngineAttachment(PluginType, func() any {
		return newEndpointTable()
	}).(*endpointTable)
	return tbl, nil
}

// Listen registers the named loopback endpoint in the engine-scoped attachment table.
func (p *Plugin) Listen(ctx context.Context, handler contract.InboundRawLinkHandler) error {
	if handler == nil {
		return errors.New("transport.loopback: nil inbound handler")
	}
	tbl, err := p.getTable()
	if err != nil {
		return err
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.entry != nil {
		return fmt.Errorf("transport.loopback: listener already active on %q", p.cfg.ChannelName)
	}

	id := p.instanceID
	if id == "" {
		id = PluginType
	}
	entry := &listenerEntry{
		channelName: p.cfg.ChannelName,
		queueDepth:  p.cfg.QueueDepth,
		instanceID:  id,
		ctx:         ctx,
		handler:     handler,
	}

	tbl.mu.Lock()
	if _, exists := tbl.listeners[p.cfg.ChannelName]; exists {
		tbl.mu.Unlock()
		err := fmt.Errorf("transport.loopback: channel %q already listening", p.cfg.ChannelName)
		p.loggerOrDefaultLocked().Error("transport.loopback listen failed", "local", "inproc://"+p.cfg.ChannelName, "err", err)
		return err
	}
	tbl.listeners[p.cfg.ChannelName] = entry
	tbl.mu.Unlock()

	p.entry = entry
	p.loggerOrDefaultLocked().Info("transport.loopback listener ready", "local", "inproc://"+p.cfg.ChannelName, "queue_depth", p.cfg.QueueDepth)
	return nil
}

func (p *Plugin) loggerOrDefaultLocked() *slog.Logger {
	if p.logger != nil {
		return p.logger
	}
	if p.hostLogger != nil {
		return p.hostLogger
	}
	return slog.Default()
}

// Close unregisters the loopback endpoint from the engine table.
func (p *Plugin) Close() error {
	p.mu.Lock()
	entry := p.entry
	p.entry = nil
	h := p.host
	p.mu.Unlock()

	if entry == nil || h == nil {
		return nil
	}
	tbl := h.EngineAttachment(PluginType, func() any {
		return newEndpointTable()
	}).(*endpointTable)
	tbl.mu.Lock()
	if cur, ok := tbl.listeners[entry.channelName]; ok && cur == entry {
		delete(tbl.listeners, entry.channelName)
	}
	tbl.mu.Unlock()
	p.getLogger().Info("transport.loopback listener closed", "local", "inproc://"+entry.channelName)
	return nil
}

// Connector returns the CandidateConnector for transport.loopback.
func (p *Plugin) Connector(handlerType string) (contract.CandidateConnector, bool) {
	if handlerType != PluginType {
		return nil, false
	}
	return &connector{plugin: p}, true
}

type connector struct {
	plugin *Plugin
}

func (c *connector) Connect(ctx context.Context, _ model.NodeID, rawSpec any, _ any) (contract.RawLink, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var spec DialSpec
	switch v := rawSpec.(type) {
	case *DialSpec:
		if v != nil {
			spec = *v
		}
	case DialSpec:
		spec = v
	default:
		return nil, fmt.Errorf("transport.loopback: unexpected dial spec type %T", rawSpec)
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}

	tbl, err := c.plugin.getTable()
	if err != nil {
		return nil, err
	}
	tbl.mu.RLock()
	entry, ok := tbl.listeners[spec.ChannelName]
	tbl.mu.RUnlock()
	if !ok {
		err := fmt.Errorf("transport.loopback: channel %q is not listening", spec.ChannelName)
		c.plugin.getLogger().Debug("transport.loopback connect failed", "remote", "inproc://"+spec.ChannelName, "err", err)
		return nil, err
	}
	if err := entry.ctx.Err(); err != nil {
		err = fmt.Errorf("transport.loopback: listener for %q closed: %w", spec.ChannelName, err)
		c.plugin.getLogger().Debug("transport.loopback connect failed", "remote", "inproc://"+spec.ChannelName, "err", err)
		return nil, err
	}

	qDepth := entry.queueDepth
	if qDepth < 16 {
		qDepth = defaultQueueDepth
	}
	c2s := make(chan *model.Buffer, qDepth)
	s2c := make(chan *model.Buffer, qDepth)
	cClosed := make(chan struct{})
	sClosed := make(chan struct{})

	clientCarrier := &loopbackCarrier{
		tx:         c2s,
		rx:         s2c,
		selfClosed: cClosed,
		peerClosed: sClosed,
		dlNotify:   make(chan struct{}, 1),
	}
	serverCarrier := &loopbackCarrier{
		tx:         s2c,
		rx:         c2s,
		selfClosed: sClosed,
		peerClosed: cClosed,
		dlNotify:   make(chan struct{}, 1),
	}

	ep := model.EndpointDesc{
		Kind:      model.EndpointKindLoopback,
		Value:     "inproc://" + spec.ChannelName,
		Transport: "loopback",
	}
	caps := model.LinkCapabilities{
		NativeReliability: model.ReliabilityOrderedStream,
		MaxFrameBytes:     maxFrameBytes,
		CostWeight:        100,
	}

	outMeta := model.NewLinkMeta(model.DirectionOutbound, PluginType, ep, ep, caps)
	inMeta := model.NewLinkMeta(model.DirectionInbound, entry.instanceID, ep, ep, caps)

	outLink := &rawLink{meta: outMeta, packet: clientCarrier}
	inLink := &rawLink{meta: inMeta, packet: serverCarrier}

	c.plugin.getLogger().Debug("transport.loopback connected",
		"direction", "outbound", "remote", ep.String())
	go entry.handler(entry.ctx, inLink)
	return outLink, nil
}

type rawLink struct {
	meta   *model.LinkMeta
	packet contract.FrameCarrier
}

func (l *rawLink) Meta() *model.LinkMeta        { return l.meta }
func (l *rawLink) Stream() contract.RawStream   { return nil }
func (l *rawLink) Packet() contract.FrameCarrier { return l.packet }
func (l *rawLink) Close() error                 { return l.packet.Close() }

type loopbackCarrier struct {
	tx         chan *model.Buffer
	rx         chan *model.Buffer
	selfClosed chan struct{}
	peerClosed chan struct{}
	closeOnce  sync.Once

	dlMu     sync.Mutex
	deadline time.Time
	dlNotify chan struct{}
}

func (c *loopbackCarrier) MaxFrameBytes() int {
	return maxFrameBytes
}

func (c *loopbackCarrier) SetDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.deadline = t
	c.dlMu.Unlock()
	select {
	case c.dlNotify <- struct{}{}:
	default:
	}
	return nil
}

func (c *loopbackCarrier) getDeadline() time.Time {
	c.dlMu.Lock()
	t := c.deadline
	c.dlMu.Unlock()
	return t
}

func (c *loopbackCarrier) SendFrame(ctx context.Context, frame *model.Buffer) error {
	if frame == nil {
		return errors.New("transport.loopback: nil frame")
	}
	if frame.Len() > maxFrameBytes {
		frame.Release()
		return contract.ErrFrameTooLarge
	}

	for {
		dl := c.getDeadline()
		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				frame.Release()
				return os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(rem)
			timerCh = timer.C
		}

		select {
		case <-c.selfClosed:
			if timer != nil {
				timer.Stop()
			}
			frame.Release()
			return contract.ErrClosed
		case <-c.peerClosed:
			if timer != nil {
				timer.Stop()
			}
			frame.Release()
			return contract.ErrClosed
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			frame.Release()
			return ctx.Err()
		case <-timerCh:
			frame.Release()
			return os.ErrDeadlineExceeded
		case <-c.dlNotify:
			if timer != nil {
				timer.Stop()
			}
			continue
		case c.tx <- frame:
			if timer != nil {
				timer.Stop()
			}
			return nil
		}
	}
}

func (c *loopbackCarrier) RecvFrame(ctx context.Context) (*model.Buffer, error) {
	for {
		// Fast check if closed.
		select {
		case <-c.selfClosed:
			return nil, contract.ErrClosed
		default:
		}

		// Deliver any already buffered frames even if peer closed after sending.
		select {
		case buf := <-c.rx:
			return buf, nil
		default:
		}

		dl := c.getDeadline()
		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(rem)
			timerCh = timer.C
		}

		select {
		case buf := <-c.rx:
			if timer != nil {
				timer.Stop()
			}
			return buf, nil
		case <-c.selfClosed:
			if timer != nil {
				timer.Stop()
			}
			return nil, contract.ErrClosed
		case <-c.peerClosed:
			if timer != nil {
				timer.Stop()
			}
			// Drain one last time in case a frame arrived before close.
			select {
			case buf := <-c.rx:
				return buf, nil
			default:
				return nil, contract.ErrClosed
			}
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return nil, ctx.Err()
		case <-timerCh:
			return nil, os.ErrDeadlineExceeded
		case <-c.dlNotify:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (c *loopbackCarrier) Close() error {
	c.closeOnce.Do(func() {
		close(c.selfClosed)
		for {
			select {
			case buf := <-c.rx:
				if buf != nil {
					buf.Release()
				}
			default:
				return
			}
		}
	})
	return nil
}
