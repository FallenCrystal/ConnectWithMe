package process

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"sync/atomic"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/plugins/bridge/protocol"
)

const shutdownSentinelEvent contract.EventType = "bridge.internal.shutdown_watch"

var (
	_ contract.ProtocolCodecPlugin = (*CodecPlugin)(nil)
	_ contract.Provisioner         = (*CodecPlugin)(nil)
	_ contract.HostBinder          = (*CodecPlugin)(nil)
	_ contract.Starter             = (*CodecPlugin)(nil)
	_ contract.Stopper             = (*CodecPlugin)(nil)

	_ contract.LinkDecoratorPlugin = (*DecoratorPlugin)(nil)
	_ contract.Provisioner         = (*DecoratorPlugin)(nil)
	_ contract.HostBinder          = (*DecoratorPlugin)(nil)
	_ contract.Starter             = (*DecoratorPlugin)(nil)
	_ contract.Stopper             = (*DecoratorPlugin)(nil)

	_ contract.ServicePlugin = (*ServicePlugin)(nil)
	_ contract.Provisioner   = (*ServicePlugin)(nil)
	_ contract.HostBinder    = (*ServicePlugin)(nil)
	_ contract.Starter       = (*ServicePlugin)(nil)
	_ contract.Stopper       = (*ServicePlugin)(nil)
)

// --- codec.external_process ---

// CodecPlugin implements contract.ProtocolCodecPlugin backed by an external executable.
type CodecPlugin struct {
	mu           sync.Mutex
	cfg          CodecConfig
	mgr          *Manager
	host         contract.NetworkHost
	nextHandle   atomic.Uint64
	stopped      bool
	watchStarted bool
	unsubWatch   func()
	watchWG      sync.WaitGroup
}

// NewCodec creates an unprovisioned codec.external_process instance.
func NewCodec() *CodecPlugin {
	return &CodecPlugin{
		cfg: *NewCodecConfig(),
	}
}

func (p *CodecPlugin) Type() string { return TypeCodec }

func (p *CodecPlugin) BindNetworkHost(h contract.NetworkHost) {
	p.mu.Lock()
	p.host = h
	p.mu.Unlock()
}

// Provision validates configuration and executable accessibility without spawning the subprocess.
func (p *CodecPlugin) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	var cfg CodecConfig
	switch v := rawCfg.(type) {
	case nil:
		cfg = *NewCodecConfig()
	case *CodecConfig:
		if v == nil {
			cfg = *NewCodecConfig()
		} else {
			cfg = *v
		}
	case CodecConfig:
		cfg = v
	default:
		return fmt.Errorf("%s: unexpected config type %T", TypeCodec, rawCfg)
	}
	cfg.ProcessConfig.applyDefaults()
	if cfg.ExternalProto == "" {
		cfg.ExternalProto = model.ProtoRawBytes
	}
	if cfg.InternalProto == "" {
		cfg.InternalProto = "codec/external-process-v1"
	}
	if cfg.RequiredDelivery == "" {
		cfg.RequiredDelivery = model.DeliveryReliableOrdered
	}
	if cfg.MaxFrameBytes == 0 {
		cfg.MaxFrameBytes = defaultMaxFrameBytes
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	resolvedCmd, err := resolveCommandPath(ctx, cfg.Command)
	if err != nil {
		return fmt.Errorf("%s: %w", TypeCodec, err)
	}

	mgr, err := NewManager(ManagerOptions{
		Slot:        "codec",
		PluginType:  TypeCodec,
		InstanceID:  ctx.InstanceID,
		NetworkID:   string(ctx.NetworkID),
		ResolvedCmd: resolvedCmd,
		Config:      cfg.ProcessConfig,
		Logger:      ctx.Logger,
	})
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.cfg = cfg
	p.mgr = mgr
	p.mu.Unlock()
	return nil
}

// Descriptor returns the codec protocol descriptor.
func (p *CodecPlugin) Descriptor() contract.CodecDescriptor {
	p.mu.Lock()
	cfg := p.cfg
	p.mu.Unlock()
	return contract.CodecDescriptor{
		ExternalProto:    cfg.ExternalProto,
		InternalProto:    cfg.InternalProto,
		RequiredDelivery: cfg.RequiredDelivery,
	}
}

// Start eagerly spawns the external process and runs bridge.init.
func (p *CodecPlugin) Start(ctx context.Context) error {
	p.mu.Lock()
	mgr := p.mgr
	p.mu.Unlock()
	if mgr == nil {
		return fmt.Errorf("%s: plugin not provisioned", TypeCodec)
	}
	p.ensureShutdownWatch()
	return mgr.Start(ctx)
}

// Stop gracefully terminates the external process. Idempotent.
func (p *CodecPlugin) Stop(ctx context.Context) error {
	p.mu.Lock()
	p.stopped = true
	mgr := p.mgr
	unsub := p.unsubWatch
	p.unsubWatch = nil
	p.mu.Unlock()

	if unsub != nil {
		unsub()
	}
	p.watchWG.Wait()
	if mgr == nil {
		return nil
	}
	return mgr.Stop(ctx)
}

// Manager returns the underlying process Manager (for diagnostics/testing).
func (p *CodecPlugin) Manager() *Manager {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.mgr
}

// WrapChannel wraps inner by proxying encode/decode operations to the external process.
func (p *CodecPlugin) WrapChannel(ctx context.Context, inner contract.Channel, side contract.CodecSide) (contract.Channel, error) {
	p.mu.Lock()
	mgr := p.mgr
	cfg := p.cfg
	p.mu.Unlock()
	if mgr == nil {
		return nil, fmt.Errorf("%s: plugin not provisioned", TypeCodec)
	}
	p.ensureShutdownWatch()
	handle := p.nextHandle.Add(1)
	return protocol.WrapCodecChannel(ctx, mgr, inner, side, handle, protocol.CodecAdapterOptions{
		Descriptor: contract.CodecDescriptor{
			ExternalProto:    cfg.ExternalProto,
			InternalProto:    cfg.InternalProto,
			RequiredDelivery: cfg.RequiredDelivery,
		},
		MaxFrameBytes: cfg.MaxFrameBytes,
	})
}

func (p *CodecPlugin) ensureShutdownWatch() {
	p.mu.Lock()
	if p.stopped || p.watchStarted || p.host == nil {
		p.mu.Unlock()
		return
	}
	ch, unsub := p.host.SubscribeEvents(shutdownSentinelEvent)
	p.watchStarted = true
	p.unsubWatch = unsub
	p.watchWG.Add(1)
	p.mu.Unlock()

	go func() {
		defer p.watchWG.Done()
		for range ch {
		}
		p.mu.Lock()
		if p.stopped {
			p.mu.Unlock()
			return
		}
		mgr := p.mgr
		p.mu.Unlock()
		if mgr != nil {
			_ = mgr.Stop(context.Background())
		}
	}()
}

// --- decorator.external_process ---

// DecoratorPlugin implements contract.LinkDecoratorPlugin backed by an external executable.
type DecoratorPlugin struct {
	mu           sync.Mutex
	cfg          DecoratorConfig
	mgr          *Manager
	host         contract.NetworkHost
	stopped      bool
	watchStarted bool
	unsubWatch   func()
	watchWG      sync.WaitGroup
}

// NewDecorator creates an unprovisioned decorator.external_process instance.
func NewDecorator() *DecoratorPlugin {
	return &DecoratorPlugin{
		cfg: *NewDecoratorConfig(),
	}
}

func (p *DecoratorPlugin) Type() string { return TypeDecorator }

func (p *DecoratorPlugin) BindNetworkHost(h contract.NetworkHost) {
	p.mu.Lock()
	p.host = h
	p.mu.Unlock()
}

// Provision validates configuration and executable accessibility without spawning the subprocess.
func (p *DecoratorPlugin) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	var cfg DecoratorConfig
	switch v := rawCfg.(type) {
	case nil:
		cfg = *NewDecoratorConfig()
	case *DecoratorConfig:
		if v == nil {
			cfg = *NewDecoratorConfig()
		} else {
			cfg = *v
		}
	case DecoratorConfig:
		cfg = v
	default:
		return fmt.Errorf("%s: unexpected config type %T", TypeDecorator, rawCfg)
	}
	cfg.ProcessConfig.applyDefaults()
	if cfg.Direction == "" {
		cfg.Direction = "both"
	}
	if cfg.UntrustedAction == "" {
		cfg.UntrustedAction = "reject"
	}
	if cfg.PeekTimeout == 0 {
		cfg.PeekTimeout = schema.Duration(defaultPeekTimeout)
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	resolvedCmd, err := resolveCommandPath(ctx, cfg.Command)
	if err != nil {
		return fmt.Errorf("%s: %w", TypeDecorator, err)
	}

	mgr, err := NewManager(ManagerOptions{
		Slot:        "decorator",
		PluginType:  TypeDecorator,
		InstanceID:  ctx.InstanceID,
		NetworkID:   string(ctx.NetworkID),
		ResolvedCmd: resolvedCmd,
		Config:      cfg.ProcessConfig,
		Logger:      ctx.Logger,
	})
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.cfg = cfg
	p.mgr = mgr
	p.mu.Unlock()
	return nil
}

// Start eagerly spawns the external process and completes bridge.init.
func (p *DecoratorPlugin) Start(ctx context.Context) error {
	p.mu.Lock()
	mgr := p.mgr
	p.mu.Unlock()
	if mgr == nil {
		return fmt.Errorf("%s: plugin not provisioned", TypeDecorator)
	}
	p.ensureShutdownWatch()
	return mgr.Start(ctx)
}

// Stop gracefully terminates the external process. Idempotent.
func (p *DecoratorPlugin) Stop(ctx context.Context) error {
	p.mu.Lock()
	p.stopped = true
	mgr := p.mgr
	unsub := p.unsubWatch
	p.unsubWatch = nil
	p.mu.Unlock()

	if unsub != nil {
		unsub()
	}
	p.watchWG.Wait()
	if mgr == nil {
		return nil
	}
	return mgr.Stop(ctx)
}

// Manager returns the underlying process Manager (for diagnostics/testing).
func (p *DecoratorPlugin) Manager() *Manager {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.mgr
}

// Decorate inspects and optionally transforms link via the external process while enforcing LinkMeta invariants.
func (p *DecoratorPlugin) Decorate(ctx context.Context, link contract.RawLink) (contract.RawLink, error) {
	p.mu.Lock()
	mgr := p.mgr
	cfg := p.cfg
	p.mu.Unlock()
	if mgr == nil {
		return nil, fmt.Errorf("%s: plugin not provisioned", TypeDecorator)
	}
	p.ensureShutdownWatch()
	return protocol.DecorateLink(ctx, mgr, link, protocol.DecoratorAdapterOptions{
		PluginType:      TypeDecorator,
		Direction:       cfg.Direction,
		TrustedCIDRs:    cfg.TrustedCIDRs,
		UntrustedAction: cfg.UntrustedAction,
		PeekBytes:       cfg.PeekBytes,
		PeekExact:       cfg.PeekExact,
		PeekTimeout:     cfg.PeekTimeout.AsDuration(),
		ForwardClaims:   cfg.ForwardClaims,
	})
}

func (p *DecoratorPlugin) ensureShutdownWatch() {
	p.mu.Lock()
	if p.stopped || p.watchStarted || p.host == nil {
		p.mu.Unlock()
		return
	}
	ch, unsub := p.host.SubscribeEvents(shutdownSentinelEvent)
	p.watchStarted = true
	p.unsubWatch = unsub
	p.watchWG.Add(1)
	p.mu.Unlock()

	go func() {
		defer p.watchWG.Done()
		for range ch {
		}
		p.mu.Lock()
		if p.stopped {
			p.mu.Unlock()
			return
		}
		mgr := p.mgr
		p.mu.Unlock()
		if mgr != nil {
			_ = mgr.Stop(context.Background())
		}
	}()
}

// --- service.external_process ---

// ServicePlugin implements contract.ServicePlugin backed by an external executable.
type ServicePlugin struct {
	mu      sync.Mutex
	cfg     ServiceConfig
	codecs  []contract.ProtocolCodecPlugin
	logger  *slog.Logger
	host    contract.NetworkHost
	mgr     *Manager
	started bool
	stopped bool

	runCtx    context.Context
	cancel    context.CancelFunc
	unpublish func()

	nextHandle atomic.Uint64

	chansMu sync.Mutex
	active  map[uint64]contract.Channel
	wg      sync.WaitGroup
}

// NewService creates an unprovisioned service.external_process instance.
func NewService() *ServicePlugin {
	return &ServicePlugin{
		cfg:    *NewServiceConfig(),
		active: make(map[uint64]contract.Channel),
	}
}

func (p *ServicePlugin) Type() string { return TypeService }

func (p *ServicePlugin) BindNetworkHost(h contract.NetworkHost) {
	p.mu.Lock()
	p.host = h
	p.mu.Unlock()
}

// Provision validates configuration and executable accessibility without spawning the subprocess.
func (p *ServicePlugin) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	var cfg ServiceConfig
	switch v := rawCfg.(type) {
	case nil:
		cfg = *NewServiceConfig()
	case *ServiceConfig:
		if v == nil {
			cfg = *NewServiceConfig()
		} else {
			cfg = *v
		}
	case ServiceConfig:
		cfg = v
	default:
		return fmt.Errorf("%s: unexpected config type %T", TypeService, rawCfg)
	}
	cfg.ProcessConfig.applyDefaults()
	if cfg.Kind == "" {
		cfg.Kind = "bridge.external_process"
	}
	if cfg.Delivery == "" {
		cfg.Delivery = model.DeliveryReliableOrdered
	}
	if cfg.ReadBufferBytes == 0 {
		cfg.ReadBufferBytes = defaultReadBufferBytes
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	resolvedCmd, err := resolveCommandPath(ctx, cfg.Command)
	if err != nil {
		return fmt.Errorf("%s: %w", TypeService, err)
	}

	logger := ctx.Logger
	if logger == nil {
		logger = slog.Default()
	}

	mgr, err := NewManager(ManagerOptions{
		Slot:        "service",
		PluginType:  TypeService,
		InstanceID:  ctx.InstanceID,
		NetworkID:   string(ctx.NetworkID),
		ResolvedCmd: resolvedCmd,
		Config:      cfg.ProcessConfig,
		Logger:      logger,
	})
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.cfg = cfg
	p.codecs = slices.Clone(ctx.Codecs)
	p.logger = logger
	p.mgr = mgr
	p.mu.Unlock()
	return nil
}

// Start spawns the external process and publishes the configured service descriptor on NetworkHost.
func (p *ServicePlugin) Start(ctx context.Context) error {
	p.mu.Lock()
	if p.started {
		p.mu.Unlock()
		return nil
	}
	h := p.host
	mgr := p.mgr
	cfg := p.cfg
	codecs := slices.Clone(p.codecs)
	if h == nil {
		p.mu.Unlock()
		return errors.New("service.external_process: NetworkHost is not bound")
	}
	if mgr == nil {
		p.mu.Unlock()
		return errors.New("service.external_process: plugin not provisioned")
	}
	runCtx, cancel := context.WithCancel(ctx)
	p.runCtx = runCtx
	p.cancel = cancel
	p.stopped = false
	p.mu.Unlock()

	if err := mgr.Start(runCtx); err != nil {
		cancel()
		return err
	}

	accepted := slices.Clone(cfg.AcceptedProtos)
	if len(accepted) == 0 {
		if cfg.Delivery == model.DeliveryUnreliableMessage {
			accepted = []string{model.ProtoRawDatagram}
		} else {
			accepted = []string{model.ProtoRawBytes}
		}
	}

	desc := model.ServiceDescriptor{
		ServiceID:      cfg.ServiceID,
		Kind:           cfg.Kind,
		Delivery:       cfg.Delivery,
		AcceptedProtos: accepted,
		Metadata:       maps.Clone(cfg.Metadata),
	}

	unpub, err := h.PublishService(desc, codecs, p.acceptChannel)
	if err != nil {
		cancel()
		_ = mgr.Stop(context.Background())
		return err
	}

	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		unpub()
		cancel()
		_ = mgr.Stop(context.Background())
		return nil
	}
	p.unpublish = unpub
	p.started = true
	p.mu.Unlock()
	return nil
}

func (p *ServicePlugin) acceptChannel(_ context.Context, ch contract.Channel) {
	p.mu.Lock()
	if p.stopped || p.runCtx == nil || p.mgr == nil {
		p.mu.Unlock()
		_ = ch.Reset(7)
		return
	}
	cfg := p.cfg
	runCtx := p.runCtx
	mgr := p.mgr
	logger := p.logger
	p.wg.Add(1)
	p.mu.Unlock()
	defer p.wg.Done()

	handle := p.nextHandle.Add(1)

	p.chansMu.Lock()
	p.mu.Lock()
	stopped := p.stopped
	p.mu.Unlock()
	if stopped {
		p.chansMu.Unlock()
		_ = ch.Reset(7)
		return
	}
	p.active[handle] = ch
	p.chansMu.Unlock()

	defer func() {
		p.chansMu.Lock()
		delete(p.active, handle)
		p.chansMu.Unlock()
	}()

	defaultProto := model.ProtoRawBytes
	if cfg.Delivery == model.DeliveryUnreliableMessage {
		defaultProto = model.ProtoRawDatagram
	}
	if len(cfg.AcceptedProtos) > 0 {
		defaultProto = cfg.AcceptedProtos[0]
	}

	protocol.ServeChannel(runCtx, mgr, ch, handle, protocol.ServiceAdapterOptions{
		Delivery:        cfg.Delivery,
		DefaultProto:    defaultProto,
		ReadBufferBytes: cfg.ReadBufferBytes,
		Logger:          logger,
	})
}

// Stop unpublishes the service, closes active channels, waits for handlers, and stops the subprocess.
func (p *ServicePlugin) Stop(ctx context.Context) error {
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return nil
	}
	p.stopped = true
	unpub := p.unpublish
	p.unpublish = nil
	cancel := p.cancel
	p.cancel = nil
	mgr := p.mgr
	p.mu.Unlock()

	if unpub != nil {
		unpub()
	}
	if cancel != nil {
		cancel()
	}

	p.chansMu.Lock()
	chans := make([]contract.Channel, 0, len(p.active))
	for _, ch := range p.active {
		chans = append(chans, ch)
	}
	p.chansMu.Unlock()

	for _, ch := range chans {
		_ = ch.Close()
	}

	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}

	if mgr != nil {
		return mgr.Stop(ctx)
	}
	return nil
}

// Manager returns the underlying process Manager (for diagnostics/testing).
func (p *ServicePlugin) Manager() *Manager {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.mgr
}
