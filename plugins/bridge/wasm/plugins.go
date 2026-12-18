package wasm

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
	"github.com/tetratelabs/wazero"
)

const (
	shutdownSentinelEvent     contract.EventType = "bridge.internal.shutdown_watch"
	compilationCacheAttachKey                    = "bridge.wasm.compilation_cache"
)

func engineCompilationCache(h contract.NetworkHost) wazero.CompilationCache {
	if h == nil {
		return nil
	}
	v := h.EngineAttachment(compilationCacheAttachKey, func() any {
		return wazero.NewCompilationCache()
	})
	if c, ok := v.(wazero.CompilationCache); ok {
		return c
	}
	return nil
}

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

// --- codec.wasm ---

// CodecPlugin implements contract.ProtocolCodecPlugin backed by a wazero WASM module.
type CodecPlugin struct {
	mu           sync.Mutex
	cfg          CodecConfig
	engine       *Engine
	host         contract.NetworkHost
	nextHandle   atomic.Uint64
	stopped      bool
	watchStarted bool
	unsubWatch   func()
	watchWG      sync.WaitGroup
}

// NewCodec creates an unprovisioned codec.wasm instance.
func NewCodec() *CodecPlugin {
	return &CodecPlugin{
		cfg: *NewCodecConfig(),
	}
}

func (p *CodecPlugin) Type() string { return TypeCodec }

func (p *CodecPlugin) BindNetworkHost(h contract.NetworkHost) {
	p.mu.Lock()
	p.host = h
	eng := p.engine
	p.mu.Unlock()
	if eng != nil {
		eng.SetCompilationCache(engineCompilationCache(h))
	}
}

// Provision validates configuration and reads/verifies the .wasm module header without instantiating.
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
	cfg.WASMConfig.applyDefaults()
	if cfg.ExternalProto == "" {
		cfg.ExternalProto = model.ProtoRawBytes
	}
	if cfg.InternalProto == "" {
		cfg.InternalProto = "codec/wasm-v1"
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

	resolvedPath, wasmBytes, err := readAndValidateWasmFile(ctx, cfg.WasmFile)
	if err != nil {
		return fmt.Errorf("%s: %w", TypeCodec, err)
	}

	eng, err := NewEngine(EngineOptions{
		Slot:       "codec",
		PluginType: TypeCodec,
		InstanceID: ctx.InstanceID,
		NetworkID:  string(ctx.NetworkID),
		WasmPath:   resolvedPath,
		WasmBytes:  wasmBytes,
		Config:     cfg.WASMConfig,
		Logger:     ctx.Logger,
	})
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.cfg = cfg
	p.engine = eng
	h := p.host
	p.mu.Unlock()
	if h != nil {
		eng.SetCompilationCache(engineCompilationCache(h))
	}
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

// Start compiles and initializes the WASM runtime and guest module.
func (p *CodecPlugin) Start(ctx context.Context) error {
	p.mu.Lock()
	eng := p.engine
	p.mu.Unlock()
	if eng == nil {
		return fmt.Errorf("%s: plugin not provisioned", TypeCodec)
	}
	p.ensureShutdownWatch()
	return eng.Start(ctx)
}

// Stop closes the WASM runtime cleanly. Idempotent.
func (p *CodecPlugin) Stop(ctx context.Context) error {
	p.mu.Lock()
	p.stopped = true
	eng := p.engine
	unsub := p.unsubWatch
	p.unsubWatch = nil
	p.mu.Unlock()

	if unsub != nil {
		unsub()
	}
	p.watchWG.Wait()
	if eng == nil {
		return nil
	}
	return eng.Stop(ctx)
}

// Engine returns the underlying wazero Engine (for diagnostics/testing).
func (p *CodecPlugin) Engine() *Engine {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.engine
}

// WrapChannel wraps inner by delegating codec encode/decode calls to the WASM module.
func (p *CodecPlugin) WrapChannel(ctx context.Context, inner contract.Channel, side contract.CodecSide) (contract.Channel, error) {
	p.mu.Lock()
	eng := p.engine
	cfg := p.cfg
	p.mu.Unlock()
	if eng == nil {
		return nil, fmt.Errorf("%s: plugin not provisioned", TypeCodec)
	}
	p.ensureShutdownWatch()
	handle := p.nextHandle.Add(1)
	return protocol.WrapCodecChannel(ctx, eng, inner, side, handle, protocol.CodecAdapterOptions{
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
		eng := p.engine
		p.mu.Unlock()
		if eng != nil {
			_ = eng.Stop(context.Background())
		}
	}()
}

// --- decorator.wasm ---

// DecoratorPlugin implements contract.LinkDecoratorPlugin backed by a wazero WASM module.
type DecoratorPlugin struct {
	mu           sync.Mutex
	cfg          DecoratorConfig
	engine       *Engine
	host         contract.NetworkHost
	stopped      bool
	watchStarted bool
	unsubWatch   func()
	watchWG      sync.WaitGroup
}

// NewDecorator creates an unprovisioned decorator.wasm instance.
func NewDecorator() *DecoratorPlugin {
	return &DecoratorPlugin{
		cfg: *NewDecoratorConfig(),
	}
}

func (p *DecoratorPlugin) Type() string { return TypeDecorator }

func (p *DecoratorPlugin) BindNetworkHost(h contract.NetworkHost) {
	p.mu.Lock()
	p.host = h
	eng := p.engine
	p.mu.Unlock()
	if eng != nil {
		eng.SetCompilationCache(engineCompilationCache(h))
	}
}

// Provision validates configuration and reads/verifies the .wasm module header without instantiating.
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
	cfg.WASMConfig.applyDefaults()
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

	resolvedPath, wasmBytes, err := readAndValidateWasmFile(ctx, cfg.WasmFile)
	if err != nil {
		return fmt.Errorf("%s: %w", TypeDecorator, err)
	}

	eng, err := NewEngine(EngineOptions{
		Slot:       "decorator",
		PluginType: TypeDecorator,
		InstanceID: ctx.InstanceID,
		NetworkID:  string(ctx.NetworkID),
		WasmPath:   resolvedPath,
		WasmBytes:  wasmBytes,
		Config:     cfg.WASMConfig,
		Logger:     ctx.Logger,
	})
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.cfg = cfg
	p.engine = eng
	h := p.host
	p.mu.Unlock()
	if h != nil {
		eng.SetCompilationCache(engineCompilationCache(h))
	}
	return nil
}

// Start compiles and initializes the WASM module.
func (p *DecoratorPlugin) Start(ctx context.Context) error {
	p.mu.Lock()
	eng := p.engine
	p.mu.Unlock()
	if eng == nil {
		return fmt.Errorf("%s: plugin not provisioned", TypeDecorator)
	}
	p.ensureShutdownWatch()
	return eng.Start(ctx)
}

// Stop closes the WASM runtime cleanly. Idempotent.
func (p *DecoratorPlugin) Stop(ctx context.Context) error {
	p.mu.Lock()
	p.stopped = true
	eng := p.engine
	unsub := p.unsubWatch
	p.unsubWatch = nil
	p.mu.Unlock()

	if unsub != nil {
		unsub()
	}
	p.watchWG.Wait()
	if eng == nil {
		return nil
	}
	return eng.Stop(ctx)
}

// Engine returns the underlying wazero Engine (for diagnostics/testing).
func (p *DecoratorPlugin) Engine() *Engine {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.engine
}

// Decorate inspects and optionally transforms link via the WASM guest while enforcing LinkMeta invariants.
func (p *DecoratorPlugin) Decorate(ctx context.Context, link contract.RawLink) (contract.RawLink, error) {
	p.mu.Lock()
	eng := p.engine
	cfg := p.cfg
	p.mu.Unlock()
	if eng == nil {
		return nil, fmt.Errorf("%s: plugin not provisioned", TypeDecorator)
	}
	p.ensureShutdownWatch()
	return protocol.DecorateLink(ctx, eng, link, protocol.DecoratorAdapterOptions{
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
		eng := p.engine
		p.mu.Unlock()
		if eng != nil {
			_ = eng.Stop(context.Background())
		}
	}()
}

// --- service.wasm ---

// ServicePlugin implements contract.ServicePlugin backed by a wazero WASM module.
type ServicePlugin struct {
	mu      sync.Mutex
	cfg     ServiceConfig
	codecs  []contract.ProtocolCodecPlugin
	logger  *slog.Logger
	host    contract.NetworkHost
	engine  *Engine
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

// NewService creates an unprovisioned service.wasm instance.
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
	eng := p.engine
	p.mu.Unlock()
	if eng != nil {
		eng.SetCompilationCache(engineCompilationCache(h))
	}
}

// Provision validates configuration and reads/verifies the .wasm module header without instantiating.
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
	cfg.WASMConfig.applyDefaults()
	if cfg.Kind == "" {
		cfg.Kind = "bridge.wasm"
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

	resolvedPath, wasmBytes, err := readAndValidateWasmFile(ctx, cfg.WasmFile)
	if err != nil {
		return fmt.Errorf("%s: %w", TypeService, err)
	}

	logger := ctx.Logger
	if logger == nil {
		logger = slog.Default()
	}

	eng, err := NewEngine(EngineOptions{
		Slot:       "service",
		PluginType: TypeService,
		InstanceID: ctx.InstanceID,
		NetworkID:  string(ctx.NetworkID),
		WasmPath:   resolvedPath,
		WasmBytes:  wasmBytes,
		Config:     cfg.WASMConfig,
		Logger:     logger,
	})
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.cfg = cfg
	p.codecs = slices.Clone(ctx.Codecs)
	p.logger = logger
	p.engine = eng
	h := p.host
	p.mu.Unlock()
	if h != nil {
		eng.SetCompilationCache(engineCompilationCache(h))
	}
	return nil
}

// Start compiles/instantiates the WASM module and publishes the service on NetworkHost.
func (p *ServicePlugin) Start(ctx context.Context) error {
	p.mu.Lock()
	if p.started {
		p.mu.Unlock()
		return nil
	}
	h := p.host
	eng := p.engine
	cfg := p.cfg
	codecs := slices.Clone(p.codecs)
	if h == nil {
		p.mu.Unlock()
		return errors.New("service.wasm: NetworkHost is not bound")
	}
	if eng == nil {
		p.mu.Unlock()
		return errors.New("service.wasm: plugin not provisioned")
	}
	runCtx, cancel := context.WithCancel(ctx)
	p.runCtx = runCtx
	p.cancel = cancel
	p.stopped = false
	p.mu.Unlock()

	if err := eng.Start(runCtx); err != nil {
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
		_ = eng.Stop(context.Background())
		return err
	}

	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		unpub()
		cancel()
		_ = eng.Stop(context.Background())
		return nil
	}
	p.unpublish = unpub
	p.started = true
	p.mu.Unlock()
	return nil
}

func (p *ServicePlugin) acceptChannel(_ context.Context, ch contract.Channel) {
	p.mu.Lock()
	if p.stopped || p.runCtx == nil || p.engine == nil {
		p.mu.Unlock()
		_ = ch.Reset(7)
		return
	}
	cfg := p.cfg
	runCtx := p.runCtx
	eng := p.engine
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

	protocol.ServeChannel(runCtx, eng, ch, handle, protocol.ServiceAdapterOptions{
		Delivery:        cfg.Delivery,
		DefaultProto:    defaultProto,
		ReadBufferBytes: cfg.ReadBufferBytes,
		Logger:          logger,
	})
}

// Stop unpublishes the service, closes active channels, waits for handlers, and shuts down the WASM runtime.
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
	eng := p.engine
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

	if eng != nil {
		return eng.Stop(ctx)
	}
	return nil
}

// Engine returns the underlying wazero Engine (for diagnostics/testing).
func (p *ServicePlugin) Engine() *Engine {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.engine
}
