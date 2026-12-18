package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/events"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
)

// EngineSnapshot is returned by EngineRuntime.Snapshot() and IPC GET /v1/status (01 §7.3).
type EngineSnapshot struct {
	Version   string            `json:"version"`
	StartedAt time.Time         `json:"started_at"`
	Profile   string            `json:"profile"`
	Networks  []NetworkSnapshot `json:"networks"`
}

// NetworkSnapshot describes the public runtime state of a single NetworkRuntime (01 §7.3).
type NetworkSnapshot struct {
	ID             model.NetworkID           `json:"id"`
	Local          model.PeerIdentity        `json:"local"`
	Sessions       []contract.SessionInfo    `json:"sessions"`
	Catalog        []model.ServiceDescriptor `json:"catalog"`
	LocalEndpoints []LocalEndpointInfo       `json:"local_endpoints"`
	PacketSockets  []PacketSocketSnapshot    `json:"packet_sockets,omitempty"`
	ServiceStats   []ServiceStatsSnapshot    `json:"service_stats,omitempty"`
}

// LocalEndpointInfo records a plugin-announced local listening endpoint.
type LocalEndpointInfo struct {
	PluginID string             `json:"plugin_id"`
	Name     string             `json:"name"`
	Endpoint model.EndpointDesc `json:"endpoint"`
}

// PacketSocketSnapshot records health and drop counters for a SharedPacketSocket.
type PacketSocketSnapshot struct {
	ID               string             `json:"id"`
	Local            model.EndpointDesc `json:"local"`
	DroppedUnmatched uint64             `json:"dropped_unmatched"`
	DroppedOverflow  uint64             `json:"dropped_overflow"`
}

// ServiceStatsSnapshot records optional numeric counters exposed by a service plugin
// implementing contract.PluginStatsProvider.
type ServiceStatsSnapshot struct {
	PluginID   string            `json:"plugin_id"`
	PluginType string            `json:"plugin_type"`
	Stats      map[string]uint64 `json:"stats"`
}

// EngineRuntime orchestrates 1..K isolated NetworkRuntime instances and process-wide shared state.
type EngineRuntime struct {
	Registry            *registry.Registry
	Networks            map[model.NetworkID]*NetworkRuntime
	Events              *events.EventBus
	Version             string
	Profile             string
	StartedAt           time.Time
	Logger              *slog.Logger
	OnFatalAuthRejected func(netID model.NetworkID, err error)

	rawLogger        *slog.Logger
	shutdownTimeout  time.Duration
	onLogLevelUpdate func(consoleLevel, fileLevel string) bool

	reloadMu    sync.Mutex
	currentLoad *config.LoadResult
	reloadGen   uint64

	stopping atomic.Bool

	mu          sync.Mutex
	running     bool
	stopped     bool
	runCtx      context.Context
	runCancel   context.CancelFunc
	attachments map[string]any
	networkList []*NetworkRuntime
}

// EngineOption configures an EngineRuntime.
type EngineOption func(*EngineRuntime)

// WithVersion sets the version string reported in EngineSnapshot.
func WithVersion(v string) EngineOption {
	return func(e *EngineRuntime) {
		e.Version = v
	}
}

// WithLogger sets the base slog.Logger for the EngineRuntime.
func WithLogger(l *slog.Logger) EngineOption {
	return func(e *EngineRuntime) {
		if l != nil {
			e.rawLogger = l
			e.Logger = events.ComponentLogger(l, "engine")
		}
	}
}

// WithFatalAuthHandler registers a callback invoked when all enabled upstreams fail with
// unauthorized beyond the retry threshold (exit code 4 hook).
func WithFatalAuthHandler(fn func(netID model.NetworkID, err error)) EngineOption {
	return func(e *EngineRuntime) {
		e.OnFatalAuthRejected = fn
	}
}

// WithLogLevelUpdater registers a callback invoked during Reload to apply updated console/file
// log levels dynamically, returning whether any active log level changed.
func WithLogLevelUpdater(fn func(consoleLevel, fileLevel string) bool) EngineOption {
	return func(e *EngineRuntime) {
		e.onLogLevelUpdate = fn
	}
}

// NewEmptyEngine creates an EngineRuntime without pre-loaded config networks (for programmatic setup).
func NewEmptyEngine(reg *registry.Registry, opts ...EngineOption) *EngineRuntime {
	if reg == nil {
		reg = registry.Default()
	}
	baseLog := slog.Default()
	e := &EngineRuntime{
		Registry:        reg,
		Networks:        make(map[model.NetworkID]*NetworkRuntime),
		Events:          events.NewBus(),
		Version:         "0.1.0",
		rawLogger:       baseLog,
		Logger:          events.ComponentLogger(baseLog, "engine"),
		shutdownTimeout: 5 * time.Second,
		attachments:     make(map[string]any),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}
	return e
}

// AddNetwork registers a NetworkRuntime on this EngineRuntime.
func (e *EngineRuntime) AddNetwork(rt *NetworkRuntime) error {
	if rt == nil {
		return errors.New("runtime: nil NetworkRuntime")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, exists := e.Networks[rt.ID]; exists {
		return fmt.Errorf("runtime: duplicate network %q", rt.ID)
	}
	rt.Engine = e
	rt.Events = e.Events
	e.Networks[rt.ID] = rt
	e.networkList = append(e.networkList, rt)
	return nil
}

// EngineAttachment returns process-scoped shared state under key, calling create once if absent.
func (e *EngineRuntime) EngineAttachment(key string, create func() any) any {
	e.mu.Lock()
	defer e.mu.Unlock()
	if v, ok := e.attachments[key]; ok {
		return v
	}
	if create == nil {
		return nil
	}
	v := create()
	e.attachments[key] = v
	return v
}

// NewEngine provisions all enabled networks in loadRes in exact 03 §6.1 order without opening ports.
func NewEngine(loadRes *config.LoadResult, reg *registry.Registry, opts ...EngineOption) (*EngineRuntime, error) {
	if loadRes == nil {
		return nil, errors.New("runtime: nil LoadResult")
	}
	if reg == nil {
		reg = registry.Default()
	}
	e := NewEmptyEngine(reg, opts...)
	e.Profile = loadRes.ProfilePath
	e.currentLoad = loadRes
	if st := loadRes.Root.Runtime.ShutdownTimeout.AsDuration(); st > 0 {
		e.shutdownTimeout = st
	}

	resolvePath := func(fp schema.FilePath) string {
		return loadRes.ResolvePath(fp)
	}

	for _, dn := range loadRes.Networks {
		if !dn.Config.IsEnabled() {
			continue
		}
		rt, err := e.provisionNetwork(dn, resolvePath)
		if err != nil {
			return nil, err
		}
		if err := e.AddNetwork(rt); err != nil {
			return nil, err
		}
	}
	return e, nil
}

func (e *EngineRuntime) provisionNetwork(dn config.DecodedNetwork, resolvePath func(schema.FilePath) string) (*NetworkRuntime, error) {
	netID := model.NetworkID(dn.Config.ID)
	baseLog := e.rawLogger
	if baseLog == nil {
		baseLog = slog.Default()
	}
	netLogger := events.NetworkLogger(baseLog, netID)
	rt := NewNetworkRuntime(NetworkRuntimeConfig{
		ID:                  netID,
		Engine:              e,
		Events:              e.Events,
		Logger:              netLogger,
		MuxSpec:             dn.Mux.Spec,
		MuxCfg:              dn.Mux.Config,
		PathSpec:            dn.PathPolicy.Spec,
		PathCfg:             dn.PathPolicy.Config,
		SessionIdleGrace:    dn.Config.Connection.SessionIdleGrace.AsDuration(),
		ConnectionCfg:       dn.Config.Connection,
		DecodeDialSpec:      makeDialSpecDecoder(e.Registry),
		DecodeLocalOptions:  makeLocalOptionsDecoder(e.Registry),
		OnFatalAuthRejected: e.OnFatalAuthRejected,
	})
	rt.DefaultOutbound = dn.Config.DefaultOutbound
	rt.decodedNet = dn
	rt.hasDecoded = true

	provision := func(dp config.DecodedPlugin, idx int, mountID string, codecs []contract.ProtocolCodecPlugin) (contract.Plugin, string, error) {
		inst := dp.Spec.NewPlugin()
		instID := resolveEnvelopeID(dp.Envelope, idx)
		if prov, ok := inst.(contract.Provisioner); ok {
			pctx := contract.ProvisionContext{
				Context:     context.Background(),
				NetworkID:   netID,
				InstanceID:  instID,
				MountID:     mountID,
				Codecs:      codecs,
				Logger:      withPluginLogger(netLogger, netID, dp.Spec.Type, instID),
				ResolvePath: resolvePath,
			}
			if err := prov.Provision(pctx, dp.Config); err != nil {
				return nil, "", err
			}
		}
		return inst, instID, nil
	}

	type boundPlugin struct {
		pluginType string
		id         string
		binder     contract.HostBinder
	}
	var hostBinders []boundPlugin
	trackBinder := func(pluginType, instID string, p any) {
		if hb, ok := p.(contract.HostBinder); ok {
			hostBinders = append(hostBinders, boundPlugin{pluginType: pluginType, id: instID, binder: hb})
		}
	}

	// Step 1: Provision in 03 §6.1 order:
	// outbounds -> auth -> codecs -> decorators -> discovery -> services -> inbounds[].transport
	for i, dp := range dn.Outbounds {
		inst, instID, err := provision(dp, i, "", nil)
		if err != nil {
			return nil, err
		}
		ob, ok := inst.(contract.OutboundPlugin)
		if !ok {
			return nil, fmt.Errorf("runtime: plugin %q does not implement OutboundPlugin", dp.Spec.Type)
		}
		rt.Outbounds[instID] = ob
		rt.orderedOutbound = append(rt.orderedOutbound, mountedOutbound{id: instID, dp: dp, plugin: ob})
		if rt.DefaultOutbound == "" {
			rt.DefaultOutbound = instID
		}
		trackBinder(dp.Spec.Type, instID, ob)
	}

	authInst, authID, err := provision(dn.Auth, 0, "", nil)
	if err != nil {
		return nil, err
	}
	authPlugin, ok := authInst.(contract.AuthenticatorPlugin)
	if !ok {
		return nil, fmt.Errorf("runtime: plugin %q does not implement AuthenticatorPlugin", dn.Auth.Spec.Type)
	}
	rt.Auth = authPlugin
	rt.authID = authID
	if tp, ok := authPlugin.(interface{ HandshakeTimeout() time.Duration }); ok {
		if d := tp.HandshakeTimeout(); d > 0 {
			rt.ConfirmTimeout = d
		}
	}
	trackBinder(dn.Auth.Spec.Type, authID, authPlugin)

	// Validate mux and path_policy configs with temporary instances if provided (03 §6.1).
	if dn.Mux.Spec.NewPlugin != nil {
		tmpMux := dn.Mux.Spec.NewPlugin()
		if prov, ok := tmpMux.(contract.Provisioner); ok {
			instID := resolveEnvelopeID(dn.Mux.Envelope, 0)
			pctx := contract.ProvisionContext{
				Context:     context.Background(),
				NetworkID:   netID,
				InstanceID:  instID,
				Logger:      withPluginLogger(netLogger, netID, dn.Mux.Spec.Type, instID),
				ResolvePath: resolvePath,
			}
			if err := prov.Provision(pctx, dn.Mux.Config); err != nil {
				return nil, err
			}
		}
	}
	if dn.PathPolicy.Spec.NewPlugin != nil {
		tmpPath := dn.PathPolicy.Spec.NewPlugin()
		if prov, ok := tmpPath.(contract.Provisioner); ok {
			instID := resolveEnvelopeID(dn.PathPolicy.Envelope, 0)
			pctx := contract.ProvisionContext{
				Context:     context.Background(),
				NetworkID:   netID,
				InstanceID:  instID,
				Logger:      withPluginLogger(netLogger, netID, dn.PathPolicy.Spec.Type, instID),
				ResolvePath: resolvePath,
			}
			if err := prov.Provision(pctx, dn.PathPolicy.Config); err != nil {
				return nil, err
			}
		}
	}

	// Provision codecs & services (codecs before services so services receive provisioned codecs).
	type pendingSvc struct {
		mount    config.ServiceMount
		dp       config.DecodedPlugin
		codecDPs []config.DecodedPlugin
		codecs   []contract.ProtocolCodecPlugin
	}
	pendingServices := make([]pendingSvc, 0, len(dn.Services))
	for _, ds := range dn.Services {
		var codecs []contract.ProtocolCodecPlugin
		for ci, cdp := range ds.Codecs {
			cInst, cID, err := provision(cdp, ci, ds.Mount.ID, nil)
			if err != nil {
				return nil, err
			}
			cp, ok := cInst.(contract.ProtocolCodecPlugin)
			if !ok {
				return nil, fmt.Errorf("runtime: plugin %q does not implement ProtocolCodecPlugin", cdp.Spec.Type)
			}
			codecs = append(codecs, cp)
			trackBinder(cdp.Spec.Type, cID, cp)
		}
		pendingServices = append(pendingServices, pendingSvc{
			mount:    ds.Mount,
			dp:       ds.Service,
			codecDPs: slices.Clone(ds.Codecs),
			codecs:   codecs,
		})
	}

	// Provision inbound decorators, discovery, services, then inbound transports.
	type pendingInbound struct {
		mount        config.InboundMount
		trDP         config.DecodedPlugin
		decoratorDPs []config.DecodedPlugin
		decorators   []contract.LinkDecoratorPlugin
	}
	pendingInbounds := make([]pendingInbound, 0, len(dn.Inbounds))
	for _, di := range dn.Inbounds {
		var decs []contract.LinkDecoratorPlugin
		for idx, ddp := range di.Decorators {
			dInst, dID, err := provision(ddp, idx, di.Mount.ID, nil)
			if err != nil {
				return nil, err
			}
			dec, ok := dInst.(contract.LinkDecoratorPlugin)
			if !ok {
				return nil, fmt.Errorf("runtime: plugin %q does not implement LinkDecoratorPlugin", ddp.Spec.Type)
			}
			decs = append(decs, dec)
			trackBinder(ddp.Spec.Type, dID, dec)
		}
		pendingInbounds = append(pendingInbounds, pendingInbound{
			mount:        di.Mount,
			trDP:         di.Transport,
			decoratorDPs: slices.Clone(di.Decorators),
			decorators:   decs,
		})
	}

	for i, ddp := range dn.Discovery {
		inst, instID, err := provision(ddp, i, "", nil)
		if err != nil {
			return nil, err
		}
		disc, ok := inst.(contract.DiscoveryPlugin)
		if !ok {
			return nil, fmt.Errorf("runtime: plugin %q does not implement DiscoveryPlugin", ddp.Spec.Type)
		}
		rt.Discovery = append(rt.Discovery, mountedDiscovery{id: instID, dp: ddp, plugin: disc})
		trackBinder(ddp.Spec.Type, instID, disc)
		if cp, ok := disc.(contract.ConnectorProvider); ok {
			for _, cs := range ddp.Spec.Connectors {
				if conn, ok := cp.Connector(cs.HandlerType); ok {
					rt.Connectors[cs.HandlerType] = conn
				}
			}
		}
	}

	for i, ps := range pendingServices {
		sInst, sID, err := provision(ps.dp, i, ps.mount.ID, ps.codecs)
		if err != nil {
			return nil, err
		}
		sp, ok := sInst.(contract.ServicePlugin)
		if !ok {
			return nil, fmt.Errorf("runtime: plugin %q does not implement ServicePlugin", ps.dp.Spec.Type)
		}
		rt.Services = append(rt.Services, mountedService{
			id:        ps.mount.ID,
			pluginID:  sID,
			mount:     ps.mount,
			serviceDP: ps.dp,
			codecDPs:  ps.codecDPs,
			service:   sp,
			codecs:    ps.codecs,
		})
		trackBinder(ps.dp.Spec.Type, sID, sp)
	}

	for i, pi := range pendingInbounds {
		tInst, tID, err := provision(pi.trDP, i, pi.mount.ID, nil)
		if err != nil {
			return nil, err
		}
		ln, ok := tInst.(contract.TransportListener)
		if !ok {
			return nil, fmt.Errorf("runtime: plugin %q does not implement TransportListener", pi.trDP.Spec.Type)
		}
		rt.Inbounds = append(rt.Inbounds, &mountedInbound{
			id:           pi.mount.ID,
			mount:        pi.mount,
			transportDP:  pi.trDP,
			decoratorDPs: pi.decoratorDPs,
			tags:         slices.Clone(pi.mount.Tags),
			listener:     ln,
			decorators:   pi.decorators,
		})
		trackBinder(pi.trDP.Spec.Type, tID, ln)
	}

	// Provision outbound decorators for Upstreams[].BootstrapCandidates and DialProfiles.
	for _, du := range dn.Upstreams {
		pu := provisionedUpstream{
			ID:                  du.Mount.ID,
			TargetNode:          model.NodeID(du.Mount.TargetNode),
			ReconnectBackoffMin: du.Mount.ReconnectBackoffMin.AsDuration(),
			ReconnectBackoffMax: du.Mount.ReconnectBackoffMax.AsDuration(),
			Bootstrap:           make([]provisionedCandidate, 0, len(du.Candidates)),
		}
		for _, dc := range du.Candidates {
			decs := make([]contract.LinkDecoratorPlugin, 0, len(dc.Decorators))
			for dIdx, decDP := range dc.Decorators {
				dInst, dID, err := provision(decDP, dIdx, du.Mount.ID+"/"+dc.Mount.ID, nil)
				if err != nil {
					return nil, err
				}
				dec, ok := dInst.(contract.LinkDecoratorPlugin)
				if !ok {
					return nil, fmt.Errorf("runtime: plugin %q does not implement LinkDecoratorPlugin", decDP.Spec.Type)
				}
				decs = append(decs, dec)
				trackBinder(decDP.Spec.Type, dID, dec)
			}
			pu.Bootstrap = append(pu.Bootstrap, provisionedCandidate{
				ID:           dc.Mount.ID,
				HandlerType:  dc.Mount.HandlerType,
				Priority:     dc.Mount.Priority,
				IsRelay:      dc.Mount.IsRelay,
				CostWeight:   dc.Mount.CostWeight,
				Tags:         slices.Clone(dc.Mount.Tags),
				DialSpec:     dc.DialSpec,
				LocalOptions: dc.LocalOptions,
				Decorators:   decs,
			})
		}
		rt.Upstreams = append(rt.Upstreams, pu)
	}

	for pi, ddp := range dn.DialProfiles {
		decs := make([]contract.LinkDecoratorPlugin, 0, len(ddp.Decorators))
		for dIdx, decDP := range ddp.Decorators {
			mountID := ddp.Profile.ID
			if mountID == "" {
				mountID = fmt.Sprintf("dial_profile#%d", pi)
			}
			dInst, dID, err := provision(decDP, dIdx, mountID, nil)
			if err != nil {
				return nil, err
			}
			dec, ok := dInst.(contract.LinkDecoratorPlugin)
			if !ok {
				return nil, fmt.Errorf("runtime: plugin %q does not implement LinkDecoratorPlugin", decDP.Spec.Type)
			}
			decs = append(decs, dec)
			trackBinder(decDP.Spec.Type, dID, dec)
		}
		rt.DialProfiles = append(rt.DialProfiles, provisionedDialProfile{
			Profile:      ddp.Profile,
			LocalOptions: ddp.LocalOptions,
			Decorators:   decs,
		})
	}

	// Transport Connector instances: one dedicated instance per registered transport type
	// with Connectors, skipping Provision, calling BindNetworkHost (03 §4.2).
	for _, trSpec := range e.Registry.ByCategory(contract.CategoryTransport) {
		if len(trSpec.Connectors) == 0 {
			continue
		}
		connInst := trSpec.NewPlugin()
		rt.transportConns = append(rt.transportConns, connInst)
		trackBinder(trSpec.Type, trSpec.Type, connInst)
		if cp, ok := connInst.(contract.ConnectorProvider); ok {
			for _, cs := range trSpec.Connectors {
				if conn, ok := cp.Connector(cs.HandlerType); ok {
					rt.Connectors[cs.HandlerType] = conn
				}
			}
		}
	}

	// Step 3: BindNetworkHost on all HostBinder implementations.
	for _, bp := range hostBinders {
		bp.binder.BindNetworkHost(rt.newBoundHost(bp.pluginType, bp.id))
	}

	// Record packet socket configs for Start() creation after outbounds start.
	rt.packetSocketMounts = slices.Clone(dn.Config.PacketSockets)
	return rt, nil
}

// Start starts all networks in order, rolling back previously started networks on failure.
func (e *EngineRuntime) Start(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	e.mu.Lock()
	nets := slices.Clone(e.networkList)
	e.StartedAt = time.Now()
	runCtx, runCancel := context.WithCancel(ctx)
	e.runCtx = runCtx
	e.runCancel = runCancel
	e.running = true
	e.stopped = false
	e.mu.Unlock()
	e.stopping.Store(false)

	if e.Logger != nil {
		e.Logger.Info("engine starting", "networks", len(nets))
	}

	var started []*NetworkRuntime
	for _, rt := range nets {
		if err := rt.Start(runCtx); err != nil {
			if e.Logger != nil {
				e.Logger.Error("engine failed to start network", "network_id", rt.ID, "err", err)
			}
			for i := len(started) - 1; i >= 0; i-- {
				_ = started[i].Stop(context.Background())
			}
			runCancel()
			e.mu.Lock()
			e.running = false
			e.mu.Unlock()
			return err
		}
		started = append(started, rt)
	}
	if e.Logger != nil {
		e.Logger.Info("engine started", "networks", len(nets))
	}
	return nil
}

// Stop gracefully stops all networks in reverse order within shutdownTimeout, then closes EventBus.
func (e *EngineRuntime) Stop(ctx context.Context) error {
	e.stopping.Store(true)
	e.reloadMu.Lock()
	e.mu.Lock()
	st := e.shutdownTimeout
	e.running = false
	e.stopped = true
	runCancel := e.runCancel
	nets := slices.Clone(e.networkList)
	e.mu.Unlock()
	e.reloadMu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && st > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, st)
		defer cancel()
	}

	if e.Logger != nil {
		e.Logger.Info("engine stopping", "networks", len(nets))
	}

	var firstErr error
	for i := len(nets) - 1; i >= 0; i-- {
		if err := nets[i].Stop(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if runCancel != nil {
		runCancel()
	}
	if e.Events != nil {
		e.Events.Close()
	}
	if e.Logger != nil {
		e.Logger.Info("engine stopped")
	}
	return firstErr
}

// Snapshot returns a secret-free status snapshot across all networks (01 §7.3).
func (e *EngineRuntime) Snapshot() EngineSnapshot {
	e.mu.Lock()
	nets := slices.Clone(e.networkList)
	startedAt := e.StartedAt
	version := e.Version
	profile := e.Profile
	e.mu.Unlock()

	snaps := make([]NetworkSnapshot, 0, len(nets))
	for _, rt := range nets {
		snaps = append(snaps, rt.Snapshot())
	}
	return EngineSnapshot{
		Version:   version,
		StartedAt: startedAt,
		Profile:   profile,
		Networks:  snaps,
	}
}

func makeDialSpecDecoder(reg *registry.Registry) func(handlerType string, raw json.RawMessage) (any, error) {
	if reg == nil {
		return nil
	}
	return func(handlerType string, raw json.RawMessage) (any, error) {
		_, connSpec, ok := reg.Connector(handlerType)
		if !ok {
			return nil, fmt.Errorf("runtime: no connector registered for %q", handlerType)
		}
		if connSpec.NewDialSpec == nil {
			return nil, nil
		}
		ds := connSpec.NewDialSpec()
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			trimmed = []byte("{}")
		}
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(ds); err != nil {
			return nil, err
		}
		var trailing any
		if err := dec.Decode(&trailing); err == nil {
			return nil, errors.New("runtime: trailing JSON token in dial spec")
		}
		if v, ok := ds.(contract.Validator); ok {
			if err := v.Validate(); err != nil {
				return nil, err
			}
		}
		return ds, nil
	}
}

func makeLocalOptionsDecoder(reg *registry.Registry) func(handlerType string, raw json.RawMessage) (any, error) {
	if reg == nil {
		return nil
	}
	return func(handlerType string, raw json.RawMessage) (any, error) {
		_, connSpec, ok := reg.Connector(handlerType)
		if !ok {
			return nil, fmt.Errorf("runtime: no connector registered for %q", handlerType)
		}
		if connSpec.NewLocalOptions == nil {
			return nil, nil
		}
		lo := connSpec.NewLocalOptions()
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
			dec := json.NewDecoder(bytes.NewReader(trimmed))
			dec.DisallowUnknownFields()
			if err := dec.Decode(lo); err != nil {
				return nil, err
			}
			var trailing any
			if err := dec.Decode(&trailing); err == nil {
				return nil, errors.New("runtime: trailing JSON token in local_options")
			}
		}
		if v, ok := lo.(contract.Validator); ok {
			if err := v.Validate(); err != nil {
				return nil, err
			}
		}
		return lo, nil
	}
}

