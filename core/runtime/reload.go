package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/control"
	"ConnectWithMe/core/events"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
)

const revokedGoingAwayTimeout = 500 * time.Millisecond

// ErrReloadRejected indicates that a configuration reload failed pre-flight validation or
// provisioning and was atomically rejected with zero mutation to live runtime state.
var ErrReloadRejected = errors.New("runtime: config reload rejected during pre-check")

// ReloadGeneration returns the monotonic count of successfully committed live reloads.
func (e *EngineRuntime) ReloadGeneration() uint64 {
	e.reloadMu.Lock()
	defer e.reloadMu.Unlock()
	return e.reloadGen
}

// Reload atomically validates, pre-provisions, and reconciles newLoad onto the running engine (07 §2.4).
// Any pre-flight or provisioning failure leaves existing networks, listeners, and sessions completely untouched.
func (e *EngineRuntime) Reload(ctx context.Context, newLoad *config.LoadResult, reason string) (contract.ConfigReloadedEvent, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if reason == "" {
		reason = "api"
	}
	if e.stopping.Load() {
		return contract.ConfigReloadedEvent{}, contract.ErrClosed
	}

	e.reloadMu.Lock()
	defer e.reloadMu.Unlock()

	e.mu.Lock()
	stopped := e.stopped
	running := e.running
	engineRunCtx := e.runCtx
	existingNets := make(map[model.NetworkID]*NetworkRuntime, len(e.Networks))
	existingOrder := make([]model.NetworkID, 0, len(e.networkList))
	for _, rt := range e.networkList {
		existingNets[rt.ID] = rt
		existingOrder = append(existingOrder, rt.ID)
	}
	e.mu.Unlock()

	if e.stopping.Load() || stopped {
		return contract.ConfigReloadedEvent{}, contract.ErrClosed
	}
	if engineRunCtx == nil {
		engineRunCtx = context.Background()
	}

	emitFailed := func(err error) {
		if e.Logger != nil {
			e.Logger.Error("config reload failed", "reason", reason, "err", err)
		}
		if e.Events != nil {
			e.Events.Publish(contract.RuntimeEvent{
				Type: contract.EventConfigReloadFailed,
				Time: time.Now(),
				Data: contract.ConfigReloadFailedEvent{
					Reason: reason,
					Error:  err.Error(),
				},
			})
		}
	}

	if newLoad == nil {
		err := fmt.Errorf("%w: nil LoadResult", ErrReloadRejected)
		emitFailed(err)
		return contract.ConfigReloadedEvent{}, err
	}

	if e.Logger != nil {
		e.Logger.Info("config reload started", "reason", reason)
	}

	oldLoad := e.currentLoad
	resolvePath := func(fp schema.FilePath) string {
		return newLoad.ResolvePath(fp)
	}

	// Build enabled target networks map in config order.
	newNets := make(map[model.NetworkID]config.DecodedNetwork, len(newLoad.Networks))
	newOrder := make([]model.NetworkID, 0, len(newLoad.Networks))
	for _, dn := range newLoad.Networks {
		if !dn.Config.IsEnabled() {
			continue
		}
		id := model.NetworkID(dn.Config.ID)
		newNets[id] = dn
		newOrder = append(newOrder, id)
	}

	// =========================================================================
	// Stage 1: Global pre-flight validation & zero-side-effect staging.
	// =========================================================================
	var removedIDs []model.NetworkID
	for _, id := range existingOrder {
		if _, ok := newNets[id]; !ok {
			removedIDs = append(removedIDs, id)
		}
	}

	var addedRTs []*NetworkRuntime
	keptPlans := make(map[model.NetworkID]*stagedNetworkPlan)
	var keptIDs []model.NetworkID

	for _, id := range newOrder {
		dn := newNets[id]
		oldRT, exists := existingNets[id]
		if !exists {
			rt, err := e.provisionNetwork(dn, resolvePath)
			if err != nil {
				rej := fmt.Errorf("%w: provision added network %q: %w", ErrReloadRejected, id, err)
				emitFailed(rej)
				return contract.ConfigReloadedEvent{}, rej
			}
			addedRTs = append(addedRTs, rt)
			continue
		}
		plan, err := e.stageKeptNetwork(oldRT, dn, resolvePath)
		if err != nil {
			rej := fmt.Errorf("%w: stage network %q: %w", ErrReloadRejected, id, err)
			emitFailed(rej)
			return contract.ConfigReloadedEvent{}, rej
		}
		keptPlans[id] = plan
		keptIDs = append(keptIDs, id)
	}

	// =========================================================================
	// Stage 2: Apply changes in dependency order with zero disruption to healthy sessions.
	// =========================================================================
	report := contract.ConfigReloadedEvent{
		Reason: reason,
	}

	// 2.0 Global engine parameters.
	e.mu.Lock()
	if st := newLoad.Root.Runtime.ShutdownTimeout.AsDuration(); st > 0 {
		e.shutdownTimeout = st
	}
	if newLoad.ProfilePath != "" {
		e.Profile = newLoad.ProfilePath
	}
	e.mu.Unlock()

	// 2.1 Remove deleted networks (reverse order).
	for i := len(removedIDs) - 1; i >= 0; i-- {
		id := removedIDs[i]
		oldRT := existingNets[id]
		if running {
			_ = oldRT.Stop(ctx)
		}
		e.removeNetwork(id)
		report.NetworksRemoved = append(report.NetworksRemoved, string(id))
	}

	// 2.2 Reconcile kept networks (restart or in-place update).
	for _, id := range keptIDs {
		plan := keptPlans[id]
		oldRT := existingNets[id]

		if plan.restart {
			if err := e.replaceNetwork(ctx, engineRunCtx, running, oldRT, plan.replacementRT); err != nil {
				emitFailed(err)
				return contract.ConfigReloadedEvent{}, err
			}
			report.NetworksRestarted = append(report.NetworksRestarted, string(id))
			continue
		}

		updated, restarted, revoked, err := e.applyKeptNetworkPlan(ctx, engineRunCtx, running, oldRT, plan, resolvePath)
		if err != nil {
			emitFailed(err)
			return contract.ConfigReloadedEvent{}, err
		}
		if restarted {
			report.NetworksRestarted = append(report.NetworksRestarted, string(id))
		} else if updated {
			report.NetworksUpdated = append(report.NetworksUpdated, string(id))
		}
		report.RevokedPeers = append(report.RevokedPeers, revoked...)
	}

	// 2.3 Add and start newly added networks.
	for _, rt := range addedRTs {
		if err := e.AddNetwork(rt); err != nil {
			emitFailed(err)
			return contract.ConfigReloadedEvent{}, err
		}
		if running {
			if err := rt.Start(engineRunCtx); err != nil {
				e.removeNetwork(rt.ID)
				emitFailed(err)
				return contract.ConfigReloadedEvent{}, err
			}
		}
		report.NetworksAdded = append(report.NetworksAdded, string(rt.ID))
	}

	// 2.4 Apply dynamic log level updates.
	if e.onLogLevelUpdate != nil {
		report.LogLevelChanged = e.onLogLevelUpdate(
			newLoad.Root.Runtime.Console.Level,
			newLoad.Root.Runtime.LogFile.Level,
		)
	} else if oldLoad != nil {
		report.LogLevelChanged =
			oldLoad.Root.Runtime.Console.Level != newLoad.Root.Runtime.Console.Level ||
				oldLoad.Root.Runtime.LogFile.Level != newLoad.Root.Runtime.LogFile.Level
	}

	// =========================================================================
	// Stage 3: Commit and notify.
	// =========================================================================
	e.currentLoad = newLoad
	e.reloadGen++
	report.Generation = e.reloadGen

	slices.Sort(report.NetworksAdded)
	slices.Sort(report.NetworksRemoved)
	slices.Sort(report.NetworksRestarted)
	slices.Sort(report.NetworksUpdated)
	slices.Sort(report.RevokedPeers)

	if e.Events != nil {
		e.Events.Publish(contract.RuntimeEvent{
			Type: contract.EventConfigReloaded,
			Time: time.Now(),
			Data: report,
		})
	}
	if e.Logger != nil {
		e.Logger.Info("config reload succeeded",
			"generation", report.Generation,
			"reason", report.Reason,
			"networks_added", len(report.NetworksAdded),
			"networks_removed", len(report.NetworksRemoved),
			"networks_restarted", len(report.NetworksRestarted),
			"networks_updated", len(report.NetworksUpdated),
			"revoked_peers", len(report.RevokedPeers),
			"log_level_changed", report.LogLevelChanged)
	}
	return report, nil
}

func (e *EngineRuntime) removeNetwork(id model.NetworkID) {
	e.mu.Lock()
	delete(e.Networks, id)
	for i, rt := range e.networkList {
		if rt.ID == id {
			e.networkList = append(e.networkList[:i], e.networkList[i+1:]...)
			break
		}
	}
	e.mu.Unlock()
}

func (e *EngineRuntime) replaceNetwork(ctx, engineRunCtx context.Context, running bool, oldRT, newRT *NetworkRuntime) error {
	if running {
		_ = oldRT.Stop(ctx)
	}
	e.mu.Lock()
	newRT.Engine = e
	newRT.Events = e.Events
	e.Networks[newRT.ID] = newRT
	replaced := false
	for i, cur := range e.networkList {
		if cur.ID == newRT.ID {
			e.networkList[i] = newRT
			replaced = true
			break
		}
	}
	if !replaced {
		e.networkList = append(e.networkList, newRT)
	}
	e.mu.Unlock()

	if running {
		if err := newRT.Start(engineRunCtx); err != nil {
			return fmt.Errorf("runtime: start restarted network %q: %w", newRT.ID, err)
		}
	}
	return nil
}

type componentAction uint8

const (
	actionKeep componentAction = iota + 1
	actionReload
	actionReplace
	actionAdd
)

type stagedOutbound struct {
	id         string
	dp         config.DecodedPlugin
	action     componentAction
	oldPlugin  contract.OutboundPlugin
	newPlugin  contract.OutboundPlugin
	needBinder bool
}

type inboundDecMode uint8

const (
	inboundDecKeep inboundDecMode = iota + 1
	inboundDecReloadInPlace
	inboundDecSwapChain
)

type stagedInbound struct {
	id            string
	mount         config.InboundMount
	transportDP   config.DecodedPlugin
	decoratorDPs  []config.DecodedPlugin
	action        componentAction
	oldInbound    *mountedInbound
	decMode       inboundDecMode
	newListener   contract.TransportListener
	newListenerID string
	newDecorators []stagedPluginWithID
}

type stagedPluginWithID struct {
	pluginType string
	id         string
	plugin     contract.Plugin
}

type stagedDiscovery struct {
	id        string
	dp        config.DecodedPlugin
	action    componentAction
	oldEntry  mountedDiscovery
	newPlugin contract.DiscoveryPlugin
}

type stagedService struct {
	mountID       string
	pluginID      string
	mount         config.ServiceMount
	serviceDP     config.DecodedPlugin
	codecDPs      []config.DecodedPlugin
	action        componentAction
	oldEntry      mountedService
	newService    contract.ServicePlugin
	newCodecs     []contract.ProtocolCodecPlugin
	newCodecBinds []stagedPluginWithID
}

type stagedNetworkPlan struct {
	newDN          config.DecodedNetwork
	restart        bool
	replacementRT  *NetworkRuntime
	outbounds      []stagedOutbound
	removedOutIDs  []string
	rebuiltSockets map[string]bool
	removedSockets map[string]bool
	addedSockets   []config.PacketSocketMount
	inbounds       []stagedInbound
	removedInb     []*mountedInbound
	discovery      []stagedDiscovery
	removedDisc    []mountedDiscovery
	services       []stagedService
	removedSvc     []mountedService
	upstreams           []provisionedUpstream
	upstreamBinds       []stagedPluginWithID
	upstreamsChanged    bool
	dialProfiles        []provisionedDialProfile
	profileBinds        []stagedPluginWithID
	dialProfilesChanged bool
	connCfgChanged      bool
}

func (e *EngineRuntime) stageKeptNetwork(
	rt *NetworkRuntime,
	newDN config.DecodedNetwork,
	resolvePath func(schema.FilePath) string,
) (*stagedNetworkPlan, error) {
	netID := rt.ID
	netLogger := rt.Logger

	provisionOne := func(dp config.DecodedPlugin, idx int, mountID string, codecs []contract.ProtocolCodecPlugin) (contract.Plugin, string, error) {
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

	// 1. Pre-check Auth without mutating live rt.Auth.
	probeAuthInst, _, err := provisionOne(newDN.Auth, 0, "", nil)
	if err != nil {
		return nil, fmt.Errorf("auth provision check: %w", err)
	}
	probeAuth, ok := probeAuthInst.(contract.AuthenticatorPlugin)
	if !ok {
		return nil, fmt.Errorf("plugin %q does not implement AuthenticatorPlugin", newDN.Auth.Spec.Type)
	}

	needsRestart := false
	if rt.Auth == nil || rt.Auth.Type() != newDN.Auth.Spec.Type {
		needsRestart = true
	} else if probeAuth.LocalIdentity().NodeID != rt.Auth.LocalIdentity().NodeID {
		needsRestart = true
	} else if _, reloadable := rt.Auth.(contract.Reloadable); !reloadable {
		if !rt.hasDecoded || !canonicalConfigEqual(rt.decodedNet.Auth.Config, newDN.Auth.Config) || hasNonEmptyFilePath(newDN.Auth.Config) {
			needsRestart = true
		}
	}

	if needsRestart {
		newRT, err := e.provisionNetwork(newDN, resolvePath)
		if err != nil {
			return nil, err
		}
		return &stagedNetworkPlan{
			newDN:         newDN,
			restart:       true,
			replacementRT: newRT,
		}, nil
	}

	// 2. Pre-check Mux and PathPolicy configs with temporary instances.
	if newDN.Mux.Spec.NewPlugin != nil {
		if _, _, err := provisionOne(newDN.Mux, 0, "", nil); err != nil {
			return nil, fmt.Errorf("mux provision check: %w", err)
		}
	}
	if newDN.PathPolicy.Spec.NewPlugin != nil {
		if _, _, err := provisionOne(newDN.PathPolicy, 0, "", nil); err != nil {
			return nil, fmt.Errorf("path_policy provision check: %w", err)
		}
	}

	plan := &stagedNetworkPlan{
		newDN:          newDN,
		rebuiltSockets: make(map[string]bool),
		removedSockets: make(map[string]bool),
	}

	rt.mu.RLock()
	oldOutbounds := slices.Clone(rt.orderedOutbound)
	oldSockets := slices.Clone(rt.packetSocketMounts)
	oldDefaultOut := rt.DefaultOutbound
	oldInbounds := slices.Clone(rt.Inbounds)
	oldDiscovery := slices.Clone(rt.Discovery)
	oldServices := slices.Clone(rt.Services)
	rt.mu.RUnlock()

	// 3. Stage Outbounds.
	oldOutByID := make(map[string]mountedOutbound, len(oldOutbounds))
	for _, ob := range oldOutbounds {
		oldOutByID[ob.id] = ob
	}
	replacedOutIDs := make(map[string]bool)
	seenNewOutIDs := make(map[string]bool)

	for i, dp := range newDN.Outbounds {
		id := resolveEnvelopeID(dp.Envelope, i)
		seenNewOutIDs[id] = true
		oldOb, existed := oldOutByID[id]
		if existed && oldOb.plugin != nil && oldOb.plugin.Type() == dp.Spec.Type {
			if pluginConfigEqual(oldOb.dp, dp) && !mustReloadExternalFile(oldOb.plugin, dp) {
				plan.outbounds = append(plan.outbounds, stagedOutbound{
					id:        id,
					dp:        dp,
					action:    actionKeep,
					oldPlugin: oldOb.plugin,
				})
				continue
			}
			if _, reloadable := oldOb.plugin.(contract.Reloadable); reloadable {
				if _, _, err := provisionOne(dp, i, "", nil); err != nil {
					return nil, fmt.Errorf("outbound %q reload check: %w", id, err)
				}
				plan.outbounds = append(plan.outbounds, stagedOutbound{
					id:        id,
					dp:        dp,
					action:    actionReload,
					oldPlugin: oldOb.plugin,
				})
				continue
			}
		}

		inst, _, err := provisionOne(dp, i, "", nil)
		if err != nil {
			return nil, fmt.Errorf("outbound %q provision: %w", id, err)
		}
		ob, ok := inst.(contract.OutboundPlugin)
		if !ok {
			return nil, fmt.Errorf("plugin %q does not implement OutboundPlugin", dp.Spec.Type)
		}
		act := actionAdd
		if existed {
			act = actionReplace
			replacedOutIDs[id] = true
		}
		plan.outbounds = append(plan.outbounds, stagedOutbound{
			id:         id,
			dp:         dp,
			action:     act,
			oldPlugin:  oldOb.plugin,
			newPlugin:  ob,
			needBinder: true,
		})
	}
	for _, oldOb := range oldOutbounds {
		if !seenNewOutIDs[oldOb.id] {
			plan.removedOutIDs = append(plan.removedOutIDs, oldOb.id)
			replacedOutIDs[oldOb.id] = true
		}
	}

	// 4. Diff PacketSockets.
	newDefaultOut := newDN.Config.DefaultOutbound
	if newDefaultOut == "" && len(plan.outbounds) > 0 {
		newDefaultOut = plan.outbounds[0].id
	}
	oldSockByID := make(map[string]config.PacketSocketMount)
	for _, s := range oldSockets {
		if s.IsEnabled() {
			oldSockByID[s.ID] = s
		}
	}
	seenNewSockIDs := make(map[string]bool)
	for _, s := range newDN.Config.PacketSockets {
		if !s.IsEnabled() {
			continue
		}
		seenNewSockIDs[s.ID] = true
		newObID := s.Outbound
		if newObID == "" {
			newObID = newDefaultOut
		}
		oldS, existed := oldSockByID[s.ID]
		if !existed {
			plan.addedSockets = append(plan.addedSockets, s)
			continue
		}
		oldObID := oldS.Outbound
		if oldObID == "" {
			oldObID = oldDefaultOut
		}
		if oldS.Bind != s.Bind || oldObID != newObID || replacedOutIDs[newObID] {
			plan.rebuiltSockets[s.ID] = true
			plan.addedSockets = append(plan.addedSockets, s)
		}
	}
	for id := range oldSockByID {
		if !seenNewSockIDs[id] {
			plan.removedSockets[id] = true
		}
	}

	// 5. Stage Inbounds and Decorators.
	oldInbByID := make(map[string]*mountedInbound, len(oldInbounds))
	for _, inb := range oldInbounds {
		oldInbByID[inb.id] = inb
	}
	seenNewInbIDs := make(map[string]bool)
	for i, di := range newDN.Inbounds {
		id := di.Mount.ID
		seenNewInbIDs[id] = true
		oldInb, existed := oldInbByID[id]

		socketTouched := false
		if srp, ok := di.Transport.Config.(contract.SocketRefProvider); ok {
			for _, sid := range srp.ReferencedSockets() {
				if plan.rebuiltSockets[sid] || plan.removedSockets[sid] {
					socketTouched = true
					break
				}
			}
		}

		transportUnchanged := existed && !socketTouched &&
			oldInb.listener != nil &&
			oldInb.listener.Type() == di.Transport.Spec.Type &&
			pluginConfigEqual(oldInb.transportDP, di.Transport) &&
			!mustReloadExternalFile(oldInb.listener, di.Transport)

		if transportUnchanged {
			// Listener stays live! Determine whether decorators can be kept/reloaded in place or swapped.
			canInPlace := len(oldInb.decorators) == len(di.Decorators)
			anyDecChanged := false
			if canInPlace {
				for idx, ddp := range di.Decorators {
					oldDec := oldInb.decorators[idx]
					if oldDec == nil || oldDec.Type() != ddp.Spec.Type {
						canInPlace = false
						break
					}
					var oldDP config.DecodedPlugin
					if idx < len(oldInb.decoratorDPs) {
						oldDP = oldInb.decoratorDPs[idx]
					}
					if !pluginConfigEqual(oldDP, ddp) || mustReloadExternalFile(oldDec, ddp) {
						anyDecChanged = true
						if _, reloadable := oldDec.(contract.Reloadable); !reloadable {
							canInPlace = false
							break
						}
						// Pre-validate reloadable decorator without mutating live instance.
						if _, _, err := provisionOne(ddp, idx, id, nil); err != nil {
							return nil, fmt.Errorf("inbound %q decorator[%d] reload check: %w", id, idx, err)
						}
					}
				}
			}

			si := stagedInbound{
				id:           id,
				mount:        di.Mount,
				transportDP:  di.Transport,
				decoratorDPs: slices.Clone(di.Decorators),
				action:       actionKeep,
				oldInbound:   oldInb,
			}
			if canInPlace {
				if anyDecChanged {
					si.decMode = inboundDecReloadInPlace
				} else {
					si.decMode = inboundDecKeep
				}
			} else {
				si.decMode = inboundDecSwapChain
				for idx, ddp := range di.Decorators {
					dInst, dID, err := provisionOne(ddp, idx, id, nil)
					if err != nil {
						return nil, fmt.Errorf("inbound %q decorator[%d] provision: %w", id, idx, err)
					}
					if _, ok := dInst.(contract.LinkDecoratorPlugin); !ok {
						return nil, fmt.Errorf("plugin %q does not implement LinkDecoratorPlugin", ddp.Spec.Type)
					}
					si.newDecorators = append(si.newDecorators, stagedPluginWithID{
						pluginType: ddp.Spec.Type,
						id:         dID,
						plugin:     dInst,
					})
				}
			}
			plan.inbounds = append(plan.inbounds, si)
			continue
		}

		// Added or transport changed -> stage full new listener + decorator chain.
		var newDecs []stagedPluginWithID
		for idx, ddp := range di.Decorators {
			dInst, dID, err := provisionOne(ddp, idx, id, nil)
			if err != nil {
				return nil, fmt.Errorf("inbound %q decorator[%d] provision: %w", id, idx, err)
			}
			if _, ok := dInst.(contract.LinkDecoratorPlugin); !ok {
				return nil, fmt.Errorf("plugin %q does not implement LinkDecoratorPlugin", ddp.Spec.Type)
			}
			newDecs = append(newDecs, stagedPluginWithID{
				pluginType: ddp.Spec.Type,
				id:         dID,
				plugin:     dInst,
			})
		}
		tInst, tID, err := provisionOne(di.Transport, i, id, nil)
		if err != nil {
			return nil, fmt.Errorf("inbound %q transport provision: %w", id, err)
		}
		ln, ok := tInst.(contract.TransportListener)
		if !ok {
			return nil, fmt.Errorf("plugin %q does not implement TransportListener", di.Transport.Spec.Type)
		}
		act := actionAdd
		if existed {
			act = actionReplace
		}
		plan.inbounds = append(plan.inbounds, stagedInbound{
			id:            id,
			mount:         di.Mount,
			transportDP:   di.Transport,
			decoratorDPs:  slices.Clone(di.Decorators),
			action:        act,
			oldInbound:    oldInb,
			newListener:   ln,
			newListenerID: tID,
			newDecorators: newDecs,
		})
	}
	for _, oldInb := range oldInbounds {
		if !seenNewInbIDs[oldInb.id] {
			plan.removedInb = append(plan.removedInb, oldInb)
		}
	}

	// 6. Stage Discovery.
	oldDiscByID := make(map[string]mountedDiscovery, len(oldDiscovery))
	for _, d := range oldDiscovery {
		oldDiscByID[d.id] = d
	}
	seenNewDiscIDs := make(map[string]bool)
	for i, ddp := range newDN.Discovery {
		id := resolveEnvelopeID(ddp.Envelope, i)
		seenNewDiscIDs[id] = true
		oldD, existed := oldDiscByID[id]

		socketTouched := false
		if srp, ok := ddp.Config.(contract.SocketRefProvider); ok {
			for _, sid := range srp.ReferencedSockets() {
				if plan.rebuiltSockets[sid] || plan.removedSockets[sid] {
					socketTouched = true
					break
				}
			}
		}
		if !socketTouched && existed {
			if srp, ok := oldD.dp.Config.(contract.SocketRefProvider); ok {
				for _, sid := range srp.ReferencedSockets() {
					if plan.rebuiltSockets[sid] || plan.removedSockets[sid] {
						socketTouched = true
						break
					}
				}
			}
		}

		if existed && !socketTouched && oldD.plugin != nil && oldD.plugin.Type() == ddp.Spec.Type {
			if pluginConfigEqual(oldD.dp, ddp) && !mustReloadExternalFile(oldD.plugin, ddp) {
				plan.discovery = append(plan.discovery, stagedDiscovery{
					id:       id,
					dp:       ddp,
					action:   actionKeep,
					oldEntry: oldD,
				})
				continue
			}
			if _, reloadable := oldD.plugin.(contract.Reloadable); reloadable {
				if _, _, err := provisionOne(ddp, i, "", nil); err != nil {
					return nil, fmt.Errorf("discovery %q reload check: %w", id, err)
				}
				plan.discovery = append(plan.discovery, stagedDiscovery{
					id:       id,
					dp:       ddp,
					action:   actionReload,
					oldEntry: oldD,
				})
				continue
			}
		}

		inst, _, err := provisionOne(ddp, i, "", nil)
		if err != nil {
			return nil, fmt.Errorf("discovery %q provision: %w", id, err)
		}
		disc, ok := inst.(contract.DiscoveryPlugin)
		if !ok {
			return nil, fmt.Errorf("plugin %q does not implement DiscoveryPlugin", ddp.Spec.Type)
		}
		act := actionAdd
		if existed {
			act = actionReplace
		}
		plan.discovery = append(plan.discovery, stagedDiscovery{
			id:        id,
			dp:        ddp,
			action:    act,
			oldEntry:  oldD,
			newPlugin: disc,
		})
	}
	for _, oldD := range oldDiscovery {
		if !seenNewDiscIDs[oldD.id] {
			plan.removedDisc = append(plan.removedDisc, oldD)
		}
	}

	// 7. Stage Services & Codecs.
	oldSvcByID := make(map[string]mountedService, len(oldServices))
	for _, s := range oldServices {
		oldSvcByID[s.id] = s
	}
	seenNewSvcIDs := make(map[string]bool)
	for i, ds := range newDN.Services {
		mountID := ds.Mount.ID
		seenNewSvcIDs[mountID] = true
		oldS, existed := oldSvcByID[mountID]

		codecsSame := existed && decodedCodecSliceUnchanged(oldS.codecs, oldS.codecDPs, ds.Codecs)
		svcSameType := existed && oldS.service != nil && oldS.service.Type() == ds.Service.Spec.Type

		if existed && codecsSame && svcSameType {
			if pluginConfigEqual(oldS.serviceDP, ds.Service) && !mustReloadExternalFile(oldS.service, ds.Service) {
				plan.services = append(plan.services, stagedService{
					mountID:   mountID,
					pluginID:  oldS.pluginID,
					mount:     ds.Mount,
					serviceDP: ds.Service,
					codecDPs:  slices.Clone(ds.Codecs),
					action:    actionKeep,
					oldEntry:  oldS,
				})
				continue
			}
			if _, reloadable := oldS.service.(contract.Reloadable); reloadable {
				if _, _, err := provisionOne(ds.Service, i, mountID, oldS.codecs); err != nil {
					return nil, fmt.Errorf("service %q reload check: %w", mountID, err)
				}
				plan.services = append(plan.services, stagedService{
					mountID:   mountID,
					pluginID:  oldS.pluginID,
					mount:     ds.Mount,
					serviceDP: ds.Service,
					codecDPs:  slices.Clone(ds.Codecs),
					action:    actionReload,
					oldEntry:  oldS,
				})
				continue
			}
		}

		// Provision new codecs + new service.
		var codecs []contract.ProtocolCodecPlugin
		var codecBinds []stagedPluginWithID
		for ci, cdp := range ds.Codecs {
			cInst, cID, err := provisionOne(cdp, ci, mountID, nil)
			if err != nil {
				return nil, fmt.Errorf("service %q codec[%d] provision: %w", mountID, ci, err)
			}
			cp, ok := cInst.(contract.ProtocolCodecPlugin)
			if !ok {
				return nil, fmt.Errorf("plugin %q does not implement ProtocolCodecPlugin", cdp.Spec.Type)
			}
			codecs = append(codecs, cp)
			codecBinds = append(codecBinds, stagedPluginWithID{
				pluginType: cdp.Spec.Type,
				id:         cID,
				plugin:     cInst,
			})
		}
		sInst, sID, err := provisionOne(ds.Service, i, mountID, codecs)
		if err != nil {
			return nil, fmt.Errorf("service %q provision: %w", mountID, err)
		}
		sp, ok := sInst.(contract.ServicePlugin)
		if !ok {
			return nil, fmt.Errorf("plugin %q does not implement ServicePlugin", ds.Service.Spec.Type)
		}
		act := actionAdd
		if existed {
			act = actionReplace
		}
		plan.services = append(plan.services, stagedService{
			mountID:       mountID,
			pluginID:      sID,
			mount:         ds.Mount,
			serviceDP:     ds.Service,
			codecDPs:      slices.Clone(ds.Codecs),
			action:        act,
			oldEntry:      oldS,
			newService:    sp,
			newCodecs:     codecs,
			newCodecBinds: codecBinds,
		})
	}
	for _, oldS := range oldServices {
		if !seenNewSvcIDs[oldS.id] {
			plan.removedSvc = append(plan.removedSvc, oldS)
		}
	}

	// 8. Stage Upstreams & DialProfiles decorators only when changed or referencing external files.
	rt.mu.RLock()
	hasDecoded := rt.hasDecoded
	oldDecodedNet := rt.decodedNet
	rt.mu.RUnlock()

	plan.connCfgChanged = !hasDecoded || !canonicalConfigEqual(oldDecodedNet.Config.Connection, newDN.Config.Connection)
	plan.upstreamsChanged = !hasDecoded ||
		!canonicalConfigEqual(oldDecodedNet.Config.Upstreams, newDN.Config.Upstreams) ||
		upstreamsHaveFilePath(newDN.Upstreams)
	plan.dialProfilesChanged = !hasDecoded ||
		!canonicalConfigEqual(oldDecodedNet.Config.Connection.CandidatePolicy.DialProfiles, newDN.Config.Connection.CandidatePolicy.DialProfiles) ||
		dialProfilesHaveFilePath(newDN.DialProfiles)

	if plan.upstreamsChanged {
		for _, du := range newDN.Upstreams {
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
					dInst, dID, err := provisionOne(decDP, dIdx, du.Mount.ID+"/"+dc.Mount.ID, nil)
					if err != nil {
						return nil, fmt.Errorf("upstream %q candidate %q decorator[%d] provision: %w", du.Mount.ID, dc.Mount.ID, dIdx, err)
					}
					dec, ok := dInst.(contract.LinkDecoratorPlugin)
					if !ok {
						return nil, fmt.Errorf("plugin %q does not implement LinkDecoratorPlugin", decDP.Spec.Type)
					}
					decs = append(decs, dec)
					plan.upstreamBinds = append(plan.upstreamBinds, stagedPluginWithID{
						pluginType: decDP.Spec.Type,
						id:         dID,
						plugin:     dInst,
					})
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
			plan.upstreams = append(plan.upstreams, pu)
		}
	}

	if plan.dialProfilesChanged {
		for pi, ddp := range newDN.DialProfiles {
			decs := make([]contract.LinkDecoratorPlugin, 0, len(ddp.Decorators))
			for dIdx, decDP := range ddp.Decorators {
				mountID := ddp.Profile.ID
				if mountID == "" {
					mountID = fmt.Sprintf("dial_profile#%d", pi)
				}
				dInst, dID, err := provisionOne(decDP, dIdx, mountID, nil)
				if err != nil {
					return nil, fmt.Errorf("dial_profile[%d] decorator[%d] provision: %w", pi, dIdx, err)
				}
				dec, ok := dInst.(contract.LinkDecoratorPlugin)
				if !ok {
					return nil, fmt.Errorf("plugin %q does not implement LinkDecoratorPlugin", decDP.Spec.Type)
				}
				decs = append(decs, dec)
				plan.profileBinds = append(plan.profileBinds, stagedPluginWithID{
					pluginType: decDP.Spec.Type,
					id:         dID,
					plugin:     dInst,
				})
			}
			plan.dialProfiles = append(plan.dialProfiles, provisionedDialProfile{
				Profile:      ddp.Profile,
				LocalOptions: ddp.LocalOptions,
				Decorators:   decs,
			})
		}
	}

	return plan, nil
}

func (e *EngineRuntime) applyKeptNetworkPlan(
	opCtx context.Context,
	engineRunCtx context.Context,
	engineRunning bool,
	rt *NetworkRuntime,
	plan *stagedNetworkPlan,
	resolvePath func(schema.FilePath) string,
) (updated bool, restarted bool, revokedPeers []string, err error) {
	newDN := plan.newDN

	rt.runMu.Lock()
	rtStarted := rt.started
	rtRunCtx := rt.runCtx
	rt.runMu.Unlock()
	if rtRunCtx == nil {
		rtRunCtx = engineRunCtx
	}

	makePctx := func(pluginType, instID, mountID string, codecs []contract.ProtocolCodecPlugin) contract.ProvisionContext {
		return contract.ProvisionContext{
			Context:     opCtx,
			NetworkID:   rt.ID,
			InstanceID:  instID,
			MountID:     mountID,
			Codecs:      codecs,
			Logger:      withPluginLogger(rt.Logger, rt.ID, pluginType, instID),
			ResolvePath: resolvePath,
		}
	}

	bindAndStart := func(pluginType, instID string, p contract.Plugin) error {
		if p == nil {
			return nil
		}
		if hb, ok := p.(contract.HostBinder); ok {
			hb.BindNetworkHost(rt.newBoundHost(pluginType, instID))
		}
		if rtStarted {
			if st, ok := p.(contract.Starter); ok {
				return st.Start(rtRunCtx)
			}
		}
		return nil
	}

	unregisterConnectors := func(spec contract.PluginSpec) {
		if len(spec.Connectors) == 0 {
			return
		}
		rt.mu.Lock()
		for _, cs := range spec.Connectors {
			delete(rt.Connectors, cs.HandlerType)
		}
		rt.mu.Unlock()
	}

	// =========================================================================
	// Step 2.1: auth live reload & immediate revocation reconciliation.
	// =========================================================================
	authReloaded := false
	if rel, ok := rt.Auth.(contract.Reloadable); ok {
		authReloaded = true
		authID := rt.authID
		if authID == "" {
			authID = resolveEnvelopeID(newDN.Auth.Envelope, 0)
		}
		if !rt.hasDecoded || !canonicalConfigEqual(rt.decodedNet.Auth.Config, newDN.Auth.Config) || hasNonEmptyFilePath(newDN.Auth.Config) {
			updated = true
		}
		reloadErr := rel.Reload(makePctx(newDN.Auth.Spec.Type, authID, "", nil), newDN.Auth.Config)
		if errors.Is(reloadErr, contract.ErrReloadRequiresRestart) {
			newRT, provErr := e.provisionNetwork(newDN, resolvePath)
			if provErr != nil {
				return false, false, nil, fmt.Errorf("%w: escalate network %q restart: %w", ErrReloadRejected, rt.ID, provErr)
			}
			if repErr := e.replaceNetwork(opCtx, engineRunCtx, engineRunning, rt, newRT); repErr != nil {
				return false, false, nil, repErr
			}
			return false, true, nil, nil
		}
		if reloadErr != nil {
			return false, false, nil, fmt.Errorf("%w: auth reload on network %q: %w", ErrReloadRejected, rt.ID, reloadErr)
		}
		if tp, ok := rt.Auth.(interface{ HandshakeTimeout() time.Duration }); ok {
			if d := tp.HandshakeTimeout(); d > 0 {
				rt.mu.Lock()
				rt.ConfirmTimeout = d
				rt.mu.Unlock()
			}
		}
		revokedPeers = rt.reconcileSessionsAfterAuthReload(opCtx)
		if len(revokedPeers) > 0 {
			updated = true
		}
	}

	// =========================================================================
	// Step 2.2: outbounds & packet_sockets reconciliation.
	// =========================================================================
	nextOutMap := make(map[string]contract.OutboundPlugin, len(plan.outbounds))
	nextOrderedOut := make([]mountedOutbound, 0, len(plan.outbounds))
	var outboundsToStop []contract.OutboundPlugin

	rt.mu.RLock()
	for _, rmID := range plan.removedOutIDs {
		if ob, ok := rt.Outbounds[rmID]; ok {
			outboundsToStop = append(outboundsToStop, ob)
			updated = true
		}
	}
	rt.mu.RUnlock()

	for _, so := range plan.outbounds {
		switch so.action {
		case actionKeep:
			nextOutMap[so.id] = so.oldPlugin
			nextOrderedOut = append(nextOrderedOut, mountedOutbound{id: so.id, dp: so.dp, plugin: so.oldPlugin})
		case actionReload:
			updated = true
			if rErr := so.oldPlugin.(contract.Reloadable).Reload(makePctx(so.dp.Spec.Type, so.id, "", nil), so.dp.Config); rErr != nil {
				if errors.Is(rErr, contract.ErrReloadRequiresRestart) {
					inst := so.dp.Spec.NewPlugin()
					if prov, ok := inst.(contract.Provisioner); ok {
						if pErr := prov.Provision(makePctx(so.dp.Spec.Type, so.id, "", nil), so.dp.Config); pErr != nil {
							return updated, false, revokedPeers, pErr
						}
					}
					newOb := inst.(contract.OutboundPlugin)
					if sErr := bindAndStart(so.dp.Spec.Type, so.id, newOb); sErr != nil {
						return updated, false, revokedPeers, sErr
					}
					outboundsToStop = append(outboundsToStop, so.oldPlugin)
					nextOutMap[so.id] = newOb
					nextOrderedOut = append(nextOrderedOut, mountedOutbound{id: so.id, dp: so.dp, plugin: newOb})
				} else {
					return updated, false, revokedPeers, rErr
				}
			} else {
				nextOutMap[so.id] = so.oldPlugin
				nextOrderedOut = append(nextOrderedOut, mountedOutbound{id: so.id, dp: so.dp, plugin: so.oldPlugin})
			}
		case actionReplace, actionAdd:
			updated = true
			if sErr := bindAndStart(so.dp.Spec.Type, so.id, so.newPlugin); sErr != nil {
				return updated, false, revokedPeers, sErr
			}
			if so.action == actionReplace && so.oldPlugin != nil {
				outboundsToStop = append(outboundsToStop, so.oldPlugin)
			}
			nextOutMap[so.id] = so.newPlugin
			nextOrderedOut = append(nextOrderedOut, mountedOutbound{id: so.id, dp: so.dp, plugin: so.newPlugin})
		}
	}

	nextDefaultOut := newDN.Config.DefaultOutbound
	if nextDefaultOut == "" && len(nextOrderedOut) > 0 {
		nextDefaultOut = nextOrderedOut[0].id
	}
	rt.mu.Lock()
	if rt.DefaultOutbound != nextDefaultOut {
		updated = true
	}
	rt.Outbounds = nextOutMap
	rt.orderedOutbound = nextOrderedOut
	rt.DefaultOutbound = nextDefaultOut
	rt.mu.Unlock()

	// Before closing rebuilt/removed packet sockets, close any inbound listeners and stop any
	// discovery plugins referencing them so none stay subscribed to closed sockets.
	closedInboundsBySocket := make(map[string]bool)
	stoppedDiscBySocket := make(map[string]bool)
	if len(plan.rebuiltSockets) > 0 || len(plan.removedSockets) > 0 {
		updated = true
		rt.mu.RLock()
		curInbounds := slices.Clone(rt.Inbounds)
		curDiscovery := slices.Clone(rt.Discovery)
		rt.mu.RUnlock()
		for _, inb := range curInbounds {
			if srp, ok := inb.transportDP.Config.(contract.SocketRefProvider); ok {
				for _, sid := range srp.ReferencedSockets() {
					if plan.rebuiltSockets[sid] || plan.removedSockets[sid] {
						_ = inb.listener.Close()
						closedInboundsBySocket[inb.id] = true
						break
					}
				}
			}
		}
		for _, disc := range curDiscovery {
			if srp, ok := disc.dp.Config.(contract.SocketRefProvider); ok {
				for _, sid := range srp.ReferencedSockets() {
					if plan.rebuiltSockets[sid] || plan.removedSockets[sid] {
						if st, ok := disc.plugin.(contract.Stopper); ok {
							_ = st.Stop(opCtx)
						}
						unregisterConnectors(disc.dp.Spec)
						stoppedDiscBySocket[disc.id] = true
						break
					}
				}
			}
		}

		rt.mu.Lock()
		for sid := range plan.removedSockets {
			if sock, ok := rt.Sockets[sid]; ok {
				_ = sock.Close()
				delete(rt.Sockets, sid)
			}
		}
		for sid := range plan.rebuiltSockets {
			if sock, ok := rt.Sockets[sid]; ok {
				_ = sock.Close()
				delete(rt.Sockets, sid)
			}
		}
		rt.mu.Unlock()
	}

	if rtStarted && len(plan.addedSockets) > 0 {
		updated = true
		for _, psm := range plan.addedSockets {
			obID := psm.Outbound
			if obID == "" {
				obID = nextDefaultOut
			}
			ob, ok := nextOutMap[obID]
			if !ok {
				return updated, false, revokedPeers, fmt.Errorf("runtime: packet_socket %q references missing outbound %q", psm.ID, obID)
			}
			rawSock, lErr := ob.ListenPacket(rtRunCtx, psm.Bind)
			if lErr != nil {
				return updated, false, revokedPeers, fmt.Errorf("runtime: listen packet_socket %q: %w", psm.ID, lErr)
			}
			var sockLogger *slog.Logger
			if rt.Logger != nil {
				sockLogger = events.ComponentLogger(rt.Logger, "packetsock").With(slog.String("socket_id", psm.ID))
			}
			shared, sErr := newSharedPacketSocketWithLogger(psm.ID, rawSock, sockLogger)
			if sErr != nil {
				_ = rawSock.Close()
				return updated, false, revokedPeers, sErr
			}
			rt.mu.Lock()
			rt.Sockets[psm.ID] = shared
			rt.mu.Unlock()
		}
	}
	rt.mu.Lock()
	rt.packetSocketMounts = slices.Clone(newDN.Config.PacketSockets)
	rt.mu.Unlock()

	for _, ob := range outboundsToStop {
		if st, ok := ob.(contract.Stopper); ok {
			_ = st.Stop(opCtx)
		}
	}

	// =========================================================================
	// Step 2.3: mux & path_policy reconciliation.
	// =========================================================================
	rt.mu.Lock()
	oldMuxType := rt.MuxSpec.Type
	oldMuxCfg := rt.MuxCfg
	oldPathType := rt.PathSpec.Type
	oldPathCfg := rt.PathCfg
	rt.MuxSpec = newDN.Mux.Spec
	rt.MuxCfg = newDN.Mux.Config
	rt.PathSpec = newDN.PathPolicy.Spec
	rt.PathCfg = newDN.PathPolicy.Config
	rt.mu.Unlock()

	if oldMuxType != newDN.Mux.Spec.Type || !canonicalConfigEqual(oldMuxCfg, newDN.Mux.Config) {
		updated = true
	}
	pathChanged := oldPathType != newDN.PathPolicy.Spec.Type || !canonicalConfigEqual(oldPathCfg, newDN.PathPolicy.Config)
	if pathChanged {
		updated = true
		if oldPathType == newDN.PathPolicy.Spec.Type {
			rt.sessionsMu.RLock()
			sessList := make([]*PeerSession, 0, len(rt.sessions))
			for _, s := range rt.sessions {
				sessList = append(sessList, s)
			}
			rt.sessionsMu.RUnlock()

			for _, s := range sessList {
				s.mu.RLock()
				pol := s.Policy
				peerID := s.Peer.NodeID
				st := s.State
				s.mu.RUnlock()
				if st == contract.SessionClosed || pol == nil {
					continue
				}
				if rel, ok := pol.(contract.Reloadable); ok {
					instID := fmt.Sprintf("%s@%s", newDN.PathPolicy.Spec.Type, peerID)
					if rErr := rel.Reload(makePctx(newDN.PathPolicy.Spec.Type, instID, "", nil), newDN.PathPolicy.Config); rErr != nil {
						if l := rt.netLogger(); l != nil {
							l.Warn("path policy in-place reload failed for session", "peer", peerID, "err", rErr)
						}
					}
				}
			}
		}
	}

	// =========================================================================
	// Step 2.4: inbounds & inbounds[].decorators reconciliation.
	// =========================================================================
	for _, rmInb := range plan.removedInb {
		updated = true
		if !closedInboundsBySocket[rmInb.id] {
			_ = rmInb.listener.Close()
		}
		if st, ok := rmInb.listener.(contract.Stopper); ok {
			_ = st.Stop(opCtx)
		}
		for i := len(rmInb.decorators) - 1; i >= 0; i-- {
			if st, ok := rmInb.decorators[i].(contract.Stopper); ok {
				_ = st.Stop(opCtx)
			}
		}
	}

	nextInbounds := make([]*mountedInbound, 0, len(plan.inbounds))
	for _, si := range plan.inbounds {
		switch si.action {
		case actionKeep:
			inb := si.oldInbound
			tagsChanged := !slices.Equal(inb.tags, si.mount.Tags)
			if tagsChanged {
				updated = true
			}
			switch si.decMode {
			case inboundDecKeep:
				rt.mu.Lock()
				inb.mount = si.mount
				inb.tags = slices.Clone(si.mount.Tags)
				inb.decoratorDPs = si.decoratorDPs
				rt.mu.Unlock()
			case inboundDecReloadInPlace:
				updated = true
				needSwapFallback := false
				for idx, ddp := range si.decoratorDPs {
					var oldDP config.DecodedPlugin
					if idx < len(inb.decoratorDPs) {
						oldDP = inb.decoratorDPs[idx]
					}
					if pluginConfigEqual(oldDP, ddp) && !mustReloadExternalFile(inb.decorators[idx], ddp) {
						continue
					}
					decID := resolveEnvelopeID(ddp.Envelope, idx)
					rErr := inb.decorators[idx].(contract.Reloadable).Reload(makePctx(ddp.Spec.Type, decID, si.id, nil), ddp.Config)
					if errors.Is(rErr, contract.ErrReloadRequiresRestart) {
						needSwapFallback = true
						break
					}
					if rErr != nil {
						return updated, false, revokedPeers, rErr
					}
				}
				if needSwapFallback {
					newDecs := make([]contract.LinkDecoratorPlugin, 0, len(si.decoratorDPs))
					stopStartedDecs := func() {
						for i := len(newDecs) - 1; i >= 0; i-- {
							if st, ok := newDecs[i].(contract.Stopper); ok {
								_ = st.Stop(opCtx)
							}
						}
					}
					for idx, ddp := range si.decoratorDPs {
						inst := ddp.Spec.NewPlugin()
						dID := resolveEnvelopeID(ddp.Envelope, idx)
						if prov, ok := inst.(contract.Provisioner); ok {
							if pErr := prov.Provision(makePctx(ddp.Spec.Type, dID, si.id, nil), ddp.Config); pErr != nil {
								stopStartedDecs()
								return updated, false, revokedPeers, pErr
							}
						}
						if sErr := bindAndStart(ddp.Spec.Type, dID, inst); sErr != nil {
							stopStartedDecs()
							return updated, false, revokedPeers, sErr
						}
						newDecs = append(newDecs, inst.(contract.LinkDecoratorPlugin))
					}
					rt.mu.Lock()
					oldDecs := inb.decorators
					inb.decorators = newDecs
					inb.mount = si.mount
					inb.tags = slices.Clone(si.mount.Tags)
					inb.decoratorDPs = si.decoratorDPs
					rt.mu.Unlock()
					for i := len(oldDecs) - 1; i >= 0; i-- {
						if st, ok := oldDecs[i].(contract.Stopper); ok {
							_ = st.Stop(opCtx)
						}
					}
				} else {
					rt.mu.Lock()
					inb.mount = si.mount
					inb.tags = slices.Clone(si.mount.Tags)
					inb.decoratorDPs = si.decoratorDPs
					rt.mu.Unlock()
				}
			case inboundDecSwapChain:
				updated = true
				newDecs := make([]contract.LinkDecoratorPlugin, 0, len(si.newDecorators))
				stopNewDecs := func() {
					for i := len(newDecs) - 1; i >= 0; i-- {
						if st, ok := newDecs[i].(contract.Stopper); ok {
							_ = st.Stop(opCtx)
						}
					}
				}
				for _, sd := range si.newDecorators {
					if sErr := bindAndStart(sd.pluginType, sd.id, sd.plugin); sErr != nil {
						stopNewDecs()
						return updated, false, revokedPeers, sErr
					}
					newDecs = append(newDecs, sd.plugin.(contract.LinkDecoratorPlugin))
				}
				rt.mu.Lock()
				oldDecs := inb.decorators
				inb.decorators = newDecs
				inb.mount = si.mount
				inb.tags = slices.Clone(si.mount.Tags)
				inb.decoratorDPs = si.decoratorDPs
				rt.mu.Unlock()
				for i := len(oldDecs) - 1; i >= 0; i-- {
					if st, ok := oldDecs[i].(contract.Stopper); ok {
						_ = st.Stop(opCtx)
					}
				}
			}
			nextInbounds = append(nextInbounds, inb)

		case actionReplace, actionAdd:
			updated = true
			if si.action == actionReplace && si.oldInbound != nil {
				if !closedInboundsBySocket[si.oldInbound.id] {
					_ = si.oldInbound.listener.Close()
				}
				if st, ok := si.oldInbound.listener.(contract.Stopper); ok {
					_ = st.Stop(opCtx)
				}
				for i := len(si.oldInbound.decorators) - 1; i >= 0; i-- {
					if st, ok := si.oldInbound.decorators[i].(contract.Stopper); ok {
						_ = st.Stop(opCtx)
					}
				}
			}
			newDecs := make([]contract.LinkDecoratorPlugin, 0, len(si.newDecorators))
			stopNewDecs := func() {
				for i := len(newDecs) - 1; i >= 0; i-- {
					if st, ok := newDecs[i].(contract.Stopper); ok {
						_ = st.Stop(opCtx)
					}
				}
			}
			for _, sd := range si.newDecorators {
				if sErr := bindAndStart(sd.pluginType, sd.id, sd.plugin); sErr != nil {
					stopNewDecs()
					return updated, false, revokedPeers, sErr
				}
				newDecs = append(newDecs, sd.plugin.(contract.LinkDecoratorPlugin))
			}
			if hb, ok := si.newListener.(contract.HostBinder); ok {
				hb.BindNetworkHost(rt.newBoundHost(si.transportDP.Spec.Type, si.newListenerID))
			}
			mi := &mountedInbound{
				id:           si.id,
				mount:        si.mount,
				transportDP:  si.transportDP,
				decoratorDPs: si.decoratorDPs,
				tags:         slices.Clone(si.mount.Tags),
				listener:     si.newListener,
				decorators:   newDecs,
			}
			if rtStarted {
				if lErr := mi.listener.Listen(rtRunCtx, rt.inboundCallback(mi)); lErr != nil {
					if st, ok := mi.listener.(contract.Stopper); ok {
						_ = st.Stop(opCtx)
					}
					stopNewDecs()
					return updated, false, revokedPeers, fmt.Errorf("runtime: start inbound %q: %w", si.id, lErr)
				}
			}
			nextInbounds = append(nextInbounds, mi)
		}
	}
	rt.mu.Lock()
	rt.Inbounds = nextInbounds
	rt.mu.Unlock()

	// =========================================================================
	// Step 2.5: discovery reconciliation.
	// =========================================================================
	registerConnectors := func(spec contract.PluginSpec, p contract.Plugin) {
		if cp, ok := p.(contract.ConnectorProvider); ok {
			rt.mu.Lock()
			for _, cs := range spec.Connectors {
				if conn, ok := cp.Connector(cs.HandlerType); ok {
					rt.Connectors[cs.HandlerType] = conn
				}
			}
			rt.mu.Unlock()
		}
	}

	for _, rmDisc := range plan.removedDisc {
		updated = true
		if !stoppedDiscBySocket[rmDisc.id] {
			if st, ok := rmDisc.plugin.(contract.Stopper); ok {
				_ = st.Stop(opCtx)
			}
			unregisterConnectors(rmDisc.dp.Spec)
		}
	}

	nextDiscovery := make([]mountedDiscovery, 0, len(plan.discovery))
	for _, sd := range plan.discovery {
		switch sd.action {
		case actionKeep:
			nextDiscovery = append(nextDiscovery, sd.oldEntry)
		case actionReload:
			updated = true
			rErr := sd.oldEntry.plugin.(contract.Reloadable).Reload(makePctx(sd.dp.Spec.Type, sd.id, "", nil), sd.dp.Config)
			if errors.Is(rErr, contract.ErrReloadRequiresRestart) {
				if st, ok := sd.oldEntry.plugin.(contract.Stopper); ok {
					_ = st.Stop(opCtx)
				}
				unregisterConnectors(sd.oldEntry.dp.Spec)
				inst := sd.dp.Spec.NewPlugin()
				if prov, ok := inst.(contract.Provisioner); ok {
					if pErr := prov.Provision(makePctx(sd.dp.Spec.Type, sd.id, "", nil), sd.dp.Config); pErr != nil {
						return updated, false, revokedPeers, pErr
					}
				}
				newDisc := inst.(contract.DiscoveryPlugin)
				if hb, ok := newDisc.(contract.HostBinder); ok {
					hb.BindNetworkHost(rt.newBoundHost(sd.dp.Spec.Type, sd.id))
				}
				registerConnectors(sd.dp.Spec, newDisc)
				if rtStarted {
					if st, ok := newDisc.(contract.Starter); ok {
						if sErr := st.Start(rtRunCtx); sErr != nil {
							return updated, false, revokedPeers, sErr
						}
					}
				}
				nextDiscovery = append(nextDiscovery, mountedDiscovery{id: sd.id, dp: sd.dp, plugin: newDisc})
			} else if rErr != nil {
				return updated, false, revokedPeers, rErr
			} else {
				nextDiscovery = append(nextDiscovery, mountedDiscovery{id: sd.id, dp: sd.dp, plugin: sd.oldEntry.plugin})
			}
		case actionReplace, actionAdd:
			updated = true
			if sd.action == actionReplace && !stoppedDiscBySocket[sd.id] {
				if st, ok := sd.oldEntry.plugin.(contract.Stopper); ok {
					_ = st.Stop(opCtx)
				}
				unregisterConnectors(sd.oldEntry.dp.Spec)
			}
			if hb, ok := sd.newPlugin.(contract.HostBinder); ok {
				hb.BindNetworkHost(rt.newBoundHost(sd.dp.Spec.Type, sd.id))
			}
			registerConnectors(sd.dp.Spec, sd.newPlugin)
			if rtStarted {
				if st, ok := sd.newPlugin.(contract.Starter); ok {
					if sErr := st.Start(rtRunCtx); sErr != nil {
						return updated, false, revokedPeers, sErr
					}
				}
			}
			nextDiscovery = append(nextDiscovery, mountedDiscovery{id: sd.id, dp: sd.dp, plugin: sd.newPlugin})
		}
	}
	rt.mu.Lock()
	rt.Discovery = nextDiscovery
	rt.mu.Unlock()

	// =========================================================================
	// Step 2.6: services & codecs reconciliation.
	// =========================================================================
	stopMountedService := func(ms mountedService) {
		if st, ok := ms.service.(contract.Stopper); ok {
			_ = st.Stop(opCtx)
		}
		for i := len(ms.codecs) - 1; i >= 0; i-- {
			if st, ok := ms.codecs[i].(contract.Stopper); ok {
				_ = st.Stop(opCtx)
			}
		}
		if ms.pluginID != "" {
			rt.revokePluginLocalEndpoints(ms.pluginID)
		}
	}

	for _, rmSvc := range plan.removedSvc {
		updated = true
		stopMountedService(rmSvc)
	}

	nextServices := make([]mountedService, 0, len(plan.services))
	for _, ss := range plan.services {
		switch ss.action {
		case actionKeep:
			nextServices = append(nextServices, ss.oldEntry)
		case actionReload:
			updated = true
			rErr := ss.oldEntry.service.(contract.Reloadable).Reload(makePctx(ss.serviceDP.Spec.Type, ss.pluginID, ss.mountID, ss.oldEntry.codecs), ss.serviceDP.Config)
			if errors.Is(rErr, contract.ErrReloadRequiresRestart) {
				stopMountedService(ss.oldEntry)
				newCodecs := make([]contract.ProtocolCodecPlugin, 0, len(ss.codecDPs))
				stopNewCodecs := func() {
					for i := len(newCodecs) - 1; i >= 0; i-- {
						if st, ok := newCodecs[i].(contract.Stopper); ok {
							_ = st.Stop(opCtx)
						}
					}
				}
				for ci, cdp := range ss.codecDPs {
					cInst := cdp.Spec.NewPlugin()
					cID := resolveEnvelopeID(cdp.Envelope, ci)
					if prov, ok := cInst.(contract.Provisioner); ok {
						if pErr := prov.Provision(makePctx(cdp.Spec.Type, cID, ss.mountID, nil), cdp.Config); pErr != nil {
							stopNewCodecs()
							return updated, false, revokedPeers, pErr
						}
					}
					if sErr := bindAndStart(cdp.Spec.Type, cID, cInst); sErr != nil {
						stopNewCodecs()
						return updated, false, revokedPeers, sErr
					}
					newCodecs = append(newCodecs, cInst.(contract.ProtocolCodecPlugin))
				}
				sInst := ss.serviceDP.Spec.NewPlugin()
				if prov, ok := sInst.(contract.Provisioner); ok {
					if pErr := prov.Provision(makePctx(ss.serviceDP.Spec.Type, ss.pluginID, ss.mountID, newCodecs), ss.serviceDP.Config); pErr != nil {
						stopNewCodecs()
						return updated, false, revokedPeers, pErr
					}
				}
				if sErr := bindAndStart(ss.serviceDP.Spec.Type, ss.pluginID, sInst); sErr != nil {
					stopNewCodecs()
					return updated, false, revokedPeers, sErr
				}
				nextServices = append(nextServices, mountedService{
					id:        ss.mountID,
					pluginID:  ss.pluginID,
					mount:     ss.mount,
					serviceDP: ss.serviceDP,
					codecDPs:  ss.codecDPs,
					service:   sInst.(contract.ServicePlugin),
					codecs:    newCodecs,
				})
			} else if rErr != nil {
				return updated, false, revokedPeers, rErr
			} else {
				ms := ss.oldEntry
				ms.mount = ss.mount
				ms.serviceDP = ss.serviceDP
				nextServices = append(nextServices, ms)
			}
		case actionReplace, actionAdd:
			updated = true
			if ss.action == actionReplace {
				stopMountedService(ss.oldEntry)
			}
			var startedCodecs []contract.Plugin
			stopStartedCodecs := func() {
				for i := len(startedCodecs) - 1; i >= 0; i-- {
					if st, ok := startedCodecs[i].(contract.Stopper); ok {
						_ = st.Stop(opCtx)
					}
				}
			}
			for _, cb := range ss.newCodecBinds {
				if sErr := bindAndStart(cb.pluginType, cb.id, cb.plugin); sErr != nil {
					stopStartedCodecs()
					return updated, false, revokedPeers, sErr
				}
				startedCodecs = append(startedCodecs, cb.plugin)
			}
			if sErr := bindAndStart(ss.serviceDP.Spec.Type, ss.pluginID, ss.newService); sErr != nil {
				stopStartedCodecs()
				return updated, false, revokedPeers, sErr
			}
			nextServices = append(nextServices, mountedService{
				id:        ss.mountID,
				pluginID:  ss.pluginID,
				mount:     ss.mount,
				serviceDP: ss.serviceDP,
				codecDPs:  ss.codecDPs,
				service:   ss.newService,
				codecs:    ss.newCodecs,
			})
		}
	}
	rt.mu.Lock()
	rt.Services = nextServices
	rt.mu.Unlock()

	// =========================================================================
	// Step 2.7: upstreams, connection & dial_profiles reconciliation.
	// =========================================================================
	if plan.connCfgChanged || plan.upstreamsChanged || plan.dialProfilesChanged {
		updated = true
	}

	var startedNewConnPlugins []contract.Plugin
	stopStartedConnPlugins := func() {
		for i := len(startedNewConnPlugins) - 1; i >= 0; i-- {
			if st, ok := startedNewConnPlugins[i].(contract.Stopper); ok {
				_ = st.Stop(opCtx)
			}
		}
	}
	if plan.upstreamsChanged {
		for _, b := range plan.upstreamBinds {
			if sErr := bindAndStart(b.pluginType, b.id, b.plugin); sErr != nil {
				stopStartedConnPlugins()
				return updated, false, revokedPeers, sErr
			}
			startedNewConnPlugins = append(startedNewConnPlugins, b.plugin)
		}
	}
	if plan.dialProfilesChanged {
		for _, b := range plan.profileBinds {
			if sErr := bindAndStart(b.pluginType, b.id, b.plugin); sErr != nil {
				stopStartedConnPlugins()
				return updated, false, revokedPeers, sErr
			}
			startedNewConnPlugins = append(startedNewConnPlugins, b.plugin)
		}
	}

	grace := newDN.Config.Connection.SessionIdleGrace.AsDuration()
	if grace <= 0 {
		grace = defaultSessionIdleGrace
	}

	rt.mu.Lock()
	var oldUpstreams []provisionedUpstream
	var oldDialProfiles []provisionedDialProfile
	rt.SessionIdleGrace = grace
	rt.ConnectionCfg = newDN.Config.Connection
	if plan.upstreamsChanged {
		oldUpstreams = rt.Upstreams
		rt.Upstreams = plan.upstreams
	}
	if plan.dialProfilesChanged {
		oldDialProfiles = rt.DialProfiles
		rt.DialProfiles = plan.dialProfiles
	}
	effUpstreams := rt.Upstreams
	effDialProfiles := rt.DialProfiles
	rt.decodedNet = newDN
	rt.hasDecoded = true
	rt.mu.Unlock()

	if rt.Conn != nil && (plan.connCfgChanged || plan.upstreamsChanged || plan.dialProfilesChanged || authReloaded) {
		rt.Conn.UpdateConfig(newDN.Config.Connection, effUpstreams, effDialProfiles)
	}

	// Stop replaced decorators from previous upstreams & dial_profiles to prevent subprocess/WASM leaks.
	for i := len(oldDialProfiles) - 1; i >= 0; i-- {
		for j := len(oldDialProfiles[i].Decorators) - 1; j >= 0; j-- {
			if st, ok := oldDialProfiles[i].Decorators[j].(contract.Stopper); ok {
				_ = st.Stop(opCtx)
			}
		}
	}
	for i := len(oldUpstreams) - 1; i >= 0; i-- {
		for j := len(oldUpstreams[i].Bootstrap) - 1; j >= 0; j-- {
			for k := len(oldUpstreams[i].Bootstrap[j].Decorators) - 1; k >= 0; k-- {
				if st, ok := oldUpstreams[i].Bootstrap[j].Decorators[k].(contract.Stopper); ok {
					_ = st.Stop(opCtx)
				}
			}
		}
	}

	return updated, false, revokedPeers, nil
}

// reconcileSessionsAfterAuthReload audits all active/orphaned sessions against AuthenticatorPlugin.LookupPeer:
// - Revoked peers receive best-effort going_away{reason:"revoked"} (500ms) and are immediately disconnected.
// - Surviving peers have their PeerIdentity/Grants refreshed and newly unauthorized remote services purged.
func (rt *NetworkRuntime) reconcileSessionsAfterAuthReload(ctx context.Context) []string {
	if rt.Auth == nil {
		return nil
	}
	rt.sessionsMu.RLock()
	sessions := make([]*PeerSession, 0, len(rt.sessions))
	for _, s := range rt.sessions {
		sessions = append(sessions, s)
	}
	rt.sessionsMu.RUnlock()

	var revoked []string
	for _, s := range sessions {
		s.mu.RLock()
		st := s.State
		peerID := s.Peer.NodeID
		sid := s.SessionID
		ctrl := s.Control
		s.mu.RUnlock()

		if st == contract.SessionClosed {
			continue
		}

		updatedIdent, authorized := rt.Auth.LookupPeer(peerID)
		if !authorized {
			if l := rt.netLogger(); l != nil {
				l.Info("revoking unauthorized peer session after config reload",
					"peer", peerID,
					"session_id", sid.String())
			}

			// Snapshot any remote services/network-scoped candidates owned by this peer so we can withdraw them from other peers.
			var peerSvcIDs []model.ServiceID
			for _, desc := range rt.Catalog.Snapshot() {
				if desc.OwnerNode == peerID {
					peerSvcIDs = append(peerSvcIDs, desc.ServiceID)
				}
			}
			localCandIDs := make(map[string]bool)
			for _, lc := range rt.Candidates.LocalCandidates() {
				localCandIDs[lc.ID] = true
			}
			var peerCandIDs []string
			for _, c := range rt.Candidates.RemoteCandidates(peerID) {
				if c.Scope == model.ScopeNetwork && !localCandIDs[c.ID] {
					peerCandIDs = append(peerCandIDs, c.ID)
				}
			}

			if st == contract.SessionActive && ctrl != nil {
				if env, err := control.EncodeEnvelope(control.TypeGoingAway, control.GoingAwayPayload{Reason: "revoked"}); err == nil {
					gaCtx, cancel := context.WithTimeout(ctx, revokedGoingAwayTimeout)
					_ = ctrl.SendEnvelope(gaCtx, env)
					cancel()
				}
			}

			rt.closeAndRemoveSession(s, contract.ErrUnauthorized)
			revoked = append(revoked, string(peerID))

			if rt.Control != nil {
				for _, svcID := range peerSvcIDs {
					if _, stillExists := rt.Catalog.Lookup(peerID, svcID); !stillExists {
						rt.Control.SyncLocalServiceWithdraw(peerID, svcID)
					}
				}
				remainingCands := make(map[string]bool)
				for _, c := range rt.Candidates.RemoteCandidates(peerID) {
					remainingCands[c.ID] = true
				}
				for _, candID := range peerCandIDs {
					if !remainingCands[candID] {
						rt.Control.SyncLocalCandidateWithdraw(candID)
					}
				}
			}
			continue
		}

		// Peer remains authorized: refresh display name and grants, and audit published remote services.
		s.mu.Lock()
		s.Peer = updatedIdent
		s.mu.Unlock()

		if !updatedIdent.Grants.IsAnchor {
			for _, desc := range rt.Catalog.Snapshot() {
				if desc.OwnerNode != peerID {
					continue
				}
				if !control.MatchesPublishServices(desc.ServiceID, updatedIdent.Grants.PublishServices) {
					rt.Catalog.RemoveFrom(peerID, sid, peerID, desc.ServiceID)
					if rt.Control != nil {
						rt.Control.SyncLocalServiceWithdraw(peerID, desc.ServiceID)
					}
					if l := rt.netLogger(); l != nil {
						l.Warn("purged newly unauthorized remote service after auth reload",
							"peer", peerID,
							"service_id", desc.ServiceID)
					}
				}
			}
		}
	}
	return revoked
}

func canonicalConfigEqual(a, b any) bool {
	ja, errA := json.Marshal(a)
	if errA != nil {
		return false
	}
	jb, errB := json.Marshal(b)
	if errB != nil {
		return false
	}
	return bytes.Equal(ja, jb)
}

var filePathReflectType = reflect.TypeOf(schema.FilePath(""))

func hasNonEmptyFilePath(cfg any) bool {
	if cfg == nil {
		return false
	}
	return valueHasNonEmptyFilePath(reflect.ValueOf(cfg))
}

func valueHasNonEmptyFilePath(v reflect.Value) bool {
	if !v.IsValid() {
		return false
	}
	for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return false
		}
		v = v.Elem()
	}
	if v.Type() == filePathReflectType {
		return v.String() != ""
	}
	switch v.Kind() {
	case reflect.Struct:
		t := v.Type()
		for i := 0; i < t.NumField(); i++ {
			if !t.Field(i).IsExported() {
				continue
			}
			if valueHasNonEmptyFilePath(v.Field(i)) {
				return true
			}
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			if valueHasNonEmptyFilePath(v.Index(i)) {
				return true
			}
		}
	case reflect.Map:
		iter := v.MapRange()
		for iter.Next() {
			if valueHasNonEmptyFilePath(iter.Value()) {
				return true
			}
		}
	}
	return false
}

func pluginConfigEqual(oldDP, newDP config.DecodedPlugin) bool {
	if oldDP.Spec.Type == "" || oldDP.Spec.Type != newDP.Spec.Type {
		return false
	}
	return canonicalConfigEqual(oldDP.Config, newDP.Config)
}

// mustReloadExternalFile returns true only when the live plugin implements contract.Reloadable
// AND its config carries a non-empty schema.FilePath (07 §2.5 external-file reload exception).
func mustReloadExternalFile(p contract.Plugin, dp config.DecodedPlugin) bool {
	if p == nil {
		return false
	}
	if _, ok := p.(contract.Reloadable); !ok {
		return false
	}
	return hasNonEmptyFilePath(dp.Config)
}

func decodedCodecSliceUnchanged(oldCodecs []contract.ProtocolCodecPlugin, oldDPs, newDPs []config.DecodedPlugin) bool {
	if len(oldDPs) != len(newDPs) || len(oldCodecs) != len(newDPs) {
		return false
	}
	for i := range oldDPs {
		if !pluginConfigEqual(oldDPs[i], newDPs[i]) {
			return false
		}
		if mustReloadExternalFile(oldCodecs[i], newDPs[i]) {
			return false
		}
	}
	return true
}

func upstreamsHaveFilePath(upstreams []config.DecodedUpstream) bool {
	for _, du := range upstreams {
		for _, dc := range du.Candidates {
			for _, dec := range dc.Decorators {
				if hasNonEmptyFilePath(dec.Config) {
					return true
				}
			}
		}
	}
	return false
}

func dialProfilesHaveFilePath(profiles []config.DecodedDialProfile) bool {
	for _, dp := range profiles {
		for _, dec := range dp.Decorators {
			if hasNonEmptyFilePath(dec.Config) {
				return true
			}
		}
	}
	return false
}
