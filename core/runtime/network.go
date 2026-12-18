package runtime

import (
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
	"ConnectWithMe/core/control"
	"ConnectWithMe/core/events"
	"ConnectWithMe/core/internal/metaaccess"
	"ConnectWithMe/core/model"
)

const (
	defaultLinkConfirmTimeout = 5 * time.Second
	defaultSessionIdleGrace   = 60 * time.Second
)

type mountedOutbound struct {
	id     string
	dp     config.DecodedPlugin
	plugin contract.OutboundPlugin
}

type mountedInbound struct {
	id           string
	mount        config.InboundMount
	transportDP  config.DecodedPlugin
	decoratorDPs []config.DecodedPlugin
	tags         []string
	listener     contract.TransportListener
	decorators   []contract.LinkDecoratorPlugin
}

type mountedService struct {
	id        string
	pluginID  string
	mount     config.ServiceMount
	serviceDP config.DecodedPlugin
	codecDPs  []config.DecodedPlugin
	service   contract.ServicePlugin
	codecs    []contract.ProtocolCodecPlugin
}

type mountedDiscovery struct {
	id     string
	dp     config.DecodedPlugin
	plugin contract.DiscoveryPlugin
}

type signalEntry struct {
	id      uint64
	handler contract.SignalHandler
}

type extHandlerEntry struct {
	id      uint64
	handler contract.ExtDatagramHandler
}

type localEndpointKey struct {
	pluginID string
	name     string
}

type pendingNewKey struct {
	peer  model.NodeID
	nonce string
}

type pendingNewEntry struct {
	sid  model.SessionID
	refs int
}

// NetworkRuntime manages a single isolated network's plugins, sockets, link pipeline, and sessions.
type NetworkRuntime struct {
	ID       model.NetworkID
	Engine   *EngineRuntime
	Events   *events.EventBus
	Logger   *slog.Logger
	netLog   *slog.Logger
	Host     contract.NetworkHost
	host     *networkHost
	Auth     contract.AuthenticatorPlugin
	authID   string
	MuxSpec  contract.PluginSpec
	MuxCfg   any
	PathSpec contract.PluginSpec
	PathCfg  any

	decodedNet config.DecodedNetwork
	hasDecoded bool

	Candidates *CandidateStore
	Catalog    *ServiceCatalog

	ConfirmTimeout      time.Duration
	SessionIdleGrace    time.Duration
	ConnectionCfg       config.ConnectionConfig
	Upstreams           []provisionedUpstream
	DialProfiles        []provisionedDialProfile
	DecodeDialSpec      func(handlerType string, raw json.RawMessage) (any, error)
	DecodeLocalOptions  func(handlerType string, raw json.RawMessage) (any, error)
	OnFatalAuthRejected func(netID model.NetworkID, err error)

	Control *control.Controller
	Conn    *ConnectionManager

	fatalAuthMu  sync.Mutex
	fatalAuthErr error

	mu                 sync.RWMutex
	Outbounds          map[string]contract.OutboundPlugin
	orderedOutbound    []mountedOutbound
	DefaultOutbound    string
	packetSocketMounts []config.PacketSocketMount
	Sockets            map[string]*SharedPacketSocket
	Connectors         map[string]contract.CandidateConnector
	Inbounds           []*mountedInbound
	Discovery          []mountedDiscovery
	Services           []mountedService
	LocalEndpoints     map[localEndpointKey]model.EndpointDesc
	attachments        map[string]any
	transportConns     []contract.Plugin

	sessionsMu  sync.RWMutex
	sessions    map[model.NodeID]*PeerSession
	inFlightNew map[pendingNewKey]*pendingNewEntry

	sigMu          sync.RWMutex
	nextSigID      uint64
	signalHandlers map[string][]signalEntry
	extHandlers    map[model.ExtFrameID][]extHandlerEntry

	nextLinkID atomic.Uint64

	runMu   sync.Mutex
	started bool
	runCtx  context.Context
	cancel  context.CancelFunc
}

// NetworkRuntimeConfig allows programmatic construction of a NetworkRuntime (primarily for tests
// or custom embedders) without requiring a full config.LoadResult.
type NetworkRuntimeConfig struct {
	ID                  model.NetworkID
	Engine              *EngineRuntime
	Events              *events.EventBus
	Logger              *slog.Logger
	Auth                contract.AuthenticatorPlugin
	MuxSpec             contract.PluginSpec
	MuxCfg              any
	PathSpec            contract.PluginSpec
	PathCfg             any
	ConfirmTimeout      time.Duration
	SessionIdleGrace    time.Duration
	ConnectionCfg       config.ConnectionConfig
	Upstreams           []provisionedUpstream
	DialProfiles        []provisionedDialProfile
	DecodeDialSpec      func(handlerType string, raw json.RawMessage) (any, error)
	DecodeLocalOptions  func(handlerType string, raw json.RawMessage) (any, error)
	OnFatalAuthRejected func(netID model.NetworkID, err error)
}

// NewNetworkRuntime creates an initialized NetworkRuntime ready to attach outbounds, sockets,
// connectors, or invoke AcceptInbound / EstablishOutbound directly.
func NewNetworkRuntime(cfg NetworkRuntimeConfig) *NetworkRuntime {
	bus := cfg.Events
	if bus == nil && cfg.Engine != nil {
		bus = cfg.Engine.Events
	}
	if bus == nil {
		bus = events.NewBus()
	}
	logger := cfg.Logger
	if logger == nil {
		logger = events.NetworkLogger(slog.Default(), cfg.ID)
	}
	confirmTimeout := cfg.ConfirmTimeout
	if confirmTimeout <= 0 {
		confirmTimeout = defaultLinkConfirmTimeout
	}
	sessionIdleGrace := cfg.SessionIdleGrace
	if sessionIdleGrace <= 0 {
		sessionIdleGrace = defaultSessionIdleGrace
	}

	rt := &NetworkRuntime{
		ID:                  cfg.ID,
		Engine:              cfg.Engine,
		Events:              bus,
		Logger:              logger,
		netLog:              events.ComponentLogger(logger, "network"),
		Auth:                cfg.Auth,
		MuxSpec:             cfg.MuxSpec,
		MuxCfg:              cfg.MuxCfg,
		PathSpec:            cfg.PathSpec,
		PathCfg:             cfg.PathCfg,
		Candidates:          NewCandidateStore(),
		Catalog:             NewServiceCatalog(),
		ConfirmTimeout:      confirmTimeout,
		SessionIdleGrace:    sessionIdleGrace,
		ConnectionCfg:       cfg.ConnectionCfg,
		Upstreams:           slices.Clone(cfg.Upstreams),
		DialProfiles:        slices.Clone(cfg.DialProfiles),
		DecodeDialSpec:      cfg.DecodeDialSpec,
		DecodeLocalOptions:  cfg.DecodeLocalOptions,
		OnFatalAuthRejected: cfg.OnFatalAuthRejected,
		Outbounds:           make(map[string]contract.OutboundPlugin),
		Sockets:             make(map[string]*SharedPacketSocket),
		Connectors:          make(map[string]contract.CandidateConnector),
		LocalEndpoints:      make(map[localEndpointKey]model.EndpointDesc),
		attachments:         make(map[string]any),
		sessions:            make(map[model.NodeID]*PeerSession),
		inFlightNew:         make(map[pendingNewKey]*pendingNewEntry),
		signalHandlers:      make(map[string][]signalEntry),
		extHandlers:         make(map[model.ExtFrameID][]extHandlerEntry),
	}
	rt.host = &networkHost{rt: rt}
	rt.Host = rt.host
	rt.Control = control.NewController(&runtimeControlHost{rt: rt}, events.ComponentLogger(logger, "control"))
	return rt
}

func (rt *NetworkRuntime) netLogger() *slog.Logger {
	if rt.netLog != nil {
		return rt.netLog
	}
	return rt.Logger
}

func (rt *NetworkRuntime) localAttachment(key string, create func() any) any {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if v, ok := rt.attachments[key]; ok {
		return v
	}
	if create == nil {
		return nil
	}
	v := create()
	rt.attachments[key] = v
	return v
}

// AddOutbound registers an OutboundPlugin instance on the NetworkRuntime and binds NetworkHost if supported.
func (rt *NetworkRuntime) AddOutbound(id string, ob contract.OutboundPlugin) {
	rt.mu.Lock()
	rt.Outbounds[id] = ob
	rt.orderedOutbound = append(rt.orderedOutbound, mountedOutbound{id: id, plugin: ob})
	if rt.DefaultOutbound == "" {
		rt.DefaultOutbound = id
	}
	rt.mu.Unlock()
	if hb, ok := ob.(contract.HostBinder); ok {
		hb.BindNetworkHost(rt.newBoundHost(ob.Type(), id))
	}
}

func (rt *NetworkRuntime) announceLocalEndpoint(pluginID, name string, ep model.EndpointDesc) {
	rt.mu.Lock()
	rt.LocalEndpoints[localEndpointKey{pluginID: pluginID, name: name}] = ep
	rt.mu.Unlock()
	if l := rt.netLogger(); l != nil {
		l.Debug("local endpoint announced", "plugin_id", pluginID, "name", name, "local", ep.String())
	}
}

func (rt *NetworkRuntime) revokeLocalEndpoint(pluginID, name string) {
	rt.mu.Lock()
	_, existed := rt.LocalEndpoints[localEndpointKey{pluginID: pluginID, name: name}]
	delete(rt.LocalEndpoints, localEndpointKey{pluginID: pluginID, name: name})
	rt.mu.Unlock()
	if existed {
		if l := rt.netLogger(); l != nil {
			l.Debug("local endpoint revoked", "plugin_id", pluginID, "name", name)
		}
	}
}

func (rt *NetworkRuntime) revokePluginLocalEndpoints(pluginID string) {
	rt.mu.Lock()
	removed := 0
	for k := range rt.LocalEndpoints {
		if k.pluginID == pluginID {
			delete(rt.LocalEndpoints, k)
			removed++
		}
	}
	rt.mu.Unlock()
	if removed > 0 {
		if l := rt.netLogger(); l != nil {
			l.Debug("revoked plugin local endpoints", "plugin_id", pluginID, "count", removed)
		}
	}
}

// AddPacketSocket wraps raw in a SharedPacketSocket and registers it under id.
func (rt *NetworkRuntime) AddPacketSocket(id string, raw contract.PacketSocket) (*SharedPacketSocket, error) {
	var sockLogger *slog.Logger
	if rt.Logger != nil {
		sockLogger = events.ComponentLogger(rt.Logger, "packetsock").With(slog.String("socket_id", id))
	}
	s, err := newSharedPacketSocketWithLogger(id, raw, sockLogger)
	if err != nil {
		return nil, err
	}
	rt.mu.Lock()
	rt.Sockets[id] = s
	rt.mu.Unlock()
	return s, nil
}

// RegisterConnector registers a CandidateConnector for handlerType.
func (rt *NetworkRuntime) RegisterConnector(handlerType string, c contract.CandidateConnector) {
	rt.mu.Lock()
	rt.Connectors[handlerType] = c
	rt.mu.Unlock()
}

func (rt *NetworkRuntime) emitEvent(typ contract.EventType, peer model.NodeID, linkID model.LinkID, data any) {
	if rt.Events == nil {
		return
	}
	rt.Events.Publish(contract.RuntimeEvent{
		Type:    typ,
		Time:    time.Now(),
		Network: rt.ID,
		Peer:    peer,
		LinkID:  linkID,
		Data:    data,
	})
}

func (rt *NetworkRuntime) muxProtocol() string {
	rt.mu.RLock()
	muxSpec := rt.MuxSpec
	rt.mu.RUnlock()
	if muxSpec.NewPlugin == nil {
		return ""
	}
	inst := muxSpec.NewPlugin()
	if m, ok := inst.(contract.SessionMuxPlugin); ok {
		return m.Protocol()
	}
	return ""
}

func (rt *NetworkRuntime) confirmTimeout() time.Duration {
	rt.mu.RLock()
	d := rt.ConfirmTimeout
	rt.mu.RUnlock()
	if d <= 0 {
		return defaultLinkConfirmTimeout
	}
	return d
}

func (rt *NetworkRuntime) sessionIdleGrace() time.Duration {
	rt.mu.RLock()
	d := rt.SessionIdleGrace
	rt.mu.RUnlock()
	return d
}

// GetSession returns the active/non-closed session for peer, or nil.
func (rt *NetworkRuntime) GetSession(peer model.NodeID) *PeerSession {
	rt.sessionsMu.RLock()
	s := rt.sessions[peer]
	rt.sessionsMu.RUnlock()
	if s == nil {
		return nil
	}
	s.mu.RLock()
	st := s.State
	s.mu.RUnlock()
	if st == contract.SessionClosed {
		return nil
	}
	return s
}

// Sessions returns a snapshot of all non-closed sessions in this network.
func (rt *NetworkRuntime) Sessions() []contract.SessionInfo {
	rt.sessionsMu.RLock()
	list := make([]*PeerSession, 0, len(rt.sessions))
	for _, s := range rt.sessions {
		list = append(list, s)
	}
	rt.sessionsMu.RUnlock()

	out := make([]contract.SessionInfo, 0, len(list))
	for _, s := range list {
		info := s.SnapshotInfo()
		if info.State != contract.SessionClosed {
			out = append(out, info)
		}
	}
	slices.SortFunc(out, func(a, b contract.SessionInfo) int {
		if a.Peer.NodeID != b.Peer.NodeID {
			if a.Peer.NodeID < b.Peer.NodeID {
				return -1
			}
			return 1
		}
		as, bs := a.SessionID.String(), b.SessionID.String()
		if as < bs {
			return -1
		}
		if as > bs {
			return 1
		}
		return 0
	})
	return out
}

// AcceptInbound runs the authoritative inbound link pipeline (03 §5.4):
// decorators -> normalize -> Link Preface -> auth.Respond -> confirmation frame -> session mount.
func (rt *NetworkRuntime) AcceptInbound(
	ctx context.Context,
	raw contract.RawLink,
	decorators []contract.LinkDecoratorPlugin,
	inboundTags []string,
) (*PhysicalLink, *PeerSession, error) {
	if raw == nil || raw.Meta() == nil {
		return nil, nil, errors.New("runtime: nil inbound RawLink")
	}
	if rt.Auth == nil {
		_ = raw.Close()
		return nil, nil, errors.New("runtime: no AuthenticatorPlugin configured")
	}

	linkID := model.LinkID(rt.nextLinkID.Add(1))
	metaaccess.SetLinkID(raw.Meta(), uint64(linkID))
	if len(inboundTags) > 0 {
		metaaccess.AddTags(raw.Meta(), inboundTags...)
	}

	cur := raw
	for _, dec := range decorators {
		if dec == nil {
			continue
		}
		next, err := dec.Decorate(ctx, cur)
		if err != nil {
			if l := rt.netLogger(); l != nil {
				l.Debug("inbound link rejected by decorator",
					"link_id", linkID,
					"plugin_type", dec.Type(),
					"remote", cur.Meta().EffectiveRemote().String(),
					"err", err)
			}
			_ = cur.Close()
			return nil, nil, err
		}
		cur = next
	}

	carrier := contract.NormalizeToFrameCarrier(cur)
	if carrier == nil {
		_ = cur.Close()
		return nil, nil, errors.New("runtime: failed to normalize RawLink to FrameCarrier")
	}

	reliable := cur.Meta().Capabilities().NativeReliability == model.ReliabilityOrderedStream
	preface, err := newInboundPrefaceCarrier(carrier, rt.Auth.Type(), reliable)
	if err != nil {
		_ = carrier.Close()
		return nil, nil, err
	}

	var sessionErr error
	var stagedReq HandshakeRequest
	var stagedSID model.SessionID
	var hasStagedInFlight bool
	var stagedPeer model.NodeID

	defer func() {
		if hasStagedInFlight {
			rt.releaseInFlightNew(stagedPeer, stagedReq.SessionNonce)
		}
	}()

	policy := contract.ResponderPolicy{
		Respond: func(peer model.PeerIdentity, initiatorPayload []byte) ([]byte, error) {
			var req HandshakeRequest
			if err := json.Unmarshal(initiatorPayload, &req); err != nil {
				sessionErr = &HandshakeError{Code: HandshakeCodeVersionUnsupported}
				respBytes, _ := json.Marshal(HandshakeResponse{
					V:      HandshakeVersion,
					Status: HandshakeStatusError,
					Code:   HandshakeCodeVersionUnsupported,
				})
				return respBytes, nil
			}
			if req.V != HandshakeVersion {
				sessionErr = &HandshakeError{Code: HandshakeCodeVersionUnsupported}
				respBytes, _ := json.Marshal(HandshakeResponse{
					V:      HandshakeVersion,
					Status: HandshakeStatusError,
					Code:   HandshakeCodeVersionUnsupported,
				})
				return respBytes, nil
			}
			expectedMux := rt.muxProtocol()
			if req.Mux != expectedMux {
				sessionErr = &HandshakeError{Code: HandshakeCodeMuxMismatch}
				respBytes, _ := json.Marshal(HandshakeResponse{
					V:      HandshakeVersion,
					Status: HandshakeStatusError,
					Code:   HandshakeCodeMuxMismatch,
				})
				return respBytes, nil
			}

			sid, inFlight, hsErr := rt.stageInboundSession(peer, req)
			if hsErr != nil {
				sessionErr = hsErr
				resp := HandshakeResponse{
					V:      HandshakeVersion,
					Status: HandshakeStatusError,
					Code:   hsErr.Code,
				}
				if !hsErr.SessionID.IsZero() {
					resp.SessionID = hsErr.SessionID.String()
				}
				respBytes, _ := json.Marshal(resp)
				return respBytes, nil
			}
			stagedReq = req
			stagedSID = sid
			stagedPeer = peer.NodeID
			hasStagedInFlight = inFlight

			obs := cur.Meta().EffectiveRemote()
			respBytes, err := json.Marshal(HandshakeResponse{
				V:              HandshakeVersion,
				Status:         HandshakeStatusOK,
				SessionID:      sid.String(),
				Mux:            expectedMux,
				ObservedRemote: &obs,
				Features:       []string{},
			})
			return respBytes, err
		},
	}

	res, err := rt.Auth.Respond(ctx, preface, cur.Meta(), policy)
	if err != nil {
		code := authCodeOrDefault(err, "protocol_error")
		if l := rt.netLogger(); l != nil {
			l.Warn("inbound link authentication failed",
				"link_id", linkID,
				"code", code,
				"remote", cur.Meta().EffectiveRemote().String(),
				"err", err)
		}
		rt.emitEvent(contract.EventAuthRejected, "", linkID, contract.AuthRejectedEvent{
			Direction: model.DirectionInbound,
			Code:      code,
			Remote:    cur.Meta().EffectiveRemote(),
		})
		_ = preface.Close()
		return nil, nil, err
	}

	if sessionErr != nil {
		if l := rt.netLogger(); l != nil {
			l.Debug("inbound session handshake rejected",
				"link_id", linkID,
				"peer", res.Peer.NodeID,
				"remote", cur.Meta().EffectiveRemote().String(),
				"err", sessionErr)
		}
		preface.SetHandshakeDone()
		_ = res.Secured.Close()
		return nil, nil, sessionErr
	}

	// Keep preface in confirming mode so retransmitted CWM1+HS_INIT frames still get
	// stripped while awaiting the first authenticated 0x04 TRANSPORT frame.
	preface.SetConfirming()

	// Responder Link Confirmation (03 §4.4): wait for first authenticated frame within ConfirmTimeout.
	confirmCtx, cancelConfirm := context.WithTimeout(ctx, rt.confirmTimeout())
	firstFrame, err := res.Secured.RecvFrame(confirmCtx)
	cancelConfirm()
	if err != nil {
		if l := rt.netLogger(); l != nil {
			l.Warn("inbound link confirmation timed out",
				"link_id", linkID,
				"peer", res.Peer.NodeID,
				"remote", cur.Meta().EffectiveRemote().String(),
				"err", err)
		}
		rt.emitEvent(contract.EventAuthRejected, res.Peer.NodeID, linkID, contract.AuthRejectedEvent{
			Direction: model.DirectionInbound,
			Code:      "handshake_timeout",
			Remote:    cur.Meta().EffectiveRemote(),
		})
		_ = res.Secured.Close()
		return nil, nil, contract.WrapAuthError("handshake_timeout", err)
	}
	preface.SetHandshakeDone()
	secured := newReplayFirstFrameCarrier(res.Secured, firstFrame)

	sess, isNewSession, replacedSess, hsErr := rt.commitInboundSession(res.Peer, stagedReq, stagedSID)
	if hsErr != nil {
		_ = secured.Close()
		return nil, nil, hsErr
	}

	if replacedSess != nil {
		rt.closeAndRemoveSession(replacedSess, errors.New("replaced by peer new_session"))
	}

	pl := &PhysicalLink{
		ID:          linkID,
		Meta:        cur.Meta(),
		Carrier:     secured,
		State:       contract.LinkActive,
		ConnectedAt: time.Now(),
	}
	if err := rt.attachLinkToSession(sess, pl, isNewSession); err != nil {
		_ = secured.Close()
		return nil, nil, err
	}
	return pl, sess, nil
}

// EstablishOutbound runs the authoritative outbound link pipeline (03 §5.4):
// decorators -> normalize -> Link Preface -> auth.Initiate -> handshake payload -> session mount.
func (rt *NetworkRuntime) EstablishOutbound(
	ctx context.Context,
	target model.NodeID,
	candidateID string,
	raw contract.RawLink,
	decorators []contract.LinkDecoratorPlugin,
	sessionNonce string,
) (*PhysicalLink, *PeerSession, error) {
	return rt.establishOutboundWithBind(ctx, target, candidateID, raw, decorators, sessionNonce, model.SessionID{}, true)
}

func (rt *NetworkRuntime) establishOutboundWithBind(
	ctx context.Context,
	target model.NodeID,
	candidateID string,
	raw contract.RawLink,
	decorators []contract.LinkDecoratorPlugin,
	sessionNonce string,
	explicitBindSID model.SessionID,
	bindIsInitiator bool,
) (*PhysicalLink, *PeerSession, error) {
	if raw == nil || raw.Meta() == nil {
		return nil, nil, errors.New("runtime: nil outbound RawLink")
	}
	if rt.Auth == nil {
		_ = raw.Close()
		return nil, nil, errors.New("runtime: no AuthenticatorPlugin configured")
	}

	linkID := model.LinkID(rt.nextLinkID.Add(1))
	metaaccess.SetLinkID(raw.Meta(), uint64(linkID))
	if candidateID != "" {
		metaaccess.SetCandidateID(raw.Meta(), candidateID)
	}

	cur := raw
	for _, dec := range decorators {
		if dec == nil {
			continue
		}
		next, err := dec.Decorate(ctx, cur)
		if err != nil {
			if l := rt.netLogger(); l != nil {
				l.Debug("outbound link rejected by decorator",
					"link_id", linkID,
					"peer", target,
					"candidate_id", candidateID,
					"plugin_type", dec.Type(),
					"err", err)
			}
			_ = cur.Close()
			return nil, nil, err
		}
		cur = next
	}

	carrier := contract.NormalizeToFrameCarrier(cur)
	if carrier == nil {
		_ = cur.Close()
		return nil, nil, errors.New("runtime: failed to normalize RawLink to FrameCarrier")
	}

	preface, err := newOutboundPrefaceCarrier(carrier, rt.Auth.Type())
	if err != nil {
		_ = carrier.Close()
		return nil, nil, err
	}

	req := HandshakeRequest{
		V:        HandshakeVersion,
		Mux:      rt.muxProtocol(),
		Features: []string{},
	}
	isInitiator := true
	if !explicitBindSID.IsZero() {
		req.Mode = HandshakeModeBind
		req.SessionID = explicitBindSID.String()
		isInitiator = bindIsInitiator
	} else if existing := rt.GetSession(target); existing != nil {
		existing.mu.RLock()
		sid := existing.SessionID
		existing.mu.RUnlock()
		req.Mode = HandshakeModeBind
		req.SessionID = sid.String()
	} else {
		if sessionNonce == "" {
			sessionNonce, err = newRandomNonceHex()
			if err != nil {
				_ = preface.Close()
				return nil, nil, err
			}
		}
		req.Mode = HandshakeModeNew
		req.SessionNonce = sessionNonce
	}

	reqBytes, err := json.Marshal(req)
	if err != nil {
		_ = preface.Close()
		return nil, nil, err
	}

	res, err := rt.Auth.Initiate(ctx, preface, cur.Meta(), contract.InitiatorRequest{
		ExpectedPeer: target,
		Payload:      reqBytes,
	})
	if err != nil {
		code := authCodeOrDefault(err, "protocol_error")
		if l := rt.netLogger(); l != nil {
			l.Warn("outbound link authentication failed",
				"link_id", linkID,
				"peer", target,
				"candidate_id", candidateID,
				"code", code,
				"remote", cur.Meta().EffectiveRemote().String(),
				"err", err)
		}
		rt.emitEvent(contract.EventAuthRejected, target, linkID, contract.AuthRejectedEvent{
			Direction: model.DirectionOutbound,
			Code:      code,
			Remote:    cur.Meta().EffectiveRemote(),
		})
		_ = preface.Close()
		return nil, nil, err
	}
	preface.SetHandshakeDone()

	var resp HandshakeResponse
	if err := json.Unmarshal(res.PeerPayload, &resp); err != nil {
		_ = res.Secured.Close()
		return nil, nil, contract.WrapAuthError("protocol_error", fmt.Errorf("runtime: invalid handshake response JSON: %w", err))
	}
	if resp.Status != HandshakeStatusOK {
		if l := rt.netLogger(); l != nil {
			l.Debug("outbound session handshake rejected by peer",
				"link_id", linkID,
				"peer", res.Peer.NodeID,
				"candidate_id", candidateID,
				"code", resp.Code)
		}
		_ = res.Secured.Close()
		var sid model.SessionID
		if resp.SessionID != "" {
			sid, _ = model.ParseSessionID(resp.SessionID)
		}
		return nil, nil, &HandshakeError{Code: resp.Code, SessionID: sid}
	}

	sid, err := model.ParseSessionID(resp.SessionID)
	if err != nil {
		_ = res.Secured.Close()
		return nil, nil, contract.WrapAuthError("protocol_error", err)
	}

	if rt.Conn != nil {
		rt.Conn.notifyPeerResolved(candidateID, res.Peer.NodeID)
	}

	sess, isNew, err := rt.ensureOutboundSessionWithRole(res.Peer, sid, sessionNonce, isInitiator)
	if err != nil {
		_ = res.Secured.Close()
		return nil, nil, err
	}
	pl := &PhysicalLink{
		ID:          linkID,
		Meta:        cur.Meta(),
		Carrier:     res.Secured,
		State:       contract.LinkActive,
		ConnectedAt: time.Now(),
	}
	if err := rt.attachLinkToSession(sess, pl, isNew); err != nil {
		_ = res.Secured.Close()
		return nil, nil, err
	}

	// Emit EventObservedEndpoint AFTER attachLinkToSession succeeds so host.Sessions() reflects the active session (H4.4).
	if resp.ObservedRemote != nil {
		localEP := cur.Meta().Local()
		rt.emitEvent(contract.EventObservedEndpoint, res.Peer.NodeID, linkID, contract.ObservedEndpointEvent{
			Reporter:  res.Peer.NodeID,
			Endpoint:  *resp.ObservedRemote,
			Transport: localEP.Transport,
			SocketID:  localEP.Attributes["socket_id"],
			LinkID:    linkID,
		})
	}
	return pl, sess, nil
}

// stageInboundSession validates an inbound session request and reserves a candidate SessionID
// without mutating rt.sessions or displacing any active session until link confirmation succeeds.
func (rt *NetworkRuntime) stageInboundSession(peer model.PeerIdentity, req HandshakeRequest) (sid model.SessionID, inFlight bool, hsErr *HandshakeError) {
	rt.sessionsMu.Lock()
	defer rt.sessionsMu.Unlock()

	existing := rt.sessions[peer.NodeID]
	if existing != nil {
		existing.mu.RLock()
		st := existing.State
		existing.mu.RUnlock()
		if st == contract.SessionClosed {
			existing = nil
		}
	}

	switch req.Mode {
	case HandshakeModeBind:
		reqSID, err := model.ParseSessionID(req.SessionID)
		if err != nil || existing == nil || existing.SessionID != reqSID {
			return model.SessionID{}, false, &HandshakeError{Code: HandshakeCodeSessionNotFound}
		}
		return reqSID, false, nil

	case HandshakeModeNew:
		if req.SessionNonce == "" {
			return model.SessionID{}, false, &HandshakeError{Code: HandshakeCodeVersionUnsupported}
		}
		if existing != nil {
			existing.mu.RLock()
			exIsInit := existing.IsInitiator
			exNonce := existing.SessionNonce
			exSID := existing.SessionID
			existing.mu.RUnlock()

			// Case 2: same initiator intent.
			if !exIsInit && exNonce == req.SessionNonce {
				return exSID, false, nil
			}
			// Case 4 (local wins): simultaneous dial with localNodeID < peer.NodeID.
			if exIsInit && rt.Auth.LocalIdentity().NodeID < peer.NodeID {
				return model.SessionID{}, false, &HandshakeError{
					Code:      HandshakeCodeSessionExists,
					SessionID: exSID,
				}
			}
		}

		key := pendingNewKey{peer: peer.NodeID, nonce: req.SessionNonce}
		if ent, ok := rt.inFlightNew[key]; ok {
			ent.refs++
			return ent.sid, true, nil
		}
		newSID, err := newRandomSessionID()
		if err != nil {
			return model.SessionID{}, false, &HandshakeError{Code: HandshakeCodeBusy}
		}
		rt.inFlightNew[key] = &pendingNewEntry{sid: newSID, refs: 1}
		return newSID, true, nil

	default:
		return model.SessionID{}, false, &HandshakeError{Code: HandshakeCodeVersionUnsupported}
	}
}

func (rt *NetworkRuntime) releaseInFlightNew(peer model.NodeID, nonce string) {
	if nonce == "" {
		return
	}
	rt.sessionsMu.Lock()
	key := pendingNewKey{peer: peer, nonce: nonce}
	if ent, ok := rt.inFlightNew[key]; ok {
		ent.refs--
		if ent.refs <= 0 {
			delete(rt.inFlightNew, key)
		}
	}
	rt.sessionsMu.Unlock()
}

// commitInboundSession commits a confirmed inbound link to rt.sessions per 01 §7.2.
func (rt *NetworkRuntime) commitInboundSession(peer model.PeerIdentity, req HandshakeRequest, stagedSID model.SessionID) (sess *PeerSession, created bool, replaced *PeerSession, hsErr *HandshakeError) {
	rt.sessionsMu.Lock()
	defer rt.sessionsMu.Unlock()

	existing := rt.sessions[peer.NodeID]
	if existing != nil {
		existing.mu.RLock()
		st := existing.State
		existing.mu.RUnlock()
		if st == contract.SessionClosed {
			existing = nil
		}
	}

	switch req.Mode {
	case HandshakeModeBind:
		reqSID, err := model.ParseSessionID(req.SessionID)
		if err != nil || existing == nil || existing.SessionID != reqSID {
			return nil, false, nil, &HandshakeError{Code: HandshakeCodeSessionNotFound}
		}
		return existing, false, nil, nil

	case HandshakeModeNew:
		if req.SessionNonce == "" {
			return nil, false, nil, &HandshakeError{Code: HandshakeCodeVersionUnsupported}
		}
		if existing == nil {
			s, err := rt.newPeerSessionLocked(peer, false, req.SessionNonce, stagedSID)
			if err != nil {
				return nil, false, nil, &HandshakeError{Code: HandshakeCodeBusy}
			}
			return s, true, nil, nil
		}

		existing.mu.RLock()
		exIsInit := existing.IsInitiator
		exNonce := existing.SessionNonce
		exSID := existing.SessionID
		existing.mu.RUnlock()

		// Case 2: same initiator intent (concurrent bootstrap dials with same session_nonce),
		// or our outbound bind already committed this peer-initiated stagedSID before L1 confirmed.
		if !exIsInit && (exNonce == req.SessionNonce || (!stagedSID.IsZero() && exSID == stagedSID)) {
			if existing.SessionNonce == "" && req.SessionNonce != "" {
				existing.mu.Lock()
				if existing.SessionNonce == "" {
					existing.SessionNonce = req.SessionNonce
				}
				existing.mu.Unlock()
			}
			return existing, false, nil, nil
		}

		// Case 3: peer restarted or abandoned old peer-initiated session.
		if !exIsInit && exNonce != req.SessionNonce {
			s, err := rt.newPeerSessionLocked(peer, false, req.SessionNonce, stagedSID)
			if err != nil {
				return nil, false, nil, &HandshakeError{Code: HandshakeCodeBusy}
			}
			return s, true, existing, nil
		}

		// Case 4: simultaneous dial (existing session was initiated by local node).
		localNodeID := rt.Auth.LocalIdentity().NodeID
		if localNodeID < peer.NodeID {
			return nil, false, nil, &HandshakeError{
				Code:      HandshakeCodeSessionExists,
				SessionID: exSID,
			}
		}
		// Peer wins: replace existing session with peer's new session.
		s, err := rt.newPeerSessionLocked(peer, false, req.SessionNonce, stagedSID)
		if err != nil {
			return nil, false, nil, &HandshakeError{Code: HandshakeCodeBusy}
		}
		return s, true, existing, nil

	default:
		return nil, false, nil, &HandshakeError{Code: HandshakeCodeVersionUnsupported}
	}
}

// resolveInboundSession implements 01 §7.2 new_session / bind_session conflict resolution.
func (rt *NetworkRuntime) resolveInboundSession(peer model.PeerIdentity, req HandshakeRequest) (sess *PeerSession, created bool, replaced *PeerSession, hsErr *HandshakeError) {
	return rt.commitInboundSession(peer, req, model.SessionID{})
}

// CloseSession closes and evicts the active or orphaned session for peer, if any.
func (rt *NetworkRuntime) CloseSession(peer model.NodeID, reason error) bool {
	rt.sessionsMu.RLock()
	s := rt.sessions[peer]
	rt.sessionsMu.RUnlock()
	if s == nil {
		return false
	}
	return rt.closeAndRemoveSession(s, reason)
}

func (rt *NetworkRuntime) closeAndRemoveSession(s *PeerSession, reason error) bool {
	if s == nil {
		return false
	}
	rt.sessionsMu.Lock()
	if rt.sessions[s.Peer.NodeID] == s {
		delete(rt.sessions, s.Peer.NodeID)
	}
	rt.sessionsMu.Unlock()

	closed := s.closeTransition(reason)
	if closed {
		reasonStr := ""
		if reason != nil {
			reasonStr = reason.Error()
		}
		if l := rt.netLogger(); l != nil {
			l.Info("session closed",
				"peer", s.Peer.NodeID,
				"session_id", s.SessionID.String(),
				"reason", reasonStr)
		}
		rt.Candidates.RemoveRemoteBySourceSession(s.Peer.NodeID, s.SessionID)
		rt.Catalog.RemoveBySourceSession(s.Peer.NodeID, s.SessionID)
		rt.emitEvent(contract.EventSessionDown, s.Peer.NodeID, 0, s.SessionID)
		if rt.Conn != nil {
			rt.Conn.NotifyWakeup()
		}
	}
	return closed
}

// CloseSessionGoingAway immediately closes a peer session on receipt of going_away without Orphaned grace.
func (rt *NetworkRuntime) CloseSessionGoingAway(peer model.NodeID, sid model.SessionID, reason string) {
	if l := rt.netLogger(); l != nil {
		l.Info("received going_away from peer", "peer", peer, "session_id", sid.String(), "reason", reason)
	}
	if rt.Conn != nil {
		rt.Conn.NotifyGoingAway(peer)
	}
	rt.sessionsMu.RLock()
	s := rt.sessions[peer]
	rt.sessionsMu.RUnlock()
	if s != nil {
		s.mu.RLock()
		curSID := s.SessionID
		s.mu.RUnlock()
		if sid.IsZero() || curSID == sid {
			rt.closeAndRemoveSession(s, fmt.Errorf("going_away: %s", reason))
		}
	}
}

func (rt *NetworkRuntime) armGraceTimerLocked(s *PeerSession) {
	if s.graceTimer != nil {
		s.graceTimer.Stop()
		s.graceTimer = nil
	}
	grace := rt.sessionIdleGrace()
	if grace <= 0 {
		return
	}
	gen := s.orphanGen
	s.graceTimer = time.AfterFunc(grace, func() {
		rt.expireOrphanedSession(s, gen)
	})
}

func (rt *NetworkRuntime) expireOrphanedSession(s *PeerSession, gen uint64) {
	if s == nil {
		return
	}
	if !s.expireOrphanTransition(gen, errors.New("session idle grace expired")) {
		return
	}
	if l := rt.netLogger(); l != nil {
		l.Warn("orphaned session grace period expired; closing session",
			"peer", s.Peer.NodeID,
			"session_id", s.SessionID.String())
	}
	rt.sessionsMu.Lock()
	if rt.sessions[s.Peer.NodeID] == s {
		delete(rt.sessions, s.Peer.NodeID)
	}
	rt.sessionsMu.Unlock()
	rt.Candidates.RemoveRemoteBySourceSession(s.Peer.NodeID, s.SessionID)
	rt.Catalog.RemoveBySourceSession(s.Peer.NodeID, s.SessionID)
	rt.emitEvent(contract.EventSessionDown, s.Peer.NodeID, 0, s.SessionID)
	if rt.Conn != nil {
		rt.Conn.NotifyWakeup()
	}
}

func (rt *NetworkRuntime) ensureOutboundSession(peer model.PeerIdentity, sid model.SessionID, nonce string) (*PeerSession, bool, error) {
	return rt.ensureOutboundSessionWithRole(peer, sid, nonce, true)
}

func (rt *NetworkRuntime) ensureOutboundSessionWithRole(peer model.PeerIdentity, sid model.SessionID, nonce string, isInitiator bool) (*PeerSession, bool, error) {
	rt.sessionsMu.Lock()
	var displaced *PeerSession
	if existing := rt.sessions[peer.NodeID]; existing != nil {
		existing.mu.RLock()
		st := existing.State
		exSID := existing.SessionID
		existing.mu.RUnlock()
		if st != contract.SessionClosed && exSID == sid {
			rt.sessionsMu.Unlock()
			return existing, false, nil
		}
		if st != contract.SessionClosed && exSID != sid {
			displaced = existing
		}
	}
	s, err := rt.newPeerSessionLocked(peer, isInitiator, nonce, sid)
	rt.sessionsMu.Unlock()

	if err != nil {
		return nil, false, err
	}
	if displaced != nil {
		rt.closeAndRemoveSession(displaced, errors.New("replaced by remote session_id"))
	}
	return s, true, nil
}

func (rt *NetworkRuntime) newPeerSessionLocked(peer model.PeerIdentity, isInitiator bool, nonce string, sid model.SessionID) (*PeerSession, error) {
	if sid.IsZero() {
		var err error
		sid, err = newRandomSessionID()
		if err != nil {
			return nil, err
		}
	}
	s := &PeerSession{
		SessionID:    sid,
		Peer:         peer,
		IsInitiator:  isInitiator,
		State:        contract.SessionEstablishing,
		SessionNonce: nonce,
		Links:        NewLinkSet(),
	}

	rt.mu.RLock()
	muxSpec := rt.MuxSpec
	muxCfg := rt.MuxCfg
	pathSpec := rt.PathSpec
	pathCfg := rt.PathCfg
	rt.mu.RUnlock()

	if muxSpec.NewPlugin != nil {
		muxInst := muxSpec.NewPlugin().(contract.SessionMuxPlugin)
		if prov, ok := muxInst.(contract.Provisioner); ok {
			muxInstID := fmt.Sprintf("%s@%s", muxSpec.Type, peer.NodeID)
			pctx := contract.ProvisionContext{
				Context:    context.Background(),
				NetworkID:  rt.ID,
				InstanceID: muxInstID,
				Logger:     withPluginLogger(rt.Logger, rt.ID, muxSpec.Type, muxInstID),
			}
			if err := prov.Provision(pctx, muxCfg); err != nil {
				return nil, err
			}
		}
		var pathInst contract.PathPolicyPlugin
		if pathSpec.NewPlugin != nil {
			pathInst = pathSpec.NewPlugin().(contract.PathPolicyPlugin)
			if prov, ok := pathInst.(contract.Provisioner); ok {
				pathInstID := fmt.Sprintf("%s@%s", pathSpec.Type, peer.NodeID)
				pctx := contract.ProvisionContext{
					Context:    context.Background(),
					NetworkID:  rt.ID,
					InstanceID: pathInstID,
					Logger:     withPluginLogger(rt.Logger, rt.ID, pathSpec.Type, pathInstID),
				}
				if err := prov.Provision(pctx, pathCfg); err != nil {
					return nil, err
				}
			}
		}
		ctrl, err := muxInst.BindSession(contract.SessionBinding{
			IsInitiator: isInitiator,
			Peer:        peer,
			Policy:      pathInst,
			OnAcceptChannel: func(ch contract.Channel) {
				rt.handleInboundChannel(s, ch)
			},
			OnExtDatagram: func(id model.ExtFrameID, payload *model.Buffer) {
				rt.dispatchExtDatagram(peer.NodeID, id, payload)
			},
			OnLinkState: func(id model.LinkID, st contract.LinkState) {
				if l := rt.netLogger(); l != nil {
					l.Debug("link state changed", "peer", peer.NodeID, "link_id", id, "state", st.String())
				}
				if st == contract.LinkDead {
					if pl, ok := s.Links.Remove(id); ok && pl.Carrier != nil {
						_ = pl.Carrier.Close()
					}
					rt.emitEvent(contract.EventLinkState, peer.NodeID, id, st)
					rt.emitEvent(contract.EventLinkDown, peer.NodeID, id, "dead")
					return
				}
				rt.emitEvent(contract.EventLinkState, peer.NodeID, id, st)
			},
			OnLinkPrune: func(id model.LinkID) {
				if l := rt.netLogger(); l != nil {
					l.Debug("link pruned", "peer", peer.NodeID, "link_id", id)
				}
				if pl, ok := s.Links.Remove(id); ok && pl.Carrier != nil {
					_ = pl.Carrier.Close()
				}
				rt.emitEvent(contract.EventLinkDown, peer.NodeID, id, "pruned")
			},
			OnPrimaryChanged: func(d contract.PathDecision) {
				if l := rt.netLogger(); l != nil {
					l.Info("primary path changed",
						"peer", peer.NodeID,
						"stream_primary", d.StreamPrimary,
						"datagram_primary", d.DatagramPrimary)
				}
				rt.emitEvent(contract.EventPrimaryChanged, peer.NodeID, d.StreamPrimary, d)
			},
			OnEmpty: func() {
				s.mu.Lock()
				if s.State == contract.SessionActive && s.Links.Count() == 0 {
					s.State = contract.SessionOrphaned
					s.OrphanedSince = time.Now()
					s.orphanGen++
					rt.armGraceTimerLocked(s)
					s.mu.Unlock()
					if l := rt.netLogger(); l != nil {
						l.Warn("session entered orphaned state; grace timer armed",
							"peer", peer.NodeID,
							"session_id", s.SessionID.String(),
							"grace_ms", rt.sessionIdleGrace().Milliseconds())
					}
					rt.emitEvent(contract.EventSessionOrphaned, peer.NodeID, 0, s.SessionID)
					return
				}
				s.mu.Unlock()
			},
		})
		if err != nil {
			return nil, err
		}
		s.Mux = muxInst
		s.Policy = pathInst
		s.Control = ctrl
	}

	rt.sessions[peer.NodeID] = s
	return s, nil
}

func (rt *NetworkRuntime) attachLinkToSession(s *PeerSession, pl *PhysicalLink, isNew bool) error {
	s.mu.Lock()
	if s.State == contract.SessionClosed {
		s.mu.Unlock()
		if isNew {
			rt.closeAndRemoveSession(s, contract.ErrClosed)
		}
		return contract.ErrClosed
	}
	s.Links.Add(pl)
	mux := s.Mux
	s.mu.Unlock()

	if mux != nil {
		if err := mux.AddLink(contract.MuxLinkHandle{
			ID:      pl.ID,
			Meta:    pl.Meta,
			Carrier: pl.Carrier,
		}); err != nil {
			if isNew {
				s.Links.Remove(pl.ID)
				rt.closeAndRemoveSession(s, err)
			} else {
				s.mu.Lock()
				s.Links.Remove(pl.ID)
				becameOrphaned := false
				if s.State == contract.SessionActive && s.Links.Count() == 0 {
					s.State = contract.SessionOrphaned
					s.OrphanedSince = time.Now()
					s.orphanGen++
					rt.armGraceTimerLocked(s)
					becameOrphaned = true
				}
				s.mu.Unlock()
				if becameOrphaned {
					rt.emitEvent(contract.EventSessionOrphaned, s.Peer.NodeID, 0, s.SessionID)
				}
			}
			return err
		}
	}

	s.mu.Lock()
	if s.State == contract.SessionClosed {
		s.mu.Unlock()
		s.Links.Remove(pl.ID)
		if pl.Carrier != nil {
			_ = pl.Carrier.Close()
		}
		return contract.ErrClosed
	}
	prevState := s.State
	if mux != nil && s.Links.Count() == 0 {
		enteredOrphaned := false
		if prevState != contract.SessionOrphaned {
			s.State = contract.SessionOrphaned
			s.OrphanedSince = time.Now()
			s.orphanGen++
			rt.armGraceTimerLocked(s)
			enteredOrphaned = true
		}
		s.mu.Unlock()
		rt.emitEvent(contract.EventLinkUp, s.Peer.NodeID, pl.ID, pl.Meta.EffectiveRemote())
		if enteredOrphaned {
			rt.emitEvent(contract.EventSessionOrphaned, s.Peer.NodeID, 0, s.SessionID)
		}
		return nil
	}
	if prevState == contract.SessionEstablishing || prevState == contract.SessionOrphaned {
		if s.graceTimer != nil {
			s.graceTimer.Stop()
			s.graceTimer = nil
		}
		s.orphanGen++
		s.State = contract.SessionActive
		s.OrphanedSince = time.Time{}
	}
	var startCtrl bool
	var ctrlSess control.ActiveSession
	if s.State == contract.SessionActive && s.Control != nil && !s.controlStarted && rt.Control != nil {
		s.controlStarted = true
		startCtrl = true
		ctrlSess = control.ActiveSession{
			Peer:      s.Peer,
			SessionID: s.SessionID,
			Control:   s.Control,
		}
	}
	s.mu.Unlock()

	if startCtrl {
		rt.runMu.Lock()
		ctrlCtx := rt.runCtx
		rt.runMu.Unlock()
		if ctrlCtx == nil {
			ctrlCtx = context.Background()
		}
		rt.Control.OnSessionActive(ctrlCtx, ctrlSess)
	}

	rt.emitEvent(contract.EventLinkUp, s.Peer.NodeID, pl.ID, pl.Meta.EffectiveRemote())
	if l := rt.netLogger(); l != nil {
		l.Debug("link attached to session",
			"peer", s.Peer.NodeID,
			"session_id", s.SessionID.String(),
			"link_id", pl.ID,
			"direction", pl.Meta.Direction(),
			"remote", pl.Meta.EffectiveRemote().String())
	}
	if prevState == contract.SessionEstablishing || prevState == contract.SessionOrphaned {
		if l := rt.netLogger(); l != nil {
			l.Info("session up",
				"peer", s.Peer.NodeID,
				"peer_name", s.Peer.DisplayName,
				"session_id", s.SessionID.String(),
				"link_id", pl.ID,
				"recovered", prevState == contract.SessionOrphaned)
		}
		rt.emitEvent(contract.EventSessionUp, s.Peer.NodeID, pl.ID, s.SessionID)
	}
	return nil
}

func (rt *NetworkRuntime) handleInboundChannel(s *PeerSession, ch contract.Channel) {
	spec := ch.Spec()
	desc, codecs, handler, ok := rt.Catalog.LookupLocal(spec.ServiceID)
	if !ok || handler == nil {
		if l := rt.netLogger(); l != nil {
			l.Warn("rejected inbound channel: unknown service",
				"peer", s.Peer.NodeID,
				"channel_id", ch.ID(),
				"service_id", spec.ServiceID,
				"code", 7)
		}
		_ = ch.Reset(7)
		return
	}
	if desc.Delivery != spec.Delivery || !slices.Contains(desc.AcceptedProtos, spec.PayloadProto) {
		if l := rt.netLogger(); l != nil {
			l.Warn("rejected inbound channel: delivery or payload protocol mismatch",
				"peer", s.Peer.NodeID,
				"channel_id", ch.ID(),
				"service_id", spec.ServiceID,
				"delivery", spec.Delivery,
				"proto", spec.PayloadProto,
				"code", 2)
		}
		_ = ch.Reset(2)
		return
	}
	cur := ch
	for i := len(codecs) - 1; i >= 0; i-- {
		wrapped, err := codecs[i].WrapChannel(context.Background(), cur, contract.CodecSideProvider)
		if err != nil {
			if l := rt.netLogger(); l != nil {
				l.Warn("rejected inbound channel: codec wrap failed",
					"peer", s.Peer.NodeID,
					"channel_id", ch.ID(),
					"service_id", spec.ServiceID,
					"plugin_type", codecs[i].Type(),
					"err", err)
			}
			_ = cur.Reset(7)
			return
		}
		cur = wrapped
	}
	if l := rt.netLogger(); l != nil {
		l.Debug("accepted inbound service channel",
			"peer", s.Peer.NodeID,
			"channel_id", ch.ID(),
			"service_id", spec.ServiceID)
	}
	go handler(context.Background(), cur)
}

func (rt *NetworkRuntime) dispatchSignal(ctx context.Context, msg contract.SignalMessage) {
	rt.sigMu.RLock()
	list := slices.Clone(rt.signalHandlers[msg.Namespace])
	rt.sigMu.RUnlock()
	for _, entry := range list {
		entry.handler(ctx, msg)
	}
	if rt.Conn != nil {
		rt.Conn.NotifyWakeup()
	}
}

// EnsureSession ensures an active session exists with target, triggering ConnectionManager if running.
func (rt *NetworkRuntime) EnsureSession(ctx context.Context, target model.NodeID) error {
	if s := rt.GetSession(target); s != nil {
		s.mu.RLock()
		st := s.State
		s.mu.RUnlock()
		if st == contract.SessionActive {
			return nil
		}
	}
	if rt.Conn == nil {
		return contract.ErrNoSession
	}
	return rt.Conn.EnsureSession(ctx, target)
}

// FatalAuthError returns the fatal unauthorized error if all enabled upstreams exceeded retry limits.
func (rt *NetworkRuntime) FatalAuthError() error {
	rt.fatalAuthMu.Lock()
	defer rt.fatalAuthMu.Unlock()
	return rt.fatalAuthErr
}

func (rt *NetworkRuntime) clearFatalAuth() {
	rt.fatalAuthMu.Lock()
	rt.fatalAuthErr = nil
	rt.fatalAuthMu.Unlock()
}

func (rt *NetworkRuntime) recordFatalAuthRejected(err error) {
	if l := rt.netLogger(); l != nil {
		l.Error("fatal authentication rejection across all upstreams", "err", err)
	}
	rt.fatalAuthMu.Lock()
	if rt.fatalAuthErr == nil {
		rt.fatalAuthErr = err
	}
	cb := rt.OnFatalAuthRejected
	rt.fatalAuthMu.Unlock()
	if cb != nil {
		cb(rt.ID, err)
	}
}

func (rt *NetworkRuntime) registerSignalHandler(namespace string, h contract.SignalHandler) func() {
	if h == nil {
		return func() {}
	}
	rt.sigMu.Lock()
	rt.nextSigID++
	id := rt.nextSigID
	rt.signalHandlers[namespace] = append(rt.signalHandlers[namespace], signalEntry{id: id, handler: h})
	rt.sigMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			rt.sigMu.Lock()
			list := rt.signalHandlers[namespace]
			for i, e := range list {
				if e.id == id {
					rt.signalHandlers[namespace] = append(list[:i], list[i+1:]...)
					break
				}
			}
			rt.sigMu.Unlock()
		})
	}
}

func (rt *NetworkRuntime) registerExtDatagramHandler(extID model.ExtFrameID, h contract.ExtDatagramHandler) func() {
	if h == nil {
		return func() {}
	}
	rt.sigMu.Lock()
	rt.nextSigID++
	id := rt.nextSigID
	rt.extHandlers[extID] = append(rt.extHandlers[extID], extHandlerEntry{id: id, handler: h})
	rt.sigMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			rt.sigMu.Lock()
			list := rt.extHandlers[extID]
			for i, e := range list {
				if e.id == id {
					rt.extHandlers[extID] = append(list[:i], list[i+1:]...)
					break
				}
			}
			rt.sigMu.Unlock()
		})
	}
}

func (rt *NetworkRuntime) dispatchExtDatagram(from model.NodeID, extID model.ExtFrameID, payload *model.Buffer) {
	rt.sigMu.RLock()
	list := slices.Clone(rt.extHandlers[extID])
	rt.sigMu.RUnlock()
	if len(list) == 0 {
		payload.Release()
		return
	}
	for i, entry := range list {
		if i < len(list)-1 {
			payload.Retain()
		}
		entry.handler(from, payload)
	}
}

func authCodeOrDefault(err error, fallback string) string {
	var ae contract.AuthError
	if errors.As(err, &ae) && ae.AuthCode() != "" {
		return ae.AuthCode()
	}
	return fallback
}

func (rt *NetworkRuntime) inboundCallback(inb *mountedInbound) contract.InboundRawLinkHandler {
	return func(linkCtx context.Context, link contract.RawLink) {
		rt.mu.RLock()
		decs := slices.Clone(inb.decorators)
		tags := slices.Clone(inb.tags)
		inbID := inb.id
		rt.mu.RUnlock()
		_, _, err := rt.AcceptInbound(linkCtx, link, decs, tags)
		if err != nil {
			if l := rt.netLogger(); l != nil {
				l.Debug("inbound link failed", "inbound_id", inbID, "err", err)
			}
		}
	}
}

// Start executes Steps 4-6 of the network lifecycle (03 §6.1, 07 §4).
func (rt *NetworkRuntime) Start(ctx context.Context) error {
	rt.runMu.Lock()
	defer rt.runMu.Unlock()
	if rt.started {
		return nil
	}

	if l := rt.netLogger(); l != nil {
		l.Info("network starting")
	}

	runCtx, cancel := context.WithCancel(ctx)
	rt.runCtx = runCtx
	rt.cancel = cancel

	// Start outbounds first, then create SharedPacketSockets.
	var startedOutbounds []contract.OutboundPlugin
	rollback := func() {
		for i := len(startedOutbounds) - 1; i >= 0; i-- {
			if st, ok := startedOutbounds[i].(contract.Stopper); ok {
				_ = st.Stop(context.Background())
			}
		}
		rt.mu.Lock()
		for id, s := range rt.Sockets {
			_ = s.Close()
			delete(rt.Sockets, id)
		}
		rt.mu.Unlock()
		cancel()
	}

	for _, ob := range rt.orderedOutbound {
		if st, ok := ob.plugin.(contract.Starter); ok {
			if err := st.Start(runCtx); err != nil {
				if l := rt.netLogger(); l != nil {
					l.Error("network start failed: outbound start error", "plugin_id", ob.id, "err", err)
				}
				rollback()
				return err
			}
			startedOutbounds = append(startedOutbounds, ob.plugin)
		}
	}

	for _, psm := range rt.packetSocketMounts {
		if !psm.IsEnabled() {
			continue
		}
		obID := psm.Outbound
		if obID == "" {
			obID = rt.DefaultOutbound
		}
		ob, ok := rt.Outbounds[obID]
		if !ok {
			rollback()
			return fmt.Errorf("runtime: packet_socket %q references missing outbound %q", psm.ID, obID)
		}
		rawSock, err := ob.ListenPacket(runCtx, psm.Bind)
		if err != nil {
			if l := rt.netLogger(); l != nil {
				l.Error("network start failed: listen packet socket error", "socket_id", psm.ID, "err", err)
			}
			rollback()
			return err
		}
		var sockLogger *slog.Logger
		if rt.Logger != nil {
			sockLogger = events.ComponentLogger(rt.Logger, "packetsock").With(slog.String("socket_id", psm.ID))
		}
		shared, err := newSharedPacketSocketWithLogger(psm.ID, rawSock, sockLogger)
		if err != nil {
			_ = rawSock.Close()
			rollback()
			return err
		}
		rt.mu.Lock()
		rt.Sockets[psm.ID] = shared
		rt.mu.Unlock()
	}

	// Start order: auth -> codecs -> decorators -> transportConns -> services -> discovery -> inbounds (03 §6.1, 07 §4).
	var startedPlugins []contract.Plugin
	stopStarted := func() {
		for i := len(startedPlugins) - 1; i >= 0; i-- {
			if st, ok := startedPlugins[i].(contract.Stopper); ok {
				_ = st.Stop(context.Background())
			}
		}
	}
	startPlugin := func(p contract.Plugin) error {
		if p == nil {
			return nil
		}
		if st, ok := p.(contract.Starter); ok {
			if err := st.Start(runCtx); err != nil {
				return err
			}
			startedPlugins = append(startedPlugins, p)
		}
		return nil
	}

	if err := startPlugin(rt.Auth); err != nil {
		if l := rt.netLogger(); l != nil {
			l.Error("network start failed: auth start error", "err", err)
		}
		rollback()
		return err
	}

	// Start codecs before services (07 §4).
	for _, svc := range rt.Services {
		for _, cd := range svc.codecs {
			if err := startPlugin(cd); err != nil {
				if l := rt.netLogger(); l != nil {
					l.Error("network start failed: codec start error", "plugin_type", cd.Type(), "err", err)
				}
				stopStarted()
				rollback()
				return err
			}
		}
	}

	// Start decorators (inbounds, upstreams.bootstrap, dial_profiles) before services/inbounds/Conn (07 §4).
	for _, inb := range rt.Inbounds {
		for _, dec := range inb.decorators {
			if err := startPlugin(dec); err != nil {
				if l := rt.netLogger(); l != nil {
					l.Error("network start failed: inbound decorator start error", "inbound_id", inb.id, "plugin_type", dec.Type(), "err", err)
				}
				stopStarted()
				rollback()
				return err
			}
		}
	}
	for _, up := range rt.Upstreams {
		for _, bc := range up.Bootstrap {
			for _, dec := range bc.Decorators {
				if err := startPlugin(dec); err != nil {
					if l := rt.netLogger(); l != nil {
						l.Error("network start failed: upstream decorator start error", "upstream_id", up.ID, "plugin_type", dec.Type(), "err", err)
					}
					stopStarted()
					rollback()
					return err
				}
			}
		}
	}
	for _, dp := range rt.DialProfiles {
		for _, dec := range dp.Decorators {
			if err := startPlugin(dec); err != nil {
				if l := rt.netLogger(); l != nil {
					l.Error("network start failed: dial_profile decorator start error", "plugin_type", dec.Type(), "err", err)
				}
				stopStarted()
				rollback()
				return err
			}
		}
	}
	for _, tc := range rt.transportConns {
		if err := startPlugin(tc); err != nil {
			if l := rt.netLogger(); l != nil {
				l.Error("network start failed: transport connector start error", "plugin_type", tc.Type(), "err", err)
			}
			stopStarted()
			rollback()
			return err
		}
	}

	for _, svc := range rt.Services {
		if err := startPlugin(svc.service); err != nil {
			if l := rt.netLogger(); l != nil {
				l.Error("network start failed: service start error", "plugin_id", svc.id, "err", err)
			}
			stopStarted()
			rollback()
			return err
		}
	}
	for _, disc := range rt.Discovery {
		if err := startPlugin(disc.plugin); err != nil {
			if l := rt.netLogger(); l != nil {
				l.Error("network start failed: discovery start error", "plugin_id", disc.id, "err", err)
			}
			stopStarted()
			rollback()
			return err
		}
	}

	var startedInbounds []contract.TransportListener
	for _, inb := range rt.Inbounds {
		if err := inb.listener.Listen(runCtx, rt.inboundCallback(inb)); err != nil {
			if l := rt.netLogger(); l != nil {
				l.Error("network start failed: inbound listener error", "inbound_id", inb.id, "err", err)
			}
			for i := len(startedInbounds) - 1; i >= 0; i-- {
				_ = startedInbounds[i].Close()
			}
			stopStarted()
			rollback()
			return err
		}
		startedInbounds = append(startedInbounds, inb.listener)
	}

	// Step 6 (03 §6.1): Start ConnectionManager (non-blocking background dialing).
	if rt.Conn == nil {
		rt.Conn = NewConnectionManager(rt)
	}
	rt.Conn.Start(runCtx)

	rt.started = true
	if l := rt.netLogger(); l != nil {
		l.Info("network started",
			"inbounds", len(rt.Inbounds),
			"services", len(rt.Services),
			"discovery", len(rt.Discovery),
			"upstreams", len(rt.Upstreams))
	}
	return nil
}

// Stop gracefully stops the network runtime in 03 §6.2 & 07 §4 order.
func (rt *NetworkRuntime) Stop(ctx context.Context) error {
	rt.runMu.Lock()
	if !rt.started {
		rt.runMu.Unlock()
		return nil
	}
	rt.started = false
	cancel := rt.cancel
	rt.runMu.Unlock()

	if l := rt.netLogger(); l != nil {
		l.Info("network stopping")
	}

	// 1. Stop ConnectionManager and close inbound listeners.
	if rt.Conn != nil {
		rt.Conn.Stop()
	}
	rt.mu.RLock()
	inbounds := slices.Clone(rt.Inbounds)
	discovery := slices.Clone(rt.Discovery)
	services := slices.Clone(rt.Services)
	upstreams := slices.Clone(rt.Upstreams)
	dialProfiles := slices.Clone(rt.DialProfiles)
	transportConns := slices.Clone(rt.transportConns)
	outbounds := slices.Clone(rt.orderedOutbound)
	rt.mu.RUnlock()

	for _, inb := range inbounds {
		_ = inb.listener.Close()
		if st, ok := inb.listener.(contract.Stopper); ok {
			_ = st.Stop(ctx)
		}
	}

	// 2. Send going_away on active ControlChannels (best effort).
	rt.sessionsMu.RLock()
	sessions := make([]*PeerSession, 0, len(rt.sessions))
	for _, s := range rt.sessions {
		sessions = append(sessions, s)
	}
	rt.sessionsMu.RUnlock()

	for _, s := range sessions {
		s.mu.RLock()
		st := s.State
		ctrl := s.Control
		s.mu.RUnlock()
		if st == contract.SessionActive && ctrl != nil {
			if env, err := control.EncodeEnvelope(control.TypeGoingAway, control.GoingAwayPayload{Reason: "shutdown"}); err == nil {
				_ = ctrl.SendEnvelope(ctx, env)
			}
		}
	}

	// 3. Stop discovery and services.
	for i := len(discovery) - 1; i >= 0; i-- {
		if st, ok := discovery[i].plugin.(contract.Stopper); ok {
			_ = st.Stop(ctx)
		}
	}
	for i := len(services) - 1; i >= 0; i-- {
		if st, ok := services[i].service.(contract.Stopper); ok {
			_ = st.Stop(ctx)
		}
	}

	// 4. Close sessions and control controller.
	for _, s := range sessions {
		rt.closeAndRemoveSession(s, errors.New("shutdown"))
	}
	if rt.Control != nil {
		rt.Control.Close()
	}

	// 5. Stop codecs, decorators (inbounds, upstreams.bootstrap, dial_profiles), and transportConns (07 §4).
	for i := len(services) - 1; i >= 0; i-- {
		for j := len(services[i].codecs) - 1; j >= 0; j-- {
			if st, ok := services[i].codecs[j].(contract.Stopper); ok {
				_ = st.Stop(ctx)
			}
		}
	}
	for i := len(dialProfiles) - 1; i >= 0; i-- {
		for j := len(dialProfiles[i].Decorators) - 1; j >= 0; j-- {
			if st, ok := dialProfiles[i].Decorators[j].(contract.Stopper); ok {
				_ = st.Stop(ctx)
			}
		}
	}
	for i := len(upstreams) - 1; i >= 0; i-- {
		for j := len(upstreams[i].Bootstrap) - 1; j >= 0; j-- {
			for k := len(upstreams[i].Bootstrap[j].Decorators) - 1; k >= 0; k-- {
				if st, ok := upstreams[i].Bootstrap[j].Decorators[k].(contract.Stopper); ok {
					_ = st.Stop(ctx)
				}
			}
		}
	}
	for i := len(inbounds) - 1; i >= 0; i-- {
		for j := len(inbounds[i].decorators) - 1; j >= 0; j-- {
			if st, ok := inbounds[i].decorators[j].(contract.Stopper); ok {
				_ = st.Stop(ctx)
			}
		}
	}
	for i := len(transportConns) - 1; i >= 0; i-- {
		if st, ok := transportConns[i].(contract.Stopper); ok {
			_ = st.Stop(ctx)
		}
	}

	// 6. Close shared sockets, outbounds, and auth.
	rt.mu.Lock()
	for id, sock := range rt.Sockets {
		_ = sock.Close()
		delete(rt.Sockets, id)
	}
	rt.mu.Unlock()

	for i := len(outbounds) - 1; i >= 0; i-- {
		if st, ok := outbounds[i].plugin.(contract.Stopper); ok {
			_ = st.Stop(ctx)
		}
	}
	if st, ok := rt.Auth.(contract.Stopper); ok {
		_ = st.Stop(ctx)
	}
	if cancel != nil {
		cancel()
	}
	if l := rt.netLogger(); l != nil {
		l.Info("network stopped")
	}
	return nil
}

// Snapshot returns the NetworkSnapshot for status reporting (without secrets).
func (rt *NetworkRuntime) Snapshot() NetworkSnapshot {
	rt.mu.RLock()
	localEPs := make([]LocalEndpointInfo, 0, len(rt.LocalEndpoints))
	for k, ep := range rt.LocalEndpoints {
		localEPs = append(localEPs, LocalEndpointInfo{
			PluginID: k.pluginID,
			Name:     k.name,
			Endpoint: ep,
		})
	}
	sockets := make([]*SharedPacketSocket, 0, len(rt.Sockets))
	for _, sock := range rt.Sockets {
		if sock != nil {
			sockets = append(sockets, sock)
		}
	}
	services := slices.Clone(rt.Services)
	rt.mu.RUnlock()

	slices.SortFunc(localEPs, func(a, b LocalEndpointInfo) int {
		if a.PluginID != b.PluginID {
			if a.PluginID < b.PluginID {
				return -1
			}
			return 1
		}
		if a.Name < b.Name {
			return -1
		}
		if a.Name > b.Name {
			return 1
		}
		return 0
	})

	var packetSockets []PacketSocketSnapshot
	if len(sockets) > 0 {
		packetSockets = make([]PacketSocketSnapshot, 0, len(sockets))
		for _, sock := range sockets {
			packetSockets = append(packetSockets, PacketSocketSnapshot{
				ID:               sock.ID(),
				Local:            sock.LocalEndpoint(),
				DroppedUnmatched: sock.DroppedUnmatched(),
				DroppedOverflow:  sock.DroppedOverflow(),
			})
		}
		slices.SortFunc(packetSockets, func(a, b PacketSocketSnapshot) int {
			if a.ID < b.ID {
				return -1
			}
			if a.ID > b.ID {
				return 1
			}
			return 0
		})
	}

	var serviceStats []ServiceStatsSnapshot
	for _, svc := range services {
		if svc.service == nil {
			continue
		}
		sp, ok := svc.service.(contract.PluginStatsProvider)
		if !ok {
			continue
		}
		rawStats := sp.StatsMap()
		if len(rawStats) == 0 {
			continue
		}
		cloned := make(map[string]uint64, len(rawStats))
		for k, v := range rawStats {
			if k != "" {
				cloned[k] = v
			}
		}
		if len(cloned) == 0 {
			continue
		}
		pid := svc.pluginID
		if pid == "" {
			pid = svc.id
		}
		serviceStats = append(serviceStats, ServiceStatsSnapshot{
			PluginID:   pid,
			PluginType: svc.service.Type(),
			Stats:      cloned,
		})
	}
	if len(serviceStats) > 1 {
		slices.SortFunc(serviceStats, func(a, b ServiceStatsSnapshot) int {
			if a.PluginID != b.PluginID {
				if a.PluginID < b.PluginID {
					return -1
				}
				return 1
			}
			if a.PluginType < b.PluginType {
				return -1
			}
			if a.PluginType > b.PluginType {
				return 1
			}
			return 0
		})
	}

	var local model.PeerIdentity
	if rt.Auth != nil {
		local = rt.Auth.LocalIdentity()
	}

	return NetworkSnapshot{
		ID:             rt.ID,
		Local:          local,
		Sessions:       rt.Sessions(),
		Catalog:        rt.Catalog.Snapshot(),
		LocalEndpoints: localEPs,
		PacketSockets:  packetSockets,
		ServiceStats:   serviceStats,
	}
}

func resolveEnvelopeID(env config.PluginEnvelope, idx int) string {
	if env.ID != "" {
		return env.ID
	}
	return fmt.Sprintf("%s#%d", env.Type, idx)
}

type runtimeControlHost struct {
	rt *NetworkRuntime
}

func (h *runtimeControlHost) Local() model.PeerIdentity {
	if h.rt.Auth == nil {
		return model.PeerIdentity{}
	}
	return h.rt.Auth.LocalIdentity()
}

func (h *runtimeControlHost) LookupPeer(id model.NodeID) (model.PeerIdentity, bool) {
	if h.rt.Auth == nil {
		return model.PeerIdentity{}, false
	}
	return h.rt.Auth.LookupPeer(id)
}

func (h *runtimeControlHost) LocalCandidates() []model.Candidate {
	return h.rt.Candidates.LocalCandidates()
}

func (h *runtimeControlHost) OwnerOriginatedRemoteCandidates() []model.Candidate {
	return h.rt.Candidates.OwnerOriginatedRemoteCandidates()
}

func (h *runtimeControlHost) UpsertRemoteCandidate(sourcePeer model.NodeID, sessionID model.SessionID, c model.Candidate) {
	h.rt.Candidates.UpsertRemoteFrom(sourcePeer, sessionID, c)
	h.rt.emitEvent(contract.EventCandidates, c.TargetNode, 0, c)
	if h.rt.Conn != nil {
		h.rt.Conn.NotifyWakeup()
	}
}

func (h *runtimeControlHost) WithdrawRemoteCandidate(sourcePeer model.NodeID, sessionID model.SessionID, candidateID string) (model.Candidate, bool) {
	removed, ok := h.rt.Candidates.WithdrawRemoteFrom(sourcePeer, sessionID, candidateID)
	if ok {
		h.rt.emitEvent(contract.EventCandidates, removed.TargetNode, 0, candidateID)
		if h.rt.Conn != nil {
			h.rt.Conn.NotifyWakeup()
		}
	}
	return removed, ok
}

func (h *runtimeControlHost) LocalServices() []model.ServiceDescriptor {
	return h.rt.Catalog.LocalDescriptors()
}

func (h *runtimeControlHost) OwnerOriginatedRemoteServices() []model.ServiceDescriptor {
	return h.rt.Catalog.OwnerOriginatedRemote()
}

func (h *runtimeControlHost) UpsertRemoteService(sourcePeer model.NodeID, sessionID model.SessionID, desc model.ServiceDescriptor) {
	h.rt.Catalog.UpsertFrom(sourcePeer, sessionID, desc)
}

func (h *runtimeControlHost) RemoveRemoteService(sourcePeer model.NodeID, sessionID model.SessionID, owner model.NodeID, id model.ServiceID) (model.ServiceDescriptor, bool) {
	return h.rt.Catalog.RemoveFrom(sourcePeer, sessionID, owner, id)
}

func (h *runtimeControlHost) ActiveSessions() []control.ActiveSession {
	h.rt.sessionsMu.RLock()
	list := make([]*PeerSession, 0, len(h.rt.sessions))
	for _, s := range h.rt.sessions {
		list = append(list, s)
	}
	h.rt.sessionsMu.RUnlock()

	var out []control.ActiveSession
	for _, s := range list {
		s.mu.RLock()
		st := s.State
		peer := s.Peer
		sid := s.SessionID
		ctrl := s.Control
		s.mu.RUnlock()
		if st == contract.SessionActive && ctrl != nil {
			out = append(out, control.ActiveSession{
				Peer:      peer,
				SessionID: sid,
				Control:   ctrl,
			})
		}
	}
	return out
}

func (h *runtimeControlHost) GetActiveSession(peer model.NodeID) (control.ActiveSession, bool) {
	s := h.rt.GetSession(peer)
	if s == nil {
		return control.ActiveSession{}, false
	}
	s.mu.RLock()
	st := s.State
	p := s.Peer
	sid := s.SessionID
	ctrl := s.Control
	s.mu.RUnlock()
	if st != contract.SessionActive || ctrl == nil {
		return control.ActiveSession{}, false
	}
	return control.ActiveSession{
		Peer:      p,
		SessionID: sid,
		Control:   ctrl,
	}, true
}

func (h *runtimeControlHost) DispatchSignal(ctx context.Context, msg contract.SignalMessage) {
	h.rt.dispatchSignal(ctx, msg)
}

func (h *runtimeControlHost) CloseSessionGoingAway(peer model.NodeID, sessionID model.SessionID, reason string) {
	h.rt.CloseSessionGoingAway(peer, sessionID, reason)
}

// InboundListeners returns a snapshot slice of currently mounted inbound TransportListeners.
func (rt *NetworkRuntime) InboundListeners() []contract.TransportListener {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	out := make([]contract.TransportListener, 0, len(rt.Inbounds))
	for _, inb := range rt.Inbounds {
		if inb != nil && inb.listener != nil {
			out = append(out, inb.listener)
		}
	}
	return out
}
