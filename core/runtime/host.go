package runtime

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/control"
	"ConnectWithMe/core/events"
	"ConnectWithMe/core/model"
)

type networkHost struct {
	rt *NetworkRuntime
}

var (
	_ contract.JSONConnectorDialer  = (*networkHost)(nil)
	_ contract.LocalEndpointRevoker = (*networkHost)(nil)
)

type boundNetworkHost struct {
	*networkHost
	pluginType string
	pluginID   string
	logger     *slog.Logger
}

var (
	_ contract.JSONConnectorDialer  = (*boundNetworkHost)(nil)
	_ contract.LocalEndpointRevoker = (*boundNetworkHost)(nil)
)

func (rt *NetworkRuntime) newBoundHost(pluginType, pluginID string) *boundNetworkHost {
	return &boundNetworkHost{
		networkHost: rt.host,
		pluginType:  pluginType,
		pluginID:    pluginID,
		logger:      withPluginLogger(rt.Logger, rt.ID, pluginType, pluginID),
	}
}

func withPluginLogger(netLogger *slog.Logger, netID model.NetworkID, pluginType, pluginID string) *slog.Logger {
	if netLogger == nil {
		return events.PluginLogger(slog.Default(), netID, pluginType, pluginID)
	}
	return netLogger.With(
		slog.String("plugin_type", pluginType),
		slog.String("plugin_id", pluginID),
	)
}

func (h *boundNetworkHost) Logger() *slog.Logger {
	if h.logger != nil {
		return h.logger
	}
	return h.networkHost.Logger()
}

func (h *boundNetworkHost) AnnounceLocalEndpoint(name string, ep model.EndpointDesc) {
	h.rt.announceLocalEndpoint(h.pluginID, name, ep)
}

func (h *boundNetworkHost) RevokeLocalEndpoint(name string) {
	h.rt.revokeLocalEndpoint(h.pluginID, name)
}

func (h *networkHost) NetworkID() model.NetworkID {
	return h.rt.ID
}

func (h *networkHost) Local() model.PeerIdentity {
	if h.rt.Auth == nil {
		return model.PeerIdentity{}
	}
	return h.rt.Auth.LocalIdentity()
}

func (h *networkHost) Logger() *slog.Logger {
	return h.rt.Logger
}

func (h *networkHost) Outbound(id string) (contract.OutboundPlugin, bool) {
	h.rt.mu.RLock()
	defer h.rt.mu.RUnlock()
	if id == "" {
		id = h.rt.DefaultOutbound
	}
	ob, ok := h.rt.Outbounds[id]
	return ob, ok
}

func (h *networkHost) PacketSocket(id string) (contract.SharedPacketSocket, bool) {
	h.rt.mu.RLock()
	defer h.rt.mu.RUnlock()
	s, ok := h.rt.Sockets[id]
	return s, ok
}

func (h *networkHost) Connector(handlerType string) (contract.CandidateConnector, bool) {
	h.rt.mu.RLock()
	defer h.rt.mu.RUnlock()
	c, ok := h.rt.Connectors[handlerType]
	return c, ok
}

// DialConnectorJSON implements contract.JSONConnectorDialer so plugins can dial another plugin's
// CandidateConnector via JSON spec and local_options without importing its Go package.
func (h *networkHost) DialConnectorJSON(
	ctx context.Context,
	handlerType string,
	target model.NodeID,
	specJSON json.RawMessage,
	localOptionsJSON json.RawMessage,
) (contract.RawLink, error) {
	conn, ok := h.Connector(handlerType)
	if !ok {
		return nil, fmt.Errorf("runtime: no connector registered for %q", handlerType)
	}

	h.rt.mu.RLock()
	decodeSpec := h.rt.DecodeDialSpec
	decodeLocal := h.rt.DecodeLocalOptions
	eng := h.rt.Engine
	h.rt.mu.RUnlock()

	if decodeSpec == nil && eng != nil && eng.Registry != nil {
		decodeSpec = makeDialSpecDecoder(eng.Registry)
	}
	if decodeLocal == nil && eng != nil && eng.Registry != nil {
		decodeLocal = makeLocalOptionsDecoder(eng.Registry)
	}

	var spec any
	if decodeSpec != nil {
		var err error
		spec, err = decodeSpec(handlerType, specJSON)
		if err != nil {
			return nil, fmt.Errorf("runtime: decode %s dial spec: %w", handlerType, err)
		}
	} else if len(specJSON) > 0 {
		spec = specJSON
	}

	var localOpts any
	if decodeLocal != nil {
		var err error
		localOpts, err = decodeLocal(handlerType, localOptionsJSON)
		if err != nil {
			return nil, fmt.Errorf("runtime: decode %s local_options: %w", handlerType, err)
		}
	} else if len(localOptionsJSON) > 0 {
		localOpts = localOptionsJSON
	}

	return conn.Connect(ctx, target, spec, localOpts)
}

func (h *networkHost) EngineAttachment(key string, create func() any) any {
	if h.rt.Engine == nil {
		return h.rt.localAttachment(key, create)
	}
	return h.rt.Engine.EngineAttachment(key, create)
}

func (h *networkHost) SubscribeEvents(types ...contract.EventType) (<-chan contract.RuntimeEvent, func()) {
	return h.rt.Events.Subscribe(h.rt.ID, types...)
}

func (h *networkHost) AnnounceLocalEndpoint(name string, ep model.EndpointDesc) {
	h.rt.announceLocalEndpoint("", name, ep)
}

func (h *networkHost) RevokeLocalEndpoint(name string) {
	h.rt.revokeLocalEndpoint("", name)
}

func (h *networkHost) PublishCandidate(c model.Candidate) {
	if c.TargetNode == "" {
		c.TargetNode = h.Local().NodeID
	}
	h.rt.Candidates.PublishLocal(c)
	if h.rt.Control != nil {
		h.rt.Control.SyncLocalCandidateUpsert(c)
	}
	h.rt.emitEvent(contract.EventCandidates, "", 0, c)
}

func (h *networkHost) WithdrawCandidate(candidateID string) {
	h.rt.Candidates.WithdrawLocal(candidateID)
	if h.rt.Control != nil {
		h.rt.Control.SyncLocalCandidateWithdraw(candidateID)
	}
	h.rt.emitEvent(contract.EventCandidates, "", 0, candidateID)
}

func (h *networkHost) RemoteCandidates(target model.NodeID) []model.Candidate {
	return h.rt.Candidates.RemoteCandidates(target)
}

func (h *networkHost) AcceptDynamicInbound(ctx context.Context, link contract.RawLink, decorators []contract.LinkDecoratorPlugin) error {
	_, _, err := h.rt.AcceptInbound(ctx, link, decorators, nil)
	return err
}

func (h *networkHost) AttachDynamicOutbound(ctx context.Context, target model.NodeID, candidateID string, link contract.RawLink) error {
	_, _, err := h.rt.EstablishOutbound(ctx, target, candidateID, link, nil, "")
	return err
}

func (h *networkHost) RegisterSignalHandler(namespace string, handler contract.SignalHandler) func() {
	return h.rt.registerSignalHandler(namespace, handler)
}

func (h *networkHost) SendSignal(ctx context.Context, target model.NodeID, namespace string, payload []byte) error {
	return h.rt.sendSignal(ctx, target, namespace, payload)
}

func (h *networkHost) RegisterExtDatagramHandler(id model.ExtFrameID, handler contract.ExtDatagramHandler) func() {
	return h.rt.registerExtDatagramHandler(id, handler)
}

func (h *networkHost) SendExtDatagram(target model.NodeID, id model.ExtFrameID, payload *model.Buffer) error {
	if payload == nil {
		return errors.New("runtime: nil ext datagram payload")
	}
	sess := h.rt.GetSession(target)
	if sess == nil {
		payload.Release()
		return contract.ErrNoSession
	}
	sess.mu.RLock()
	mux := sess.Mux
	sess.mu.RUnlock()
	if mux == nil {
		payload.Release()
		return contract.ErrNotSupported
	}
	return mux.SendExtDatagram(id, payload)
}

func (h *networkHost) Sessions() []contract.SessionInfo {
	return h.rt.Sessions()
}

func (h *networkHost) EnsureSession(ctx context.Context, target model.NodeID) error {
	return h.rt.EnsureSession(ctx, target)
}

func (h *networkHost) PublishService(desc model.ServiceDescriptor, codecs []contract.ProtocolCodecPlugin, handler contract.InboundServiceHandler) (func(), error) {
	if desc.ServiceID == "" {
		return nil, errors.New("runtime: empty service_id")
	}
	desc.OwnerNode = h.Local().NodeID
	if len(codecs) > 0 {
		last := codecs[len(codecs)-1].Descriptor()
		desc.Delivery = last.RequiredDelivery
		desc.AcceptedProtos = []string{last.InternalProto}
	} else if len(desc.AcceptedProtos) == 0 {
		if desc.Delivery == model.DeliveryUnreliableMessage {
			desc.AcceptedProtos = []string{model.ProtoRawDatagram}
		} else {
			desc.AcceptedProtos = []string{model.ProtoRawBytes}
		}
	}
	stored := h.rt.Catalog.registerLocalReturning(desc, codecs, handler)
	if h.rt.Control != nil {
		h.rt.Control.SyncLocalServiceUpsert(stored)
	}
	h.rt.emitEvent(contract.EventServiceCatalog, stored.OwnerNode, 0, stored)
	if l := h.rt.netLogger(); l != nil {
		l.Info("local service published",
			"service_id", stored.ServiceID,
			"kind", stored.Kind,
			"delivery", stored.Delivery)
	}
	return func() {
		h.rt.Catalog.UnregisterLocal(stored.OwnerNode, stored.ServiceID)
		if h.rt.Control != nil {
			h.rt.Control.SyncLocalServiceWithdraw(stored.OwnerNode, stored.ServiceID)
		}
		h.rt.emitEvent(contract.EventServiceCatalog, stored.OwnerNode, 0, stored)
		if l := h.rt.netLogger(); l != nil {
			l.Info("local service unpublished", "service_id", stored.ServiceID)
		}
	}, nil
}

func (h *networkHost) WatchServices(filter contract.ServiceFilter) (<-chan contract.ServiceCatalogEvent, func()) {
	return h.rt.Catalog.Watch(filter)
}

func (h *networkHost) OpenServiceChannel(ctx context.Context, req contract.OpenServiceRequest) (contract.Channel, error) {
	target := req.PreferredOwner
	var desc model.ServiceDescriptor
	var hasDesc bool

	if target != "" {
		desc, hasDesc = h.rt.Catalog.Lookup(target, req.ServiceID)
	} else {
		var matches []model.ServiceDescriptor
		for _, d := range h.rt.Catalog.Snapshot() {
			if d.ServiceID == req.ServiceID {
				matches = append(matches, d)
			}
		}
		if len(matches) == 0 {
			return nil, contract.ErrServiceNotFound
		}
		if len(matches) == 1 {
			desc = matches[0]
			hasDesc = true
			target = desc.OwnerNode
		} else {
			slices.SortFunc(matches, func(a, b model.ServiceDescriptor) int {
				if a.OwnerNode < b.OwnerNode {
					return -1
				}
				if a.OwnerNode > b.OwnerNode {
					return 1
				}
				return 0
			})
			for _, m := range matches {
				if h.rt.Auth != nil {
					if p, ok := h.rt.Auth.LookupPeer(m.OwnerNode); ok && p.Grants.IsAnchor {
						desc = m
						hasDesc = true
						target = m.OwnerNode
						break
					}
				}
			}
			if !hasDesc {
				desc = matches[0]
				hasDesc = true
				target = desc.OwnerNode
				if h.rt.Logger != nil {
					h.rt.Logger.Warn("multiple non-anchor providers for service; selecting lexicographically smallest owner",
						"service_id", req.ServiceID, "owner", target)
				}
			}
		}
	}

	sess := h.rt.GetSession(target)
	needEnsure := sess == nil
	if sess != nil {
		sess.mu.RLock()
		st := sess.State
		sess.mu.RUnlock()
		if st != contract.SessionActive {
			needEnsure = true
		}
	}
	if needEnsure {
		if err := h.EnsureSession(ctx, target); err != nil {
			return nil, err
		}
		sess = h.rt.GetSession(target)
		if sess == nil {
			return nil, contract.ErrNoSession
		}
	}

	sess.mu.RLock()
	mux := sess.Mux
	sess.mu.RUnlock()
	if mux == nil {
		return nil, contract.ErrNotSupported
	}

	delivery := model.DeliveryReliableOrdered
	payloadProto := model.ProtoRawBytes
	if len(req.Codecs) > 0 {
		last := req.Codecs[len(req.Codecs)-1].Descriptor()
		delivery = last.RequiredDelivery
		payloadProto = last.InternalProto
	} else if hasDesc {
		if desc.Delivery != "" {
			delivery = desc.Delivery
		}
		if len(desc.AcceptedProtos) > 0 {
			payloadProto = desc.AcceptedProtos[0]
		} else if delivery == model.DeliveryUnreliableMessage {
			payloadProto = model.ProtoRawDatagram
		} else {
			payloadProto = model.ProtoRawBytes
		}
	}

	ch, err := mux.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   target,
		ServiceID:    req.ServiceID,
		Delivery:     delivery,
		PayloadProto: payloadProto,
		Metadata:     req.Metadata,
	})
	if err != nil {
		return nil, err
	}
	for i := len(req.Codecs) - 1; i >= 0; i-- {
		wrapped, err := req.Codecs[i].WrapChannel(ctx, ch, contract.CodecSideConsumer)
		if err != nil {
			_ = ch.Close()
			return nil, err
		}
		ch = wrapped
	}
	return ch, nil
}

func (rt *NetworkRuntime) sendSignal(ctx context.Context, target model.NodeID, namespace string, payload []byte) error {
	sig := control.SignalPayload{
		From:      rt.host.Local().NodeID,
		To:        target,
		Namespace: namespace,
		DataB64:   base64.StdEncoding.EncodeToString(payload),
		TTL:       2,
	}

	sendToSession := func(s *PeerSession) error {
		s.mu.RLock()
		ctrl := s.Control
		s.mu.RUnlock()
		if ctrl == nil {
			return contract.ErrNoSession
		}
		env, err := control.EncodeEnvelope(control.TypeSignal, sig)
		if err != nil {
			return err
		}
		return ctrl.SendEnvelope(ctx, env)
	}

	// Prefer direct session only when it is Active.
	direct := rt.GetSession(target)
	if direct != nil {
		direct.mu.RLock()
		st := direct.State
		direct.mu.RUnlock()
		if st == contract.SessionActive {
			return sendToSession(direct)
		}
	}

	// Otherwise route via active anchor sessions.
	rt.sessionsMu.RLock()
	var anchors []*PeerSession
	for _, s := range rt.sessions {
		s.mu.RLock()
		isAnchor := s.Peer.Grants.IsAnchor
		st := s.State
		s.mu.RUnlock()
		if isAnchor && st == contract.SessionActive {
			anchors = append(anchors, s)
		}
	}
	rt.sessionsMu.RUnlock()

	if len(anchors) > 0 {
		var lastErr error
		sent := false
		for _, a := range anchors {
			if err := sendToSession(a); err == nil {
				sent = true
			} else {
				lastErr = err
			}
		}
		if sent {
			return nil
		}
		if lastErr != nil {
			return lastErr
		}
	}

	if direct != nil {
		return sendToSession(direct)
	}
	return contract.ErrNoSession
}
