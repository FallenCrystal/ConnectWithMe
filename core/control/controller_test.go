package control_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"slices"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/control"
	"ConnectWithMe/core/model"
)

type fakeControlChannel struct {
	id     model.ChannelID
	peer   model.PeerIdentity
	mu     sync.Mutex
	sent   []contract.Envelope
	recvCh chan contract.Envelope
	closed bool
}

func newFakeControlChannel(peer model.PeerIdentity) *fakeControlChannel {
	return &fakeControlChannel{
		peer:   peer,
		recvCh: make(chan contract.Envelope, 32),
	}
}

func (c *fakeControlChannel) ID() model.ChannelID        { return c.id }
func (c *fakeControlChannel) Spec() contract.ChannelOpenSpec { return contract.ChannelOpenSpec{} }
func (c *fakeControlChannel) Peer() model.PeerIdentity   { return c.peer }
func (c *fakeControlChannel) AsStream() (contract.HalfClosableStream, error) {
	return nil, contract.ErrStreamNotSupported
}
func (c *fakeControlChannel) Reset(uint32) error { return c.Close() }
func (c *fakeControlChannel) Close() error {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		close(c.recvCh)
	}
	c.mu.Unlock()
	return nil
}
func (c *fakeControlChannel) SendEnvelope(_ context.Context, env contract.Envelope) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		if env.Payload != nil {
			env.Payload.Release()
		}
		return contract.ErrClosed
	}
	var cloned *model.Buffer
	if env.Payload != nil {
		cloned = env.Payload.Clone()
		env.Payload.Release()
	}
	c.sent = append(c.sent, contract.Envelope{Proto: env.Proto, Headers: env.Headers, Payload: cloned})
	return nil
}
func (c *fakeControlChannel) RecvEnvelope(ctx context.Context) (contract.Envelope, error) {
	select {
	case env, ok := <-c.recvCh:
		if !ok {
			return contract.Envelope{}, contract.ErrClosed
		}
		return env, nil
	case <-ctx.Done():
		return contract.Envelope{}, ctx.Err()
	}
}

func (c *fakeControlChannel) popSent(t *testing.T) (control.ControlEnvelope, bool) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.sent) == 0 {
		return control.ControlEnvelope{}, false
	}
	env := c.sent[0]
	c.sent = c.sent[1:]
	defer func() {
		if env.Payload != nil {
			env.Payload.Release()
		}
	}()
	ce, err := control.DecodeEnvelope(env)
	if err != nil {
		t.Fatalf("DecodeEnvelope: %v", err)
	}
	return ce, true
}

type candEntry struct {
	sourcePeer model.NodeID
	sid        model.SessionID
	cand       model.Candidate
}

type svcEntry struct {
	sourcePeer model.NodeID
	sid        model.SessionID
	desc       model.ServiceDescriptor
}

type goingAwayCall struct {
	peer   model.NodeID
	sid    model.SessionID
	reason string
}

type fakeRuntimeHost struct {
	mu           sync.Mutex
	local        model.PeerIdentity
	peers        map[model.NodeID]model.PeerIdentity
	localCands   []model.Candidate
	remoteCands  []candEntry
	localSvcs    []model.ServiceDescriptor
	remoteSvcs   []svcEntry
	sessions     map[model.NodeID]control.ActiveSession
	signals      []contract.SignalMessage
	signalCh     chan contract.SignalMessage
	goingAways   []goingAwayCall
}

func newFakeRuntimeHost(local model.PeerIdentity) *fakeRuntimeHost {
	return &fakeRuntimeHost{
		local:    local,
		peers:    make(map[model.NodeID]model.PeerIdentity),
		sessions: make(map[model.NodeID]control.ActiveSession),
		signalCh: make(chan contract.SignalMessage, 16),
	}
}

func (h *fakeRuntimeHost) Local() model.PeerIdentity { return h.local }
func (h *fakeRuntimeHost) LookupPeer(id model.NodeID) (model.PeerIdentity, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p, ok := h.peers[id]
	return p, ok
}
func (h *fakeRuntimeHost) LocalCandidates() []model.Candidate {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.localCands)
}
func (h *fakeRuntimeHost) OwnerOriginatedRemoteCandidates() []model.Candidate {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []model.Candidate
	for _, e := range h.remoteCands {
		if e.sourcePeer == e.cand.TargetNode {
			out = append(out, e.cand)
		}
	}
	return out
}
func (h *fakeRuntimeHost) UpsertRemoteCandidate(sourcePeer model.NodeID, sid model.SessionID, c model.Candidate) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := range h.remoteCands {
		if h.remoteCands[i].sourcePeer == sourcePeer && h.remoteCands[i].sid == sid && h.remoteCands[i].cand.ID == c.ID {
			h.remoteCands[i].cand = c
			return
		}
	}
	h.remoteCands = append(h.remoteCands, candEntry{sourcePeer: sourcePeer, sid: sid, cand: c})
}
func (h *fakeRuntimeHost) WithdrawRemoteCandidate(sourcePeer model.NodeID, sid model.SessionID, candidateID string) (model.Candidate, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i, e := range h.remoteCands {
		if e.sourcePeer == sourcePeer && e.sid == sid && e.cand.ID == candidateID {
			h.remoteCands = append(h.remoteCands[:i], h.remoteCands[i+1:]...)
			return e.cand, true
		}
	}
	return model.Candidate{}, false
}
func (h *fakeRuntimeHost) LocalServices() []model.ServiceDescriptor {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.localSvcs)
}
func (h *fakeRuntimeHost) OwnerOriginatedRemoteServices() []model.ServiceDescriptor {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []model.ServiceDescriptor
	for _, e := range h.remoteSvcs {
		if e.sourcePeer == e.desc.OwnerNode {
			out = append(out, e.desc)
		}
	}
	return out
}
func (h *fakeRuntimeHost) UpsertRemoteService(sourcePeer model.NodeID, sid model.SessionID, desc model.ServiceDescriptor) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := range h.remoteSvcs {
		if h.remoteSvcs[i].sourcePeer == sourcePeer && h.remoteSvcs[i].sid == sid &&
			h.remoteSvcs[i].desc.OwnerNode == desc.OwnerNode && h.remoteSvcs[i].desc.ServiceID == desc.ServiceID {
			h.remoteSvcs[i].desc = desc
			return
		}
	}
	h.remoteSvcs = append(h.remoteSvcs, svcEntry{sourcePeer: sourcePeer, sid: sid, desc: desc})
}
func (h *fakeRuntimeHost) RemoveRemoteService(sourcePeer model.NodeID, sid model.SessionID, owner model.NodeID, id model.ServiceID) (model.ServiceDescriptor, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i, e := range h.remoteSvcs {
		if e.sourcePeer == sourcePeer && e.sid == sid && e.desc.OwnerNode == owner && e.desc.ServiceID == id {
			h.remoteSvcs = append(h.remoteSvcs[:i], h.remoteSvcs[i+1:]...)
			return e.desc, true
		}
	}
	return model.ServiceDescriptor{}, false
}
func (h *fakeRuntimeHost) ActiveSessions() []control.ActiveSession {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]control.ActiveSession, 0, len(h.sessions))
	for _, s := range h.sessions {
		out = append(out, s)
	}
	return out
}
func (h *fakeRuntimeHost) GetActiveSession(peer model.NodeID) (control.ActiveSession, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.sessions[peer]
	return s, ok
}
func (h *fakeRuntimeHost) DispatchSignal(_ context.Context, msg contract.SignalMessage) {
	h.mu.Lock()
	h.signals = append(h.signals, msg)
	h.mu.Unlock()
	h.signalCh <- msg
}
func (h *fakeRuntimeHost) CloseSessionGoingAway(peer model.NodeID, sid model.SessionID, reason string) {
	h.mu.Lock()
	h.goingAways = append(h.goingAways, goingAwayCall{peer: peer, sid: sid, reason: reason})
	h.mu.Unlock()
}

func TestCandidateSync_AuthorizationScopeAndRelayLoopPrevention(t *testing.T) {
	localID := model.PeerIdentity{NodeID: "n_host"}
	peerA := model.PeerIdentity{NodeID: "n_peer_a"}
	peerB := model.PeerIdentity{NodeID: "n_peer_b"}
	anchorH2 := model.PeerIdentity{NodeID: "n_anchor_h2", Grants: model.PeerGrants{IsAnchor: true}}

	host := newFakeRuntimeHost(localID)
	host.peers[peerA.NodeID] = peerA
	host.peers[peerB.NodeID] = peerB
	host.peers[anchorH2.NodeID] = anchorH2

	chA := newFakeControlChannel(peerA)
	chB := newFakeControlChannel(peerB)
	chH2 := newFakeControlChannel(anchorH2)
	var sidA, sidB, sidH2 model.SessionID
	sidA[0], sidB[0], sidH2[0] = 1, 2, 3

	sessA := control.ActiveSession{Peer: peerA, SessionID: sidA, Control: chA}
	sessB := control.ActiveSession{Peer: peerB, SessionID: sidB, Control: chB}
	sessH2 := control.ActiveSession{Peer: anchorH2, SessionID: sidH2, Control: chH2}
	host.sessions[peerA.NodeID] = sessA
	host.sessions[peerB.NodeID] = sessB
	host.sessions[anchorH2.NodeID] = sessH2

	ctrl := control.NewController(host, nil)
	defer ctrl.Close()

	// 1. Non-anchor A sends: own network cand (accepted & relayed), own host_only cand (accepted, NOT relayed),
	//    and spoofed TargetNode == B (rejected).
	env1, _ := control.EncodeEnvelope(control.TypeCandidateSync, control.CandidateSyncPayload{
		Upserts: []model.Candidate{
			{ID: "a_net", TargetNode: peerA.NodeID, Scope: model.ScopeNetwork, HandlerType: "transport.tcp"},
			{ID: "a_host", TargetNode: peerA.NodeID, Scope: model.ScopeHostOnly, HandlerType: "transport.tcp"},
			{ID: "spoof_b", TargetNode: peerB.NodeID, Scope: model.ScopeNetwork, HandlerType: "transport.tcp"},
		},
	})
	ctrl.HandleInboundEnvelope(context.Background(), sessA, env1)

	host.mu.Lock()
	if len(host.remoteCands) != 2 {
		t.Fatalf("expected 2 accepted candidates from A, got %+v", host.remoteCands)
	}
	host.mu.Unlock()

	// B must receive ONLY a_net (relayed by anchor), not a_host and not spoof_b.
	ceB, ok := chB.popSent(t)
	if !ok || ceB.Type != control.TypeCandidateSync {
		t.Fatalf("expected candidate_sync relayed to B, got (%v, %v)", ceB, ok)
	}
	var pB control.CandidateSyncPayload
	_ = json.Unmarshal(ceB.Payload, &pB)
	if len(pB.Upserts) != 1 || pB.Upserts[0].ID != "a_net" {
		t.Fatalf("unexpected relayed candidates to B: %+v", pB.Upserts)
	}

	// 2. Anchor H2 sends third-party ScopeNetwork candidate for C + local node's own ID (must reject local) + ScopeHostOnly third-party (must reject).
	//    Crucially, third-party candidate from H2 must NEVER be re-relayed to A or B!
	env2, _ := control.EncodeEnvelope(control.TypeCandidateSync, control.CandidateSyncPayload{
		Upserts: []model.Candidate{
			{ID: "c_from_h2", TargetNode: "n_peer_c", Scope: model.ScopeNetwork, HandlerType: "transport.tcp"},
			{ID: "c_hostonly", TargetNode: "n_peer_c", Scope: model.ScopeHostOnly, HandlerType: "transport.tcp"},
			{ID: "self_loop", TargetNode: localID.NodeID, Scope: model.ScopeNetwork, HandlerType: "transport.tcp"},
		},
	})
	ctrl.HandleInboundEnvelope(context.Background(), sessH2, env2)

	if _, ok := chB.popSent(t); ok {
		t.Fatal("anchor H2 third-party candidate must NEVER be re-relayed to B")
	}
	if _, ok := chA.popSent(t); ok {
		t.Fatal("anchor H2 third-party candidate must NEVER be re-relayed to A")
	}

	// H2 also received a_net relayed from anchor; drain H2 before testing Scope filtering.
	if ceH2Relay, ok := chH2.popSent(t); !ok || ceH2Relay.Type != control.TypeCandidateSync {
		t.Fatalf("expected candidate_sync relayed to H2, got (%v, %v)", ceH2Relay, ok)
	}

	// 3. Scope filtering on SyncLocalCandidateUpsert:
	ctrl.SyncLocalCandidateUpsert(model.Candidate{ID: "loc_host", Scope: model.ScopeHostOnly})
	if _, ok := chB.popSent(t); ok {
		t.Fatal("ScopeHostOnly must not be sent to non-anchor B")
	}
	if ceH2, ok := chH2.popSent(t); !ok || ceH2.Type != control.TypeCandidateSync {
		t.Fatal("ScopeHostOnly must be sent to anchor H2")
	}
	// Drain chA
	_, _ = chA.popSent(t)

	ctrl.SyncLocalCandidateUpsert(model.Candidate{ID: "loc_direct", Scope: model.ScopeDirectPeers})
	if _, ok := chH2.popSent(t); ok {
		t.Fatal("ScopeDirectPeers must not be sent to anchor H2")
	}
	if ceB2, ok := chB.popSent(t); !ok || ceB2.Type != control.TypeCandidateSync {
		t.Fatal("ScopeDirectPeers must be sent to non-anchor B")
	}

	// 4. Non-anchor B trying to withdraw A's candidate must NOT delete a_net!
	envWithdrawSpoof, _ := control.EncodeEnvelope(control.TypeCandidateSync, control.CandidateSyncPayload{
		WithdrawIDs: []string{"a_net"},
	})
	ctrl.HandleInboundEnvelope(context.Background(), sessB, envWithdrawSpoof)
	host.mu.Lock()
	foundA := false
	for _, e := range host.remoteCands {
		if e.cand.ID == "a_net" {
			foundA = true
		}
	}
	host.mu.Unlock()
	if !foundA {
		t.Fatal("non-anchor B was allowed to withdraw A's candidate")
	}
}

func TestServiceSync_PublishServicesGrantsAndRelayLoopPrevention(t *testing.T) {
	localID := model.PeerIdentity{NodeID: "n_host"}
	peerA := model.PeerIdentity{
		NodeID: "n_peer_a",
		Grants: model.PeerGrants{PublishServices: []string{"room-*"}},
	}
	peerB := model.PeerIdentity{NodeID: "n_peer_b"}
	anchorH2 := model.PeerIdentity{NodeID: "n_anchor_h2", Grants: model.PeerGrants{IsAnchor: true}}

	host := newFakeRuntimeHost(localID)
	host.peers[peerA.NodeID] = peerA
	host.peers[peerB.NodeID] = peerB
	host.peers[anchorH2.NodeID] = anchorH2

	chA := newFakeControlChannel(peerA)
	chB := newFakeControlChannel(peerB)
	chH2 := newFakeControlChannel(anchorH2)
	var sidA, sidB, sidH2 model.SessionID
	sidA[0], sidB[0], sidH2[0] = 1, 2, 3

	sessA := control.ActiveSession{Peer: peerA, SessionID: sidA, Control: chA}
	sessB := control.ActiveSession{Peer: peerB, SessionID: sidB, Control: chB}
	sessH2 := control.ActiveSession{Peer: anchorH2, SessionID: sidH2, Control: chH2}
	host.sessions[peerA.NodeID] = sessA
	host.sessions[peerB.NodeID] = sessB
	host.sessions[anchorH2.NodeID] = sessH2

	ctrl := control.NewController(host, nil)
	defer ctrl.Close()

	// Peer A publishes: room-1 (allowed), admin-db (disallowed by PublishServices), and spoofed owner B (disallowed).
	env1, _ := control.EncodeEnvelope(control.TypeServiceSync, control.ServiceSyncPayload{
		Upserts: []model.ServiceDescriptor{
			{ServiceID: "room-1", OwnerNode: peerA.NodeID, Delivery: model.DeliveryReliableOrdered, AcceptedProtos: []string{model.ProtoRawBytes}},
			{ServiceID: "admin-db", OwnerNode: peerA.NodeID, Delivery: model.DeliveryReliableOrdered, AcceptedProtos: []string{model.ProtoRawBytes}},
			{ServiceID: "room-99", OwnerNode: peerB.NodeID, Delivery: model.DeliveryReliableOrdered, AcceptedProtos: []string{model.ProtoRawBytes}},
		},
	})
	ctrl.HandleInboundEnvelope(context.Background(), sessA, env1)

	host.mu.Lock()
	if len(host.remoteSvcs) != 1 || host.remoteSvcs[0].desc.ServiceID != "room-1" {
		t.Fatalf("expected only room-1 accepted from A, got %+v", host.remoteSvcs)
	}
	host.mu.Unlock()

	// B receives relayed room-1.
	ceB, ok := chB.popSent(t)
	if !ok || ceB.Type != control.TypeServiceSync {
		t.Fatalf("expected service_sync relayed to B, got (%v, %v)", ceB, ok)
	}
	var pB control.ServiceSyncPayload
	_ = json.Unmarshal(ceB.Payload, &pB)
	if len(pB.Upserts) != 1 || pB.Upserts[0].ServiceID != "room-1" {
		t.Fatalf("unexpected relayed service_sync to B: %+v", pB.Upserts)
	}
	// Drain H2.
	_, _ = chH2.popSent(t)

	// Refresh grants dynamically via LookupPeer: revoke A's publish_services!
	host.mu.Lock()
	host.peers[peerA.NodeID] = model.PeerIdentity{NodeID: peerA.NodeID, Grants: model.PeerGrants{PublishServices: nil}}
	host.mu.Unlock()

	env2, _ := control.EncodeEnvelope(control.TypeServiceSync, control.ServiceSyncPayload{
		Upserts: []model.ServiceDescriptor{
			{ServiceID: "room-2", OwnerNode: peerA.NodeID, Delivery: model.DeliveryReliableOrdered},
		},
	})
	ctrl.HandleInboundEnvelope(context.Background(), sessA, env2)
	if _, ok := chB.popSent(t); ok {
		t.Fatal("revoked PublishServices must block subsequent service_sync from A")
	}

	// Anchor H2 sends third-party service -> accepted locally, NEVER re-relayed to A or B!
	envH2, _ := control.EncodeEnvelope(control.TypeServiceSync, control.ServiceSyncPayload{
		Upserts: []model.ServiceDescriptor{
			{ServiceID: "remote-svc", OwnerNode: "n_peer_c", Delivery: model.DeliveryReliableOrdered},
			{ServiceID: "local-overwrite", OwnerNode: localID.NodeID, Delivery: model.DeliveryReliableOrdered},
		},
	})
	ctrl.HandleInboundEnvelope(context.Background(), sessH2, envH2)
	if _, ok := chB.popSent(t); ok {
		t.Fatal("anchor H2 third-party service must NEVER be re-relayed")
	}
	host.mu.Lock()
	for _, s := range host.remoteSvcs {
		if s.desc.OwnerNode == localID.NodeID {
			t.Fatal("anchor H2 must not overwrite local node's own services")
		}
	}
	host.mu.Unlock()
}

func TestSignalAndGoingAway_RoutingAndSpoofProtection(t *testing.T) {
	localID := model.PeerIdentity{NodeID: "n_anchor"}
	peerA := model.PeerIdentity{NodeID: "n_peer_a"}
	peerB := model.PeerIdentity{NodeID: "n_peer_b"}
	anchorH2 := model.PeerIdentity{NodeID: "n_anchor_h2", Grants: model.PeerGrants{IsAnchor: true}}

	host := newFakeRuntimeHost(localID)
	host.peers[peerA.NodeID] = peerA
	host.peers[peerB.NodeID] = peerB
	host.peers[anchorH2.NodeID] = anchorH2

	chA := newFakeControlChannel(peerA)
	chB := newFakeControlChannel(peerB)
	chH2 := newFakeControlChannel(anchorH2)
	var sidA, sidB, sidH2 model.SessionID
	sidA[0], sidB[0], sidH2[0] = 1, 2, 3

	sessA := control.ActiveSession{Peer: peerA, SessionID: sidA, Control: chA}
	sessB := control.ActiveSession{Peer: peerB, SessionID: sidB, Control: chB}
	sessH2 := control.ActiveSession{Peer: anchorH2, SessionID: sidH2, Control: chH2}
	host.sessions[peerA.NodeID] = sessA
	host.sessions[peerB.NodeID] = sessB
	host.sessions[anchorH2.NodeID] = sessH2

	ctrl := control.NewController(host, nil)
	defer ctrl.Close()

	// 1. Spoofed signal to local from non-anchor A claiming From == B -> dropped
	envSpoof, _ := control.EncodeEnvelope(control.TypeSignal, control.SignalPayload{
		From:      peerB.NodeID,
		To:        localID.NodeID,
		Namespace: "test.ns",
		DataB64:   base64.StdEncoding.EncodeToString([]byte("spoof")),
		TTL:       2,
	})
	ctrl.HandleInboundEnvelope(context.Background(), sessA, envSpoof)
	select {
	case msg := <-host.signalCh:
		t.Fatalf("expected spoofed signal to be dropped, got %+v", msg)
	case <-time.After(50 * time.Millisecond):
	}

	// 2. Anchor H2 relaying signal from peerC to local -> accepted
	envAnchorRelay, _ := control.EncodeEnvelope(control.TypeSignal, control.SignalPayload{
		From:      "n_peer_c",
		To:        localID.NodeID,
		Namespace: "test.ns",
		DataB64:   base64.StdEncoding.EncodeToString([]byte("via-anchor")),
		TTL:       1,
	})
	ctrl.HandleInboundEnvelope(context.Background(), sessH2, envAnchorRelay)
	select {
	case msg := <-host.signalCh:
		if msg.From != "n_peer_c" || string(msg.Payload) != "via-anchor" {
			t.Fatalf("unexpected signal: %+v", msg)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for anchor-relayed signal")
	}

	// 3. Signal A -> B via local anchor with ttl=2 (claiming spoofed From) -> forwarded to B with From rewritten to A and ttl=1
	envFwd, _ := control.EncodeEnvelope(control.TypeSignal, control.SignalPayload{
		From:      "n_evil_spoof",
		To:        peerB.NodeID,
		Namespace: "relay.v1",
		DataB64:   base64.StdEncoding.EncodeToString([]byte("hello-b")),
		TTL:       2,
	})
	ctrl.HandleInboundEnvelope(context.Background(), sessA, envFwd)
	ceB, ok := chB.popSent(t)
	if !ok || ceB.Type != control.TypeSignal {
		t.Fatalf("expected forwarded signal to B, got (%v, %v)", ceB, ok)
	}
	var sp control.SignalPayload
	_ = json.Unmarshal(ceB.Payload, &sp)
	if sp.From != peerA.NodeID || sp.To != peerB.NodeID || sp.TTL != 1 {
		t.Fatalf("expected rewritten From=%s To=%s TTL=1, got %+v", peerA.NodeID, peerB.NodeID, sp)
	}

	// 4. Signal with ttl=1 to non-local -> dropped (max 1 hop)
	envNoTTL, _ := control.EncodeEnvelope(control.TypeSignal, control.SignalPayload{
		From:      peerA.NodeID,
		To:        peerB.NodeID,
		Namespace: "relay.v1",
		DataB64:   base64.StdEncoding.EncodeToString([]byte("drop")),
		TTL:       1,
	})
	ctrl.HandleInboundEnvelope(context.Background(), sessA, envNoTTL)
	if _, ok := chB.popSent(t); ok {
		t.Fatal("signal with ttl=1 must not be forwarded")
	}

	// 5. going_away -> triggers CloseSessionGoingAway
	envGA, _ := control.EncodeEnvelope(control.TypeGoingAway, control.GoingAwayPayload{Reason: "shutdown"})
	ctrl.HandleInboundEnvelope(context.Background(), sessA, envGA)
	host.mu.Lock()
	if len(host.goingAways) != 1 || host.goingAways[0].peer != peerA.NodeID || host.goingAways[0].reason != "shutdown" {
		t.Fatalf("expected going_away call for A, got %+v", host.goingAways)
	}
	host.mu.Unlock()
}
