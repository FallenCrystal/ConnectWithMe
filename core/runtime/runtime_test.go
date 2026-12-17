package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/internal/testsim"
)

type mockRawLink struct {
	meta   *model.LinkMeta
	stream contract.RawStream
	packet contract.FrameCarrier
}

func (l *mockRawLink) Meta() *model.LinkMeta         { return l.meta }
func (l *mockRawLink) Stream() contract.RawStream    { return l.stream }
func (l *mockRawLink) Packet() contract.FrameCarrier { return l.packet }
func (l *mockRawLink) Close() error {
	if l.stream != nil {
		return l.stream.Close()
	}
	if l.packet != nil {
		return l.packet.Close()
	}
	return nil
}

type chanCarrier struct {
	tx        chan *model.Buffer
	rx        chan *model.Buffer
	closed    atomic.Bool
	closeOnce sync.Once
	closedCh  chan struct{}
	maxFrame  int
}

func newChanCarrierPair(maxFrame int) (*chanCarrier, *chanCarrier) {
	a2b := make(chan *model.Buffer, 32)
	b2a := make(chan *model.Buffer, 32)
	return &chanCarrier{tx: a2b, rx: b2a, closedCh: make(chan struct{}), maxFrame: maxFrame},
		&chanCarrier{tx: b2a, rx: a2b, closedCh: make(chan struct{}), maxFrame: maxFrame}
}

func (c *chanCarrier) MaxFrameBytes() int          { return c.maxFrame }
func (c *chanCarrier) SetDeadline(time.Time) error { return nil }
func (c *chanCarrier) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closedCh)
	})
	return nil
}
func (c *chanCarrier) SendFrame(ctx context.Context, frame *model.Buffer) error {
	if c.closed.Load() {
		frame.Release()
		return contract.ErrClosed
	}
	select {
	case c.tx <- frame:
		return nil
	case <-ctx.Done():
		frame.Release()
		return ctx.Err()
	case <-c.closedCh:
		frame.Release()
		return contract.ErrClosed
	}
}
func (c *chanCarrier) RecvFrame(ctx context.Context) (*model.Buffer, error) {
	select {
	case b := <-c.rx:
		return b, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.closedCh:
		return nil, contract.ErrClosed
	}
}

type mockAuthPlugin struct {
	typ   string
	local model.PeerIdentity
	peers map[model.NodeID]model.PeerIdentity
}

func (a *mockAuthPlugin) Type() string                       { return a.typ }
func (a *mockAuthPlugin) LocalIdentity() model.PeerIdentity { return a.local }
func (a *mockAuthPlugin) LookupPeer(id model.NodeID) (model.PeerIdentity, bool) {
	p, ok := a.peers[id]
	return p, ok
}
func (a *mockAuthPlugin) Initiate(ctx context.Context, raw contract.FrameCarrier, _ *model.LinkMeta, req contract.InitiatorRequest) (*contract.HandshakeResult, error) {
	target := req.ExpectedPeer
	if target == "" && len(a.peers) == 1 {
		for id := range a.peers {
			target = id
		}
	}
	peer, ok := a.peers[target]
	if !ok {
		return nil, contract.ErrUnknownPeer
	}
	// Send [localNodeIDLen][localNodeID][payload]
	nid := []byte(a.local.NodeID)
	b := model.AcquireBuffer(1 + len(nid) + len(req.Payload))
	b.Bytes()[0] = byte(len(nid))
	copy(b.Bytes()[1:1+len(nid)], nid)
	copy(b.Bytes()[1+len(nid):], req.Payload)
	if err := raw.SendFrame(ctx, b); err != nil {
		return nil, err
	}
	respBuf, err := raw.RecvFrame(ctx)
	if err != nil {
		return nil, err
	}
	respPayload := append([]byte(nil), respBuf.Bytes()...)
	respBuf.Release()
	if string(respPayload) == "REJECT:unauthorized" {
		return nil, contract.ErrUnauthorized
	}
	return &contract.HandshakeResult{
		Peer:        peer,
		PeerPayload: respPayload,
		Secured:     raw,
	}, nil
}
func (a *mockAuthPlugin) Respond(ctx context.Context, raw contract.FrameCarrier, _ *model.LinkMeta, policy contract.ResponderPolicy) (*contract.HandshakeResult, error) {
	buf, err := raw.RecvFrame(ctx)
	if err != nil {
		return nil, err
	}
	data := buf.Bytes()
	if len(data) < 1 {
		buf.Release()
		return nil, contract.NewAuthError("protocol_error", "empty")
	}
	nLen := int(data[0])
	if len(data) < 1+nLen {
		buf.Release()
		return nil, contract.NewAuthError("protocol_error", "short")
	}
	peerID := model.NodeID(data[1 : 1+nLen])
	initPayload := append([]byte(nil), data[1+nLen:]...)
	buf.Release()

	peer, ok := a.peers[peerID]
	if !ok {
		rej := model.AcquireBuffer(len("REJECT:unauthorized"))
		copy(rej.Bytes(), "REJECT:unauthorized")
		_ = raw.SendFrame(ctx, rej)
		return nil, contract.ErrUnauthorized
	}
	respPayload, err := policy.Respond(peer, initPayload)
	if err != nil {
		return nil, err
	}
	rb := model.AcquireBuffer(len(respPayload))
	copy(rb.Bytes(), respPayload)
	if err := raw.SendFrame(ctx, rb); err != nil {
		return nil, err
	}
	return &contract.HandshakeResult{
		Peer:        peer,
		PeerPayload: initPayload,
		Secured:     raw,
	}, nil
}

type mockPassDecorator struct {
	obs *model.ObservedEndpoint
}

func (d *mockPassDecorator) Type() string { return "decorator.mock" }
func (d *mockPassDecorator) Decorate(_ context.Context, link contract.RawLink) (contract.RawLink, error) {
	if d.obs != nil {
		link.Meta().AppendObservation(*d.obs)
	}
	return link, nil
}

func TestLinkPreface_MatchingMismatchAndUnreliableDrop(t *testing.T) {
	// 1. Auth mismatch yields auth_mismatch on both sides
	c1, c2 := newChanCarrierPair(65535)
	outPref, _ := newOutboundPrefaceCarrier(c1, "auth.noise")
	inPref, _ := newInboundPrefaceCarrier(c2, "auth.other", true)

	errCh := make(chan error, 2)
	go func() {
		b := model.AcquireBuffer(5)
		copy(b.Bytes(), "hello")
		_ = outPref.SendFrame(context.Background(), b)
		_, err := outPref.RecvFrame(context.Background())
		errCh <- err
	}()
	go func() {
		_, err := inPref.RecvFrame(context.Background())
		errCh <- err
	}()
	for i := 0; i < 2; i++ {
		err := <-errCh
		var ae contract.AuthError
		if !errors.As(err, &ae) || ae.AuthCode() != "auth_mismatch" {
			t.Fatalf("expected auth_mismatch, got %v", err)
		}
	}

	// 2. Unreliable inbound drops invalid magic silently then accepts valid CWM1 frame
	u1, u2 := newChanCarrierPair(1227)
	uOut, _ := newOutboundPrefaceCarrier(u1, "auth.noise")
	uIn, _ := newInboundPrefaceCarrier(u2, "auth.noise", false)

	junk := model.AcquireBuffer(4)
	copy(junk.Bytes(), "JUNK")
	_ = u1.SendFrame(context.Background(), junk)

	valid := model.AcquireBuffer(7)
	copy(valid.Bytes(), "payload")
	_ = uOut.SendFrame(context.Background(), valid)

	got, err := uIn.RecvFrame(context.Background())
	if err != nil {
		t.Fatalf("RecvFrame after junk drop failed: %v", err)
	}
	if string(got.Bytes()) != "payload" {
		t.Fatalf("got %q, want payload", string(got.Bytes()))
	}
	got.Release()

	// After SetHandshakeDone, passthrough works without prefix
	uOut.SetHandshakeDone()
	uIn.SetHandshakeDone()
	p2 := model.AcquireBuffer(4)
	copy(p2.Bytes(), "raw!")
	_ = uOut.SendFrame(context.Background(), p2)
	got2, err := uIn.RecvFrame(context.Background())
	if err != nil || string(got2.Bytes()) != "raw!" {
		t.Fatalf("passthrough failed: (%v, %v)", got2, err)
	}
	got2.Release()
}

func TestPipeline_InboundOutboundConfirmationAndObservedEndpoint(t *testing.T) {
	nodeA := model.PeerIdentity{NodeID: "n_aaaaaaaaaaaaaaaaaaaaaaaa", DisplayName: "A"}
	nodeB := model.PeerIdentity{NodeID: "n_bbbbbbbbbbbbbbbbbbbbbbbb", DisplayName: "B", Grants: model.PeerGrants{IsAnchor: true}}

	rtA := NewNetworkRuntime(NetworkRuntimeConfig{
		ID: "netA",
		Auth: &mockAuthPlugin{
			typ:   "auth.mock",
			local: nodeA,
			peers: map[model.NodeID]model.PeerIdentity{nodeB.NodeID: nodeB},
		},
		ConfirmTimeout: 2 * time.Second,
	})
	rtB := NewNetworkRuntime(NetworkRuntimeConfig{
		ID: "netB",
		Auth: &mockAuthPlugin{
			typ:   "auth.mock",
			local: nodeB,
			peers: map[model.NodeID]model.PeerIdentity{nodeA.NodeID: nodeA},
		},
		ConfirmTimeout: 2 * time.Second,
	})

	evChA, unsubA := rtA.Host.SubscribeEvents(contract.EventObservedEndpoint, contract.EventSessionUp, contract.EventLinkUp)
	defer unsubA()

	cA, cB := newChanCarrierPair(65535)
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
	localA := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "10.0.0.2:50000", Transport: "udp", Attributes: map[string]string{"socket_id": "udp_main"}}
	remA := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "198.51.100.1:17000", Transport: "udp"}
	localB := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "198.51.100.1:17000", Transport: "udp"}
	remB := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:40000", Transport: "udp"}

	// Decorator on B appends verified observation of A's real IP
	decB := &mockPassDecorator{
		obs: &model.ObservedEndpoint{
			Endpoint:       model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.55:51234", Transport: "udp"},
			Verified:       true,
			VerifierPlugin: "decorator.mock",
			ObservedAt:     time.Now(),
		},
	}

	var inPL *PhysicalLink
	var inSess *PeerSession
	inDone := make(chan error, 1)
	go func() {
		var err error
		inPL, inSess, err = rtB.AcceptInbound(context.Background(), &mockRawLink{
			meta:   model.NewLinkMeta(model.DirectionInbound, "in_udp", localB, remB, caps),
			packet: cB,
		}, []contract.LinkDecoratorPlugin{decB}, []string{"edge"})
		inDone <- err
	}()

	outPL, outSess, err := rtA.EstablishOutbound(context.Background(), nodeB.NodeID, "cand1", &mockRawLink{
		meta:   model.NewLinkMeta(model.DirectionOutbound, "udp", localA, remA, caps),
		packet: cA,
	}, nil, "")
	if err != nil {
		t.Fatalf("EstablishOutbound: %v", err)
	}

	// Initiator sends first authenticated frame to trigger responder confirmation (03 §4.4)
	probe := model.AcquireBuffer(5)
	copy(probe.Bytes(), "PROBE")
	if err := outPL.Carrier.SendFrame(context.Background(), probe); err != nil {
		t.Fatalf("send confirm probe: %v", err)
	}

	if err := <-inDone; err != nil {
		t.Fatalf("AcceptInbound: %v", err)
	}
	if inSess.SessionID != outSess.SessionID {
		t.Fatalf("session ID mismatch: in=%s out=%s", inSess.SessionID, outSess.SessionID)
	}

	// Replay wrapper must preserve the exact confirmation frame for downstream consumer/mux!
	gotProbe, err := inPL.Carrier.RecvFrame(context.Background())
	if err != nil {
		t.Fatalf("RecvFrame first frame on responder: %v", err)
	}
	if string(gotProbe.Bytes()) != "PROBE" {
		t.Fatalf("first frame = %q, want PROBE", string(gotProbe.Bytes()))
	}
	gotProbe.Release()

	// Verify EventObservedEndpoint on initiator A
	var sawObserved bool
	timeout := time.After(time.Second)
	for !sawObserved {
		select {
		case ev := <-evChA:
			if ev.Type == contract.EventObservedEndpoint {
				oe := ev.Data.(contract.ObservedEndpointEvent)
				if oe.Endpoint.Value != "203.0.113.55:51234" || oe.SocketID != "udp_main" || oe.Transport != "udp" {
					t.Fatalf("unexpected ObservedEndpointEvent: %+v", oe)
				}
				sawObserved = true
			}
		case <-timeout:
			t.Fatal("timed out waiting for EventObservedEndpoint")
		}
	}

	// Establish second outbound link -> must bind_session to same SessionID
	cA2, cB2 := newChanCarrierPair(65535)
	go func() {
		_, _, err := rtB.AcceptInbound(context.Background(), &mockRawLink{
			meta:   model.NewLinkMeta(model.DirectionInbound, "in_udp", localB, remB, caps),
			packet: cB2,
		}, nil, nil)
		inDone <- err
	}()
	outPL2, outSess2, err := rtA.EstablishOutbound(context.Background(), nodeB.NodeID, "cand2", &mockRawLink{
		meta:   model.NewLinkMeta(model.DirectionOutbound, "udp", localA, remA, caps),
		packet: cA2,
	}, nil, "")
	if err != nil {
		t.Fatalf("EstablishOutbound #2 (bind_session): %v", err)
	}
	if outSess2.SessionID != outSess.SessionID {
		t.Fatalf("bind_session created new session %s != %s", outSess2.SessionID, outSess.SessionID)
	}
	p2 := model.AcquireBuffer(6)
	copy(p2.Bytes(), "PROBE2")
	_ = outPL2.Carrier.SendFrame(context.Background(), p2)
	if err := <-inDone; err != nil {
		t.Fatalf("AcceptInbound #2: %v", err)
	}
	if outSess.Links.Count() != 2 || inSess.Links.Count() != 2 {
		t.Fatalf("expected 2 links on both sides, got out=%d in=%d", outSess.Links.Count(), inSess.Links.Count())
	}
}

func TestConflictResolution_01_7_2_AndConfirmationTimeout(t *testing.T) {
	nodeA := model.PeerIdentity{NodeID: "n_aaaaaaaaaaaaaaaaaaaaaaaa"}
	nodeB := model.PeerIdentity{NodeID: "n_bbbbbbbbbbbbbbbbbbbbbbbb"}

	rt := NewNetworkRuntime(NetworkRuntimeConfig{
		ID: "test",
		Auth: &mockAuthPlugin{
			typ:   "auth.mock",
			local: nodeA,
			peers: map[model.NodeID]model.PeerIdentity{nodeB.NodeID: nodeB},
		},
	})

	// Case 1: no existing session -> creates new session
	s1, created, replaced, hsErr := rt.resolveInboundSession(nodeB, HandshakeRequest{
		V: 1, Mode: HandshakeModeNew, SessionNonce: "11111111111111111111111111111111",
	})
	if hsErr != nil || !created || replaced != nil {
		t.Fatalf("case 1 failed: created=%v replaced=%v err=%v", created, replaced, hsErr)
	}

	// Case 2: same peer-initiated session_nonce -> reuse s1
	s2, created, replaced, hsErr := rt.resolveInboundSession(nodeB, HandshakeRequest{
		V: 1, Mode: HandshakeModeNew, SessionNonce: "11111111111111111111111111111111",
	})
	if hsErr != nil || created || replaced != nil || s2.SessionID != s1.SessionID {
		t.Fatalf("case 2 failed: s2=%v created=%v err=%v", s2, created, hsErr)
	}

	// Case 3: different session_nonce -> replace s1
	s3, created, replaced, hsErr := rt.resolveInboundSession(nodeB, HandshakeRequest{
		V: 1, Mode: HandshakeModeNew, SessionNonce: "22222222222222222222222222222222",
	})
	if hsErr != nil || !created || replaced != s1 || s3.SessionID == s1.SessionID {
		t.Fatalf("case 3 failed: created=%v replaced=%v err=%v", created, replaced, hsErr)
	}

	// Case 4a: simultaneous dial where local (A) < peer (B) -> local wins, returns session_exists
	rt.sessionsMu.Lock()
	localInitSess, _ := rt.newPeerSessionLocked(nodeB, true, "aaaa", model.SessionID{})
	rt.sessionsMu.Unlock()
	_, _, _, hsErr = rt.resolveInboundSession(nodeB, HandshakeRequest{
		V: 1, Mode: HandshakeModeNew, SessionNonce: "33333333333333333333333333333333",
	})
	if hsErr == nil || hsErr.Code != HandshakeCodeSessionExists || hsErr.SessionID != localInitSess.SessionID {
		t.Fatalf("case 4a failed: got %+v, want session_exists(%s)", hsErr, localInitSess.SessionID)
	}

	// Case 4b: simultaneous dial where peer (A) < local (B) -> peer wins, local session replaced
	rtB := NewNetworkRuntime(NetworkRuntimeConfig{
		ID: "testB",
		Auth: &mockAuthPlugin{
			typ:   "auth.mock",
			local: nodeB,
			peers: map[model.NodeID]model.PeerIdentity{nodeA.NodeID: nodeA},
		},
		ConfirmTimeout: 80 * time.Millisecond,
	})
	rtB.sessionsMu.Lock()
	bInitSess, _ := rtB.newPeerSessionLocked(nodeA, true, "bbbb", model.SessionID{})
	rtB.sessionsMu.Unlock()

	sWin, created, replaced, hsErr := rtB.resolveInboundSession(nodeA, HandshakeRequest{
		V: 1, Mode: HandshakeModeNew, SessionNonce: "44444444444444444444444444444444",
	})
	if hsErr != nil || !created || replaced != bInitSess || sWin.SessionID == bInitSess.SessionID {
		t.Fatalf("case 4b failed: created=%v replaced=%v err=%v", created, replaced, hsErr)
	}

	// Unconfirmed inbound link must fail with handshake_timeout and emit EventAuthRejected
	evCh, unsub := rtB.Host.SubscribeEvents(contract.EventAuthRejected)
	defer unsub()

	c1, c2 := newChanCarrierPair(65535)
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:9999", Transport: "tcp"}

	// Simulate initiator that completes handshake but NEVER sends confirmation frame
	go func() {
		pref, _ := newOutboundPrefaceCarrier(c1, "auth.mock")
		reqBytes, _ := json.Marshal(HandshakeRequest{V: 1, Mode: HandshakeModeNew, SessionNonce: "55555555555555555555555555555555"})
		nid := []byte(nodeA.NodeID)
		b := model.AcquireBuffer(1 + len(nid) + len(reqBytes))
		b.Bytes()[0] = byte(len(nid))
		copy(b.Bytes()[1:1+len(nid)], nid)
		copy(b.Bytes()[1+len(nid):], reqBytes)
		_ = pref.SendFrame(context.Background(), b)
		rb, err := pref.RecvFrame(context.Background())
		if err == nil {
			rb.Release()
		}
	}()

	_, _, err := rtB.AcceptInbound(context.Background(), &mockRawLink{
		meta:   model.NewLinkMeta(model.DirectionInbound, "in", ep, ep, caps),
		packet: c2,
	}, nil, nil)
	var ae contract.AuthError
	if !errors.As(err, &ae) || ae.AuthCode() != "handshake_timeout" {
		t.Fatalf("expected handshake_timeout, got %v", err)
	}
	select {
	case ev := <-evCh:
		re := ev.Data.(contract.AuthRejectedEvent)
		if re.Code != "handshake_timeout" {
			t.Fatalf("event code = %q, want handshake_timeout", re.Code)
		}
	case <-time.After(time.Second):
		t.Fatal("expected EventAuthRejected on confirmation timeout")
	}
}

func TestEngineRuntime_LifecycleAndSnapshot(t *testing.T) {
	reg := registry.New()
	type mockOutboundCfg struct {
		Tag string `json:"tag,omitempty" jsonschema:"description=tag"`
	}
	type mockEmptyCfg struct{}
	reg.Register(contract.PluginSpec{
		Type:         "outbound.mock",
		Category:     contract.CategoryOutbound,
		Summary:      "mock outbound",
		SlotDefault:  true,
		OutboundCaps: contract.OutboundCaps{Stream: true, Packet: true},
		NewConfig:    func() any { return &mockOutboundCfg{} },
		NewPlugin:    func() contract.Plugin { return &testOutboundPlugin{} },
	})
	reg.Register(contract.PluginSpec{
		Type:      "auth.mock",
		Category:  contract.CategoryAuth,
		Summary:   "mock auth",
		NewConfig: func() any { return &mockEmptyCfg{} },
		NewPlugin: func() contract.Plugin {
			return &mockAuthPlugin{
				typ:   "auth.mock",
				local: model.PeerIdentity{NodeID: "n_localnode0000000000000000", DisplayName: "local"},
				peers: map[model.NodeID]model.PeerIdentity{},
			}
		},
	})
	reg.Register(contract.PluginSpec{
		Type:        "mux.mock",
		Category:    contract.CategoryMux,
		Summary:     "mock mux",
		SlotDefault: true,
		NewConfig:   func() any { return &mockEmptyCfg{} },
		NewPlugin:   func() contract.Plugin { return &testMuxPlugin{} },
	})
	reg.Register(contract.PluginSpec{
		Type:        "path.mock",
		Category:    contract.CategoryPathPolicy,
		Summary:     "mock path",
		SlotDefault: true,
		NewConfig:   func() any { return &mockEmptyCfg{} },
		NewPlugin:   func() contract.Plugin { return &testPathPlugin{} },
	})

	loadRes := &config.LoadResult{
		ProfilePath: "/tmp/test.jsonc",
		Root:        config.RootConfig{Runtime: config.DefaultRuntimeConfig()},
		Networks: []config.DecodedNetwork{
			{
				Config: config.NetworkConfig{
					ID:              "net1",
					DefaultOutbound: "ob1",
					PacketSockets: []config.PacketSocketMount{
						{ID: "sock1", Bind: "127.0.0.1:0"},
					},
				},
				Auth:       config.DecodedPlugin{Envelope: config.PluginEnvelope{Type: "auth.mock"}, Spec: mustLookup(reg, "auth.mock"), Config: &mockEmptyCfg{}},
				Mux:        config.DecodedPlugin{Envelope: config.PluginEnvelope{Type: "mux.mock"}, Spec: mustLookup(reg, "mux.mock"), Config: &mockEmptyCfg{}},
				PathPolicy: config.DecodedPlugin{Envelope: config.PluginEnvelope{Type: "path.mock"}, Spec: mustLookup(reg, "path.mock"), Config: &mockEmptyCfg{}},
				Outbounds: []config.DecodedPlugin{
					{Envelope: config.PluginEnvelope{ID: "ob1", Type: "outbound.mock"}, Spec: mustLookup(reg, "outbound.mock"), Config: &mockOutboundCfg{}},
				},
			},
		},
	}

	eng, err := NewEngine(loadRes, reg, WithVersion("test-1.0"))
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	rt := eng.Networks["net1"]
	if _, ok := rt.Host.PacketSocket("sock1"); !ok {
		t.Fatal("expected sock1 to be created after Start")
	}
	rt.Host.AnnounceLocalEndpoint("test_ep", model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:12345"})

	snap := eng.Snapshot()
	if snap.Version != "test-1.0" || len(snap.Networks) != 1 || len(snap.Networks[0].LocalEndpoints) != 1 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	if err := eng.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
}

func mustLookup(reg *registry.Registry, typ string) contract.PluginSpec {
	s, ok := reg.Lookup(typ)
	if !ok {
		panic("missing " + typ)
	}
	return s
}

type testOutboundPlugin struct{}

func (o *testOutboundPlugin) Type() string { return "outbound.mock" }
func (o *testOutboundPlugin) DialStream(context.Context, model.EndpointDesc) (contract.RawStream, model.EndpointDesc, model.EndpointDesc, error) {
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, model.EndpointDesc{}, model.EndpointDesc{}, nil
}
func (o *testOutboundPlugin) ListenPacket(context.Context, string) (contract.PacketSocket, error) {
	return newMockRawPacketSocket("127.0.0.1:17000"), nil
}

type testMuxPlugin struct{}

func (m *testMuxPlugin) Type() string                                      { return "mux.mock" }
func (m *testMuxPlugin) Protocol() string                                  { return "mux.mock/1" }
func (m *testMuxPlugin) BindSession(contract.SessionBinding) (contract.Channel, error) { return nil, nil }
func (m *testMuxPlugin) AddLink(contract.MuxLinkHandle) error              { return nil }
func (m *testMuxPlugin) RemoveLink(model.LinkID, error)                    {}
func (m *testMuxPlugin) SnapshotLinks() []contract.LinkMetricsSnapshot     { return nil }
func (m *testMuxPlugin) OpenChannel(context.Context, contract.ChannelOpenSpec) (contract.Channel, error) {
	return nil, contract.ErrNotSupported
}
func (m *testMuxPlugin) SendExtDatagram(model.ExtFrameID, *model.Buffer) error { return nil }
func (m *testMuxPlugin) Close(error) error                                     { return nil }

type testPathPlugin struct{}

func (p *testPathPlugin) Type() string { return "path.mock" }
func (p *testPathPlugin) Evaluate(_ time.Time, _ []contract.LinkMetricsSnapshot, c contract.PathDecision) contract.PathDecision {
	return c
}

var _ = bytes.Compare

type graceMockMux struct {
	mu         sync.Mutex
	binding    contract.SessionBinding
	links      map[model.LinkID]contract.MuxLinkHandle
	addLinkErr error
	onAddLink  func(m *graceMockMux, link contract.MuxLinkHandle) error
	closed     atomic.Bool
	closeCount atomic.Int32
}

func newGraceMockMux() *graceMockMux {
	return &graceMockMux{
		links: make(map[model.LinkID]contract.MuxLinkHandle),
	}
}

func (m *graceMockMux) Type() string     { return "mux.grace_mock" }
func (m *graceMockMux) Protocol() string { return "mux.grace_mock/1" }
func (m *graceMockMux) BindSession(b contract.SessionBinding) (contract.Channel, error) {
	m.mu.Lock()
	m.binding = b
	m.mu.Unlock()
	return nil, nil
}
func (m *graceMockMux) AddLink(link contract.MuxLinkHandle) error {
	m.mu.Lock()
	fn := m.onAddLink
	err := m.addLinkErr
	if fn == nil && err == nil {
		m.links[link.ID] = link
	}
	m.mu.Unlock()

	if fn != nil {
		return fn(m, link)
	}
	return err
}
func (m *graceMockMux) RemoveLink(id model.LinkID, _ error) {
	m.mu.Lock()
	delete(m.links, id)
	empty := len(m.links) == 0
	b := m.binding
	m.mu.Unlock()
	if empty && b.OnEmpty != nil {
		b.OnEmpty()
	}
}
func (m *graceMockMux) SnapshotLinks() []contract.LinkMetricsSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]contract.LinkMetricsSnapshot, 0, len(m.links))
	for id, l := range m.links {
		out = append(out, contract.LinkMetricsSnapshot{
			LinkID: id,
			Meta:   l.Meta,
			State:  contract.LinkActive,
		})
	}
	return out
}
func (m *graceMockMux) OpenChannel(context.Context, contract.ChannelOpenSpec) (contract.Channel, error) {
	return nil, contract.ErrNotSupported
}
func (m *graceMockMux) SendExtDatagram(model.ExtFrameID, *model.Buffer) error { return nil }
func (m *graceMockMux) Close(error) error {
	m.closed.Store(true)
	m.closeCount.Add(1)
	return nil
}

func (m *graceMockMux) markLinkDead(id model.LinkID, fireEmpty bool) {
	m.mu.Lock()
	delete(m.links, id)
	empty := len(m.links) == 0
	b := m.binding
	m.mu.Unlock()

	if b.OnLinkState != nil {
		b.OnLinkState(id, contract.LinkDead)
	}
	if fireEmpty && empty && b.OnEmpty != nil {
		b.OnEmpty()
	}
}

func newGraceTestRuntime(t *testing.T, grace time.Duration, muxFactory func() *graceMockMux) (*NetworkRuntime, model.PeerIdentity) {
	t.Helper()
	local := model.PeerIdentity{NodeID: "n_aaaaaaaaaaaaaaaaaaaaaaaa", DisplayName: "local"}
	peer := model.PeerIdentity{NodeID: "n_bbbbbbbbbbbbbbbbbbbbbbbb", DisplayName: "peer"}
	rt := NewNetworkRuntime(NetworkRuntimeConfig{
		ID:               "net_grace",
		SessionIdleGrace: grace,
		Auth: &mockAuthPlugin{
			typ:   "auth.mock",
			local: local,
			peers: map[model.NodeID]model.PeerIdentity{peer.NodeID: peer},
		},
		MuxSpec: contract.PluginSpec{
			Type:     "mux.grace_mock",
			Category: contract.CategoryMux,
			NewPlugin: func() contract.Plugin {
				return muxFactory()
			},
		},
	})
	return rt, peer
}

func waitRuntimeEvent(t *testing.T, ch <-chan contract.RuntimeEvent, want contract.EventType, timeout time.Duration) contract.RuntimeEvent {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case ev := <-ch:
			if ev.Type == want {
				return ev
			}
		case <-deadline:
			t.Fatalf("timed out waiting for event %q", want)
			return contract.RuntimeEvent{}
		}
	}
}

func TestSessionGrace_OrphanedToActiveRecovery(t *testing.T) {
	var curMux *graceMockMux
	rt, peer := newGraceTestRuntime(t, 120*time.Millisecond, func() *graceMockMux {
		curMux = newGraceMockMux()
		return curMux
	})
	evCh, unsub := rt.Host.SubscribeEvents(
		contract.EventSessionUp,
		contract.EventSessionOrphaned,
		contract.EventSessionDown,
		contract.EventLinkState,
		contract.EventLinkDown,
	)
	defer unsub()

	rt.sessionsMu.Lock()
	sess, err := rt.newPeerSessionLocked(peer, true, "nonce1", model.SessionID{})
	rt.sessionsMu.Unlock()
	if err != nil {
		t.Fatalf("newPeerSessionLocked: %v", err)
	}

	c1, _ := newChanCarrierPair(65535)
	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:1001", Transport: "tcp"}
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
	pl1 := &PhysicalLink{ID: 1, Meta: model.NewLinkMeta(model.DirectionOutbound, "s", ep, ep, caps), Carrier: c1, State: contract.LinkActive}

	if err := rt.attachLinkToSession(sess, pl1, true); err != nil {
		t.Fatalf("attachLinkToSession #1: %v", err)
	}
	waitRuntimeEvent(t, evCh, contract.EventSessionUp, time.Second)

	// Link 1 dies -> LinkRemoved + EventLinkDown("dead") + SessionOrphaned
	curMux.markLinkDead(pl1.ID, true)
	waitRuntimeEvent(t, evCh, contract.EventLinkDown, time.Second)
	waitRuntimeEvent(t, evCh, contract.EventSessionOrphaned, time.Second)

	if sess.Links.Count() != 0 {
		t.Fatalf("Links.Count() = %d, want 0 after LinkDead", sess.Links.Count())
	}
	sess.mu.RLock()
	st := sess.State
	orphanedSince := sess.OrphanedSince
	sess.mu.RUnlock()
	if st != contract.SessionOrphaned || orphanedSince.IsZero() {
		t.Fatalf("state=%v orphanedSince=%v, want SessionOrphaned with timestamp", st, orphanedSince)
	}

	// Recover within SessionIdleGrace
	c2, _ := newChanCarrierPair(65535)
	pl2 := &PhysicalLink{ID: 2, Meta: model.NewLinkMeta(model.DirectionOutbound, "s", ep, ep, caps), Carrier: c2, State: contract.LinkActive}
	if err := rt.attachLinkToSession(sess, pl2, false); err != nil {
		t.Fatalf("attachLinkToSession #2 (recovery): %v", err)
	}
	waitRuntimeEvent(t, evCh, contract.EventSessionUp, time.Second)

	sess.mu.RLock()
	st = sess.State
	orphanedSince = sess.OrphanedSince
	sess.mu.RUnlock()
	if st != contract.SessionActive || !orphanedSince.IsZero() {
		t.Fatalf("after recovery: state=%v orphanedSince=%v, want SessionActive & zero", st, orphanedSince)
	}

	// Wait past original SessionIdleGrace -> session must NOT expire!
	time.Sleep(180 * time.Millisecond)
	if got := rt.GetSession(peer.NodeID); got != sess {
		t.Fatalf("recovered session expired unexpectedly: GetSession=%v", got)
	}
	if curMux.closed.Load() {
		t.Fatal("mux should not be closed after successful recovery")
	}
}

func TestSessionGrace_ExpiryAndFailedAddLinkDoesNotExtend(t *testing.T) {
	var curMux *graceMockMux
	grace := 120 * time.Millisecond
	rt, peer := newGraceTestRuntime(t, grace, func() *graceMockMux {
		curMux = newGraceMockMux()
		return curMux
	})
	evCh, unsub := rt.Host.SubscribeEvents(
		contract.EventSessionOrphaned,
		contract.EventSessionDown,
	)
	defer unsub()

	rt.sessionsMu.Lock()
	sess, err := rt.newPeerSessionLocked(peer, true, "nonce2", model.SessionID{})
	rt.sessionsMu.Unlock()
	if err != nil {
		t.Fatalf("newPeerSessionLocked: %v", err)
	}

	c1, _ := newChanCarrierPair(65535)
	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:1002", Transport: "tcp"}
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
	pl1 := &PhysicalLink{ID: 1, Meta: model.NewLinkMeta(model.DirectionOutbound, "s", ep, ep, caps), Carrier: c1, State: contract.LinkActive}
	if err := rt.attachLinkToSession(sess, pl1, true); err != nil {
		t.Fatalf("attachLinkToSession #1: %v", err)
	}

	// Enter Orphaned
	curMux.markLinkDead(pl1.ID, true)
	waitRuntimeEvent(t, evCh, contract.EventSessionOrphaned, time.Second)

	sess.mu.RLock()
	origOrphanedSince := sess.OrphanedSince
	origGen := sess.orphanGen
	sess.mu.RUnlock()

	// Attempt attaching a link whose mux.AddLink fails: must NOT reset OrphanedSince or graceTimer!
	curMux.mu.Lock()
	curMux.addLinkErr = errors.New("capacity exceeded")
	curMux.mu.Unlock()

	cBad, _ := newChanCarrierPair(65535)
	plBad := &PhysicalLink{ID: 2, Meta: model.NewLinkMeta(model.DirectionOutbound, "s", ep, ep, caps), Carrier: cBad, State: contract.LinkActive}
	if err := rt.attachLinkToSession(sess, plBad, false); err == nil {
		t.Fatal("expected attachLinkToSession to fail when mux.AddLink returns error")
	}
	if sess.Links.Count() != 0 {
		t.Fatalf("failed AddLink leaked link into s.Links: count=%d", sess.Links.Count())
	}

	sess.mu.RLock()
	if !sess.OrphanedSince.Equal(origOrphanedSince) || sess.orphanGen != origGen || sess.State != contract.SessionOrphaned {
		sess.mu.RUnlock()
		t.Fatalf("failed AddLink mutated orphaned state: since=%v (want %v) gen=%d (want %d) state=%v",
			sess.OrphanedSince, origOrphanedSince, sess.orphanGen, origGen, sess.State)
	}
	sess.mu.RUnlock()

	// Session must still expire on the original grace timer and emit EventSessionDown
	waitRuntimeEvent(t, evCh, contract.EventSessionDown, time.Second)

	if got := rt.GetSession(peer.NodeID); got != nil {
		t.Fatalf("expected GetSession == nil after grace expiry, got %v", got)
	}
	if len(rt.Sessions()) != 0 {
		t.Fatalf("expected 0 active sessions after grace expiry, got %d", len(rt.Sessions()))
	}
	if !curMux.closed.Load() {
		t.Fatal("expected mux.Close to be called on grace expiry")
	}
}

func TestSessionGrace_LinkDeadInsideAddLinkAndCloseSession(t *testing.T) {
	var curMux *graceMockMux
	rt, peer := newGraceTestRuntime(t, 500*time.Millisecond, func() *graceMockMux {
		curMux = newGraceMockMux()
		return curMux
	})
	evCh, unsub := rt.Host.SubscribeEvents(
		contract.EventSessionOrphaned,
		contract.EventSessionDown,
		contract.EventLinkDown,
	)
	defer unsub()

	rt.sessionsMu.Lock()
	sess, err := rt.newPeerSessionLocked(peer, true, "nonce3", model.SessionID{})
	rt.sessionsMu.Unlock()
	if err != nil {
		t.Fatalf("newPeerSessionLocked: %v", err)
	}

	// Simulate link dying during mux.AddLink before attachLinkToSession reaches Step 3.
	curMux.mu.Lock()
	curMux.onAddLink = func(m *graceMockMux, link contract.MuxLinkHandle) error {
		m.mu.Lock()
		m.links[link.ID] = link
		m.mu.Unlock()
		m.markLinkDead(link.ID, true)
		return nil
	}
	curMux.mu.Unlock()

	c1, _ := newChanCarrierPair(65535)
	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:1003", Transport: "tcp"}
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
	pl1 := &PhysicalLink{ID: 1, Meta: model.NewLinkMeta(model.DirectionOutbound, "s", ep, ep, caps), Carrier: c1, State: contract.LinkActive}

	if err := rt.attachLinkToSession(sess, pl1, true); err != nil {
		t.Fatalf("attachLinkToSession: %v", err)
	}
	waitRuntimeEvent(t, evCh, contract.EventLinkDown, time.Second)
	waitRuntimeEvent(t, evCh, contract.EventSessionOrphaned, time.Second)

	sess.mu.RLock()
	st := sess.State
	sess.mu.RUnlock()
	if st != contract.SessionOrphaned {
		t.Fatalf("state = %v, want SessionOrphaned when link died inside AddLink", st)
	}

	// CloseSession must cleanly evict, close mux, emit EventSessionDown once, and return true then false.
	if !rt.CloseSession(peer.NodeID, errors.New("revoked")) {
		t.Fatal("CloseSession returned false for orphaned session")
	}
	waitRuntimeEvent(t, evCh, contract.EventSessionDown, time.Second)

	if rt.CloseSession(peer.NodeID, errors.New("revoked again")) {
		t.Fatal("second CloseSession should return false")
	}
	if curMux.closeCount.Load() != 1 {
		t.Fatalf("mux.Close called %d times, want 1", curMux.closeCount.Load())
	}
	if rt.GetSession(peer.NodeID) != nil {
		t.Fatal("GetSession should be nil after CloseSession")
	}
}

func TestSessionGrace_StaleOnEmptyDoesNotOrphanWithLiveLink(t *testing.T) {
	var curMux *graceMockMux
	rt, peer := newGraceTestRuntime(t, 80*time.Millisecond, func() *graceMockMux {
		curMux = newGraceMockMux()
		return curMux
	})
	evCh, unsub := rt.Host.SubscribeEvents(
		contract.EventSessionOrphaned,
		contract.EventSessionDown,
	)
	defer unsub()

	rt.sessionsMu.Lock()
	sess, err := rt.newPeerSessionLocked(peer, true, "nonce_stale", model.SessionID{})
	rt.sessionsMu.Unlock()
	if err != nil {
		t.Fatalf("newPeerSessionLocked: %v", err)
	}

	c1, _ := newChanCarrierPair(65535)
	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:1004", Transport: "tcp"}
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
	pl1 := &PhysicalLink{ID: 1, Meta: model.NewLinkMeta(model.DirectionOutbound, "s", ep, ep, caps), Carrier: c1, State: contract.LinkActive}
	if err := rt.attachLinkToSession(sess, pl1, true); err != nil {
		t.Fatalf("attachLinkToSession #1: %v", err)
	}

	// Simulate link1 dying (removed from s.Links), but BEFORE stale OnEmpty() runs, link2 attaches!
	curMux.markLinkDead(pl1.ID, false)

	c2, _ := newChanCarrierPair(65535)
	pl2 := &PhysicalLink{ID: 2, Meta: model.NewLinkMeta(model.DirectionOutbound, "s", ep, ep, caps), Carrier: c2, State: contract.LinkActive}
	if err := rt.attachLinkToSession(sess, pl2, false); err != nil {
		t.Fatalf("attachLinkToSession #2: %v", err)
	}

	// Now deliver stale OnEmpty() from link1!
	curMux.mu.Lock()
	onEmpty := curMux.binding.OnEmpty
	curMux.mu.Unlock()
	onEmpty()

	time.Sleep(130 * time.Millisecond)

	sess.mu.RLock()
	st := sess.State
	sess.mu.RUnlock()
	if st != contract.SessionActive {
		t.Fatalf("state = %v, want SessionActive despite stale OnEmpty", st)
	}
	if got := rt.GetSession(peer.NodeID); got != sess {
		t.Fatalf("GetSession = %v, want live session", got)
	}
	select {
	case ev := <-evCh:
		t.Fatalf("unexpected orphaned/down event: %+v", ev)
	default:
	}
}

type failingBindMux struct {
	graceMockMux
	bindErr error
}

func (m *failingBindMux) BindSession(b contract.SessionBinding) (contract.Channel, error) {
	if m.bindErr != nil {
		return nil, m.bindErr
	}
	return m.graceMockMux.BindSession(b)
}

func TestEnsureOutboundSession_PreservesExistingOnCreateError(t *testing.T) {
	var failBind atomic.Bool
	rt, peer := newGraceTestRuntime(t, time.Second, func() *graceMockMux {
		return nil
	})
	rt.MuxSpec = contract.PluginSpec{
		Type:     "mux.fail_bind",
		Category: contract.CategoryMux,
		NewPlugin: func() contract.Plugin {
			m := &failingBindMux{graceMockMux: *newGraceMockMux()}
			if failBind.Load() {
				m.bindErr = errors.New("bind failed")
			}
			return m
		},
	}

	var sid1 model.SessionID
	sid1[0] = 1
	s1, isNew, err := rt.ensureOutboundSession(peer, sid1, "n1")
	if err != nil || !isNew || s1 == nil {
		t.Fatalf("first ensureOutboundSession: s=%v isNew=%v err=%v", s1, isNew, err)
	}
	c1, _ := newChanCarrierPair(65535)
	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:1005", Transport: "tcp"}
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
	pl1 := &PhysicalLink{ID: 1, Meta: model.NewLinkMeta(model.DirectionOutbound, "s", ep, ep, caps), Carrier: c1, State: contract.LinkActive}
	if err := rt.attachLinkToSession(s1, pl1, true); err != nil {
		t.Fatalf("attachLinkToSession: %v", err)
	}

	failBind.Store(true)
	var sid2 model.SessionID
	sid2[0] = 2
	if _, _, err := rt.ensureOutboundSession(peer, sid2, "n2"); err == nil {
		t.Fatal("expected error from ensureOutboundSession when BindSession fails")
	}
	if got := rt.GetSession(peer.NodeID); got != s1 {
		t.Fatalf("existing session was evicted despite new session creation error: got=%v want=%v", got, s1)
	}
	s1.mu.RLock()
	st := s1.State
	s1.mu.RUnlock()
	if st != contract.SessionActive {
		t.Fatalf("existing session state = %v, want SessionActive", st)
	}
}

func TestNewEngine_WiresSessionIdleGrace(t *testing.T) {
	type mockEmptyCfg struct{}
	reg := registry.New()
	reg.Register(contract.PluginSpec{
		Type:         "outbound.grace_test",
		Category:     contract.CategoryOutbound,
		Summary:      "mock outbound",
		SlotDefault:  true,
		OutboundCaps: contract.OutboundCaps{Stream: true, Packet: true},
		NewConfig:    func() any { return &mockEmptyCfg{} },
		NewPlugin:    func() contract.Plugin { return &testOutboundPlugin{} },
	})
	reg.Register(contract.PluginSpec{
		Type:      "auth.grace_test",
		Category:  contract.CategoryAuth,
		Summary:   "mock auth",
		NewConfig: func() any { return &mockEmptyCfg{} },
		NewPlugin: func() contract.Plugin {
			return &mockAuthPlugin{
				typ:   "auth.grace_test",
				local: model.PeerIdentity{NodeID: "n_localnode0000000000000000"},
			}
		},
	})
	reg.Register(contract.PluginSpec{
		Type:        "mux.grace_test",
		Category:    contract.CategoryMux,
		Summary:     "mock mux",
		SlotDefault: true,
		NewConfig:   func() any { return &mockEmptyCfg{} },
		NewPlugin:   func() contract.Plugin { return newGraceMockMux() },
	})
	reg.Register(contract.PluginSpec{
		Type:        "path.grace_test",
		Category:    contract.CategoryPathPolicy,
		Summary:     "mock path",
		SlotDefault: true,
		NewConfig:   func() any { return &mockEmptyCfg{} },
		NewPlugin:   func() contract.Plugin { return &testPathPlugin{} },
	})

	netCfg := config.NetworkConfig{
		ID:         "net_grace_wire",
		Connection: config.DefaultConnectionConfig(),
	}
	netCfg.Connection.SessionIdleGrace = schema.Duration(17 * time.Second)

	loadRes := &config.LoadResult{
		ProfilePath: "/tmp/grace.jsonc",
		Root:        config.RootConfig{Runtime: config.DefaultRuntimeConfig()},
		Networks: []config.DecodedNetwork{
			{
				Config:     netCfg,
				Auth:       config.DecodedPlugin{Envelope: config.PluginEnvelope{Type: "auth.grace_test"}, Spec: mustLookup(reg, "auth.grace_test"), Config: &mockEmptyCfg{}},
				Mux:        config.DecodedPlugin{Envelope: config.PluginEnvelope{Type: "mux.grace_test"}, Spec: mustLookup(reg, "mux.grace_test"), Config: &mockEmptyCfg{}},
				PathPolicy: config.DecodedPlugin{Envelope: config.PluginEnvelope{Type: "path.grace_test"}, Spec: mustLookup(reg, "path.grace_test"), Config: &mockEmptyCfg{}},
			},
		},
	}

	eng, err := NewEngine(loadRes, reg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	rt := eng.Networks["net_grace_wire"]
	if rt == nil || rt.SessionIdleGrace != 17*time.Second {
		t.Fatalf("SessionIdleGrace = %v, want 17s", rt.SessionIdleGrace)
	}
}

func TestTestsimRawLinkPairs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Stream RawLink pair with StreamProfile Blackhole toggle
	prof := testsim.NewAtomicStreamProfile(testsim.StreamProfile{BaseLatency: 5 * time.Millisecond})
	sOut, sIn := testsim.NewSimStreamRawLinkPair(testsim.SimStreamLinkConfig{
		ClientToSrv: prof,
		SrvToClient: prof,
	})
	defer sOut.Close()
	defer sIn.Close()

	cOut := contract.NormalizeToFrameCarrier(sOut)
	cIn := contract.NormalizeToFrameCarrier(sIn)

	b := model.AcquireBuffer(5)
	copy(b.Bytes(), "hello")
	if err := cOut.SendFrame(ctx, b); err != nil {
		t.Fatalf("stream SendFrame: %v", err)
	}
	got, err := cIn.RecvFrame(ctx)
	if err != nil || string(got.Bytes()) != "hello" {
		t.Fatalf("stream RecvFrame = (%v, %v)", got, err)
	}
	got.Release()

	// Packet RawLink pair with PacketProfile
	simNet := testsim.NewSimNetwork(testsim.WithSeed(99))
	pOut, pIn, err := testsim.NewSimPacketRawLinkPair(testsim.SimPacketLinkConfig{
		Net: simNet,
	})
	if err != nil {
		t.Fatalf("NewSimPacketRawLinkPair: %v", err)
	}
	defer pOut.Close()
	defer pIn.Close()

	pcOut := contract.NormalizeToFrameCarrier(pOut)
	pcIn := contract.NormalizeToFrameCarrier(pIn)

	pb := model.AcquireBuffer(4)
	copy(pb.Bytes(), "ping")
	if err := pcOut.SendFrame(ctx, pb); err != nil {
		t.Fatalf("packet SendFrame: %v", err)
	}
	pgot, err := pcIn.RecvFrame(ctx)
	if err != nil || string(pgot.Bytes()) != "ping" {
		t.Fatalf("packet RecvFrame = (%v, %v)", pgot, err)
	}
	pgot.Release()
}

func TestStores_SourceScopedMultiSourceRetentionAndCleanup(t *testing.T) {
	var sidH1, sidH2 model.SessionID
	sidH1[0], sidH2[0] = 1, 2
	target := model.NodeID("n_target")

	// CandidateStore multi-source retention
	cs := NewCandidateStore()
	c := model.Candidate{ID: "c1", TargetNode: target, HandlerType: "transport.tcp", Scope: model.ScopeNetwork}
	cs.UpsertRemoteFrom("n_h1", sidH1, c)
	cs.UpsertRemoteFrom("n_h2", sidH2, c)

	if _, ok := cs.WithdrawRemoteFrom("n_other", sidH1, "c1"); ok {
		t.Fatal("non-owner n_other should not withdraw c1")
	}
	if got := cs.RemoteCandidates(target); len(got) != 1 {
		t.Fatalf("expected c1 retained, got %d", len(got))
	}

	if n := cs.RemoveRemoteBySourceSession("n_h1", sidH1); n != 0 {
		t.Fatalf("expected 0 fully removed buckets while n_h2 retains c1, got %d", n)
	}
	if got := cs.RemoteCandidates(target); len(got) != 1 {
		t.Fatalf("expected c1 retained by n_h2 after n_h1 closed, got %d", len(got))
	}
	if n := cs.RemoveRemoteBySourceSession("n_h2", sidH2); n != 1 {
		t.Fatalf("expected 1 removed bucket after last source n_h2 closed, got %d", n)
	}
	if got := cs.RemoteCandidates(target); len(got) != 0 {
		t.Fatalf("expected 0 candidates after all sources closed, got %d", len(got))
	}

	// ServiceCatalog multi-source retention & local service protection
	cat := NewServiceCatalog()
	localDesc := model.ServiceDescriptor{ServiceID: "local-svc", OwnerNode: "n_local", Delivery: model.DeliveryReliableOrdered}
	cat.RegisterLocal(localDesc, nil, func(context.Context, contract.Channel) {})
	cat.UpsertFrom("n_h1", sidH1, model.ServiceDescriptor{ServiceID: "local-svc", OwnerNode: "n_local", Delivery: model.DeliveryUnreliableMessage, Version: 99})
	if d, _, _, ok := cat.LookupLocal("local-svc"); !ok || d.Delivery != model.DeliveryReliableOrdered {
		t.Fatalf("remote UpsertFrom overwrote local service: %+v", d)
	}

	remSvc := model.ServiceDescriptor{ServiceID: "room-1", OwnerNode: target, Delivery: model.DeliveryReliableOrdered, Version: 1}
	cat.UpsertFrom("n_h1", sidH1, remSvc)
	cat.UpsertFrom("n_h2", sidH2, remSvc)

	cat.RemoveBySourceSession("n_h1", sidH1)
	if _, ok := cat.Lookup(target, "room-1"); !ok {
		t.Fatal("expected room-1 retained by n_h2 after n_h1 session closed")
	}
	cat.RemoveBySourceSession("n_h2", sidH2)
	if _, ok := cat.Lookup(target, "room-1"); ok {
		t.Fatal("expected room-1 removed after last source n_h2 session closed")
	}
}

type openSpecCaptureMux struct {
	graceMockMux
	openedSpecs []contract.ChannelOpenSpec
}

func (m *openSpecCaptureMux) OpenChannel(_ context.Context, spec contract.ChannelOpenSpec) (contract.Channel, error) {
	m.mu.Lock()
	m.openedSpecs = append(m.openedSpecs, spec)
	m.mu.Unlock()
	return &dummyResetChannel{spec: spec}, nil
}

type dummyResetChannel struct {
	spec      contract.ChannelOpenSpec
	resetCode atomic.Uint32
	resetDone chan uint32
}

func (c *dummyResetChannel) ID() model.ChannelID        { return 1 }
func (c *dummyResetChannel) Spec() contract.ChannelOpenSpec { return c.spec }
func (c *dummyResetChannel) Peer() model.PeerIdentity   { return model.PeerIdentity{} }
func (c *dummyResetChannel) SendEnvelope(context.Context, contract.Envelope) error { return nil }
func (c *dummyResetChannel) RecvEnvelope(context.Context) (contract.Envelope, error) {
	return contract.Envelope{}, contract.ErrClosed
}
func (c *dummyResetChannel) AsStream() (contract.HalfClosableStream, error) {
	return nil, contract.ErrStreamNotSupported
}
func (c *dummyResetChannel) Reset(code uint32) error {
	c.resetCode.Store(code)
	if c.resetDone != nil {
		select {
		case c.resetDone <- code:
		default:
		}
	}
	return nil
}
func (c *dummyResetChannel) Close() error { return nil }

func TestHost_OpenServiceChannelCatalogDefaultsAndInboundValidation(t *testing.T) {
	nodeA := model.PeerIdentity{NodeID: "n_aaaaaaaaaaaaaaaaaaaaaaaa"}
	nodeB := model.PeerIdentity{NodeID: "n_bbbbbbbbbbbbbbbbbbbbbbbb"}

	capMux := &openSpecCaptureMux{graceMockMux: *newGraceMockMux()}
	rt := NewNetworkRuntime(NetworkRuntimeConfig{
		ID: "host_open",
		Auth: &mockAuthPlugin{
			typ:   "auth.mock",
			local: nodeA,
			peers: map[model.NodeID]model.PeerIdentity{nodeB.NodeID: nodeB},
		},
	})

	var sid model.SessionID
	sid[0] = 7
	rt.sessionsMu.Lock()
	sess, _ := rt.newPeerSessionLocked(nodeB, true, "n", sid)
	sess.State = contract.SessionActive
	sess.Mux = capMux
	rt.sessionsMu.Unlock()

	// Insert unreliable_message service in catalog -> OpenServiceChannel with PreferredOwner and no codecs
	// must derive DeliveryUnreliableMessage and ProtoRawDatagram!
	rt.Catalog.Upsert(model.ServiceDescriptor{
		ServiceID:      "udp-game",
		OwnerNode:      nodeB.NodeID,
		Delivery:       model.DeliveryUnreliableMessage,
		AcceptedProtos: []string{model.ProtoRawDatagram},
	})

	ch, err := rt.Host.OpenServiceChannel(context.Background(), contract.OpenServiceRequest{
		ServiceID:      "udp-game",
		PreferredOwner: nodeB.NodeID,
	})
	if err != nil {
		t.Fatalf("OpenServiceChannel: %v", err)
	}
	_ = ch.Close()

	capMux.mu.Lock()
	if len(capMux.openedSpecs) != 1 ||
		capMux.openedSpecs[0].Delivery != model.DeliveryUnreliableMessage ||
		capMux.openedSpecs[0].PayloadProto != model.ProtoRawDatagram {
		t.Fatalf("unexpected opened ChannelOpenSpec: %+v", capMux.openedSpecs)
	}
	capMux.mu.Unlock()

	// handleInboundChannel must reset with code 2 (protocol_error) on Delivery/PayloadProto mismatch
	_, _ = rt.Host.PublishService(model.ServiceDescriptor{
		ServiceID:      "local-udp",
		Delivery:       model.DeliveryUnreliableMessage,
		AcceptedProtos: []string{model.ProtoRawDatagram},
	}, nil, func(context.Context, contract.Channel) {})

	badCh := &dummyResetChannel{
		spec: contract.ChannelOpenSpec{
			ServiceID:    "local-udp",
			Delivery:     model.DeliveryReliableOrdered,
			PayloadProto: model.ProtoRawBytes,
		},
		resetDone: make(chan uint32, 1),
	}
	rt.handleInboundChannel(sess, badCh)
	if code := <-badCh.resetDone; code != 2 {
		t.Fatalf("expected Reset(2) on protocol mismatch, got %d", code)
	}
}

type fakeControlSender struct {
	dummyResetChannel
	sent chan contract.Envelope
}

func (f *fakeControlSender) SendEnvelope(_ context.Context, env contract.Envelope) error {
	f.sent <- env
	return nil
}

func TestHost_SendSignal_RoutesViaAnchorWhenDirectOrphaned(t *testing.T) {
	nodeA := model.PeerIdentity{NodeID: "n_aaaaaaaaaaaaaaaaaaaaaaaa"}
	nodeB := model.PeerIdentity{NodeID: "n_bbbbbbbbbbbbbbbbbbbbbbbb"}
	nodeH := model.PeerIdentity{NodeID: "n_hhhhhhhhhhhhhhhhhhhhhhhh", Grants: model.PeerGrants{IsAnchor: true}}

	rt := NewNetworkRuntime(NetworkRuntimeConfig{
		ID: "sig_route",
		Auth: &mockAuthPlugin{
			typ:   "auth.mock",
			local: nodeA,
			peers: map[model.NodeID]model.PeerIdentity{nodeB.NodeID: nodeB, nodeH.NodeID: nodeH},
		},
	})

	ctrlB := &fakeControlSender{sent: make(chan contract.Envelope, 4)}
	ctrlH := &fakeControlSender{sent: make(chan contract.Envelope, 4)}

	var sidB, sidH model.SessionID
	sidB[0], sidH[0] = 1, 2
	rt.sessionsMu.Lock()
	sessB, _ := rt.newPeerSessionLocked(nodeB, true, "nb", sidB)
	sessB.State = contract.SessionOrphaned
	sessB.Control = ctrlB
	sessH, _ := rt.newPeerSessionLocked(nodeH, true, "nh", sidH)
	sessH.State = contract.SessionActive
	sessH.Control = ctrlH
	rt.sessionsMu.Unlock()

	if err := rt.Host.SendSignal(context.Background(), nodeB.NodeID, "punch.v1", []byte("hi")); err != nil {
		t.Fatalf("SendSignal: %v", err)
	}
	select {
	case env := <-ctrlH.sent:
		if env.Payload != nil {
			env.Payload.Release()
		}
	case <-ctrlB.sent:
		t.Fatal("SendSignal routed to Orphaned direct session instead of Active anchor")
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for SendSignal via active anchor")
	}
}

func TestObservedEndpoint_EmittedAfterSessionIsActive(t *testing.T) {
	nodeA := model.PeerIdentity{NodeID: "n_aaaaaaaaaaaaaaaaaaaaaaaa"}
	nodeH := model.PeerIdentity{NodeID: "n_hhhhhhhhhhhhhhhhhhhhhhhh", Grants: model.PeerGrants{IsAnchor: true}}

	rtA := NewNetworkRuntime(NetworkRuntimeConfig{
		ID:             "obsA",
		Auth:           &mockAuthPlugin{typ: "auth.mock", local: nodeA, peers: map[model.NodeID]model.PeerIdentity{nodeH.NodeID: nodeH}},
		ConfirmTimeout: 2 * time.Second,
	})
	rtH := NewNetworkRuntime(NetworkRuntimeConfig{
		ID:             "obsH",
		Auth:           &mockAuthPlugin{typ: "auth.mock", local: nodeH, peers: map[model.NodeID]model.PeerIdentity{nodeA.NodeID: nodeA}},
		ConfirmTimeout: 2 * time.Second,
	})

	evCh, unsub := rtA.Host.SubscribeEvents(contract.EventObservedEndpoint)
	defer unsub()

	cA, cH := newChanCarrierPair(65535)
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "198.51.100.1:17000", Transport: "udp"}

	go func() {
		_, _, _ = rtH.AcceptInbound(context.Background(), &mockRawLink{
			meta:   model.NewLinkMeta(model.DirectionInbound, "in", ep, ep, caps),
			packet: cH,
		}, nil, nil)
	}()

	pl, _, err := rtA.EstablishOutbound(context.Background(), nodeH.NodeID, "c1", &mockRawLink{
		meta:   model.NewLinkMeta(model.DirectionOutbound, "udp", ep, ep, caps),
		packet: cA,
	}, nil, "")
	if err != nil {
		t.Fatalf("EstablishOutbound: %v", err)
	}
	b := model.AcquireBuffer(4)
	copy(b.Bytes(), "PING")
	_ = pl.Carrier.SendFrame(context.Background(), b)

	select {
	case <-evCh:
		sessions := rtA.Host.Sessions()
		if len(sessions) != 1 || sessions[0].Peer.NodeID != nodeH.NodeID || sessions[0].State != contract.SessionActive || !sessions[0].Peer.Grants.IsAnchor {
			t.Fatalf("expected active anchor session to be visible in Host.Sessions() when EventObservedEndpoint fires, got %+v", sessions)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for EventObservedEndpoint")
	}
}
