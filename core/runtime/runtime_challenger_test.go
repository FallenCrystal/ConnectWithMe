package runtime_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	goruntime "runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/runtime"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/internal/testsim"
	noiseauth "ConnectWithMe/plugins/auth/noise"
	"ConnectWithMe/plugins/mux/multipath"
	"ConnectWithMe/plugins/path/hysteresis"
	"ConnectWithMe/plugins/transport/udp"
)

// dropFirstHSRespLink wraps an unreliable RawLink and drops the first HS_RESP frame sent
// by the responder (first outbound frame from responder after receiving CWM1+HS_INIT).
type dropFirstFrameCarrier struct {
	inner   contract.FrameCarrier
	dropped atomic.Bool
}

func (c *dropFirstFrameCarrier) MaxFrameBytes() int          { return c.inner.MaxFrameBytes() }
func (c *dropFirstFrameCarrier) SetDeadline(t time.Time) error { return c.inner.SetDeadline(t) }
func (c *dropFirstFrameCarrier) Close() error                { return c.inner.Close() }
func (c *dropFirstFrameCarrier) RecvFrame(ctx context.Context) (*model.Buffer, error) {
	return c.inner.RecvFrame(ctx)
}
func (c *dropFirstFrameCarrier) SendFrame(ctx context.Context, frame *model.Buffer) error {
	if c.dropped.CompareAndSwap(false, true) {
		frame.Release()
		return nil
	}
	return c.inner.SendFrame(ctx, frame)
}
func (c *dropFirstFrameCarrier) CommitOrigin(origin any) {
	if rc, ok := c.inner.(contract.RoamingCarrier); ok {
		rc.CommitOrigin(origin)
	}
}

type dropFirstFrameLink struct {
	meta    *model.LinkMeta
	carrier contract.FrameCarrier
}

func (l *dropFirstFrameLink) Meta() *model.LinkMeta         { return l.meta }
func (l *dropFirstFrameLink) Stream() contract.RawStream    { return nil }
func (l *dropFirstFrameLink) Packet() contract.FrameCarrier { return l.carrier }
func (l *dropFirstFrameLink) Close() error                { return l.carrier.Close() }

func provisionNoiseAuth(t *testing.T, dir, name string, selfPriv, selfPub, peerPub [32]byte, peerName string, isHost bool) *noiseauth.Plugin {
	t.Helper()
	keyPath := filepath.Join(dir, name+".cwmkey")
	if err := noiseauth.WriteKeyFile(keyPath, name, selfPriv); err != nil {
		t.Fatalf("WriteKeyFile: %v", err)
	}
	cfg := &noiseauth.Config{
		KeyFile:          schema.FilePath(keyPath),
		HandshakeTimeout: schema.Duration(3 * time.Second),
	}
	peerEntry := noiseauth.PeerEntry{
		Name:      peerName,
		PublicKey: noiseauth.EncodeKey(peerPub),
	}
	if isHost {
		cfg.AuthorizedPeers = []noiseauth.PeerEntry{peerEntry}
	} else {
		cfg.TrustedHosts = []noiseauth.PeerEntry{peerEntry}
	}
	p := noiseauth.New()
	if err := p.Provision(contract.ProvisionContext{InstanceID: "auth"}, cfg); err != nil {
		t.Fatalf("Provision auth %s: %v", name, err)
	}
	return p
}

// Probe 1A: Drop responder's first HS_RESP on an unreliable UDP link and verify
// initiator's CWM1 + HS_INIT retransmission succeeds (04 §2.1 & §2.2).
func TestChallenger_UnreliableHSRespLossRetransmission(t *testing.T) {
	dir := t.TempDir()
	privA, pubA, err := noiseauth.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	privB, pubB, err := noiseauth.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}

	authA := provisionNoiseAuth(t, dir, "A", privA, pubA, pubB, "B", false)
	authB := provisionNoiseAuth(t, dir, "B", privB, pubB, pubA, "A", true)

	rtA := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
		ID:             "netA",
		Auth:           authA,
		ConfirmTimeout: 3 * time.Second,
	})
	rtB := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
		ID:             "netB",
		Auth:           authB,
		ConfirmTimeout: 3 * time.Second,
	})

	netw := testsim.NewSimNetwork(testsim.WithSeed(1))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Setup server shared socket + transport.udp listener
	srvOB := netw.NewOutbound("srv", netip.MustParseAddr("10.0.0.2"))
	srvRawSock, err := srvOB.ListenPacket(ctx, "10.0.0.2:17002")
	if err != nil {
		t.Fatal(err)
	}
	srvShared, err := rtB.AddPacketSocket("udp_srv", srvRawSock)
	if err != nil {
		t.Fatal(err)
	}
	defer srvShared.Close()

	srvUDP := udp.New()
	if err := srvUDP.Provision(contract.ProvisionContext{InstanceID: "udp-in"}, &udp.ListenerConfig{
		Socket: "udp_srv",
	}); err != nil {
		t.Fatal(err)
	}
	srvUDP.BindNetworkHost(rtB.Host)

	inRes := make(chan error, 1)
	var inPL *runtime.PhysicalLink
	if err := srvUDP.Listen(ctx, func(lCtx context.Context, link contract.RawLink) {
		wrapped := &dropFirstFrameLink{
			meta:    link.Meta(),
			carrier: &dropFirstFrameCarrier{inner: link.Packet()},
		}
		var err error
		inPL, _, err = rtB.AcceptInbound(lCtx, wrapped, nil, nil)
		inRes <- err
	}); err != nil {
		t.Fatal(err)
	}
	defer srvUDP.Close()

	// Setup client shared socket + transport.udp connector
	cliOB := netw.NewOutbound("cli", netip.MustParseAddr("10.0.0.1"))
	cliRawSock, err := cliOB.ListenPacket(ctx, "10.0.0.1:17003")
	if err != nil {
		t.Fatal(err)
	}
	cliShared, err := rtA.AddPacketSocket("udp_cli", cliRawSock)
	if err != nil {
		t.Fatal(err)
	}
	defer cliShared.Close()

	cliUDP := udp.New()
	cliUDP.BindNetworkHost(rtA.Host)
	conn, _ := cliUDP.Connector(udp.PluginType)
	outRaw, err := conn.Connect(ctx, authB.LocalIdentity().NodeID, &udp.DialSpec{Address: "10.0.0.2:17002"}, &udp.LocalOptions{
		Socket: "udp_cli",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer outRaw.Close()

	outPL, _, err := rtA.EstablishOutbound(ctx, authB.LocalIdentity().NodeID, "cand1", outRaw, nil, "")
	if err != nil {
		t.Fatalf("EstablishOutbound failed after first HS_RESP loss: %v", err)
	}
	defer outPL.Carrier.Close()

	probe := model.AcquireBuffer(5)
	copy(probe.Bytes(), "PROBE")
	if err := outPL.Carrier.SendFrame(ctx, probe); err != nil {
		t.Fatalf("send confirm probe: %v", err)
	}

	select {
	case err := <-inRes:
		if err != nil {
			t.Fatalf("AcceptInbound failed after first HS_RESP loss: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for AcceptInbound")
	}
	defer inPL.Carrier.Close()
}

type noopCarrier struct {
	tx        chan *model.Buffer
	rx        chan *model.Buffer
	closeOnce sync.Once
	closedCh  chan struct{}
}

func newNoopCarrierPair() (*noopCarrier, *noopCarrier) {
	a2b := make(chan *model.Buffer, 16)
	b2a := make(chan *model.Buffer, 16)
	return &noopCarrier{tx: a2b, rx: b2a, closedCh: make(chan struct{})},
		&noopCarrier{tx: b2a, rx: a2b, closedCh: make(chan struct{})}
}

func (c *noopCarrier) MaxFrameBytes() int          { return 65535 }
func (c *noopCarrier) SetDeadline(time.Time) error { return nil }
func (c *noopCarrier) Close() error {
	c.closeOnce.Do(func() { close(c.closedCh) })
	return nil
}
func (c *noopCarrier) SendFrame(ctx context.Context, frame *model.Buffer) error {
	select {
	case c.tx <- frame:
		return nil
	case <-c.closedCh:
		frame.Release()
		return contract.ErrClosed
	case <-ctx.Done():
		frame.Release()
		return ctx.Err()
	}
}
func (c *noopCarrier) RecvFrame(ctx context.Context) (*model.Buffer, error) {
	select {
	case b := <-c.rx:
		return b, nil
	case <-c.closedCh:
		return nil, contract.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type noopLink struct {
	meta *model.LinkMeta
	c    contract.FrameCarrier
}

func (l *noopLink) Meta() *model.LinkMeta         { return l.meta }
func (l *noopLink) Stream() contract.RawStream    { return nil }
func (l *noopLink) Packet() contract.FrameCarrier { return l.c }
func (l *noopLink) Close() error                { return l.c.Close() }

// Probe 1B: Unconfirmed new_session failing ConfirmTimeout must NOT leave ghost
// SessionEstablishing entries in rt.Sessions()/Snapshot(), and must NOT evict an
// existing active session when replacement fails confirmation (01 §7.2, 03 §4.4, 04 §2.2).
func TestChallenger_UnconfirmedSessionTimeoutDoesNotLeakOrEvictActive(t *testing.T) {
	dir := t.TempDir()
	privA, pubA, _ := noiseauth.GenerateKeypair()
	privB, pubB, _ := noiseauth.GenerateKeypair()

	authA := provisionNoiseAuth(t, dir, "A", privA, pubA, pubB, "B", false)
	authB := provisionNoiseAuth(t, dir, "B", privB, pubB, pubA, "A", true)

	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:9999", Transport: "tcp"}

	t.Run("fresh_peer", func(t *testing.T) {
		rtA := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
			ID:             "netA1",
			Auth:           authA,
			ConfirmTimeout: 100 * time.Millisecond,
		})
		rtB := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
			ID:             "netB1",
			Auth:           authB,
			ConfirmTimeout: 100 * time.Millisecond,
		})
		c1, c2 := newNoopCarrierPair()
		inDone := make(chan error, 1)
		go func() {
			_, _, err := rtB.AcceptInbound(context.Background(), &noopLink{
				meta: model.NewLinkMeta(model.DirectionInbound, "in", ep, ep, caps),
				c:    c2,
			}, nil, nil)
			inDone <- err
		}()

		outPL, _, err := rtA.EstablishOutbound(context.Background(), authB.LocalIdentity().NodeID, "c1", &noopLink{
			meta: model.NewLinkMeta(model.DirectionOutbound, "out", ep, ep, caps),
			c:    c1,
		}, nil, "11111111111111111111111111111111")
		if err != nil {
			t.Fatalf("EstablishOutbound: %v", err)
		}
		err = <-inDone
		_ = outPL.Carrier.Close()
		if err == nil {
			t.Fatal("expected confirmation timeout error")
		}

		if got := rtB.Sessions(); len(got) != 0 {
			t.Fatalf("fresh peer unconfirmed session leaked into rtB.Sessions(): %+v", got)
		}
	})

	t.Run("replace_active_session", func(t *testing.T) {
		rtB := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
			ID:             "netB2",
			Auth:           authB,
			ConfirmTimeout: 100 * time.Millisecond,
		})
		cA1, cB1 := newNoopCarrierPair()
		inDone := make(chan error, 1)
		go func() {
			_, _, err := rtB.AcceptInbound(context.Background(), &noopLink{
				meta: model.NewLinkMeta(model.DirectionInbound, "in", ep, ep, caps),
				c:    cB1,
			}, nil, nil)
			inDone <- err
		}()
		rtA2 := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
			ID:             "netA2",
			Auth:           authA,
			ConfirmTimeout: 2 * time.Second,
		})
		activeOutPL, activeOutSess, err := rtA2.EstablishOutbound(context.Background(), authB.LocalIdentity().NodeID, "c1", &noopLink{
			meta: model.NewLinkMeta(model.DirectionOutbound, "out", ep, ep, caps),
			c:    cA1,
		}, nil, "22222222222222222222222222222222")
		if err != nil {
			t.Fatalf("active EstablishOutbound: %v", err)
		}
		defer activeOutPL.Carrier.Close()
		probe := model.AcquireBuffer(5)
		copy(probe.Bytes(), "PROBE")
		if err := activeOutPL.Carrier.SendFrame(context.Background(), probe); err != nil {
			t.Fatal(err)
		}
		if err := <-inDone; err != nil {
			t.Fatalf("active AcceptInbound: %v", err)
		}

		// Now simulate an unconfirmed new_session with a DIFFERENT session_nonce that times out.
		cA2, cB2 := newNoopCarrierPair()
		go func() {
			_, _, err := rtB.AcceptInbound(context.Background(), &noopLink{
				meta: model.NewLinkMeta(model.DirectionInbound, "in", ep, ep, caps),
				c:    cB2,
			}, nil, nil)
			inDone <- err
		}()
		rtA3 := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
			ID:             "netA3",
			Auth:           authA,
			ConfirmTimeout: 2 * time.Second,
		})
		unconfPL, _, err := rtA3.EstablishOutbound(context.Background(), authB.LocalIdentity().NodeID, "c2", &noopLink{
			meta: model.NewLinkMeta(model.DirectionOutbound, "out", ep, ep, caps),
			c:    cA2,
		}, nil, "33333333333333333333333333333333")
		if err != nil {
			t.Fatalf("unconfirmed EstablishOutbound: %v", err)
		}
		err = <-inDone
		_ = unconfPL.Carrier.Close()
		if err == nil {
			t.Fatal("expected confirmation timeout on replacement")
		}

		sessions := rtB.Sessions()
		if len(sessions) != 1 {
			t.Fatalf("expected 1 active session on rtB, got %d: %+v", len(sessions), sessions)
		}
		if sessions[0].SessionID != activeOutSess.SessionID || sessions[0].State != contract.SessionActive {
			t.Fatalf("active session %s was evicted/corrupted by unconfirmed session: got %+v", activeOutSess.SessionID, sessions[0])
		}
	})
}

// Probe 1C: Multiple plugins calling AnnounceLocalEndpoint with the same name ("listen")
// must preserve distinct (PluginID, Name) entries in Snapshot().Networks[0].LocalEndpoints (01 §7.3).
func TestChallenger_AnnounceLocalEndpointPerPluginID(t *testing.T) {
	type emptyCfg struct{}
	reg2 := registry.New()
	reg2.Register(contract.PluginSpec{
		Type:         "outbound.mock_ep",
		Category:     contract.CategoryOutbound,
		Summary:      "mock outbound",
		SlotDefault:  true,
		OutboundCaps: contract.OutboundCaps{Stream: true, Packet: true},
		NewConfig:    func() any { return &emptyCfg{} },
		NewPlugin:    func() contract.Plugin { return &mockOB{} },
	})
	reg2.Register(contract.PluginSpec{
		Type:      "auth.mock_ep",
		Category:  contract.CategoryAuth,
		Summary:   "mock auth",
		NewConfig: func() any { return &emptyCfg{} },
		NewPlugin: func() contract.Plugin { return &mockAuth{} },
	})
	reg2.Register(contract.PluginSpec{
		Type:        "mux.mock_ep",
		Category:    contract.CategoryMux,
		Summary:     "mock mux",
		SlotDefault: true,
		NewConfig:   func() any { return &emptyCfg{} },
		NewPlugin:   func() contract.Plugin { return &mockMux{} },
	})
	reg2.Register(contract.PluginSpec{
		Type:        "path.mock_ep",
		Category:    contract.CategoryPathPolicy,
		Summary:     "mock path",
		SlotDefault: true,
		NewConfig:   func() any { return &emptyCfg{} },
		NewPlugin:   func() contract.Plugin { return &mockPath{} },
	})
	reg2.Register(contract.PluginSpec{
		Type:      "service.mock_ep",
		Category:  contract.CategoryService,
		Summary:   "mock service",
		NewConfig: func() any { return &epCfgPkg{} },
		NewPlugin: func() contract.Plugin { return &provEndpointService{} },
	})

	mustSpec := func(typ string) contract.PluginSpec {
		s, _ := reg2.Lookup(typ)
		return s
	}

	loadRes := &config.LoadResult{
		ProfilePath: "/tmp/test.jsonc",
		Root:        config.RootConfig{Runtime: config.DefaultRuntimeConfig()},
		Networks: []config.DecodedNetwork{
			{
				Config: config.NetworkConfig{ID: "net1", DefaultOutbound: "ob1"},
				Auth:       config.DecodedPlugin{Envelope: config.PluginEnvelope{Type: "auth.mock_ep"}, Spec: mustSpec("auth.mock_ep"), Config: &emptyCfg{}},
				Mux:        config.DecodedPlugin{Envelope: config.PluginEnvelope{Type: "mux.mock_ep"}, Spec: mustSpec("mux.mock_ep"), Config: &emptyCfg{}},
				PathPolicy: config.DecodedPlugin{Envelope: config.PluginEnvelope{Type: "path.mock_ep"}, Spec: mustSpec("path.mock_ep"), Config: &emptyCfg{}},
				Outbounds:  []config.DecodedPlugin{{Envelope: config.PluginEnvelope{ID: "ob1", Type: "outbound.mock_ep"}, Spec: mustSpec("outbound.mock_ep"), Config: &emptyCfg{}}},
				Services: []config.DecodedService{
					{
						Mount:   config.ServiceMount{ID: "svc_alpha"},
						Service: config.DecodedPlugin{Envelope: config.PluginEnvelope{ID: "svc_alpha", Type: "service.mock_ep"}, Spec: mustSpec("service.mock_ep"), Config: &epCfgPkg{Addr: "127.0.0.1:10001"}},
					},
					{
						Mount:   config.ServiceMount{ID: "svc_beta"},
						Service: config.DecodedPlugin{Envelope: config.PluginEnvelope{ID: "svc_beta", Type: "service.mock_ep"}, Spec: mustSpec("service.mock_ep"), Config: &epCfgPkg{Addr: "127.0.0.1:10002"}},
					},
				},
			},
		},
	}

	eng, err := runtime.NewEngine(loadRes, reg2)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer eng.Stop(context.Background())

	snap := eng.Snapshot()
	if len(snap.Networks) != 1 {
		t.Fatalf("networks = %d", len(snap.Networks))
	}
	eps := snap.Networks[0].LocalEndpoints
	if len(eps) != 2 {
		t.Fatalf("expected 2 LocalEndpoints for svc_alpha and svc_beta calling AnnounceLocalEndpoint(\"listen\", ...), got %d: %+v", len(eps), eps)
	}
	seen := map[string]string{}
	for _, ep := range eps {
		if ep.Name != "listen" {
			t.Fatalf("unexpected Name %q", ep.Name)
		}
		seen[ep.PluginID] = ep.Endpoint.Value
	}
	if seen["svc_alpha"] != "127.0.0.1:10001" || seen["svc_beta"] != "127.0.0.1:10002" {
		t.Fatalf("unexpected LocalEndpoints PluginID/Endpoint mapping: %+v", eps)
	}
}

type provEndpointService struct {
	addr string
	host contract.NetworkHost
}

func (s *provEndpointService) Type() string { return "service.mock_ep" }
func (s *provEndpointService) Provision(_ contract.ProvisionContext, raw any) error {
	if p, ok := raw.(*epCfgPkg); ok {
		s.addr = p.Addr
	}
	return nil
}

type epCfgPkg struct {
	Addr string `json:"addr" jsonschema:"required,description=addr"`
}

func (s *provEndpointService) BindNetworkHost(h contract.NetworkHost) { s.host = h }
func (s *provEndpointService) Start(context.Context) error {
	s.host.AnnounceLocalEndpoint("listen", model.EndpointDesc{Kind: model.EndpointKindIP, Value: s.addr, Transport: "tcp"})
	return nil
}
func (s *provEndpointService) Stop(context.Context) error { return nil }

type mockOB struct{}

func (o *mockOB) Type() string { return "outbound.mock_ep" }
func (o *mockOB) DialStream(context.Context, model.EndpointDesc) (contract.RawStream, model.EndpointDesc, model.EndpointDesc, error) {
	return nil, model.EndpointDesc{}, model.EndpointDesc{}, contract.ErrNotSupported
}
func (o *mockOB) ListenPacket(context.Context, string) (contract.PacketSocket, error) {
	return nil, contract.ErrNotSupported
}

type mockAuth struct{}

func (a *mockAuth) Type() string                        { return "auth.mock_ep" }
func (a *mockAuth) LocalIdentity() model.PeerIdentity   { return model.PeerIdentity{NodeID: "n_local"} }
func (a *mockAuth) LookupPeer(model.NodeID) (model.PeerIdentity, bool) { return model.PeerIdentity{}, false }
func (a *mockAuth) Initiate(context.Context, contract.FrameCarrier, *model.LinkMeta, contract.InitiatorRequest) (*contract.HandshakeResult, error) {
	return nil, contract.ErrNotSupported
}
func (a *mockAuth) Respond(context.Context, contract.FrameCarrier, *model.LinkMeta, contract.ResponderPolicy) (*contract.HandshakeResult, error) {
	return nil, contract.ErrNotSupported
}

type mockMux struct{}

func (m *mockMux) Type() string                                      { return "mux.mock_ep" }
func (m *mockMux) Protocol() string                                  { return "mux.mock/1" }
func (m *mockMux) BindSession(contract.SessionBinding) (contract.Channel, error) { return nil, nil }
func (m *mockMux) AddLink(contract.MuxLinkHandle) error              { return nil }
func (m *mockMux) RemoveLink(model.LinkID, error)                    {}
func (m *mockMux) SnapshotLinks() []contract.LinkMetricsSnapshot     { return nil }
func (m *mockMux) OpenChannel(context.Context, contract.ChannelOpenSpec) (contract.Channel, error) {
	return nil, contract.ErrNotSupported
}
func (m *mockMux) SendExtDatagram(model.ExtFrameID, *model.Buffer) error { return nil }
func (m *mockMux) Close(error) error                                     { return nil }

type mockPath struct{}

func (p *mockPath) Type() string { return "path.mock_ep" }
func (p *mockPath) Evaluate(_ time.Time, _ []contract.LinkMetricsSnapshot, c contract.PathDecision) contract.PathDecision {
	return c
}

// Probe 2A: SharedPacketSocket slow subscriber (>1024 packets overflow) does NOT block
// high-priority classifier or sibling subscribers; concurrent Close/Subscribe/WriteTo under -race.
type memPacketAddr string

func (a memPacketAddr) String() string { return string(a) }
func (a memPacketAddr) Endpoint() model.EndpointDesc {
	return model.EndpointDesc{Kind: model.EndpointKindIP, Value: string(a), Transport: "udp"}
}

type memPacketSocket struct {
	rxCh      chan []byte
	closeOnce sync.Once
	closed    atomic.Bool
}

func newMemPacketSocket() *memPacketSocket {
	return &memPacketSocket{rxCh: make(chan []byte, 4096)}
}
func (s *memPacketSocket) LocalEndpoint() model.EndpointDesc {
	return model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:17000", Transport: "udp"}
}
func (s *memPacketSocket) ResolveAddr(ep model.EndpointDesc) (contract.PacketAddr, error) {
	return memPacketAddr(ep.Value), nil
}
func (s *memPacketSocket) ReadFrom(p []byte) (int, contract.PacketAddr, error) {
	b, ok := <-s.rxCh
	if !ok {
		return 0, nil, contract.ErrClosed
	}
	return copy(p, b), memPacketAddr("10.0.0.1:1234"), nil
}
func (s *memPacketSocket) WriteTo(p []byte, _ contract.PacketAddr) (int, error) {
	if s.closed.Load() {
		return 0, contract.ErrClosed
	}
	return len(p), nil
}
func (s *memPacketSocket) SetReadDeadline(time.Time) error { return nil }
func (s *memPacketSocket) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.rxCh)
	})
	return nil
}

func TestChallenger_SharedPacketSocketSlowSubscriberAndRace(t *testing.T) {
	beforeGoroutines := goruntime.NumGoroutine()

	raw := newMemPacketSocket()
	sock, err := runtime.NewSharedPacketSocket("ovf_test", raw)
	if err != nil {
		t.Fatal(err)
	}

	// Slow subscriber that NEVER reads
	slowSub, err := sock.Subscribe("slow", 0, func(pkt []byte, _ contract.PacketAddr) bool {
		return len(pkt) >= 1 && pkt[0] == 'S'
	})
	if err != nil {
		t.Fatal(err)
	}
	defer slowSub.Close()

	// High-priority subscriber and sibling subscriber
	highSub, err := sock.Subscribe("high", 100, func(pkt []byte, _ contract.PacketAddr) bool {
		return len(pkt) >= 1 && pkt[0] == 'H'
	})
	if err != nil {
		t.Fatal(err)
	}
	defer highSub.Close()

	sibSub, err := sock.Subscribe("sibling", 50, func(pkt []byte, _ contract.PacketAddr) bool {
		return len(pkt) >= 1 && pkt[0] == 'B'
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sibSub.Close()

	// Flood slow subscriber with 2000 packets (> 1024 queue depth)
	for i := 0; i < 2000; i++ {
		pkt := make([]byte, 8)
		pkt[0] = 'S'
		binary.BigEndian.PutUint32(pkt[1:5], uint32(i))
		raw.rxCh <- pkt
	}
	// Then inject high-priority and sibling packets
	raw.rxCh <- []byte("H_fast")
	raw.rxCh <- []byte("B_sibling")

	buf := make([]byte, 64)
	doneCh := make(chan string, 2)
	go func() {
		n, _, err := highSub.ReadFrom(buf[:32])
		if err != nil {
			doneCh <- "ERR:" + err.Error()
			return
		}
		doneCh <- string(buf[:n])
	}()
	go func() {
		b2 := make([]byte, 32)
		n, _, err := sibSub.ReadFrom(b2)
		if err != nil {
			doneCh <- "ERR:" + err.Error()
			return
		}
		doneCh <- string(b2[:n])
	}()

	got := map[string]bool{}
	for i := 0; i < 2; i++ {
		select {
		case v := <-doneCh:
			got[v] = true
		case <-time.After(2 * time.Second):
			t.Fatal("slow subscriber blocked high-priority or sibling subscriber!")
		}
	}
	if !got["H_fast"] || !got["B_sibling"] {
		t.Fatalf("unexpected deliveries: %+v", got)
	}
	if sock.DroppedOverflow() == 0 {
		t.Fatal("expected overflow drops on slow subscriber")
	}

	// Concurrent Subscribe/Unsubscribe/WriteTo/Close stress under -race
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				sub, err := sock.Subscribe("tmp", id, func(p []byte, _ contract.PacketAddr) bool {
					return bytes.HasPrefix(p, []byte("X"))
				})
				if err != nil {
					return
				}
				_, _ = sub.WriteTo([]byte("out"), memPacketAddr("1.2.3.4:5"))
				_ = sub.Close()
			}
		}(i)
	}
	time.Sleep(5 * time.Millisecond)
	_ = sock.Close()
	wg.Wait()

	// Check goroutine count does not leak
	deadline := time.Now().Add(time.Second)
	for goruntime.NumGoroutine() > beforeGoroutines+2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if after := goruntime.NumGoroutine(); after > beforeGoroutines+2 {
		t.Fatalf("goroutine leak: before=%d after=%d", beforeGoroutines, after)
	}
}

type raceHookMux struct {
	mu      sync.Mutex
	binding contract.SessionBinding
	links   map[model.LinkID]contract.MuxLinkHandle

	failNextAddLink  bool
	link1DeadStarted chan struct{}
	allowOnEmpty     chan struct{}
}

func newRaceHookMux() *raceHookMux {
	return &raceHookMux{
		links:            make(map[model.LinkID]contract.MuxLinkHandle),
		link1DeadStarted: make(chan struct{}),
		allowOnEmpty:     make(chan struct{}),
	}
}

func (m *raceHookMux) Type() string     { return "mux.race_hook" }
func (m *raceHookMux) Protocol() string { return "mux.race_hook/1" }
func (m *raceHookMux) BindSession(b contract.SessionBinding) (contract.Channel, error) {
	m.mu.Lock()
	m.binding = b
	m.mu.Unlock()
	return nil, nil
}
func (m *raceHookMux) AddLink(h contract.MuxLinkHandle) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failNextAddLink {
		m.failNextAddLink = false
		return contract.ErrFrameTooLarge
	}
	m.links[h.ID] = h
	return nil
}
func (m *raceHookMux) RemoveLink(id model.LinkID, _ error) {
	m.mu.Lock()
	delete(m.links, id)
	empty := len(m.links) == 0
	b := m.binding
	m.mu.Unlock()

	if b.OnLinkState != nil {
		b.OnLinkState(id, contract.LinkDead)
	}
	if empty {
		close(m.link1DeadStarted)
		<-m.allowOnEmpty
		if b.OnEmpty != nil {
			b.OnEmpty()
		}
	}
}
func (m *raceHookMux) SnapshotLinks() []contract.LinkMetricsSnapshot { return nil }
func (m *raceHookMux) OpenChannel(context.Context, contract.ChannelOpenSpec) (contract.Channel, error) {
	return nil, contract.ErrNotSupported
}
func (m *raceHookMux) SendExtDatagram(model.ExtFrameID, *model.Buffer) error { return nil }
func (m *raceHookMux) Close(error) error                                     { return nil }

// Probe 3A: Delayed OnEmpty callback from RemoveLink(link1) running after concurrent AddLink(link2)
// must NOT transition an active session with live link2 into SessionOrphaned and expire it.
func TestChallenger_Phase3_OnEmptyVsConcurrentAddLinkRace(t *testing.T) {
	dir := t.TempDir()
	privA, pubA, _ := noiseauth.GenerateKeypair()
	privB, pubB, _ := noiseauth.GenerateKeypair()

	authA := provisionNoiseAuth(t, dir, "A", privA, pubA, pubB, "B", false)
	authB := provisionNoiseAuth(t, dir, "B", privB, pubB, pubA, "A", true)

	muxSpec := contract.PluginSpec{
		Type:     "mux.race_hook",
		Category: contract.CategoryMux,
		NewPlugin: func() contract.Plugin {
			return newRaceHookMux()
		},
	}

	rtA := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
		ID:               "netA_race",
		Auth:             authA,
		MuxSpec:          muxSpec,
		ConfirmTimeout:   2 * time.Second,
		SessionIdleGrace: 100 * time.Millisecond,
	})
	rtB := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
		ID:               "netB_race",
		Auth:             authB,
		MuxSpec:          contract.PluginSpec{Type: "mux.race_hook", Category: contract.CategoryMux, NewPlugin: func() contract.Plugin { return newRaceHookMux() }},
		ConfirmTimeout:   2 * time.Second,
		SessionIdleGrace: 100 * time.Millisecond,
	})

	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:9100", Transport: "tcp"}

	dialAndConfirm := func() (*runtime.PhysicalLink, *runtime.PeerSession) {
		cA, cB := newNoopCarrierPair()
		inDone := make(chan error, 1)
		go func() {
			_, _, err := rtB.AcceptInbound(context.Background(), &noopLink{
				meta: model.NewLinkMeta(model.DirectionInbound, "in", ep, ep, caps),
				c:    cB,
			}, nil, nil)
			inDone <- err
		}()
		pl, sess, err := rtA.EstablishOutbound(context.Background(), authB.LocalIdentity().NodeID, "cand", &noopLink{
			meta: model.NewLinkMeta(model.DirectionOutbound, "out", ep, ep, caps),
			c:    cA,
		}, nil, "1234567890abcdef1234567890abcdef")
		if err != nil {
			t.Fatalf("EstablishOutbound: %v", err)
		}
		p := model.AcquireBuffer(5)
		copy(p.Bytes(), "PROBE")
		_ = pl.Carrier.SendFrame(context.Background(), p)
		if err := <-inDone; err != nil {
			t.Fatalf("AcceptInbound: %v", err)
		}
		return pl, sess
	}

	pl1, sess := dialAndConfirm()
	defer rtA.CloseSession(authB.LocalIdentity().NodeID, errors.New("done"))
	defer rtB.CloseSession(authA.LocalIdentity().NodeID, errors.New("done"))
	hookMux := sess.Mux.(*raceHookMux)

	// Trigger RemoveLink(pl1.ID) which removes link1 and pauses right before calling OnEmpty().
	rmDone := make(chan struct{})
	go func() {
		hookMux.RemoveLink(pl1.ID, errors.New("link1 failed"))
		close(rmDone)
	}()
	<-hookMux.link1DeadStarted

	// Concurrently attach link2 to the same session BEFORE the stale OnEmpty() runs!
	pl2, _ := dialAndConfirm()
	_ = pl2

	// Now allow the stale OnEmpty() from RemoveLink(link1) to execute.
	close(hookMux.allowOnEmpty)
	<-rmDone

	// Wait longer than SessionIdleGrace (100ms): session MUST remain SessionActive because link2 is alive!
	time.Sleep(180 * time.Millisecond)

	sessions := rtA.Sessions()
	if len(sessions) != 1 {
		t.Fatalf("active session with live link2 was evicted by stale OnEmpty! sessions=%+v", sessions)
	}
	if sessions[0].SessionID != sess.SessionID || sessions[0].State != contract.SessionActive {
		t.Fatalf("session state corrupted by stale OnEmpty: got %+v, want SessionActive", sessions[0])
	}

	// Probe 3A-bis: When RemoveLink(pl2) happens while a failing AddLink(pl3) temporarily holds pl3 in s.Links
	// (so OnEmpty skips SessionOrphaned because s.Links.Count() == 1), the failing AddLink cleanup must
	// transition the session to SessionOrphaned and expire it after SessionIdleGrace!
	hookMux2 := newRaceHookMux()
	rtA2 := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
		ID:               "netA_race2",
		Auth:             authA,
		MuxSpec:          contract.PluginSpec{Type: "mux.race_hook", Category: contract.CategoryMux, NewPlugin: func() contract.Plugin { return hookMux2 }},
		ConfirmTimeout:   2 * time.Second,
		SessionIdleGrace: 90 * time.Millisecond,
	})
	rtB2 := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
		ID:               "netB_race2",
		Auth:             authB,
		MuxSpec:          contract.PluginSpec{Type: "mux.race_hook", Category: contract.CategoryMux, NewPlugin: func() contract.Plugin { return newRaceHookMux() }},
		ConfirmTimeout:   2 * time.Second,
		SessionIdleGrace: 90 * time.Millisecond,
	})
	cA2, cB2 := newNoopCarrierPair()
	inDone2 := make(chan error, 1)
	go func() {
		_, _, err := rtB2.AcceptInbound(context.Background(), &noopLink{
			meta: model.NewLinkMeta(model.DirectionInbound, "in", ep, ep, caps),
			c:    cB2,
		}, nil, nil)
		inDone2 <- err
	}()
	plInit, _, err := rtA2.EstablishOutbound(context.Background(), authB.LocalIdentity().NodeID, "cand", &noopLink{
		meta: model.NewLinkMeta(model.DirectionOutbound, "out", ep, ep, caps),
		c:    cA2,
	}, nil, "abcdefabcdefabcdefabcdefabcdef01")
	if err != nil {
		t.Fatalf("EstablishOutbound #2: %v", err)
	}
	pInit := model.AcquireBuffer(5)
	copy(pInit.Bytes(), "PROBE")
	_ = plInit.Carrier.SendFrame(context.Background(), pInit)
	if err := <-inDone2; err != nil {
		t.Fatalf("AcceptInbound #2: %v", err)
	}
	defer rtB2.CloseSession(authA.LocalIdentity().NodeID, errors.New("done"))

	// Remove plInit cleanly (closes allowOnEmpty first so OnEmpty runs synchronously if empty),
	// or simulate failing AddLink leaving 0 links:
	close(hookMux2.allowOnEmpty)
	hookMux2.RemoveLink(plInit.ID, errors.New("gone"))
	if got := rtA2.Sessions(); len(got) != 1 || got[0].State != contract.SessionOrphaned {
		t.Fatalf("expected SessionOrphaned, got %+v", got)
	}
	// Failing EstablishOutbound while Orphaned must NOT prevent grace expiry.
	hookMux2.mu.Lock()
	hookMux2.failNextAddLink = true
	hookMux2.mu.Unlock()
	cA3, cB3 := newNoopCarrierPair()
	go func() {
		_, _, _ = rtB2.AcceptInbound(context.Background(), &noopLink{
			meta: model.NewLinkMeta(model.DirectionInbound, "in", ep, ep, caps),
			c:    cB3,
		}, nil, nil)
	}()
	if _, _, err := rtA2.EstablishOutbound(context.Background(), authB.LocalIdentity().NodeID, "cand3", &noopLink{
		meta: model.NewLinkMeta(model.DirectionOutbound, "out", ep, ep, caps),
		c:    cA3,
	}, nil, ""); err == nil {
		t.Fatal("expected EstablishOutbound to fail when AddLink fails")
	}
	time.Sleep(150 * time.Millisecond)
	if got := rtA2.Sessions(); len(got) != 0 {
		t.Fatalf("expected Orphaned session to expire after failed AddLink, got %+v", got)
	}
}

// Probe 3B: Concurrent OpenServiceChannel + EstablishOutbound/AcceptInbound + carrier Close (LinkDead) +
// OnEmpty + CloseSession stress with real mux.multipath and path.quality_hysteresis under -race.
func TestChallenger_Phase3_ConcurrentOpenAddCloseSessionLifecycleRace(t *testing.T) {
	dir := t.TempDir()
	privA, pubA, _ := noiseauth.GenerateKeypair()
	privB, pubB, _ := noiseauth.GenerateKeypair()

	authA := provisionNoiseAuth(t, dir, "A", privA, pubA, pubB, "B", false)
	authB := provisionNoiseAuth(t, dir, "B", privB, pubB, pubA, "A", true)

	muxSpec := contract.PluginSpec{
		Type:     multipath.PluginType,
		Category: contract.CategoryMux,
		NewPlugin: func() contract.Plugin {
			return multipath.New()
		},
	}
	pathSpec := contract.PluginSpec{
		Type:     hysteresis.PluginType,
		Category: contract.CategoryPathPolicy,
		NewPlugin: func() contract.Plugin {
			return hysteresis.New()
		},
	}
	muxCfg := multipath.NewConfig()
	muxCfg.ProbeWarmupInterval = schema.Duration(30 * time.Millisecond)
	muxCfg.ProbeInterval = schema.Duration(200 * time.Millisecond)
	muxCfg.LinkSuspectTimeout = schema.Duration(150 * time.Millisecond)
	muxCfg.LinkDeadTimeout = schema.Duration(400 * time.Millisecond)

	rtA := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
		ID:               "netA_stress",
		Auth:             authA,
		MuxSpec:          muxSpec,
		MuxCfg:           muxCfg,
		PathSpec:         pathSpec,
		PathCfg:          hysteresis.NewConfig(),
		ConfirmTimeout:   2 * time.Second,
		SessionIdleGrace: 150 * time.Millisecond,
	})
	rtB := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
		ID:               "netB_stress",
		Auth:             authB,
		MuxSpec:          muxSpec,
		MuxCfg:           muxCfg,
		PathSpec:         pathSpec,
		PathCfg:          hysteresis.NewConfig(),
		ConfirmTimeout:   2 * time.Second,
		SessionIdleGrace: 150 * time.Millisecond,
	})

	unpub, err := rtB.Host.PublishService(model.ServiceDescriptor{
		ServiceID: "svc.stress",
		Kind:      "test.echo",
		Delivery:  model.DeliveryReliableMessage,
	}, nil, func(_ context.Context, ch contract.Channel) {
		defer ch.Close()
		for {
			env, err := ch.RecvEnvelope(context.Background())
			if err != nil {
				return
			}
			if env.Payload != nil {
				env.Payload.Release()
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer unpub()

	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:9200", Transport: "tcp"}

	addLinkPair := func(nonce string) (*runtime.PhysicalLink, *runtime.PhysicalLink) {
		cA, cB := newNoopCarrierPair()
		var inPL *runtime.PhysicalLink
		inDone := make(chan error, 1)
		go func() {
			var err error
			inPL, _, err = rtB.AcceptInbound(context.Background(), &noopLink{
				meta: model.NewLinkMeta(model.DirectionInbound, "in", ep, ep, caps),
				c:    cB,
			}, nil, nil)
			inDone <- err
		}()
		outPL, _, err := rtA.EstablishOutbound(context.Background(), authB.LocalIdentity().NodeID, "c", &noopLink{
			meta: model.NewLinkMeta(model.DirectionOutbound, "out", ep, ep, caps),
			c:    cA,
		}, nil, nonce)
		if err != nil {
			_ = cA.Close()
			_ = cB.Close()
			<-inDone
			return nil, nil
		}
		if err := <-inDone; err != nil {
			return nil, nil
		}
		return outPL, inPL
	}

	// Bootstrap initial link so session exists.
	_, _ = addLinkPair("aaaa1111aaaa1111aaaa1111aaaa1111")

	var wg sync.WaitGroup
	// Goroutine 1: link churn (add + close carriers -> OnLinkState(LinkDead) + OnEmpty)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 6; i++ {
			outPL, inPL := addLinkPair(fmt.Sprintf("%032x", i+1))
			time.Sleep(25 * time.Millisecond)
			if outPL != nil && outPL.Carrier != nil {
				_ = outPL.Carrier.Close()
			}
			if inPL != nil && inPL.Carrier != nil {
				_ = inPL.Carrier.Close()
			}
		}
	}()

	// Goroutine 2-4: concurrent OpenServiceChannel + SendEnvelope + Close + Sessions()
	for g := 0; g < 3; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 8; i++ {
				ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
				ch, err := rtA.Host.OpenServiceChannel(ctx, contract.OpenServiceRequest{
					ServiceID:      "svc.stress",
					PreferredOwner: authB.LocalIdentity().NodeID,
				})
				if err == nil {
					b := model.AcquireBuffer(32)
					_ = ch.SendEnvelope(ctx, contract.Envelope{Proto: model.ProtoRawBytes, Payload: b})
					_ = ch.Close()
				}
				cancel()
				_ = rtA.Sessions()
				_ = rtB.Sessions()
				time.Sleep(10 * time.Millisecond)
			}
		}()
	}

	time.Sleep(100 * time.Millisecond)
	rtA.CloseSession(authB.LocalIdentity().NodeID, errors.New("stress close A"))
	rtB.CloseSession(authA.LocalIdentity().NodeID, errors.New("stress close B"))
	wg.Wait()
}

// --- Phase 4 Probes ---

type p4FuncConnector struct {
	fn func(ctx context.Context, target model.NodeID, spec any, local any) (contract.RawLink, error)
}

func (c p4FuncConnector) Connect(ctx context.Context, target model.NodeID, spec any, local any) (contract.RawLink, error) {
	return c.fn(ctx, target, spec, local)
}

type p4ConfirmMux struct {
	mu      sync.Mutex
	binding contract.SessionBinding
	links   map[model.LinkID]contract.MuxLinkHandle
	closed  bool
}

func newP4ConfirmMux() *p4ConfirmMux {
	return &p4ConfirmMux{links: make(map[model.LinkID]contract.MuxLinkHandle)}
}

func (m *p4ConfirmMux) Type() string     { return "mux.p4_confirm" }
func (m *p4ConfirmMux) Protocol() string { return "mux.p4_confirm/1" }
func (m *p4ConfirmMux) BindSession(b contract.SessionBinding) (contract.Channel, error) {
	m.mu.Lock()
	m.binding = b
	m.mu.Unlock()
	return nil, nil
}
func (m *p4ConfirmMux) AddLink(h contract.MuxLinkHandle) error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return contract.ErrClosed
	}
	m.links[h.ID] = h
	m.mu.Unlock()
	p := model.AcquireBuffer(4)
	copy(p.Bytes(), "PING")
	return h.Carrier.SendFrame(context.Background(), p)
}
func (m *p4ConfirmMux) RemoveLink(id model.LinkID, _ error) {
	m.mu.Lock()
	delete(m.links, id)
	m.mu.Unlock()
}
func (m *p4ConfirmMux) SnapshotLinks() []contract.LinkMetricsSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]contract.LinkMetricsSnapshot, 0, len(m.links))
	for _, l := range m.links {
		out = append(out, contract.LinkMetricsSnapshot{LinkID: l.ID, Meta: l.Meta, State: contract.LinkActive})
	}
	return out
}
func (m *p4ConfirmMux) OpenChannel(context.Context, contract.ChannelOpenSpec) (contract.Channel, error) {
	return nil, contract.ErrNotSupported
}
func (m *p4ConfirmMux) SendExtDatagram(model.ExtFrameID, *model.Buffer) error { return nil }
func (m *p4ConfirmMux) Close(error) error {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	return nil
}

// Probe 4A: Session replacement & multi-anchor cleanup must NOT wipe replacement session's
// candidates/services or displace the replacement session from rt.Sessions().
func TestChallenger_Phase4_SessionReplacementCleanupDoesNotWipeEntries(t *testing.T) {
	dir := t.TempDir()
	privA, pubA, _ := noiseauth.GenerateKeypair()
	privB, pubB, _ := noiseauth.GenerateKeypair()

	authA := provisionNoiseAuth(t, dir, "A", privA, pubA, pubB, "B", false)
	authB := provisionNoiseAuth(t, dir, "B", privB, pubB, pubA, "A", true)

	muxSpec := contract.PluginSpec{
		Type:      "mux.p4_confirm",
		Category:  contract.CategoryMux,
		NewPlugin: func() contract.Plugin { return newP4ConfirmMux() },
	}

	rtA := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
		ID:             "netA_repl",
		Auth:           authA,
		MuxSpec:        muxSpec,
		ConfirmTimeout: 2 * time.Second,
	})
	rtB := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
		ID:             "netB_repl",
		Auth:           authB,
		MuxSpec:        muxSpec,
		ConfirmTimeout: 2 * time.Second,
	})

	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:9500", Transport: "tcp"}

	connectPair := func(rtOut, rtIn *runtime.NetworkRuntime, target model.NodeID, nonce string) (*runtime.PeerSession, *runtime.PeerSession) {
		cA, cB := newNoopCarrierPair()
		var inSess *runtime.PeerSession
		inDone := make(chan error, 1)
		go func() {
			var err error
			_, inSess, err = rtIn.AcceptInbound(context.Background(), &noopLink{
				meta: model.NewLinkMeta(model.DirectionInbound, "in", ep, ep, caps),
				c:    cB,
			}, nil, nil)
			inDone <- err
		}()
		_, outSess, err := rtOut.EstablishOutbound(context.Background(), target, "c1", &noopLink{
			meta: model.NewLinkMeta(model.DirectionOutbound, "out", ep, ep, caps),
			c:    cA,
		}, nil, nonce)
		if err != nil {
			t.Fatalf("EstablishOutbound: %v", err)
		}
		if err := <-inDone; err != nil {
			t.Fatalf("AcceptInbound: %v", err)
		}
		return outSess, inSess
	}

	// Session 1 from A -> B
	out1, in1 := connectPair(rtA, rtB, authB.LocalIdentity().NodeID, "11111111111111111111111111111111")
	defer rtA.CloseSession(authB.LocalIdentity().NodeID, errors.New("done"))

	// Seed candidate and service scoped to (A, in1.SessionID) AND also from another anchor H2.
	var sidH2 model.SessionID
	sidH2[0] = 0x77
	rtB.Candidates.UpsertRemoteFrom(authA.LocalIdentity().NodeID, in1.SessionID, model.Candidate{
		ID: "c_shared", TargetNode: authA.LocalIdentity().NodeID, HandlerType: "transport.tcp", Spec: json.RawMessage(`{"address":"203.0.113.1:1"}`),
	})
	rtB.Candidates.UpsertRemoteFrom("n_anchor_h2", sidH2, model.Candidate{
		ID: "c_shared", TargetNode: authA.LocalIdentity().NodeID, HandlerType: "transport.tcp", Spec: json.RawMessage(`{"address":"203.0.113.1:1"}`),
	})
	rtB.Catalog.UpsertFrom(authA.LocalIdentity().NodeID, in1.SessionID, model.ServiceDescriptor{
		ServiceID: "svc_shared", OwnerNode: authA.LocalIdentity().NodeID, Delivery: model.DeliveryReliableOrdered, Version: 1,
	})
	rtB.Catalog.UpsertFrom("n_anchor_h2", sidH2, model.ServiceDescriptor{
		ServiceID: "svc_shared", OwnerNode: authA.LocalIdentity().NodeID, Delivery: model.DeliveryReliableOrdered, Version: 1,
	})

	// Replace session on A with a new session_nonce -> B replaces in1 with in2 and closes in1.
	_ = out1
	rtA.CloseSession(authB.LocalIdentity().NodeID, errors.New("restart"))
	_, in2 := connectPair(rtA, rtB, authB.LocalIdentity().NodeID, "22222222222222222222222222222222")
	defer rtB.CloseSession(authA.LocalIdentity().NodeID, errors.New("done"))

	// Populate entries for replacement session in2.
	rtB.Candidates.UpsertRemoteFrom(authA.LocalIdentity().NodeID, in2.SessionID, model.Candidate{
		ID: "c_new", TargetNode: authA.LocalIdentity().NodeID, HandlerType: "transport.tcp", Spec: json.RawMessage(`{"address":"203.0.113.2:2"}`),
	})
	rtB.Catalog.UpsertFrom(authA.LocalIdentity().NodeID, in2.SessionID, model.ServiceDescriptor{
		ServiceID: "svc_new", OwnerNode: authA.LocalIdentity().NodeID, Delivery: model.DeliveryReliableOrdered, Version: 1,
	})

	// Late CloseSessionGoingAway with stale in1.SessionID must NOT close in2 or wipe in2's entries!
	rtB.CloseSessionGoingAway(authA.LocalIdentity().NodeID, in1.SessionID, "stale")

	if cur := rtB.GetSession(authA.LocalIdentity().NodeID); cur == nil || cur.SessionID != in2.SessionID {
		t.Fatalf("stale going_away closed replacement session: got %v", cur)
	}
	cands := rtB.Candidates.RemoteCandidates(authA.LocalIdentity().NodeID)
	if len(cands) != 2 {
		t.Fatalf("expected c_shared (from H2) + c_new (from in2), got %+v", cands)
	}
	if _, ok := rtB.Catalog.Lookup(authA.LocalIdentity().NodeID, "svc_shared"); !ok {
		t.Fatal("svc_shared backed by H2 was wiped")
	}
	if _, ok := rtB.Catalog.Lookup(authA.LocalIdentity().NodeID, "svc_new"); !ok {
		t.Fatal("svc_new backed by replacement session in2 was wiped")
	}
}
