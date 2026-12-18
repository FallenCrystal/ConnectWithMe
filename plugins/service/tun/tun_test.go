package tun_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/runtime"
	"ConnectWithMe/core/schema"
	_ "ConnectWithMe/plugins/mux/multipath"
	_ "ConnectWithMe/plugins/path/hysteresis"
	"ConnectWithMe/plugins/service/tun"
)

// --- In-memory FrameCarrier pair for real MultipathMux testing ---

type memCarrier struct {
	sendCh chan *model.Buffer
	recvCh chan *model.Buffer
	closed chan struct{}
	once   sync.Once
}

func newMemCarrierPair() (contract.FrameCarrier, contract.FrameCarrier) {
	c2s := make(chan *model.Buffer, 256)
	s2c := make(chan *model.Buffer, 256)
	a := &memCarrier{sendCh: c2s, recvCh: s2c, closed: make(chan struct{})}
	b := &memCarrier{sendCh: s2c, recvCh: c2s, closed: make(chan struct{})}
	return a, b
}

func (m *memCarrier) MaxFrameBytes() int { return 65535 }

func (m *memCarrier) SendFrame(ctx context.Context, frame *model.Buffer) error {
	select {
	case <-m.closed:
		frame.Release()
		return contract.ErrClosed
	case <-ctx.Done():
		frame.Release()
		return ctx.Err()
	case m.sendCh <- frame:
		return nil
	}
}

func (m *memCarrier) RecvFrame(ctx context.Context) (*model.Buffer, error) {
	select {
	case <-m.closed:
		return nil, contract.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	case f, ok := <-m.recvCh:
		if !ok {
			return nil, contract.ErrClosed
		}
		return f, nil
	}
}

func (m *memCarrier) SetDeadline(time.Time) error { return nil }

func (m *memCarrier) Close() error {
	m.once.Do(func() {
		close(m.closed)
		for {
			select {
			case b := <-m.recvCh:
				if b != nil {
					b.Release()
				}
			default:
				return
			}
		}
	})
	return nil
}

type testTUNHost struct {
	contract.NetworkHost
	local     model.PeerIdentity
	peer      model.PeerIdentity
	catalog   *runtime.ServiceCatalog
	mux       contract.SessionMuxPlugin
	annMu     sync.Mutex
	announced map[string]model.EndpointDesc
	revoked   []string
}

func (h *testTUNHost) NetworkID() model.NetworkID { return "test-tun" }
func (h *testTUNHost) Local() model.PeerIdentity  { return h.local }

func (h *testTUNHost) Sessions() []contract.SessionInfo {
	return []contract.SessionInfo{
		{
			Peer:  h.peer,
			State: contract.SessionActive,
		},
	}
}

func (h *testTUNHost) SubscribeEvents(_ ...contract.EventType) (<-chan contract.RuntimeEvent, func()) {
	ch := make(chan contract.RuntimeEvent, 8)
	var once sync.Once
	return ch, func() {
		once.Do(func() { close(ch) })
	}
}

func (h *testTUNHost) AnnounceLocalEndpoint(name string, ep model.EndpointDesc) {
	h.annMu.Lock()
	if h.announced == nil {
		h.announced = make(map[string]model.EndpointDesc)
	}
	h.announced[name] = ep
	h.annMu.Unlock()
}

func (h *testTUNHost) RevokeLocalEndpoint(name string) {
	h.annMu.Lock()
	delete(h.announced, name)
	h.revoked = append(h.revoked, name)
	h.annMu.Unlock()
}

func (h *testTUNHost) RevokedEndpoints() []string {
	h.annMu.Lock()
	defer h.annMu.Unlock()
	out := make([]string, len(h.revoked))
	copy(out, h.revoked)
	return out
}

func (h *testTUNHost) PublishService(desc model.ServiceDescriptor, codecs []contract.ProtocolCodecPlugin, handler contract.InboundServiceHandler) (func(), error) {
	desc.OwnerNode = h.local.NodeID
	h.catalog.RegisterLocal(desc, codecs, handler)
	return func() {
		h.catalog.UnregisterLocal(desc.OwnerNode, desc.ServiceID)
	}, nil
}

func (h *testTUNHost) WatchServices(filter contract.ServiceFilter) (<-chan contract.ServiceCatalogEvent, func()) {
	return h.catalog.Watch(filter)
}

func (h *testTUNHost) OpenServiceChannel(ctx context.Context, req contract.OpenServiceRequest) (contract.Channel, error) {
	desc, ok := h.catalog.Lookup(req.PreferredOwner, req.ServiceID)
	delivery := model.DeliveryUnreliableMessage
	proto := model.ProtoRawDatagram
	if ok {
		if desc.Delivery != "" {
			delivery = desc.Delivery
		}
		if len(desc.AcceptedProtos) > 0 {
			proto = desc.AcceptedProtos[0]
		}
	}
	return h.mux.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   req.PreferredOwner,
		ServiceID:    req.ServiceID,
		Delivery:     delivery,
		PayloadProto: proto,
		Metadata:     req.Metadata,
	})
}

func setupTUNMuxPair(t *testing.T, idA, idB model.PeerIdentity) (*testTUNHost, *testTUNHost, func()) {
	t.Helper()
	catA := runtime.NewServiceCatalog()
	catB := runtime.NewServiceCatalog()

	cA, cB := newMemCarrierPair()
	specMux, _ := registry.Default().Lookup("mux.multipath")
	specPath, _ := registry.Default().Lookup("path.quality_hysteresis")

	makeSide := func() (contract.SessionMuxPlugin, contract.PathPolicyPlugin) {
		muxInst := specMux.NewPlugin().(contract.SessionMuxPlugin)
		if err := muxInst.(contract.Provisioner).Provision(contract.ProvisionContext{Context: context.Background()}, specMux.NewConfig()); err != nil {
			t.Fatalf("provision mux: %v", err)
		}
		pathInst := specPath.NewPlugin().(contract.PathPolicyPlugin)
		if err := pathInst.(contract.Provisioner).Provision(contract.ProvisionContext{Context: context.Background()}, specPath.NewConfig()); err != nil {
			t.Fatalf("provision path: %v", err)
		}
		return muxInst, pathInst
	}

	muxA, pathA := makeSide()
	muxB, pathB := makeSide()

	acceptOn := func(cat *runtime.ServiceCatalog) func(ch contract.Channel) {
		return func(ch contract.Channel) {
			desc, _, handler, ok := cat.LookupLocal(ch.Spec().ServiceID)
			if !ok || handler == nil {
				_ = ch.Reset(7)
				return
			}
			if ch.Spec().Delivery != desc.Delivery {
				_ = ch.Reset(2)
				return
			}
			go handler(context.Background(), ch)
		}
	}

	if _, err := muxA.BindSession(contract.SessionBinding{
		IsInitiator:     true,
		Peer:            idB,
		Policy:          pathA,
		OnAcceptChannel: acceptOn(catA),
	}); err != nil {
		t.Fatalf("bind muxA: %v", err)
	}
	if _, err := muxB.BindSession(contract.SessionBinding{
		IsInitiator:     false,
		Peer:            idA,
		Policy:          pathB,
		OnAcceptChannel: acceptOn(catB),
	}); err != nil {
		t.Fatalf("bind muxB: %v", err)
	}

	caps := model.LinkCapabilities{
		NativeReliability: model.ReliabilityUnreliablePacket,
		MaxFrameBytes:     1227,
		CostWeight:        100,
	}
	metaA := model.NewLinkMeta(model.DirectionOutbound, "test",
		model.EndpointDesc{Kind: model.EndpointKindLoopback, Value: "inproc://a"},
		model.EndpointDesc{Kind: model.EndpointKindLoopback, Value: "inproc://b"}, caps)
	metaB := model.NewLinkMeta(model.DirectionInbound, "test",
		model.EndpointDesc{Kind: model.EndpointKindLoopback, Value: "inproc://b"},
		model.EndpointDesc{Kind: model.EndpointKindLoopback, Value: "inproc://a"}, caps)

	if err := muxA.AddLink(contract.MuxLinkHandle{ID: 1, Meta: metaA, Carrier: cA}); err != nil {
		t.Fatalf("muxA AddLink: %v", err)
	}
	if err := muxB.AddLink(contract.MuxLinkHandle{ID: 1, Meta: metaB, Carrier: cB}); err != nil {
		t.Fatalf("muxB AddLink: %v", err)
	}

	mirror := func(src, dst *runtime.ServiceCatalog, owner model.NodeID) func() {
		ch, unsub := src.Watch(contract.ServiceFilter{Owner: owner})
		done := make(chan struct{})
		go func() {
			defer close(done)
			for ev := range ch {
				switch ev.Type {
				case "up", "update":
					dst.Upsert(ev.Service)
				case "down":
					dst.Remove(ev.Service.OwnerNode, ev.Service.ServiceID)
				}
			}
		}()
		return func() {
			unsub()
			<-done
		}
	}

	stopMirrorAB := mirror(catA, catB, idA.NodeID)
	stopMirrorBA := mirror(catB, catA, idB.NodeID)

	hostA := &testTUNHost{local: idA, peer: idB, catalog: catA, mux: muxA}
	hostB := &testTUNHost{local: idB, peer: idA, catalog: catB, mux: muxB}

	cleanup := func() {
		stopMirrorAB()
		stopMirrorBA()
		_ = muxA.Close(nil)
		_ = muxB.Close(nil)
	}
	return hostA, hostB, cleanup
}

// buildIPv4Packet constructs a minimal valid IPv4 packet with the given src, dst, and payload.
func buildIPv4Packet(src, dst netip.Addr, payload []byte) []byte {
	total := 20 + len(payload)
	pkt := make([]byte, total)
	pkt[0] = 0x45 // version 4, IHL 5 (20 bytes)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[8] = 64 // TTL
	pkt[9] = 17 // UDP protocol number (arbitrary L4)
	s4 := src.As4()
	d4 := dst.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	copy(pkt[20:], payload)
	return pkt
}

// buildIPv6Packet constructs a minimal valid IPv6 packet with the given src, dst, and payload.
func buildIPv6Packet(src, dst netip.Addr, payload []byte) []byte {
	pkt := make([]byte, 40+len(payload))
	pkt[0] = 0x60 // version 6
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(payload)))
	pkt[6] = 17 // next header
	pkt[7] = 64 // hop limit
	s16 := src.As16()
	d16 := dst.As16()
	copy(pkt[8:24], s16[:])
	copy(pkt[24:40], d16[:])
	copy(pkt[40:], payload)
	return pkt
}

func mustCIDR(t *testing.T, s string) schema.CIDR {
	t.Helper()
	c, err := schema.ParseCIDR(s)
	if err != nil {
		t.Fatalf("ParseCIDR(%q): %v", s, err)
	}
	return c
}

func TestTUN_RegistrationPrivilegeAndSchema(t *testing.T) {
	spec, ok := registry.Default().Lookup(tun.TypeTUN)
	if !ok {
		t.Fatalf("%s not registered", tun.TypeTUN)
	}
	if spec.Category != contract.CategoryService {
		t.Fatalf("expected category service, got %q", spec.Category)
	}
	if !spec.RequiresPrivilege {
		t.Fatal("service.tun MUST declare RequiresPrivilege: true")
	}

	if err := schema.ValidateStructTags(spec.NewConfig()); err != nil {
		t.Fatalf("ValidateStructTags: %v", err)
	}

	inputs := []schema.PluginSchemaInput{
		{
			Type:         spec.Type,
			Category:     string(spec.Category),
			Summary:      spec.Summary,
			ConfigSample: spec.NewConfig(),
		},
	}
	bundle, err := schema.GenerateSchemas(&config.RootConfig{}, inputs)
	if err != nil {
		t.Fatalf("GenerateSchemas: %v", err)
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Strict); err != nil {
		t.Fatalf("compile strict schema: %v", err)
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Editor); err != nil {
		t.Fatalf("compile editor schema: %v", err)
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Template); err != nil {
		t.Fatalf("compile template schema: %v", err)
	}

	// Verify marshaled default config does not emit null for optional auto_subnet.
	rawDefault, err := json.Marshal(spec.NewConfig())
	if err != nil {
		t.Fatalf("marshal default config: %v", err)
	}
	if strings.Contains(string(rawDefault), `"auto_subnet":null`) {
		t.Fatalf("default config marshaled auto_subnet as null: %s", string(rawDefault))
	}

	raw := `{
		"service_id": "vpn.main",
		"interface_name": "cwm0",
		"addresses": ["10.99.0.1/24", "fd00:4357:4d00::1/64"],
		"mtu": 1280,
		"peers": [
			{
				"node_id": "n_peer_b",
				"allowed_cidrs": ["10.99.0.2/32", "fd00:4357:4d00::2/128"]
			},
			{
				"peer_name": "PlayerC",
				"allowed_cidrs": ["10.99.0.3/32"]
			}
		]
	}`
	cfg := spec.NewConfig().(*tun.Config)
	if err := json.Unmarshal([]byte(raw), cfg); err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestTUN_ConfigValidationErrors(t *testing.T) {
	badAutoV4 := mustCIDR(t, "10.0.0.0/31")
	v6Addr := mustCIDR(t, "fd00::1/64")
	v4Addr := mustCIDR(t, "10.99.0.1/24")

	cases := []struct {
		name string
		cfg  tun.Config
	}{
		{
			name: "missing addresses and auto_subnet",
			cfg:  tun.Config{MTU: 1280},
		},
		{
			name: "mtu below ipv4 min",
			cfg:  tun.Config{Addresses: schema.CIDRList{v4Addr}, MTU: 400},
		},
		{
			name: "mtu above 4096",
			cfg:  tun.Config{Addresses: schema.CIDRList{v4Addr}, MTU: 9000},
		},
		{
			name: "ipv6 with mtu below 1280",
			cfg:  tun.Config{Addresses: schema.CIDRList{v6Addr}, MTU: 1000},
		},
		{
			name: "ipv4 auto_subnet too small",
			cfg:  tun.Config{AutoSubnet: &badAutoV4, MTU: 1280},
		},
		{
			name: "peer missing node_id and peer_name",
			cfg: tun.Config{
				Addresses: schema.CIDRList{v4Addr},
				Peers:     []tun.PeerRouteConfig{{AllowedCIDRs: schema.CIDRList{mustCIDR(t, "10.99.0.2/32")}}},
			},
		},
		{
			name: "peer missing allowed_cidrs",
			cfg: tun.Config{
				Addresses: schema.CIDRList{v4Addr},
				Peers:     []tun.PeerRouteConfig{{NodeID: "n_peer"}},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); err == nil {
				t.Fatalf("expected validation error for %q", tc.name)
			}
		})
	}
}

func TestTUN_DeriveDeterministicIP(t *testing.T) {
	subV4 := netip.MustParsePrefix("10.99.0.0/16")
	ipA1, err := tun.DeriveDeterministicIP(subV4, "n_alice")
	if err != nil {
		t.Fatalf("derive v4 alice: %v", err)
	}
	ipA2, err := tun.DeriveDeterministicIP(subV4, "n_alice")
	if err != nil {
		t.Fatalf("derive v4 alice repeat: %v", err)
	}
	if ipA1 != ipA2 {
		t.Fatalf("non-deterministic IPv4 derivation: %s vs %s", ipA1, ipA2)
	}
	if !subV4.Contains(ipA1) || ipA1 == netip.MustParseAddr("10.99.0.0") || ipA1 == netip.MustParseAddr("10.99.255.255") {
		t.Fatalf("invalid derived IPv4 %s for subnet %s", ipA1, subV4)
	}

	ipB, err := tun.DeriveDeterministicIP(subV4, "n_bob")
	if err != nil {
		t.Fatalf("derive v4 bob: %v", err)
	}
	if ipA1 == ipB {
		t.Fatalf("unexpected collision between alice and bob: %s", ipA1)
	}

	subV6 := netip.MustParsePrefix("fd00:4357:4d00::/64")
	ip6A, err := tun.DeriveDeterministicIP(subV6, "n_alice")
	if err != nil {
		t.Fatalf("derive v6 alice: %v", err)
	}
	if !subV6.Contains(ip6A) || ip6A == subV6.Addr() {
		t.Fatalf("invalid derived IPv6 %s for subnet %s", ip6A, subV6)
	}
}

func TestTUN_BidirectionalIPv4IPv6AntiSpoofingAndMTU(t *testing.T) {
	peerA := model.PeerIdentity{NodeID: "n_node_a", DisplayName: "NodeA"}
	peerB := model.PeerIdentity{NodeID: "n_node_b", DisplayName: "NodeB"}
	hostA, hostB, cleanup := setupTUNMuxPair(t, peerA, peerB)
	defer cleanup()

	memA := tun.NewMemoryTUNDevice("memtunA", 1280)
	memB := tun.NewMemoryTUNDevice("memtunB", 1280)

	plugA := tun.NewWithDeviceFactory(func(opts tun.DeviceOptions) (tun.TUNDevice, error) {
		return memA, nil
	})
	plugB := tun.NewWithDeviceFactory(func(opts tun.DeviceOptions) (tun.TUNDevice, error) {
		return memB, nil
	})

	cfgA := &tun.Config{
		ServiceID: "tun.mesh",
		Addresses: schema.CIDRList{mustCIDR(t, "10.99.0.1/24"), mustCIDR(t, "fd00:4357::1/64")},
		MTU:       1280,
		Peers: []tun.PeerRouteConfig{
			{
				NodeID:       peerB.NodeID,
				AllowedCIDRs: schema.CIDRList{mustCIDR(t, "10.99.0.2/32"), mustCIDR(t, "fd00:4357::2/128")},
			},
		},
	}
	cfgB := &tun.Config{
		ServiceID: "tun.mesh",
		Addresses: schema.CIDRList{mustCIDR(t, "10.99.0.2/24"), mustCIDR(t, "fd00:4357::2/64")},
		MTU:       1280,
		Peers: []tun.PeerRouteConfig{
			{
				// Test PeerName matching via authenticated DisplayName!
				PeerName:     "NodeA",
				AllowedCIDRs: schema.CIDRList{mustCIDR(t, "10.99.0.1/32"), mustCIDR(t, "fd00:4357::1/128")},
			},
		},
	}

	if err := plugA.Provision(contract.ProvisionContext{Context: context.Background()}, cfgA); err != nil {
		t.Fatalf("Provision A: %v", err)
	}
	if err := plugB.Provision(contract.ProvisionContext{Context: context.Background()}, cfgB); err != nil {
		t.Fatalf("Provision B: %v", err)
	}
	plugA.BindNetworkHost(hostA)
	plugB.BindNetworkHost(hostB)

	if err := plugA.Start(context.Background()); err != nil {
		t.Fatalf("Start A: %v", err)
	}
	defer func() { _ = plugA.Stop(context.Background()) }()
	if err := plugB.Start(context.Background()); err != nil {
		t.Fatalf("Start B: %v", err)
	}
	defer func() { _ = plugB.Stop(context.Background()) }()

	// Wait briefly for catalog mirroring between A and B.
	time.Sleep(80 * time.Millisecond)

	ipA4 := netip.MustParseAddr("10.99.0.1")
	ipB4 := netip.MustParseAddr("10.99.0.2")
	ipA6 := netip.MustParseAddr("fd00:4357::1")
	ipB6 := netip.MustParseAddr("fd00:4357::2")

	// 1. Bidirectional IPv4 forwarding A -> B -> A
	pktV4AB := buildIPv4Packet(ipA4, ipB4, []byte("hello-ipv4-a-to-b"))
	if err := memA.InjectInbound(pktV4AB); err != nil {
		t.Fatalf("inject v4 A->B: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	gotB, err := memB.ReceiveOutbound(ctx)
	if err != nil {
		t.Fatalf("receive v4 on B: %v", err)
	}
	if !bytes.Equal(gotB, pktV4AB) {
		t.Fatalf("v4 A->B mismatch: got %x, want %x", gotB, pktV4AB)
	}

	pktV4BA := buildIPv4Packet(ipB4, ipA4, []byte("reply-ipv4-b-to-a"))
	if err := memB.InjectInbound(pktV4BA); err != nil {
		t.Fatalf("inject v4 B->A: %v", err)
	}
	gotA, err := memA.ReceiveOutbound(ctx)
	if err != nil {
		t.Fatalf("receive v4 on A: %v", err)
	}
	if !bytes.Equal(gotA, pktV4BA) {
		t.Fatalf("v4 B->A mismatch: got %x, want %x", gotA, pktV4BA)
	}

	// 2. Bidirectional IPv6 forwarding A -> B -> A
	pktV6AB := buildIPv6Packet(ipA6, ipB6, []byte("hello-ipv6-a-to-b"))
	if err := memA.InjectInbound(pktV6AB); err != nil {
		t.Fatalf("inject v6 A->B: %v", err)
	}
	gotB6, err := memB.ReceiveOutbound(ctx)
	if err != nil {
		t.Fatalf("receive v6 on B: %v", err)
	}
	if !bytes.Equal(gotB6, pktV6AB) {
		t.Fatalf("v6 A->B mismatch")
	}

	pktV6BA := buildIPv6Packet(ipB6, ipA6, []byte("reply-ipv6-b-to-a"))
	if err := memB.InjectInbound(pktV6BA); err != nil {
		t.Fatalf("inject v6 B->A: %v", err)
	}
	gotA6, err := memA.ReceiveOutbound(ctx)
	if err != nil {
		t.Fatalf("receive v6 on A: %v", err)
	}
	if !bytes.Equal(gotA6, pktV6BA) {
		t.Fatalf("v6 B->A mismatch")
	}

	// 3. Source-IP anti-spoofing: A sends packet with forged src IP 10.99.0.99 -> B MUST drop!
	spoofed := buildIPv4Packet(netip.MustParseAddr("10.99.0.99"), ipB4, []byte("spoofed!"))
	if err := memA.InjectInbound(spoofed); err != nil {
		t.Fatalf("inject spoofed: %v", err)
	}
	// Follow with a legitimate packet as a fence to verify the spoofed packet was dropped before it!
	legitFence := buildIPv4Packet(ipA4, ipB4, []byte("legit-after-spoof"))
	if err := memA.InjectInbound(legitFence); err != nil {
		t.Fatalf("inject legit fence: %v", err)
	}
	gotFence, err := memB.ReceiveOutbound(ctx)
	if err != nil {
		t.Fatalf("receive legit fence on B: %v", err)
	}
	if !bytes.Equal(gotFence, legitFence) {
		t.Fatalf("expected legit fence (spoofed packet leaked!): got %q", string(gotFence[20:]))
	}
	if st := plugB.Stats(); st.DroppedSpoofed < 1 {
		t.Fatalf("expected DroppedSpoofed >= 1 on B, got %+v", st)
	}

	// 4. Outbound MTU enforcement: inject packet > 1280 bytes on A -> must be dropped cleanly.
	oversized := buildIPv4Packet(ipA4, ipB4, bytes.Repeat([]byte("X"), 1300))
	if err := memA.InjectInbound(oversized); err != nil {
		t.Fatalf("inject oversized: %v", err)
	}
	// Also test unrouted destination and malformed packet drops.
	unrouted := buildIPv4Packet(ipA4, netip.MustParseAddr("192.0.2.123"), []byte("nowhere"))
	_ = memA.InjectInbound(unrouted)
	_ = memA.InjectInbound([]byte{0x55, 0x00, 0x01}) // invalid IP version 5

	// Send one more valid packet to ensure all previous reads processed.
	finalValid := buildIPv4Packet(ipA4, ipB4, []byte("final-ok"))
	_ = memA.InjectInbound(finalValid)
	gotFinal, err := memB.ReceiveOutbound(ctx)
	if err != nil {
		t.Fatalf("receive final valid packet: %v", err)
	}
	if !bytes.Equal(gotFinal, finalValid) {
		t.Fatalf("expected finalValid packet")
	}

	stA := plugA.Stats()
	if stA.DroppedMTU < 1 || stA.DroppedNoRoute < 1 || stA.DroppedMalformed < 1 {
		t.Fatalf("expected MTU/NoRoute/Malformed drops on A, got %+v", stA)
	}

	// Verify Stop is idempotent and revokes local endpoint.
	if err := plugA.Stop(context.Background()); err != nil {
		t.Fatalf("Stop A: %v", err)
	}
	if err := plugA.Stop(context.Background()); err != nil {
		t.Fatalf("second Stop A: %v", err)
	}
	if rev := hostA.RevokedEndpoints(); len(rev) == 0 || rev[0] != "tun" {
		t.Fatalf("expected RevokeLocalEndpoint(\"tun\") on Stop, got %v", rev)
	}
}

func TestTUN_InboundOversizedAndUnauthorizedPeerDrop(t *testing.T) {
	peerA := model.PeerIdentity{NodeID: "n_unauth_a", DisplayName: "UnauthA"}
	peerB := model.PeerIdentity{NodeID: "n_strict_b", DisplayName: "StrictB"}
	hostA, hostB, cleanup := setupTUNMuxPair(t, peerA, peerB)
	defer cleanup()

	memB := tun.NewMemoryTUNDevice("strictB", 1280)
	plugB := tun.NewWithDeviceFactory(func(opts tun.DeviceOptions) (tun.TUNDevice, error) { return memB, nil })
	cfgB := &tun.Config{
		ServiceID: "tun.strict",
		Addresses: schema.CIDRList{mustCIDR(t, "10.77.0.2/24")},
		MTU:       1280,
		Peers: []tun.PeerRouteConfig{
			// Only authorize a different peer, NOT peerA!
			{NodeID: "n_other_peer", AllowedCIDRs: schema.CIDRList{mustCIDR(t, "10.77.0.5/32")}},
		},
	}
	if err := plugB.Provision(contract.ProvisionContext{Context: context.Background()}, cfgB); err != nil {
		t.Fatalf("Provision B: %v", err)
	}
	plugB.BindNetworkHost(hostB)
	if err := plugB.Start(context.Background()); err != nil {
		t.Fatalf("Start B: %v", err)
	}
	defer func() { _ = plugB.Stop(context.Background()) }()
	time.Sleep(50 * time.Millisecond)

	// Unmapped peerA attempts to open TUN channel to strictB -> strictB must reset/reject it.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ch, err := hostA.OpenServiceChannel(ctx, contract.OpenServiceRequest{
		ServiceID:      "tun.strict",
		PreferredOwner: peerB.NodeID,
	})
	if err == nil {
		defer func() { _ = ch.Close() }()
		// Channel should be reset by strictB; RecvEnvelope must fail promptly.
		if _, rerr := ch.RecvEnvelope(ctx); rerr == nil {
			t.Fatal("expected unauthorized TUN channel to be reset by strictB")
		}
	}
}

func TestTUN_InboundMTUDrop(t *testing.T) {
	peerA := model.PeerIdentity{NodeID: "n_mtu_a", DisplayName: "MTUA"}
	peerB := model.PeerIdentity{NodeID: "n_mtu_b", DisplayName: "MTUB"}
	hostA, hostB, cleanup := setupTUNMuxPair(t, peerA, peerB)
	defer cleanup()

	memB := tun.NewMemoryTUNDevice("mtuB", 1280)
	plugB := tun.NewWithDeviceFactory(func(opts tun.DeviceOptions) (tun.TUNDevice, error) { return memB, nil })
	cfgB := &tun.Config{
		ServiceID: "tun.mtu",
		Addresses: schema.CIDRList{mustCIDR(t, "10.66.0.2/24")},
		MTU:       1280,
		Peers: []tun.PeerRouteConfig{
			{NodeID: peerA.NodeID, AllowedCIDRs: schema.CIDRList{mustCIDR(t, "10.66.0.1/32")}},
		},
	}
	if err := plugB.Provision(contract.ProvisionContext{Context: context.Background()}, cfgB); err != nil {
		t.Fatalf("Provision B: %v", err)
	}
	plugB.BindNetworkHost(hostB)
	if err := plugB.Start(context.Background()); err != nil {
		t.Fatalf("Start B: %v", err)
	}
	defer func() { _ = plugB.Stop(context.Background()) }()
	time.Sleep(50 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ch, err := hostA.OpenServiceChannel(ctx, contract.OpenServiceRequest{
		ServiceID:      "tun.mtu",
		PreferredOwner: peerB.NodeID,
	})
	if err != nil {
		t.Fatalf("OpenServiceChannel: %v", err)
	}
	defer func() { _ = ch.Close() }()

	// Send an oversized IPv4 packet (1500 bytes > 1280 MTU) directly over unreliable_message channel.
	oversized := buildIPv4Packet(netip.MustParseAddr("10.66.0.1"), netip.MustParseAddr("10.66.0.2"), bytes.Repeat([]byte("A"), 1480))
	pbuf := model.AcquireBuffer(len(oversized))
	copy(pbuf.Bytes(), oversized)
	if err := ch.SendEnvelope(ctx, contract.Envelope{Proto: model.ProtoRawDatagram, Payload: pbuf}); err != nil {
		t.Fatalf("SendEnvelope oversized: %v", err)
	}

	// Follow with a valid-sized packet as fence.
	valid := buildIPv4Packet(netip.MustParseAddr("10.66.0.1"), netip.MustParseAddr("10.66.0.2"), []byte("ok-mtu"))
	vbuf := model.AcquireBuffer(len(valid))
	copy(vbuf.Bytes(), valid)
	if err := ch.SendEnvelope(ctx, contract.Envelope{Proto: model.ProtoRawDatagram, Payload: vbuf}); err != nil {
		t.Fatalf("SendEnvelope valid: %v", err)
	}

	got, err := memB.ReceiveOutbound(ctx)
	if err != nil {
		t.Fatalf("ReceiveOutbound: %v", err)
	}
	if !bytes.Equal(got, valid) {
		t.Fatalf("expected valid packet after oversized drop; got len=%d", len(got))
	}
	if st := plugB.Stats(); st.DroppedMTU < 1 {
		t.Fatalf("expected DroppedMTU >= 1 on inbound RX, got %+v", st)
	}
}

func TestTUN_DeterministicAutoSubnetMesh(t *testing.T) {
	peerA := model.PeerIdentity{NodeID: "n_auto_alpha", DisplayName: "Alpha"}
	peerB := model.PeerIdentity{NodeID: "n_auto_beta", DisplayName: "Beta"}
	hostA, hostB, cleanup := setupTUNMuxPair(t, peerA, peerB)
	defer cleanup()

	memA := tun.NewMemoryTUNDevice("autoA", 1280)
	memB := tun.NewMemoryTUNDevice("autoB", 1280)

	plugA := tun.NewWithDeviceFactory(func(opts tun.DeviceOptions) (tun.TUNDevice, error) { return memA, nil })
	plugB := tun.NewWithDeviceFactory(func(opts tun.DeviceOptions) (tun.TUNDevice, error) { return memB, nil })

	sub := mustCIDR(t, "10.88.0.0/16")
	cfgA := &tun.Config{ServiceID: "tun.auto", AutoSubnet: &sub, MTU: 1280}
	cfgB := &tun.Config{ServiceID: "tun.auto", AutoSubnet: &sub, MTU: 1280}

	if err := plugA.Provision(contract.ProvisionContext{Context: context.Background()}, cfgA); err != nil {
		t.Fatalf("Provision A: %v", err)
	}
	if err := plugB.Provision(contract.ProvisionContext{Context: context.Background()}, cfgB); err != nil {
		t.Fatalf("Provision B: %v", err)
	}
	plugA.BindNetworkHost(hostA)
	plugB.BindNetworkHost(hostB)

	if err := plugA.Start(context.Background()); err != nil {
		t.Fatalf("Start A: %v", err)
	}
	defer func() { _ = plugA.Stop(context.Background()) }()
	if err := plugB.Start(context.Background()); err != nil {
		t.Fatalf("Start B: %v", err)
	}
	defer func() { _ = plugB.Stop(context.Background()) }()

	// Wait for catalog exchange to auto-register deterministic peer routes.
	time.Sleep(100 * time.Millisecond)

	addrsA := plugA.LocalAddresses()
	addrsB := plugB.LocalAddresses()
	if len(addrsA) != 1 || len(addrsB) != 1 {
		t.Fatalf("expected 1 deterministic address each, got A=%v B=%v", addrsA, addrsB)
	}
	ipA := addrsA[0].Addr()
	ipB := addrsB[0].Addr()
	if ipA == ipB {
		t.Fatalf("expected distinct derived IPs, got %s", ipA)
	}

	pkt := buildIPv4Packet(ipA, ipB, []byte("auto-subnet-ping"))
	if err := memA.InjectInbound(pkt); err != nil {
		t.Fatalf("inject auto ping: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	got, err := memB.ReceiveOutbound(ctx)
	if err != nil {
		t.Fatalf("receive auto ping on B: %v", err)
	}
	if !bytes.Equal(got, pkt) {
		t.Fatalf("auto-subnet packet mismatch")
	}
}
