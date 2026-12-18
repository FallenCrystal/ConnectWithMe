package tun_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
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

func TestTUN_IPv4MappedIPv6SpoofDropped(t *testing.T) {
	peerA := model.PeerIdentity{NodeID: "n_v4only_a", DisplayName: "V4OnlyA"}
	peerB := model.PeerIdentity{NodeID: "n_dual_b", DisplayName: "DualB"}
	hostA, hostB, cleanup := setupTUNMuxPair(t, peerA, peerB)
	defer cleanup()

	memB := tun.NewMemoryTUNDevice("dualB", 1280)
	plugB := tun.NewWithDeviceFactory(func(opts tun.DeviceOptions) (tun.TUNDevice, error) { return memB, nil })
	cfgB := &tun.Config{
		ServiceID: "tun.v4in6",
		Addresses: schema.CIDRList{mustCIDR(t, "10.99.0.2/24"), mustCIDR(t, "fd00:4357::2/64")},
		MTU:       1280,
		Peers: []tun.PeerRouteConfig{
			// peerA is ONLY authorized for IPv4 10.99.0.1/32, NOT any IPv6 prefix!
			{NodeID: peerA.NodeID, AllowedCIDRs: schema.CIDRList{mustCIDR(t, "10.99.0.1/32")}},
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
		ServiceID:      "tun.v4in6",
		PreferredOwner: peerB.NodeID,
	})
	if err != nil {
		t.Fatalf("OpenServiceChannel: %v", err)
	}
	defer func() { _ = ch.Close() }()

	// Craft an IPv6 packet whose source is ::ffff:10.99.0.1 (IPv4-mapped IPv6 of peerA's allowed IPv4).
	mappedSrc := netip.MustParseAddr("::ffff:10.99.0.1")
	v6Dst := netip.MustParseAddr("fd00:4357::2")
	forgedV6 := buildIPv6Packet(mappedSrc, v6Dst, []byte("v4-in-v6-bypass-attempt"))
	fbuf := model.AcquireBuffer(len(forgedV6))
	copy(fbuf.Bytes(), forgedV6)
	if err := ch.SendEnvelope(ctx, contract.Envelope{Proto: model.ProtoRawDatagram, Payload: fbuf}); err != nil {
		t.Fatalf("SendEnvelope forgedV6: %v", err)
	}

	// Send a legitimate IPv4 packet as a fence.
	validV4 := buildIPv4Packet(netip.MustParseAddr("10.99.0.1"), netip.MustParseAddr("10.99.0.2"), []byte("legit-v4"))
	vbuf := model.AcquireBuffer(len(validV4))
	copy(vbuf.Bytes(), validV4)
	if err := ch.SendEnvelope(ctx, contract.Envelope{Proto: model.ProtoRawDatagram, Payload: vbuf}); err != nil {
		t.Fatalf("SendEnvelope validV4: %v", err)
	}

	got, err := memB.ReceiveOutbound(ctx)
	if err != nil {
		t.Fatalf("ReceiveOutbound: %v", err)
	}
	if !bytes.Equal(got, validV4) {
		t.Fatalf("IPv4-mapped IPv6 packet bypassed anti-spoofing! got version=%d len=%d", got[0]>>4, len(got))
	}
	if st := plugB.Stats(); st.DroppedMalformed < 1 {
		t.Fatalf("expected DroppedMalformed >= 1 for IPv4-mapped IPv6 packet, got %+v", st)
	}
}

func TestTUN_ShortBufferSurvival(t *testing.T) {
	peerA := model.PeerIdentity{NodeID: "n_short_a", DisplayName: "ShortA"}
	peerB := model.PeerIdentity{NodeID: "n_short_b", DisplayName: "ShortB"}
	hostA, hostB, cleanup := setupTUNMuxPair(t, peerA, peerB)
	defer cleanup()

	memA := tun.NewMemoryTUNDevice("shortA", 1280)
	memB := tun.NewMemoryTUNDevice("shortB", 1280)
	plugA := tun.NewWithDeviceFactory(func(opts tun.DeviceOptions) (tun.TUNDevice, error) { return memA, nil })
	plugB := tun.NewWithDeviceFactory(func(opts tun.DeviceOptions) (tun.TUNDevice, error) { return memB, nil })

	cfgA := &tun.Config{
		ServiceID: "tun.short",
		Addresses: schema.CIDRList{mustCIDR(t, "10.55.0.1/24")},
		MTU:       1280,
		Peers:     []tun.PeerRouteConfig{{NodeID: peerB.NodeID, AllowedCIDRs: schema.CIDRList{mustCIDR(t, "10.55.0.2/32")}}},
	}
	cfgB := &tun.Config{
		ServiceID: "tun.short",
		Addresses: schema.CIDRList{mustCIDR(t, "10.55.0.2/24")},
		MTU:       1280,
		Peers:     []tun.PeerRouteConfig{{NodeID: peerA.NodeID, AllowedCIDRs: schema.CIDRList{mustCIDR(t, "10.55.0.1/32")}}},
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
	time.Sleep(60 * time.Millisecond)

	// Inject a 5000-byte packet (> 4224B read buffer), triggering io.ErrShortBuffer in MemoryTUNDevice.ReadPacket.
	giant := buildIPv4Packet(netip.MustParseAddr("10.55.0.1"), netip.MustParseAddr("10.55.0.2"), bytes.Repeat([]byte("G"), 4980))
	if err := memA.InjectInbound(giant); err != nil {
		t.Fatalf("inject giant packet: %v", err)
	}

	// tunReadLoop MUST survive io.ErrShortBuffer and forward the next valid packet!
	valid := buildIPv4Packet(netip.MustParseAddr("10.55.0.1"), netip.MustParseAddr("10.55.0.2"), []byte("survived-short-buffer"))
	if err := memA.InjectInbound(valid); err != nil {
		t.Fatalf("inject valid packet: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	got, err := memB.ReceiveOutbound(ctx)
	if err != nil {
		t.Fatalf("tunReadLoop died after io.ErrShortBuffer; ReceiveOutbound failed: %v", err)
	}
	if !bytes.Equal(got, valid) {
		t.Fatalf("expected valid packet after io.ErrShortBuffer")
	}
	if st := plugA.Stats(); st.DroppedMTU < 1 {
		t.Fatalf("expected DroppedMTU >= 1 on io.ErrShortBuffer, got %+v", st)
	}
}

type frameTooLargeOnceChannel struct {
	peer      model.PeerIdentity
	mu        sync.Mutex
	sentCount int
	closed    bool
	closeCh   chan struct{}
	delivered chan []byte
}

func (c *frameTooLargeOnceChannel) ID() model.ChannelID            { return 1 }
func (c *frameTooLargeOnceChannel) Spec() contract.ChannelOpenSpec { return contract.ChannelOpenSpec{} }
func (c *frameTooLargeOnceChannel) Peer() model.PeerIdentity       { return c.peer }
func (c *frameTooLargeOnceChannel) AsStream() (contract.HalfClosableStream, error) {
	return nil, contract.ErrStreamNotSupported
}
func (c *frameTooLargeOnceChannel) Reset(uint32) error { return c.Close() }
func (c *frameTooLargeOnceChannel) Close() error {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		close(c.closeCh)
	}
	c.mu.Unlock()
	return nil
}
func (c *frameTooLargeOnceChannel) SendEnvelope(_ context.Context, env contract.Envelope) error {
	c.mu.Lock()
	c.sentCount++
	n := c.sentCount
	c.mu.Unlock()
	if n == 1 {
		if env.Payload != nil {
			env.Payload.Release()
		}
		return contract.ErrFrameTooLarge
	}
	if env.Payload != nil {
		cp := append([]byte(nil), env.Payload.Bytes()...)
		env.Payload.Release()
		c.delivered <- cp
	}
	return nil
}
func (c *frameTooLargeOnceChannel) RecvEnvelope(ctx context.Context) (contract.Envelope, error) {
	select {
	case <-ctx.Done():
		return contract.Envelope{}, ctx.Err()
	case <-c.closeCh:
		return contract.Envelope{}, contract.ErrClosed
	}
}

type countingOpenHost struct {
	testTUNHost
	mu        sync.Mutex
	openCalls int
	ch        contract.Channel
}

func (h *countingOpenHost) OpenServiceChannel(_ context.Context, _ contract.OpenServiceRequest) (contract.Channel, error) {
	h.mu.Lock()
	h.openCalls++
	ch := h.ch
	h.mu.Unlock()
	return ch, nil
}

func TestTUN_ErrFrameTooLargeKeepsChannelHealthy(t *testing.T) {
	peerA := model.PeerIdentity{NodeID: "n_ftl_a", DisplayName: "A"}
	peerB := model.PeerIdentity{NodeID: "n_ftl_b", DisplayName: "B"}
	mockCh := &frameTooLargeOnceChannel{
		peer:      peerB,
		closeCh:   make(chan struct{}),
		delivered: make(chan []byte, 4),
	}
	host := &countingOpenHost{
		testTUNHost: testTUNHost{
			local:   peerA,
			peer:    peerB,
			catalog: runtime.NewServiceCatalog(),
		},
		ch: mockCh,
	}

	memA := tun.NewMemoryTUNDevice("ftlA", 1280)
	plugA := tun.NewWithDeviceFactory(func(opts tun.DeviceOptions) (tun.TUNDevice, error) { return memA, nil })
	cfgA := &tun.Config{
		ServiceID: "tun.ftl",
		Addresses: schema.CIDRList{mustCIDR(t, "10.44.0.1/24")},
		MTU:       1280,
		Peers:     []tun.PeerRouteConfig{{NodeID: peerB.NodeID, AllowedCIDRs: schema.CIDRList{mustCIDR(t, "10.44.0.2/32")}}},
	}
	if err := plugA.Provision(contract.ProvisionContext{Context: context.Background()}, cfgA); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	plugA.BindNetworkHost(host)
	if err := plugA.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = plugA.Stop(context.Background()) }()

	pkt1 := buildIPv4Packet(netip.MustParseAddr("10.44.0.1"), netip.MustParseAddr("10.44.0.2"), []byte("too-large"))
	pkt2 := buildIPv4Packet(netip.MustParseAddr("10.44.0.1"), netip.MustParseAddr("10.44.0.2"), []byte("still-open"))
	_ = memA.InjectInbound(pkt1)
	_ = memA.InjectInbound(pkt2)

	select {
	case got := <-mockCh.delivered:
		if !bytes.Equal(got, pkt2) {
			t.Fatalf("expected pkt2 on same channel")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for pkt2 after ErrFrameTooLarge")
	}

	host.mu.Lock()
	opens := host.openCalls
	host.mu.Unlock()
	if opens != 1 {
		t.Fatalf("expected channel to remain open (openCalls == 1), got %d", opens)
	}
	if st := plugA.Stats(); st.DroppedMTU < 1 {
		t.Fatalf("expected DroppedMTU >= 1 on ErrFrameTooLarge, got %+v", st)
	}
}

func TestTUN_ConcurrentAcceptChannelAndStopRace(t *testing.T) {
	peerA := model.PeerIdentity{NodeID: "n_race_a", DisplayName: "RaceA"}
	peerB := model.PeerIdentity{NodeID: "n_race_b", DisplayName: "RaceB"}

	for iter := 0; iter < 15; iter++ {
		hostA, hostB, cleanup := setupTUNMuxPair(t, peerA, peerB)
		memB := tun.NewMemoryTUNDevice("raceB", 1280)
		plugB := tun.NewWithDeviceFactory(func(opts tun.DeviceOptions) (tun.TUNDevice, error) { return memB, nil })
		cfgB := &tun.Config{
			ServiceID: "tun.race",
			Addresses: schema.CIDRList{mustCIDR(t, "10.33.0.2/24")},
			MTU:       1280,
			Peers:     []tun.PeerRouteConfig{{NodeID: peerA.NodeID, AllowedCIDRs: schema.CIDRList{mustCIDR(t, "10.33.0.1/32")}}},
		}
		if err := plugB.Provision(contract.ProvisionContext{Context: context.Background()}, cfgB); err != nil {
			t.Fatalf("Provision: %v", err)
		}
		plugB.BindNetworkHost(hostB)
		if err := plugB.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			if ch, err := hostA.OpenServiceChannel(ctx, contract.OpenServiceRequest{
				ServiceID:      "tun.race",
				PreferredOwner: peerB.NodeID,
			}); err == nil {
				_ = ch.Close()
			}
		}()
		go func() {
			defer wg.Done()
			_ = plugB.Stop(context.Background())
		}()
		wg.Wait()
		cleanup()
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

type tunSyncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *tunSyncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *tunSyncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestTUN_ReloadInPlacePeerRoutesMetadataAndIdleTimeout(t *testing.T) {
	peerA := model.PeerIdentity{NodeID: "n_rel_a", DisplayName: "NodeA"}
	peerB := model.PeerIdentity{NodeID: "n_rel_b", DisplayName: "NodeB"}
	hostA, hostB, cleanup := setupTUNMuxPair(t, peerA, peerB)
	defer cleanup()

	var factoryCallsA atomic.Int32
	memA := tun.NewMemoryTUNDevice("reloadA", 1280)
	memB := tun.NewMemoryTUNDevice("reloadB", 1280)

	plugA := tun.NewWithDeviceFactory(func(opts tun.DeviceOptions) (tun.TUNDevice, error) {
		factoryCallsA.Add(1)
		return memA, nil
	})
	plugB := tun.NewWithDeviceFactory(func(opts tun.DeviceOptions) (tun.TUNDevice, error) {
		return memB, nil
	})

	cfgA := &tun.Config{
		ServiceID:          "tun.reload",
		Addresses:          schema.CIDRList{mustCIDR(t, "10.99.0.1/24")},
		MTU:                1280,
		ChannelIdleTimeout: schema.Duration(5 * time.Minute),
		Peers: []tun.PeerRouteConfig{
			{NodeID: peerB.NodeID, AllowedCIDRs: schema.CIDRList{mustCIDR(t, "10.99.0.2/32")}},
		},
		Metadata: map[string]any{"env": "v1"},
	}
	cfgB := &tun.Config{
		ServiceID: "tun.reload",
		Addresses: schema.CIDRList{mustCIDR(t, "10.99.0.2/24")},
		MTU:       1280,
		Peers: []tun.PeerRouteConfig{
			{NodeID: peerA.NodeID, AllowedCIDRs: schema.CIDRList{mustCIDR(t, "10.99.0.1/32")}},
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
	time.Sleep(80 * time.Millisecond)

	origDev := plugA.Device()
	ipA := netip.MustParseAddr("10.99.0.1")
	ipB := netip.MustParseAddr("10.99.0.2")
	ipB2 := netip.MustParseAddr("10.99.0.20")

	// Establish active channel A <-> B before Reload.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	initPkt := buildIPv4Packet(ipA, ipB, []byte("before-reload"))
	if err := memA.InjectInbound(initPkt); err != nil {
		t.Fatalf("inject initPkt: %v", err)
	}
	gotB, err := memB.ReceiveOutbound(ctx)
	if err != nil || !bytes.Equal(gotB, initPkt) {
		t.Fatalf("initial A->B packet failed: err=%v", err)
	}

	// Unrouted 10.99.0.20 before Reload must increment DroppedNoRoute.
	noRouteBefore := plugA.Stats().DroppedNoRoute
	if err := memA.InjectInbound(buildIPv4Packet(ipA, ipB2, []byte("no-route-yet"))); err != nil {
		t.Fatalf("inject unrouted: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && plugA.Stats().DroppedNoRoute == noRouteBefore {
		time.Sleep(10 * time.Millisecond)
	}
	if plugA.Stats().DroppedNoRoute <= noRouteBefore {
		t.Fatal("expected DroppedNoRoute before hot-reload")
	}

	// 1. Hot-reload A in place: expand peerB CIDRs to include 10.99.0.20/32 + update metadata & idle timeout.
	cfgA2 := *cfgA
	cfgA2.ChannelIdleTimeout = schema.Duration(2 * time.Minute)
	cfgA2.Peers = []tun.PeerRouteConfig{
		{NodeID: peerB.NodeID, AllowedCIDRs: schema.CIDRList{mustCIDR(t, "10.99.0.2/32"), mustCIDR(t, "10.99.0.20/32")}},
	}
	cfgA2.Metadata = map[string]any{"env": "v2", "tier": "gold"}

	if err := plugA.Reload(contract.ProvisionContext{Context: context.Background()}, &cfgA2); err != nil {
		t.Fatalf("Reload A (hot peer+metadata update): %v", err)
	}
	if plugA.Device() != origDev || factoryCallsA.Load() != 1 {
		t.Fatalf("expected TUN device kept intact across in-place Reload (factoryCalls=%d)", factoryCallsA.Load())
	}

	// Verify updated descriptor metadata was republished without dropping service.
	desc, ok := hostA.catalog.Lookup(peerA.NodeID, "tun.reload")
	if !ok {
		t.Fatal("expected tun.reload still published after Reload")
	}
	if desc.Metadata["env"] != "v2" || desc.Metadata["tier"] != "gold" || desc.Metadata["interface"] != "reloadA" {
		t.Fatalf("unexpected republished metadata: %+v", desc.Metadata)
	}

	// Verify A->B traffic to newly added 10.99.0.20 AND B->A traffic sourced from 10.99.0.20 both succeed!
	pktToB2 := buildIPv4Packet(ipA, ipB2, []byte("after-reload-dst"))
	if err := memA.InjectInbound(pktToB2); err != nil {
		t.Fatalf("inject pktToB2: %v", err)
	}
	gotB2, err := memB.ReceiveOutbound(ctx)
	if err != nil || !bytes.Equal(gotB2, pktToB2) {
		t.Fatalf("expected routed pktToB2 after Reload, err=%v", err)
	}

	pktFromB2 := buildIPv4Packet(ipB2, ipA, []byte("after-reload-src"))
	if err := memB.InjectInbound(pktFromB2); err != nil {
		t.Fatalf("inject pktFromB2: %v", err)
	}
	gotA2, err := memA.ReceiveOutbound(ctx)
	if err != nil || !bytes.Equal(gotA2, pktFromB2) {
		t.Fatalf("expected anti-spoof allowed pktFromB2 after Reload, err=%v", err)
	}

	// 2. Hot-reload A removing peerB -> active peer channel must be closed and packets dropped!
	cfgARevoke := cfgA2
	cfgARevoke.Peers = nil
	if err := plugA.Reload(contract.ProvisionContext{Context: context.Background()}, &cfgARevoke); err != nil {
		t.Fatalf("Reload A (revoke peerB): %v", err)
	}
	noRouteAfterRevoke := plugA.Stats().DroppedNoRoute
	if err := memA.InjectInbound(buildIPv4Packet(ipA, ipB, []byte("revoked-peer"))); err != nil {
		t.Fatalf("inject revoked-peer: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && plugA.Stats().DroppedNoRoute == noRouteAfterRevoke {
		time.Sleep(10 * time.Millisecond)
	}
	if plugA.Stats().DroppedNoRoute <= noRouteAfterRevoke {
		t.Fatal("expected DroppedNoRoute after peerB removed by Reload")
	}

	// 3. Hot-reload A re-adding peerB via PeerName ("NodeB") -> PeerName rule reconciled from active session!
	cfgAByName := cfgA2
	cfgAByName.Peers = []tun.PeerRouteConfig{
		{PeerName: "NodeB", AllowedCIDRs: schema.CIDRList{mustCIDR(t, "10.99.0.2/32")}},
	}
	if err := plugA.Reload(contract.ProvisionContext{Context: context.Background()}, &cfgAByName); err != nil {
		t.Fatalf("Reload A (re-add via PeerName): %v", err)
	}
	pktByName := buildIPv4Packet(ipA, ipB, []byte("readded-by-name"))
	if err := memA.InjectInbound(pktByName); err != nil {
		t.Fatalf("inject pktByName: %v", err)
	}
	gotByName, err := memB.ReceiveOutbound(ctx)
	if err != nil || !bytes.Equal(gotByName, pktByName) {
		t.Fatalf("expected packet routed after PeerName Reload, err=%v", err)
	}

	// 4. Hot-reload ChannelIdleTimeout down to 60ms -> verify live idle timer closes channel promptly.
	cfgShortIdle := cfgAByName
	cfgShortIdle.ChannelIdleTimeout = schema.Duration(60 * time.Millisecond)
	if err := plugA.Reload(contract.ProvisionContext{Context: context.Background()}, &cfgShortIdle); err != nil {
		t.Fatalf("Reload A (short idle timeout): %v", err)
	}
	time.Sleep(120 * time.Millisecond)
	// Sending another packet after idle eviction should transparently reopen a fresh channel and still deliver!
	pktAfterIdle := buildIPv4Packet(ipA, ipB, []byte("reopened-after-idle"))
	if err := memA.InjectInbound(pktAfterIdle); err != nil {
		t.Fatalf("inject pktAfterIdle: %v", err)
	}
	gotAfterIdle, err := memB.ReceiveOutbound(ctx)
	if err != nil || !bytes.Equal(gotAfterIdle, pktAfterIdle) {
		t.Fatalf("expected packet delivered after idle reload cycle, err=%v", err)
	}
}

func TestTUN_ReloadRequiresRestartOnStructuralChanges(t *testing.T) {
	peerA := model.PeerIdentity{NodeID: "n_struct_a", DisplayName: "StructA"}
	peerB := model.PeerIdentity{NodeID: "n_struct_b", DisplayName: "StructB"}
	hostA, _, cleanup := setupTUNMuxPair(t, peerA, peerB)
	defer cleanup()

	memA := tun.NewMemoryTUNDevice("structA", 1280)
	plugA := tun.NewWithDeviceFactory(func(opts tun.DeviceOptions) (tun.TUNDevice, error) {
		return memA, nil
	})

	autoTrue := true
	autoFalse := false
	baseCfg := tun.Config{
		ServiceID:     "tun.struct",
		Kind:          "l3.tun",
		InterfaceName: "tun0",
		Addresses:     schema.CIDRList{mustCIDR(t, "10.99.0.1/24")},
		MTU:           1280,
		AutoSetup:     &autoTrue,
		Peers: []tun.PeerRouteConfig{
			{NodeID: peerB.NodeID, AllowedCIDRs: schema.CIDRList{mustCIDR(t, "10.99.0.2/32")}},
		},
	}

	if err := plugA.Provision(contract.ProvisionContext{Context: context.Background()}, &baseCfg); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	plugA.BindNetworkHost(hostA)
	if err := plugA.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = plugA.Stop(context.Background()) }()

	autoSub := mustCIDR(t, "10.88.0.0/16")
	structuralCases := []struct {
		name string
		mod  func(*tun.Config)
	}{
		{"mtu_change", func(c *tun.Config) { c.MTU = 1180 }},
		{"addresses_change", func(c *tun.Config) { c.Addresses = schema.CIDRList{mustCIDR(t, "10.99.0.9/24")} }},
		{"auto_subnet_change", func(c *tun.Config) { c.AutoSubnet = &autoSub }},
		{"interface_name_change", func(c *tun.Config) { c.InterfaceName = "tun1" }},
		{"auto_setup_change", func(c *tun.Config) { c.AutoSetup = &autoFalse }},
		{"wintun_dll_change", func(c *tun.Config) { c.WintunDLL = "./custom_wintun.dll" }},
		{"service_id_change", func(c *tun.Config) { c.ServiceID = "tun.other" }},
		{"kind_change", func(c *tun.Config) { c.Kind = "l3.vpn" }},
	}

	for _, tc := range structuralCases {
		t.Run(tc.name, func(t *testing.T) {
			next := baseCfg
			tc.mod(&next)
			err := plugA.Reload(contract.ProvisionContext{Context: context.Background()}, &next)
			if !errors.Is(err, contract.ErrReloadRequiresRestart) {
				t.Fatalf("Reload(%s) = %v, want contract.ErrReloadRequiresRestart", tc.name, err)
			}
		})
	}

	// Invalid config must fail validation (NOT ErrReloadRequiresRestart) and leave live plugin healthy.
	badCfg := baseCfg
	badCfg.MTU = 99999
	err := plugA.Reload(contract.ProvisionContext{Context: context.Background()}, &badCfg)
	if err == nil || errors.Is(err, contract.ErrReloadRequiresRestart) {
		t.Fatalf("expected validation error (not ErrReloadRequiresRestart) for invalid MTU, got %v", err)
	}
	if plugA.Device() != memA {
		t.Fatal("failed Reload must leave TUN device intact")
	}
}

func TestTUN_MTUFragmentationWarning(t *testing.T) {
	t.Run("warns_when_mtu_above_1192", func(t *testing.T) {
		peerA := model.PeerIdentity{NodeID: "n_warn_a", DisplayName: "WarnA"}
		peerB := model.PeerIdentity{NodeID: "n_warn_b", DisplayName: "WarnB"}
		hostA, _, cleanup := setupTUNMuxPair(t, peerA, peerB)
		defer cleanup()

		var logBuf tunSyncBuf
		logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

		mem := tun.NewMemoryTUNDevice("warnTun", 1280)
		plug := tun.NewWithDeviceFactory(func(opts tun.DeviceOptions) (tun.TUNDevice, error) { return mem, nil })
		cfg := &tun.Config{
			ServiceID: "tun.warn",
			Addresses: schema.CIDRList{mustCIDR(t, "10.99.1.1/24")},
			MTU:       1280,
		}
		if err := plug.Provision(contract.ProvisionContext{Context: context.Background(), Logger: logger}, cfg); err != nil {
			t.Fatalf("Provision: %v", err)
		}
		plug.BindNetworkHost(hostA)
		if err := plug.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = plug.Stop(context.Background()) }()

		logs := logBuf.String()
		if !strings.Contains(logs, `"level":"WARN"`) || !strings.Contains(logs, "1192") || !strings.Contains(logs, "1232") {
			t.Fatalf("expected MTU fragmentation WARN mentioning 1192 and 1232, got:\n%s", logs)
		}
	})

	t.Run("no_warning_when_mtu_at_or_below_1192", func(t *testing.T) {
		peerA := model.PeerIdentity{NodeID: "n_nowarn_a", DisplayName: "NoWarnA"}
		peerB := model.PeerIdentity{NodeID: "n_nowarn_b", DisplayName: "NoWarnB"}
		hostA, _, cleanup := setupTUNMuxPair(t, peerA, peerB)
		defer cleanup()

		var logBuf tunSyncBuf
		logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

		mem := tun.NewMemoryTUNDevice("noWarnTun", 1192)
		plug := tun.NewWithDeviceFactory(func(opts tun.DeviceOptions) (tun.TUNDevice, error) { return mem, nil })
		cfg := &tun.Config{
			ServiceID: "tun.nowarn",
			Addresses: schema.CIDRList{mustCIDR(t, "10.99.2.1/24")},
			MTU:       1192,
		}
		if err := plug.Provision(contract.ProvisionContext{Context: context.Background(), Logger: logger}, cfg); err != nil {
			t.Fatalf("Provision: %v", err)
		}
		plug.BindNetworkHost(hostA)
		if err := plug.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = plug.Stop(context.Background()) }()

		logs := logBuf.String()
		if strings.Contains(logs, `"level":"WARN"`) {
			t.Fatalf("did not expect MTU fragmentation WARN for MTU=1192, got:\n%s", logs)
		}
	})
}
