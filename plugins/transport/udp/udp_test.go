package udp_test

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sort"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/internal/testsim"
	"ConnectWithMe/plugins/outbound/socks5"
	"ConnectWithMe/plugins/transport/udp"
)

// testSharedSocket implements contract.SharedPacketSocket for transport.udp tests.
type testSharedSocket struct {
	id   string
	sock contract.PacketSocket

	attachMu sync.Mutex
	attach   map[string]any

	subMu   sync.Mutex
	subs    []*testSub
	closed  bool
	closeCh chan struct{}
}

type testSub struct {
	parent    *testSharedSocket
	name      string
	priority  int
	match     contract.PacketClassifier
	ch        chan subPkt
	closed    bool
	closeOnce sync.Once
	closeCh   chan struct{}
}

type subPkt struct {
	data []byte
	from contract.PacketAddr
}

func newTestSharedSocket(id string, sock contract.PacketSocket) *testSharedSocket {
	s := &testSharedSocket{
		id:      id,
		sock:    sock,
		attach:  make(map[string]any),
		closeCh: make(chan struct{}),
	}
	go s.readLoop()
	return s
}

func (s *testSharedSocket) ID() string                        { return s.id }
func (s *testSharedSocket) LocalEndpoint() model.EndpointDesc { return s.sock.LocalEndpoint() }
func (s *testSharedSocket) ResolveAddr(ep model.EndpointDesc) (contract.PacketAddr, error) {
	return s.sock.ResolveAddr(ep)
}

func (s *testSharedSocket) Attachment(key string, create func() any) any {
	s.attachMu.Lock()
	defer s.attachMu.Unlock()
	if v, ok := s.attach[key]; ok {
		return v
	}
	v := create()
	s.attach[key] = v
	return v
}

func (s *testSharedSocket) Subscribe(name string, priority int, match contract.PacketClassifier) (contract.PacketSubscription, error) {
	s.subMu.Lock()
	defer s.subMu.Unlock()
	if s.closed {
		return nil, contract.ErrClosed
	}
	sub := &testSub{
		parent:   s,
		name:     name,
		priority: priority,
		match:    match,
		ch:       make(chan subPkt, 1024),
		closeCh:  make(chan struct{}),
	}
	s.subs = append(s.subs, sub)
	sort.SliceStable(s.subs, func(i, j int) bool {
		return s.subs[i].priority > s.subs[j].priority
	})
	return sub, nil
}

func (s *testSharedSocket) readLoop() {
	buf := make([]byte, 4096)
	for {
		n, from, err := s.sock.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])

		s.subMu.Lock()
		var target *testSub
		for _, sub := range s.subs {
			if !sub.closed && sub.match(pkt, from) {
				target = sub
				break
			}
		}
		s.subMu.Unlock()

		if target != nil {
			select {
			case target.ch <- subPkt{data: pkt, from: from}:
			default:
			}
		}
	}
}

func (s *testSharedSocket) Close() error {
	s.subMu.Lock()
	s.closed = true
	for _, sub := range s.subs {
		sub.closed = true
	}
	s.subMu.Unlock()
	select {
	case <-s.closeCh:
	default:
		close(s.closeCh)
	}
	return s.sock.Close()
}

func (sub *testSub) ReadFrom(p []byte) (int, contract.PacketAddr, error) {
	select {
	case pkt := <-sub.ch:
		n := copy(p, pkt.data)
		return n, pkt.from, nil
	case <-sub.closeCh:
		return 0, nil, net.ErrClosed
	case <-sub.parent.closeCh:
		return 0, nil, net.ErrClosed
	}
}

func (sub *testSub) WriteTo(p []byte, to contract.PacketAddr) (int, error) {
	return sub.parent.sock.WriteTo(p, to)
}

func (sub *testSub) Close() error {
	sub.closeOnce.Do(func() {
		sub.parent.subMu.Lock()
		sub.closed = true
		for i, s := range sub.parent.subs {
			if s == sub {
				sub.parent.subs = append(sub.parent.subs[:i], sub.parent.subs[i+1:]...)
				break
			}
		}
		sub.parent.subMu.Unlock()
		close(sub.closeCh)
	})
	return nil
}

type mockHost struct {
	contract.NetworkHost
	outbounds map[string]contract.OutboundPlugin
	sockets   map[string]contract.SharedPacketSocket
}

func (m *mockHost) Outbound(id string) (contract.OutboundPlugin, bool) {
	ob, ok := m.outbounds[id]
	return ob, ok
}

func (m *mockHost) PacketSocket(id string) (contract.SharedPacketSocket, bool) {
	s, ok := m.sockets[id]
	return s, ok
}

func TestUDPRegistrationAndSocketRefs(t *testing.T) {
	spec, ok := registry.Default().Lookup(udp.PluginType)
	if !ok {
		t.Fatalf("%s not registered", udp.PluginType)
	}
	if spec.LinkKinds != contract.LinkKindPacket {
		t.Fatalf("expected LinkKindPacket, got %d", spec.LinkKinds)
	}
	if spec.RequiredOutboundCaps != (contract.OutboundCaps{Packet: true}) {
		t.Fatalf("unexpected RequiredOutboundCaps: %+v", spec.RequiredOutboundCaps)
	}
	lcfg := &udp.ListenerConfig{Socket: "udp_main"}
	if refs := lcfg.ReferencedSockets(); len(refs) != 1 || refs[0] != "udp_main" {
		t.Fatalf("unexpected ReferencedSockets: %v", refs)
	}
	lo := &udp.LocalOptions{Socket: "udp_main"}
	if refs := lo.ReferencedSockets(); len(refs) != 1 || refs[0] != "udp_main" {
		t.Fatalf("unexpected LocalOptions ReferencedSockets: %v", refs)
	}
}

func TestUDPRoamingPrimeSTUNDemuxAndCookieAntiDoS(t *testing.T) {
	netw := testsim.NewSimNetwork(testsim.WithSeed(101))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Server side
	srvOB := netw.NewOutbound("srv", netip.MustParseAddr("10.0.0.2"))
	srvRawSock, err := srvOB.ListenPacket(ctx, "10.0.0.2:17002")
	if err != nil {
		t.Fatal(err)
	}
	srvShared := newTestSharedSocket("udp_srv", srvRawSock)
	defer srvShared.Close()

	// Also subscribe a higher-priority STUN consumer on the same SharedPacketSocket (Suite 10)
	stunSub, err := srvShared.Subscribe("stun", 10, func(pkt []byte, _ contract.PacketAddr) bool {
		return len(pkt) >= 20 && binary.BigEndian.Uint32(pkt[4:8]) == 0x2112A442
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stunSub.Close()

	srvHost := &mockHost{
		outbounds: map[string]contract.OutboundPlugin{"direct": srvOB},
		sockets:   map[string]contract.SharedPacketSocket{"udp_srv": srvShared},
	}

	srvPlugin := udp.New()
	if err := srvPlugin.Provision(contract.ProvisionContext{InstanceID: "udp-in"}, &udp.ListenerConfig{
		Socket:                "udp_srv",
		MaxDatagramBytes:      1232,
		PendingHandshakeTTL:   schema.Duration(5 * time.Second),
		PendingHandshakeLimit: 3, // Small limit to trigger cookie mode easily
	}); err != nil {
		t.Fatal(err)
	}
	srvPlugin.BindNetworkHost(srvHost)

	inCh := make(chan contract.RawLink, 16)
	if err := srvPlugin.Listen(ctx, func(_ context.Context, link contract.RawLink) {
		inCh <- link
	}); err != nil {
		t.Fatal(err)
	}
	defer srvPlugin.Close()

	// Attacker socket
	atkOB := netw.NewOutbound("atk", netip.MustParseAddr("10.0.0.99"))
	atkSock, err := atkOB.ListenPacket(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	defer atkSock.Close()
	srvDst, _ := atkSock.ResolveAddr(srvShared.LocalEndpoint())

	// 1. Send PRIME packet -> silently dropped, no link created
	prime := []byte{0x11, 0x22, 0x33, 0x44, 0x04, 0xaa, 0xbb}
	if _, err := atkSock.WriteTo(prime, srvDst); err != nil {
		t.Fatal(err)
	}

	// 2. Send STUN packet -> routed to stunSub, not transport.udp
	stunPkt := make([]byte, 20)
	binary.BigEndian.PutUint32(stunPkt[4:8], 0x2112A442)
	if _, err := atkSock.WriteTo(stunPkt, srvDst); err != nil {
		t.Fatal(err)
	}
	stunBuf := make([]byte, 64)
	sn, _, err := stunSub.ReadFrom(stunBuf)
	if err != nil || sn != 20 {
		t.Fatalf("stunSub ReadFrom = (%d, %v)", sn, err)
	}
	select {
	case l := <-inCh:
		t.Fatalf("unexpected link created from PRIME/STUN: %+v", l)
	case <-time.After(30 * time.Millisecond):
	}

	// 3. Client with RebindSource capability on shared socket
	cliProf := testsim.NewAtomicPacketProfile(testsim.PacketProfile{})
	cliOB := netw.NewOutbound("cli", netip.MustParseAddr("10.0.0.1"))
	cliOB.SetPacketProfile(cliProf)
	cliRawSock, err := cliOB.ListenPacket(ctx, "10.0.0.1:17003")
	if err != nil {
		t.Fatal(err)
	}
	cliShared := newTestSharedSocket("udp_cli", cliRawSock)
	defer cliShared.Close()
	cliHost := &mockHost{
		outbounds: map[string]contract.OutboundPlugin{"direct": cliOB},
		sockets:   map[string]contract.SharedPacketSocket{"udp_cli": cliShared},
	}

	cliPlugin := udp.New()
	cliPlugin.BindNetworkHost(cliHost)
	conn, _ := cliPlugin.Connector(udp.PluginType)

	outLink, err := conn.Connect(ctx, "n_srv", &udp.DialSpec{Address: "10.0.0.2:17002"}, &udp.LocalOptions{
		Socket: "udp_cli",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer outLink.Close()

	if got := outLink.Meta().Local().Attributes["socket_id"]; got != "udp_cli" {
		t.Fatalf("expected socket_id=udp_cli, got %q", got)
	}

	f1 := model.AcquireBuffer(5)
	copy(f1.Bytes(), "init1")
	if err := outLink.Packet().SendFrame(ctx, f1); err != nil {
		t.Fatal(err)
	}

	var inLink contract.RawLink
	select {
	case inLink = <-inCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for inbound udp link")
	}
	defer inLink.Close()

	got1, err := inLink.Packet().RecvFrame(ctx)
	if err != nil || string(got1.Bytes()) != "init1" {
		t.Fatalf("RecvFrame = (%q, %v)", got1.Bytes(), err)
	}
	// Simulate auth confirming link & committing initial origin
	inLink.Packet().(contract.RoamingCarrier).CommitOrigin(got1.Origin())
	got1.Release()

	// Attacker tries to spoof packet to change origin -> ignored without CommitOrigin
	spoof := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 'b', 'a', 'd'}
	_, _ = atkSock.WriteTo(spoof, srvDst)

	// Client roams (NAT rebind)
	cliProf.Update(func(p *testsim.PacketProfile) {
		p.RebindSource = true
	})
	f2 := model.AcquireBuffer(6)
	copy(f2.Bytes(), "roamed")
	if err := outLink.Packet().SendFrame(ctx, f2); err != nil {
		t.Fatal(err)
	}
	got2, err := inLink.Packet().RecvFrame(ctx)
	if err != nil || string(got2.Bytes()) != "roamed" {
		t.Fatalf("RecvFrame roamed = (%q, %v)", got2.Bytes(), err)
	}
	// Commit roamed origin
	inLink.Packet().(contract.RoamingCarrier).CommitOrigin(got2.Origin())
	got2.Release()

	// Server reply reaches client at new NAT address
	rep := model.AcquireBuffer(4)
	copy(rep.Bytes(), "pong")
	if err := inLink.Packet().SendFrame(ctx, rep); err != nil {
		t.Fatal(err)
	}
	gotRep, err := outLink.Packet().RecvFrame(ctx)
	if err != nil || string(gotRep.Bytes()) != "pong" {
		t.Fatalf("client RecvFrame = (%q, %v)", gotRep.Bytes(), err)
	}
	gotRep.Release()

	// 4. Anti-DoS Cookie mode test:
	// Fill pending_handshake_limit (3) with unconfirmed unknown tokens from attacker.
	for i := uint32(1); i <= 3; i++ {
		flood := []byte{0, 0, 0, byte(i), 0x01, 'f', 'l', 'o', 'o', 'd'}
		_, _ = atkSock.WriteTo(flood, srvDst)
		select {
		case fl := <-inCh:
			// Leave unconfirmed to occupy pending slot; close at test end
			defer fl.Close()
		case <-time.After(time.Second):
			t.Fatalf("expected pending link %d", i)
		}
	}

	// 4th unknown-token DATA triggers COOKIE_CHALLENGE without creating a link
	flood4 := []byte{0, 0, 0, 99, 0x01, 'f', 'l', 'o', 'o', 'd'}
	_, _ = atkSock.WriteTo(flood4, srvDst)
	_ = atkSock.SetReadDeadline(time.Now().Add(time.Second))
	cBuf := make([]byte, 64)
	cn, _, err := atkSock.ReadFrom(cBuf)
	if err != nil || cn != 21 || cBuf[4] != 0x02 {
		t.Fatalf("expected 21-byte COOKIE_CHALLENGE, got n=%d type=%x err=%v", cn, cBuf[4], err)
	}

	// Legitimate client connects while server is in cookie mode -> automatically completes challenge!
	outLink2, err := conn.Connect(ctx, "n_srv", &udp.DialSpec{Address: "10.0.0.2:17002"}, &udp.LocalOptions{
		Socket: "udp_cli",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer outLink2.Close()

	fCookie := model.AcquireBuffer(11)
	copy(fCookie.Bytes(), "hello-cooki")
	if err := outLink2.Packet().SendFrame(ctx, fCookie); err != nil {
		t.Fatal(err)
	}

	var inLink2 contract.RawLink
	select {
	case inLink2 = <-inCh:
	case <-time.After(2 * time.Second):
		t.Fatal("legitimate client failed to establish link during cookie anti-DoS mode")
	}
	defer inLink2.Close()

	gotC, err := inLink2.Packet().RecvFrame(ctx)
	if err != nil || string(gotC.Bytes()) != "hello-cooki" {
		t.Fatalf("got %q, err=%v", gotC.Bytes(), err)
	}
	gotC.Release()
}

func TestUDPExclusiveViaSOCKS5(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Real OS UDP shared socket for server
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	// Wrap in direct-style PacketSocket via testsim? Let's use direct.Plugin!
	_ = pc.Close()

	s5Srv, err := testsim.StartSOCKS5Server(testsim.SOCKS5Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer s5Srv.Close()

	s5OB := socks5.New()
	if err := s5OB.Provision(contract.ProvisionContext{InstanceID: "s5"}, &socks5.Config{
		Server: s5Srv.Addr(),
	}); err != nil {
		t.Fatal(err)
	}

	// Real UDP echo-style listener using outbound.direct
	dirSock, err := (&netUDPDirect{}).listen(ctx)
	if err != nil {
		t.Fatal(err)
	}
	srvShared := newTestSharedSocket("udp_real", dirSock)
	defer srvShared.Close()

	srvHost := &mockHost{
		sockets: map[string]contract.SharedPacketSocket{"udp_real": srvShared},
	}
	srvPlugin := udp.New()
	if err := srvPlugin.Provision(contract.ProvisionContext{InstanceID: "udp-in"}, &udp.ListenerConfig{
		Socket: "udp_real",
	}); err != nil {
		t.Fatal(err)
	}
	srvPlugin.BindNetworkHost(srvHost)

	inCh := make(chan contract.RawLink, 1)
	if err := srvPlugin.Listen(ctx, func(_ context.Context, link contract.RawLink) {
		inCh <- link
	}); err != nil {
		t.Fatal(err)
	}
	defer srvPlugin.Close()

	cliHost := &mockHost{
		outbounds: map[string]contract.OutboundPlugin{"s5": s5OB},
	}
	cliPlugin := udp.New()
	cliPlugin.BindNetworkHost(cliHost)
	conn, _ := cliPlugin.Connector(udp.PluginType)

	outLink, err := conn.Connect(ctx, "n_srv", &udp.DialSpec{
		Address: srvShared.LocalEndpoint().Value,
	}, &udp.LocalOptions{
		CommonLocalOptions: contract.CommonLocalOptions{Outbound: "s5"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer outLink.Close()

	f := model.AcquireBuffer(9)
	copy(f.Bytes(), "via-socks")
	if err := outLink.Packet().SendFrame(ctx, f); err != nil {
		t.Fatal(err)
	}

	var inLink contract.RawLink
	select {
	case inLink = <-inCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for UDP link over SOCKS5")
	}
	defer inLink.Close()

	got, err := inLink.Packet().RecvFrame(ctx)
	if err != nil || string(got.Bytes()) != "via-socks" {
		t.Fatalf("got %q, err=%v", got.Bytes(), err)
	}
	got.Release()

	if s5Srv.Stats().UDPAssociateCount.Load() == 0 {
		t.Fatal("expected SOCKS5 UDP ASSOCIATE to be used")
	}
}

type netUDPDirect struct{}

func (n *netUDPDirect) listen(_ context.Context) (contract.PacketSocket, error) {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	return &realUDPSock{conn: c}, nil
}

type realUDPSock struct{ conn *net.UDPConn }
type realAddr struct{ ap netip.AddrPort }

func (a realAddr) String() string { return a.ap.String() }
func (a realAddr) Endpoint() model.EndpointDesc {
	return model.EndpointDesc{Kind: model.EndpointKindIP, Value: a.ap.String(), Transport: "udp"}
}
func (r *realUDPSock) LocalEndpoint() model.EndpointDesc {
	return model.EndpointDesc{Kind: model.EndpointKindIP, Value: r.conn.LocalAddr().String(), Transport: "udp"}
}
func (r *realUDPSock) ResolveAddr(ep model.EndpointDesc) (contract.PacketAddr, error) {
	ap, err := netip.ParseAddrPort(ep.Value)
	return realAddr{ap: ap}, err
}
func (r *realUDPSock) ReadFrom(p []byte) (int, contract.PacketAddr, error) {
	n, ap, err := r.conn.ReadFromUDPAddrPort(p)
	return n, realAddr{ap: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}, err
}
func (r *realUDPSock) WriteTo(p []byte, to contract.PacketAddr) (int, error) {
	return r.conn.WriteToUDPAddrPort(p, to.(realAddr).ap)
}
func (r *realUDPSock) SetReadDeadline(t time.Time) error { return r.conn.SetReadDeadline(t) }
func (r *realUDPSock) Close() error                      { return r.conn.Close() }
