package udp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	goruntime "runtime"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/internal/testsim"
)

type challengerAddr string

func (a challengerAddr) String() string { return string(a) }
func (a challengerAddr) Endpoint() model.EndpointDesc {
	return model.EndpointDesc{Kind: model.EndpointKindIP, Value: string(a), Transport: "udp"}
}

// strictSharedSocket mirrors core/runtime.SharedPacketSocket behavior, including returning
// a truncation error if ReadFrom's caller buffer is smaller than the queued datagram.
type strictSharedSocket struct {
	id   string
	sock contract.PacketSocket

	attachMu sync.Mutex
	attach   map[string]any

	subMu   sync.Mutex
	subs    []*strictSub
	closed  atomic.Bool
	closeCh chan struct{}
	wg      sync.WaitGroup
}

type strictSub struct {
	parent    *strictSharedSocket
	name      string
	priority  int
	match     contract.PacketClassifier
	ch        chan strictPkt
	closed    atomic.Bool
	closeOnce sync.Once
	closeCh   chan struct{}
}

type strictPkt struct {
	data []byte
	from contract.PacketAddr
}

func newStrictSharedSocket(id string, sock contract.PacketSocket) *strictSharedSocket {
	s := &strictSharedSocket{
		id:      id,
		sock:    sock,
		attach:  make(map[string]any),
		closeCh: make(chan struct{}),
	}
	s.wg.Add(1)
	go s.readLoop()
	return s
}

func (s *strictSharedSocket) ID() string                        { return s.id }
func (s *strictSharedSocket) LocalEndpoint() model.EndpointDesc { return s.sock.LocalEndpoint() }
func (s *strictSharedSocket) ResolveAddr(ep model.EndpointDesc) (contract.PacketAddr, error) {
	return s.sock.ResolveAddr(ep)
}
func (s *strictSharedSocket) Attachment(key string, create func() any) any {
	s.attachMu.Lock()
	defer s.attachMu.Unlock()
	if v, ok := s.attach[key]; ok {
		return v
	}
	v := create()
	s.attach[key] = v
	return v
}
func (s *strictSharedSocket) Subscribe(name string, priority int, match contract.PacketClassifier) (contract.PacketSubscription, error) {
	s.subMu.Lock()
	defer s.subMu.Unlock()
	if s.closed.Load() {
		return nil, contract.ErrClosed
	}
	sub := &strictSub{
		parent:   s,
		name:     name,
		priority: priority,
		match:    match,
		ch:       make(chan strictPkt, 1024),
		closeCh:  make(chan struct{}),
	}
	s.subs = append(s.subs, sub)
	sort.SliceStable(s.subs, func(i, j int) bool {
		return s.subs[i].priority > s.subs[j].priority
	})
	return sub, nil
}
func (s *strictSharedSocket) readLoop() {
	defer s.wg.Done()
	buf := make([]byte, 65536)
	for {
		n, from, err := s.sock.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		s.subMu.Lock()
		var target *strictSub
		for _, sub := range s.subs {
			if !sub.closed.Load() && sub.match(pkt, from) {
				target = sub
				break
			}
		}
		s.subMu.Unlock()
		if target != nil {
			select {
			case target.ch <- strictPkt{data: pkt, from: from}:
			default:
			}
		}
	}
}
func (s *strictSharedSocket) Close() error {
	if s.closed.Swap(true) {
		s.wg.Wait()
		return nil
	}
	close(s.closeCh)
	err := s.sock.Close()
	s.subMu.Lock()
	subs := append([]*strictSub(nil), s.subs...)
	s.subs = nil
	s.subMu.Unlock()
	for _, sub := range subs {
		sub.closeInternal()
	}
	s.wg.Wait()
	return err
}

func (sub *strictSub) ReadFrom(p []byte) (int, contract.PacketAddr, error) {
	select {
	case pkt := <-sub.ch:
		if len(p) < len(pkt.data) {
			copy(p, pkt.data)
			return len(p), pkt.from, fmt.Errorf("runtime: packet truncated (%d > %d)", len(pkt.data), len(p))
		}
		return copy(p, pkt.data), pkt.from, nil
	case <-sub.closeCh:
		return 0, nil, contract.ErrClosed
	case <-sub.parent.closeCh:
		return 0, nil, contract.ErrClosed
	}
}
func (sub *strictSub) WriteTo(p []byte, to contract.PacketAddr) (int, error) {
	if sub.closed.Load() || sub.parent.closed.Load() {
		return 0, contract.ErrClosed
	}
	return sub.parent.sock.WriteTo(p, to)
}
func (sub *strictSub) closeInternal() {
	sub.closeOnce.Do(func() {
		sub.closed.Store(true)
		close(sub.closeCh)
	})
}
func (sub *strictSub) Close() error {
	sub.closeInternal()
	sub.parent.subMu.Lock()
	for i, s := range sub.parent.subs {
		if s == sub {
			sub.parent.subs = append(sub.parent.subs[:i], sub.parent.subs[i+1:]...)
			break
		}
	}
	sub.parent.subMu.Unlock()
	return nil
}

type challengerHost struct {
	contract.NetworkHost
	outbounds map[string]contract.OutboundPlugin
	sockets   map[string]contract.SharedPacketSocket
}

func (h *challengerHost) Outbound(id string) (contract.OutboundPlugin, bool) {
	ob, ok := h.outbounds[id]
	return ob, ok
}
func (h *challengerHost) PacketSocket(id string) (contract.SharedPacketSocket, bool) {
	s, ok := h.sockets[id]
	return s, ok
}

// Probe 2B-1: Cookie challenge secret rotation (04 §6.1, 05 §0.2: rotate every 2 minutes keeping previous).
func TestChallenger_CookieSecretRotation(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	mgr := &cookieSecretManager{
		nowFunc: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
	}

	addr := challengerAddr("203.0.113.10:50000")
	tok := uint32(0x12345678)

	c1 := mgr.issue(tok, addr)
	if !mgr.verify(tok, addr, c1[:]) {
		t.Fatal("fresh cookie c1 should verify")
	}
	if mgr.verify(tok+1, addr, c1[:]) {
		t.Fatal("cookie must be bound to LinkToken")
	}
	if mgr.verify(tok, challengerAddr("203.0.113.11:50000"), c1[:]) {
		t.Fatal("cookie must be bound to source address")
	}

	// Advance 2 minutes -> 1st rotation; previous secret must still validate c1.
	mu.Lock()
	now = now.Add(cookieRotateInterval)
	mu.Unlock()

	if !mgr.verify(tok, addr, c1[:]) {
		t.Fatal("cookie c1 from previous rotation window must still verify")
	}
	c2 := mgr.issue(tok, addr)
	if !mgr.verify(tok, addr, c2[:]) {
		t.Fatal("cookie c2 from current rotation window must verify")
	}

	// Advance another 2 minutes -> 2nd rotation; c1 must now be rejected, c2 still accepted.
	mu.Lock()
	now = now.Add(cookieRotateInterval)
	mu.Unlock()

	if mgr.verify(tok, addr, c1[:]) {
		t.Fatal("cookie c1 from two rotations ago must be rejected")
	}
	if !mgr.verify(tok, addr, c2[:]) {
		t.Fatal("cookie c2 from previous rotation window must still verify")
	}
}

// Probe 2B-2: LinkToken == 0 / 0xFFFFFFFF and invalid/truncated DATA_WITH_COOKIE packets.
func TestChallenger_ReservedTokensAndInvalidCookies(t *testing.T) {
	// Classifier must reject token == 0 and token == 0xFFFFFFFF.
	for _, tok := range []uint32{0, 0xFFFFFFFF} {
		var pkt [10]byte
		binary.BigEndian.PutUint32(pkt[:4], tok)
		pkt[4] = udpTypeData
		if packetClassifier(pkt[:], challengerAddr("10.0.0.1:1000")) {
			t.Fatalf("packetClassifier must reject reserved LinkToken 0x%08x", tok)
		}
	}

	netw := testsim.NewSimNetwork(testsim.WithSeed(77))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srvOB := netw.NewOutbound("srv", netip.MustParseAddr("10.0.0.2"))
	srvRaw, err := srvOB.ListenPacket(ctx, "10.0.0.2:17002")
	if err != nil {
		t.Fatal(err)
	}
	srvShared := newStrictSharedSocket("udp_srv", srvRaw)
	defer srvShared.Close()

	srvHost := &challengerHost{sockets: map[string]contract.SharedPacketSocket{"udp_srv": srvShared}}
	p := New()
	if err := p.Provision(contract.ProvisionContext{InstanceID: "udp-in"}, &ListenerConfig{
		Socket:                "udp_srv",
		PendingHandshakeLimit: 1,
	}); err != nil {
		t.Fatal(err)
	}
	p.BindNetworkHost(srvHost)

	inCh := make(chan contract.RawLink, 8)
	if err := p.Listen(ctx, func(_ context.Context, link contract.RawLink) {
		inCh <- link
	}); err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	atkOB := netw.NewOutbound("atk", netip.MustParseAddr("10.0.0.99"))
	atkSock, err := atkOB.ListenPacket(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	defer atkSock.Close()
	srvDst, _ := atkSock.ResolveAddr(srvShared.LocalEndpoint())

	// Reserved LinkTokens sent directly -> must not create links
	for _, tok := range []uint32{0, 0xFFFFFFFF} {
		var pkt [12]byte
		binary.BigEndian.PutUint32(pkt[:4], tok)
		pkt[4] = udpTypeData
		_, _ = atkSock.WriteTo(pkt[:], srvDst)
	}

	// Truncated DATA_WITH_COOKIE packets (len 5, 12, 20 < 21) -> must not create links
	for _, sz := range []int{5, 12, 20} {
		pkt := make([]byte, sz)
		binary.BigEndian.PutUint32(pkt[:4], 0x11223344)
		pkt[4] = udpTypeDataWithCookie
		_, _ = atkSock.WriteTo(pkt, srvDst)
	}

	// Invalid 16-byte cookie -> must not create link or send challenge
	badCookie := make([]byte, udpHeaderBytes+cookieBytes+5)
	binary.BigEndian.PutUint32(badCookie[:4], 0x22334455)
	badCookie[4] = udpTypeDataWithCookie
	_, _ = atkSock.WriteTo(badCookie, srvDst)

	select {
	case l := <-inCh:
		_ = l.Close()
		t.Fatalf("unexpected inbound link created from reserved token or invalid/truncated cookie")
	case <-time.After(50 * time.Millisecond):
	}
	_ = atkSock.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	var rbuf [64]byte
	if n, _, err := atkSock.ReadFrom(rbuf[:]); err == nil {
		t.Fatalf("unexpected reply (%d bytes) to invalid DATA_WITH_COOKIE", n)
	}
}

// Probe 2B-3: Concurrent Close during active traffic under -race & goroutine leak check.
func TestChallenger_ConcurrentCloseDuringActiveTraffic(t *testing.T) {
	before := goruntime.NumGoroutine()

	netw := testsim.NewSimNetwork(testsim.WithSeed(88))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srvOB := netw.NewOutbound("srv", netip.MustParseAddr("10.0.0.2"))
	srvRaw, err := srvOB.ListenPacket(ctx, "10.0.0.2:17002")
	if err != nil {
		t.Fatal(err)
	}
	srvShared := newStrictSharedSocket("udp_srv", srvRaw)
	srvHost := &challengerHost{
		outbounds: map[string]contract.OutboundPlugin{"direct": srvOB},
		sockets:   map[string]contract.SharedPacketSocket{"udp_srv": srvShared},
	}

	srvPlugin := New()
	if err := srvPlugin.Provision(contract.ProvisionContext{InstanceID: "udp-in"}, &ListenerConfig{
		Socket: "udp_srv",
	}); err != nil {
		t.Fatal(err)
	}
	srvPlugin.BindNetworkHost(srvHost)

	inCh := make(chan contract.RawLink, 8)
	if err := srvPlugin.Listen(ctx, func(_ context.Context, link contract.RawLink) {
		inCh <- link
	}); err != nil {
		t.Fatal(err)
	}

	cliOB := netw.NewOutbound("cli", netip.MustParseAddr("10.0.0.1"))
	cliHost := &challengerHost{
		outbounds: map[string]contract.OutboundPlugin{"direct": cliOB},
	}
	cliPlugin := New()
	cliPlugin.BindNetworkHost(cliHost)
	conn, _ := cliPlugin.Connector(PluginType)

	// Exclusive socket outbound link
	outLink, err := conn.Connect(ctx, "n_srv", &DialSpec{Address: "10.0.0.2:17002"}, &LocalOptions{})
	if err != nil {
		t.Fatal(err)
	}

	f0 := model.AcquireBuffer(4)
	copy(f0.Bytes(), "ping")
	if err := outLink.Packet().SendFrame(ctx, f0); err != nil {
		t.Fatal(err)
	}

	var inLink contract.RawLink
	select {
	case inLink = <-inCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for inbound link")
	}

	var wg sync.WaitGroup
	stopSend := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stopSend:
					return
				default:
					b := model.AcquireBuffer(16)
					_ = outLink.Packet().SendFrame(ctx, b)
				}
			}
		}()
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			b, err := inLink.Packet().RecvFrame(ctx)
			if err != nil {
				return
			}
			b.Release()
		}
	}()
	go func() {
		defer wg.Done()
		for {
			b, err := outLink.Packet().RecvFrame(ctx)
			if err != nil {
				return
			}
			b.Release()
		}
	}()

	time.Sleep(20 * time.Millisecond)
	close(stopSend)
	_ = outLink.Close()
	_ = inLink.Close()
	_ = srvPlugin.Close()
	_ = srvShared.Close()
	cancel()
	wg.Wait()

	deadline := time.Now().Add(time.Second)
	for goruntime.NumGoroutine() > before+2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if after := goruntime.NumGoroutine(); after > before+2 {
		t.Fatalf("goroutine leak after concurrent close: before=%d after=%d", before, after)
	}
}

// Repro Bug 4 (DoS): A single oversized datagram (> maxDatagramBytes+256 = 1728 bytes) matching
// packetClassifier on a SharedPacketSocket causes sub.ReadFrom(buf) to return a truncation error,
// which permanently terminates demuxTable.readLoop and breaks all subsequent transport.udp traffic!
func TestChallenger_OversizedDatagramDoesNotKillSharedDemuxLoop(t *testing.T) {
	netw := testsim.NewSimNetwork(testsim.WithSeed(99))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srvOB := netw.NewOutbound("srv", netip.MustParseAddr("10.0.0.2"))
	srvRaw, err := srvOB.ListenPacket(ctx, "10.0.0.2:17002")
	if err != nil {
		t.Fatal(err)
	}
	srvShared := newStrictSharedSocket("udp_srv", srvRaw)
	defer srvShared.Close()

	srvHost := &challengerHost{sockets: map[string]contract.SharedPacketSocket{"udp_srv": srvShared}}
	srvPlugin := New()
	if err := srvPlugin.Provision(contract.ProvisionContext{InstanceID: "udp-in"}, &ListenerConfig{
		Socket:           "udp_srv",
		MaxDatagramBytes: 1232,
	}); err != nil {
		t.Fatal(err)
	}
	srvPlugin.BindNetworkHost(srvHost)

	inCh := make(chan contract.RawLink, 8)
	if err := srvPlugin.Listen(ctx, func(_ context.Context, link contract.RawLink) {
		inCh <- link
	}); err != nil {
		t.Fatal(err)
	}
	defer srvPlugin.Close()

	// Send one oversized 2000-byte packet that matches packetClassifier (token=0x11223344, type=0x01)
	atkOB := netw.NewOutbound("atk", netip.MustParseAddr("10.0.0.99"))
	atkSock, err := atkOB.ListenPacket(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	defer atkSock.Close()
	srvDst, _ := atkSock.ResolveAddr(srvShared.LocalEndpoint())

	oversized := make([]byte, 2000)
	binary.BigEndian.PutUint32(oversized[:4], 0x11223344)
	oversized[4] = udpTypeData
	if _, err := atkSock.WriteTo(oversized, srvDst); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)

	// Now a legitimate client tries to connect over UDP; demuxTable.readLoop must still be alive!
	cliOB := netw.NewOutbound("cli", netip.MustParseAddr("10.0.0.1"))
	cliHost := &challengerHost{outbounds: map[string]contract.OutboundPlugin{"direct": cliOB}}
	cliPlugin := New()
	cliPlugin.BindNetworkHost(cliHost)
	conn, _ := cliPlugin.Connector(PluginType)

	outLink, err := conn.Connect(ctx, "n_srv", &DialSpec{Address: "10.0.0.2:17002"}, &LocalOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer outLink.Close()

	f := model.AcquireBuffer(5)
	copy(f.Bytes(), "alive")
	if err := outLink.Packet().SendFrame(ctx, f); err != nil {
		t.Fatal(err)
	}

	select {
	case inLink := <-inCh:
		_ = inLink.Close()
	case <-time.After(500 * time.Millisecond):
		t.Fatal("demuxTable.readLoop died permanently after single oversized datagram on SharedPacketSocket")
	}
}

// Repro Bug 5: Calling Plugin.Listen(context.Background(), ...) followed by Plugin.Close()
// must not leak the context-watcher goroutine.
func TestChallenger_ListenWithBackgroundContextCloseDoesNotLeakGoroutine(t *testing.T) {
	before := goruntime.NumGoroutine()

	netw := testsim.NewSimNetwork(testsim.WithSeed(55))
	srvOB := netw.NewOutbound("srv", netip.MustParseAddr("10.0.0.2"))
	srvRaw, err := srvOB.ListenPacket(context.Background(), "10.0.0.2:17002")
	if err != nil {
		t.Fatal(err)
	}
	srvShared := newStrictSharedSocket("udp_srv", srvRaw)
	srvHost := &challengerHost{sockets: map[string]contract.SharedPacketSocket{"udp_srv": srvShared}}

	srvPlugin := New()
	if err := srvPlugin.Provision(contract.ProvisionContext{InstanceID: "udp-in"}, &ListenerConfig{
		Socket: "udp_srv",
	}); err != nil {
		t.Fatal(err)
	}
	srvPlugin.BindNetworkHost(srvHost)

	if err := srvPlugin.Listen(context.Background(), func(context.Context, contract.RawLink) {}); err != nil {
		t.Fatal(err)
	}
	if err := srvPlugin.Close(); err != nil {
		t.Fatal(err)
	}
	if err := srvShared.Close(); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(300 * time.Millisecond)
	for goruntime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if after := goruntime.NumGoroutine(); after > before {
		t.Fatalf("goroutine leak after Plugin.Close(): before=%d after=%d", before, after)
	}
}

var _ = errors.Is
var _ = net.ErrClosed
var _ = schema.Duration(0)
