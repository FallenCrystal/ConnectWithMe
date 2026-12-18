package udp

import (
	"bytes"
	"context"
	"encoding/binary"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/internal/testsim"
)

type observedTestAddr struct {
	raw  string
	obs  []model.ObservedEndpoint
}

func (a observedTestAddr) String() string { return a.raw }
func (a observedTestAddr) Endpoint() model.EndpointDesc {
	return model.EndpointDesc{Kind: model.EndpointKindIP, Value: a.raw, Transport: "udp"}
}
func (a observedTestAddr) Observations() []model.ObservedEndpoint {
	return a.obs
}

type fakeInjectPacketSocket struct {
	local model.EndpointDesc
	inCh  chan struct {
		data []byte
		from contract.PacketAddr
	}
	closeOnce sync.Once
	closeCh   chan struct{}
}

func newFakeInjectPacketSocket(local string) *fakeInjectPacketSocket {
	return &fakeInjectPacketSocket{
		local: model.EndpointDesc{Kind: model.EndpointKindIP, Value: local, Transport: "udp"},
		inCh: make(chan struct {
			data []byte
			from contract.PacketAddr
		}, 32),
		closeCh: make(chan struct{}),
	}
}

func (f *fakeInjectPacketSocket) inject(data []byte, from contract.PacketAddr) {
	cp := append([]byte(nil), data...)
	f.inCh <- struct {
		data []byte
		from contract.PacketAddr
	}{data: cp, from: from}
}

func (f *fakeInjectPacketSocket) ReadFrom(p []byte) (int, contract.PacketAddr, error) {
	select {
	case item := <-f.inCh:
		n := copy(p, item.data)
		return n, item.from, nil
	case <-f.closeCh:
		return 0, nil, contract.ErrClosed
	}
}

func (f *fakeInjectPacketSocket) WriteTo(p []byte, _ contract.PacketAddr) (int, error) {
	return len(p), nil
}

func (f *fakeInjectPacketSocket) ResolveAddr(ep model.EndpointDesc) (contract.PacketAddr, error) {
	return challengerAddr(ep.Value), nil
}

func (f *fakeInjectPacketSocket) LocalEndpoint() model.EndpointDesc { return f.local }
func (f *fakeInjectPacketSocket) SetReadDeadline(time.Time) error   { return nil }
func (f *fakeInjectPacketSocket) Close() error {
	f.closeOnce.Do(func() { close(f.closeCh) })
	return nil
}

type lockedLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestUDP_ObservedPacketAddrAndRoamingPropagation(t *testing.T) {
	var logBuf lockedLogBuffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	rawSock := newFakeInjectPacketSocket("127.0.0.1:17002")
	shared := newStrictSharedSocket("udp_proxy", rawSock)
	defer shared.Close()

	host := &challengerHost{sockets: map[string]contract.SharedPacketSocket{"udp_proxy": shared}}
	p := New()
	if err := p.Provision(contract.ProvisionContext{InstanceID: "udp-in", Logger: logger}, &ListenerConfig{
		Socket: "udp_proxy",
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	p.BindNetworkHost(host)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	inCh := make(chan contract.RawLink, 4)
	if err := p.Listen(ctx, func(_ context.Context, link contract.RawLink) {
		inCh <- link
	}); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer p.Close()

	// Packet 1: arrives via trusted FRP/PROXY hop 127.0.0.1:54321 carrying Verified client IP 203.0.113.10:40001
	from1 := observedTestAddr{
		raw: "127.0.0.1:54321",
		obs: []model.ObservedEndpoint{
			{
				Endpoint:       model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.10:40001", Transport: "udp"},
				Verified:       true,
				VerifierPlugin: "outbound.udp_proxy_protocol",
				ObservedAt:     time.Now(),
			},
			{
				// Unverified observation must NEVER affect EffectiveRemote!
				Endpoint:       model.EndpointDesc{Kind: model.EndpointKindIP, Value: "198.51.100.99:9999", Transport: "udp"},
				Verified:       false,
				VerifierPlugin: "untrusted",
				ObservedAt:     time.Now(),
			},
		},
	}

	pkt1 := make([]byte, udpHeaderBytes+5)
	binary.BigEndian.PutUint32(pkt1[:4], 0x11223344)
	pkt1[4] = udpTypeData
	copy(pkt1[5:], "hello")
	rawSock.inject(pkt1, from1)

	var link contract.RawLink
	select {
	case link = <-inCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for inbound UDP link")
	}
	defer link.Close()

	// Iron Law 2 invariant: ImmediateRemote MUST remain raw hop 127.0.0.1:54321.
	if got := link.Meta().ImmediateRemote().Value; got != "127.0.0.1:54321" {
		t.Fatalf("ImmediateRemote mutated! got %q, want 127.0.0.1:54321", got)
	}
	// EffectiveRemote MUST reflect Verified observation 203.0.113.10:40001 (ignoring unverified 198.51.100.99).
	if got := link.Meta().EffectiveRemote().Value; got != "203.0.113.10:40001" {
		t.Fatalf("EffectiveRemote = %q, want 203.0.113.10:40001", got)
	}

	roamer, ok := link.Packet().(contract.RoamingCarrier)
	if !ok {
		t.Fatal("expected UDP carrier to implement RoamingCarrier")
	}

	// Commit same verified observation -> should NOT grow observations slice.
	obsBefore := len(link.Meta().Observations())
	roamer.CommitOrigin(from1)
	if got := len(link.Meta().Observations()); got != obsBefore {
		t.Fatalf("unchanged roaming CommitOrigin appended duplicate observations: before=%d after=%d", obsBefore, got)
	}

	// Packet 2: client roams behind same proxy hop to 203.0.113.20:40002 -> CommitOrigin updates EffectiveRemote!
	from2 := observedTestAddr{
		raw: "127.0.0.1:54321",
		obs: []model.ObservedEndpoint{
			{
				Endpoint:       model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.20:40002", Transport: "udp"},
				Verified:       true,
				VerifierPlugin: "outbound.udp_proxy_protocol",
				ObservedAt:     time.Now(),
			},
		},
	}
	roamer.CommitOrigin(from2)

	if got := link.Meta().ImmediateRemote().Value; got != "127.0.0.1:54321" {
		t.Fatalf("ImmediateRemote mutated on roam! got %q", got)
	}
	if got := link.Meta().EffectiveRemote().Value; got != "203.0.113.20:40002" {
		t.Fatalf("EffectiveRemote after roam = %q, want 203.0.113.20:40002", got)
	}
	if !strings.Contains(logBuf.String(), "peer address roamed") || !strings.Contains(logBuf.String(), "203.0.113.20:40002") {
		t.Fatalf("expected Info roaming log, got:\n%s", logBuf.String())
	}
}

func TestUDP_CookieDoSModeWarnAndExitLogs(t *testing.T) {
	var logBuf lockedLogBuffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	netw := testsim.NewSimNetwork(testsim.WithSeed(123))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srvOB := netw.NewOutbound("srv", netip.MustParseAddr("10.0.0.2"))
	srvRaw, err := srvOB.ListenPacket(ctx, "10.0.0.2:17002")
	if err != nil {
		t.Fatal(err)
	}
	srvShared := newStrictSharedSocket("udp_dos", srvRaw)
	defer srvShared.Close()

	srvHost := &challengerHost{sockets: map[string]contract.SharedPacketSocket{"udp_dos": srvShared}}
	p := New()
	if err := p.Provision(contract.ProvisionContext{InstanceID: "udp-dos-in", Logger: logger}, &ListenerConfig{
		Socket:                "udp_dos",
		PendingHandshakeLimit: 1,
	}); err != nil {
		t.Fatal(err)
	}
	p.BindNetworkHost(srvHost)

	inCh := make(chan contract.RawLink, 4)
	if err := p.Listen(ctx, func(_ context.Context, link contract.RawLink) {
		inCh <- link
	}); err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	atkOB := netw.NewOutbound("atk", netip.MustParseAddr("10.0.0.9"))
	atkSock, err := atkOB.ListenPacket(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	defer atkSock.Close()
	srvDst, _ := atkSock.ResolveAddr(srvShared.LocalEndpoint())

	// 1st packet fills pending_handshake_limit=1
	pkt1 := make([]byte, udpHeaderBytes+4)
	binary.BigEndian.PutUint32(pkt1[:4], 0x01020304)
	pkt1[4] = udpTypeData
	_, _ = atkSock.WriteTo(pkt1, srvDst)

	var firstLink contract.RawLink
	select {
	case firstLink = <-inCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for first inbound link")
	}

	// 2nd unknown token triggers Cookie anti-DoS mode WARN log!
	pkt2 := make([]byte, udpHeaderBytes+4)
	binary.BigEndian.PutUint32(pkt2[:4], 0x05060708)
	pkt2[4] = udpTypeData
	_, _ = atkSock.WriteTo(pkt2, srvDst)

	// Wait for cookie challenge reply
	_ = atkSock.SetReadDeadline(time.Now().Add(time.Second))
	var resp [64]byte
	n, _, err := atkSock.ReadFrom(resp[:])
	if err != nil || n != udpHeaderBytes+cookieBytes || resp[4] != udpTypeCookieChallenge {
		t.Fatalf("expected COOKIE_CHALLENGE reply, got n=%d err=%v", n, err)
	}

	// Closing first link reduces pending below limit -> exits cookie mode and logs Info!
	_ = firstLink.Close()

	logs := logBuf.String()
	if !strings.Contains(logs, `"level":"WARN"`) || !strings.Contains(logs, "entering cookie anti-DoS mode") {
		t.Fatalf("expected WARN entering cookie anti-DoS mode log, got:\n%s", logs)
	}
	if !strings.Contains(logs, "exited cookie anti-DoS mode") {
		t.Fatalf("expected Info exited cookie anti-DoS mode log, got:\n%s", logs)
	}
}
