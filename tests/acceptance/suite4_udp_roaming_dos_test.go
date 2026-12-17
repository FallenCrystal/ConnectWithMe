package acceptance_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/runtime"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/internal/testsim"
	noiseauth "ConnectWithMe/plugins/auth/noise"
	"ConnectWithMe/plugins/transport/udp"
)

// tokenSpyPacketSocket wraps a PacketSocket to record LinkTokens observed on outbound packets.
type tokenSpyPacketSocket struct {
	contract.PacketSocket
	mu        sync.Mutex
	lastToken uint32
}

func (s *tokenSpyPacketSocket) WriteTo(p []byte, to contract.PacketAddr) (int, error) {
	if len(p) >= 5 && (p[4] == 0x01 || p[4] == 0x03) {
		tok := binary.BigEndian.Uint32(p[:4])
		s.mu.Lock()
		s.lastToken = tok
		s.mu.Unlock()
	}
	return s.PacketSocket.WriteTo(p, to)
}

func (s *tokenSpyPacketSocket) token() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastToken
}

func TestSuite4_UDPRoamingAndAntiSpoofing(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sim := testsim.NewSimNetwork(testsim.WithSeed(404))
	hostID := newNoiseNodeIdentity(t, "udp-host", true)
	cliID := newNoiseNodeIdentity(t, "udp-cli", false)

	srvAuth := newNoiseAuth(t, "srv", hostID.KeyPath, nil, []noiseauth.PeerEntry{cliID.Entry}, 3*time.Second)
	cliAuth := newNoiseAuth(t, "cli", cliID.KeyPath, []noiseauth.PeerEntry{hostID.Entry}, nil, 3*time.Second)

	srvRT := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{ID: "srv", Auth: srvAuth, ConfirmTimeout: 3 * time.Second})
	cliRT := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{ID: "cli", Auth: cliAuth, ConfirmTimeout: 3 * time.Second})
	defer func() {
		_ = srvRT.Stop(context.Background())
		_ = cliRT.Stop(context.Background())
	}()

	srvProf := testsim.NewAtomicPacketProfile(testsim.PacketProfile{})
	srvRawSock, err := sim.ListenPacket(netip.MustParseAddrPort("10.0.0.2:17002"), srvProf)
	if err != nil {
		t.Fatalf("sim.ListenPacket srv: %v", err)
	}
	srvShared, err := srvRT.AddPacketSocket("udp_srv", srvRawSock)
	if err != nil {
		t.Fatalf("srv AddPacketSocket: %v", err)
	}
	defer srvShared.Close()

	cliProf := testsim.NewAtomicPacketProfile(testsim.PacketProfile{})
	cliRawSock, err := sim.ListenPacket(netip.MustParseAddrPort("10.0.0.1:0"), cliProf)
	if err != nil {
		t.Fatalf("sim.ListenPacket cli: %v", err)
	}
	spyCliSock := &tokenSpyPacketSocket{PacketSocket: cliRawSock}
	cliShared, err := cliRT.AddPacketSocket("udp_cli", spyCliSock)
	if err != nil {
		t.Fatalf("cli AddPacketSocket: %v", err)
	}
	defer cliShared.Close()

	ln := udp.New()
	if err := ln.Provision(contract.ProvisionContext{InstanceID: "udp-in"}, &udp.ListenerConfig{
		Socket:                "udp_srv",
		MaxDatagramBytes:      1232,
		PendingHandshakeTTL:   schema.Duration(5 * time.Second),
		PendingHandshakeLimit: 64,
	}); err != nil {
		t.Fatalf("udp listener Provision: %v", err)
	}
	ln.BindNetworkHost(srvRT.Host)

	acceptCh := make(chan acceptResult, 4)
	if err := ln.Listen(ctx, func(linkCtx context.Context, link contract.RawLink) {
		pl, sess, err := srvRT.AcceptInbound(linkCtx, link, nil, nil)
		acceptCh <- acceptResult{pl: pl, sess: sess, err: err}
	}); err != nil {
		t.Fatalf("udp Listen: %v", err)
	}
	defer ln.Close()

	dialer := udp.New()
	dialer.BindNetworkHost(cliRT.Host)
	conn, ok := dialer.Connector(udp.PluginType)
	if !ok {
		t.Fatal("missing transport.udp connector")
	}

	raw, err := conn.Connect(ctx, hostID.NodeID, &udp.DialSpec{Address: "10.0.0.2:17002"}, &udp.LocalOptions{Socket: "udp_cli"})
	if err != nil {
		t.Fatalf("udp Connect: %v", err)
	}
	outPL, _, err := cliRT.EstablishOutbound(ctx, hostID.NodeID, "u1", raw, nil, "")
	if err != nil {
		t.Fatalf("EstablishOutbound: %v", err)
	}
	defer outPL.Carrier.Close()

	res := acceptAndConfirmAndVerifyExchange(t, ctx, outPL, acceptCh)
	defer res.pl.Carrier.Close()

	realToken := spyCliSock.token()
	if realToken == 0 || realToken == 0xFFFFFFFF {
		t.Fatalf("unexpected captured LinkToken %#x", realToken)
	}
	initialAddr := cliRawSock.EffectiveAddr()

	// Attacker socket attempts to hijack reply address and inject forged packets.
	atkSock, err := sim.ListenPacket(netip.MustParseAddrPort("198.51.100.66:33333"), nil)
	if err != nil {
		t.Fatalf("attacker ListenPacket: %v", err)
	}
	defer atkSock.Close()
	srvSimAddr := testsim.SimAddr{AddrPort: netip.MustParseAddrPort("10.0.0.2:17002")}

	sendSpoofBurst := func() {
		// 1. Real LinkToken + forged TRANSPORT frame (invalid AEAD tag)
		forgedTransport := make([]byte, 5+1+8+16+16)
		binary.BigEndian.PutUint32(forgedTransport[:4], realToken)
		forgedTransport[4] = 0x01 // DATA
		forgedTransport[5] = 0x04 // TRANSPORT
		binary.BigEndian.PutUint64(forgedTransport[6:14], 999)
		_, _ = atkSock.WriteTo(forgedTransport, srvSimAddr)

		// 2. Real LinkToken + garbage HS_INIT
		forgedHS := make([]byte, 5+42)
		binary.BigEndian.PutUint32(forgedHS[:4], realToken)
		forgedHS[4] = 0x01
		forgedHS[5] = 0x01
		_, _ = atkSock.WriteTo(forgedHS, srvSimAddr)

		// 3. Random fake LinkToken
		fakeTokPkt := make([]byte, 24)
		binary.BigEndian.PutUint32(fakeTokPkt[:4], realToken^0x12345678)
		fakeTokPkt[4] = 0x01
		_, _ = atkSock.WriteTo(fakeTokPkt, srvSimAddr)
	}

	sendSpoofBurst()
	time.Sleep(30 * time.Millisecond)

	// Attacker must receive NOTHING (responder did not hijack return address),
	// and legitimate client must still receive responder's reply at initialAddr.
	_ = atkSock.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	var atkBuf [256]byte
	if n, _, err := atkSock.ReadFrom(atkBuf[:]); err == nil && n > 0 {
		t.Fatalf("attacker received %d bytes; forged packet altered return address!", n)
	}

	ping1 := model.AcquireBuffer(5)
	copy(ping1.Bytes(), "PING1")
	if err := res.pl.Carrier.SendFrame(ctx, ping1); err != nil {
		t.Fatalf("responder SendFrame pre-rebind: %v", err)
	}
	got1, err := outPL.Carrier.RecvFrame(ctx)
	if err != nil || string(got1.Bytes()) != "PING1" {
		t.Fatalf("client failed to receive pre-rebind reply: (%v, %v)", got1, err)
	}
	got1.Release()

	// Trigger NAT RebindSource on client's PacketProfile while concurrently blasting spoofed packets!
	var stopFlood atomic.Bool
	var floodWG sync.WaitGroup
	floodWG.Add(1)
	go func() {
		defer floodWG.Done()
		for !stopFlood.Load() {
			sendSpoofBurst()
			time.Sleep(2 * time.Millisecond)
		}
	}()

	cliProf.Update(func(p *testsim.PacketProfile) {
		p.RebindSource = true
	})

	roamMsg := model.AcquireBuffer(11)
	copy(roamMsg.Bytes(), "ROAM_PACKET")
	if err := outPL.Carrier.SendFrame(ctx, roamMsg); err != nil {
		stopFlood.Store(true)
		floodWG.Wait()
		t.Fatalf("client SendFrame after RebindSource: %v", err)
	}

	reboundAddr := cliRawSock.EffectiveAddr()
	if reboundAddr == initialAddr {
		stopFlood.Store(true)
		floodWG.Wait()
		t.Fatalf("expected client EffectiveAddr to change on RebindSource, stayed %s", reboundAddr)
	}

	// Responder must receive ROAM_PACKET (ignoring any spoofed frames in the queue) and commit new origin.
	gotRoam, err := res.pl.Carrier.RecvFrame(ctx)
	if err != nil || string(gotRoam.Bytes()) != "ROAM_PACKET" {
		stopFlood.Store(true)
		floodWG.Wait()
		t.Fatalf("responder RecvFrame after rebind: (%v, %v)", gotRoam, err)
	}
	gotRoam.Release()

	// Send multiple replies from responder; all must arrive at the client's rebound socket, NOT attacker.
	for i := 0; i < 3; i++ {
		rb := model.AcquireBuffer(8)
		copy(rb.Bytes(), "ROAM_ACK")
		if err := res.pl.Carrier.SendFrame(ctx, rb); err != nil {
			stopFlood.Store(true)
			floodWG.Wait()
			t.Fatalf("responder SendFrame after rebind: %v", err)
		}
		ack, err := outPL.Carrier.RecvFrame(ctx)
		if err != nil || string(ack.Bytes()) != "ROAM_ACK" {
			stopFlood.Store(true)
			floodWG.Wait()
			t.Fatalf("client RecvFrame after rebind[%d]: (%v, %v)", i, ack, err)
		}
		ack.Release()
	}

	stopFlood.Store(true)
	floodWG.Wait()

	// Attacker still must never have received any application/reply packet.
	_ = atkSock.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	if n, _, err := atkSock.ReadFrom(atkBuf[:]); err == nil && n > 0 {
		t.Fatalf("attacker received %d bytes after rebind flood", n)
	}
}

func TestSuite4_UDPAntiDoSCookieMode(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sim := testsim.NewSimNetwork(testsim.WithSeed(405))
	hostID := newNoiseNodeIdentity(t, "dos-host", true)
	cliID := newNoiseNodeIdentity(t, "dos-cli", false)

	srvAuth := newNoiseAuth(t, "dos-srv", hostID.KeyPath, nil, []noiseauth.PeerEntry{cliID.Entry}, 4*time.Second)
	cliAuth := newNoiseAuth(t, "dos-cli", cliID.KeyPath, []noiseauth.PeerEntry{hostID.Entry}, nil, 4*time.Second)

	srvRT := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{ID: "dos-srv", Auth: srvAuth, ConfirmTimeout: 4 * time.Second})
	cliRT := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{ID: "dos-cli", Auth: cliAuth, ConfirmTimeout: 4 * time.Second})
	defer func() {
		_ = srvRT.Stop(context.Background())
		_ = cliRT.Stop(context.Background())
	}()

	srvSock, err := sim.ListenPacket(netip.MustParseAddrPort("10.0.0.2:17002"), nil)
	if err != nil {
		t.Fatalf("ListenPacket srv: %v", err)
	}
	srvShared, err := srvRT.AddPacketSocket("udp_srv", srvSock)
	if err != nil {
		t.Fatalf("AddPacketSocket srv: %v", err)
	}
	defer srvShared.Close()

	cliSock, err := sim.ListenPacket(netip.MustParseAddrPort("10.0.0.1:0"), nil)
	if err != nil {
		t.Fatalf("ListenPacket cli: %v", err)
	}
	cliShared, err := cliRT.AddPacketSocket("udp_cli", cliSock)
	if err != nil {
		t.Fatalf("AddPacketSocket cli: %v", err)
	}
	defer cliShared.Close()

	const pendingLimit = 4
	ln := udp.New()
	if err := ln.Provision(contract.ProvisionContext{InstanceID: "udp-dos-in"}, &udp.ListenerConfig{
		Socket:                "udp_srv",
		MaxDatagramBytes:      1232,
		PendingHandshakeTTL:   schema.Duration(5 * time.Second),
		PendingHandshakeLimit: pendingLimit,
	}); err != nil {
		t.Fatalf("udp Provision: %v", err)
	}
	ln.BindNetworkHost(srvRT.Host)

	var inboundCount atomic.Int32
	inboundEntered := make(chan struct{}, 32)
	acceptCh := make(chan acceptResult, 16)
	if err := ln.Listen(ctx, func(linkCtx context.Context, link contract.RawLink) {
		inboundCount.Add(1)
		inboundEntered <- struct{}{}
		pl, sess, err := srvRT.AcceptInbound(linkCtx, link, nil, nil)
		if err == nil {
			acceptCh <- acceptResult{pl: pl, sess: sess, err: nil}
		}
	}); err != nil {
		t.Fatalf("udp Listen: %v", err)
	}
	defer ln.Close()

	// Flood from 20 random spoofed tokens exceeding pending_handshake_limit (4).
	floodSock, err := sim.ListenPacket(netip.MustParseAddrPort("198.51.100.200:40000"), nil)
	if err != nil {
		t.Fatalf("flood ListenPacket: %v", err)
	}
	defer floodSock.Close()
	srvTarget := testsim.SimAddr{AddrPort: netip.MustParseAddrPort("10.0.0.2:17002")}

	const floodCount = 20
	for i := 0; i < floodCount; i++ {
		pkt := make([]byte, 32)
		binary.BigEndian.PutUint32(pkt[:4], uint32(0x50000001+i))
		pkt[4] = 0x01 // DATA
		copy(pkt[5:], []byte("JUNK_DOS_FLOOD_PKT"))
		if _, err := floodSock.WriteTo(pkt, srvTarget); err != nil {
			t.Fatalf("flood WriteTo[%d]: %v", i, err)
		}
	}

	// Wait for the pendingLimit (4) pending links to enter the inbound handler.
	for i := 0; i < pendingLimit; i++ {
		select {
		case <-inboundEntered:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for pending link %d/%d", i+1, pendingLimit)
		}
	}

	// Verify stateless COOKIE_CHALLENGE (0x02, length 21) responses are issued for packets beyond pendingLimit.
	challenges := 0
	_ = floodSock.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	var rbuf [128]byte
	for challenges < floodCount-pendingLimit {
		n, _, err := floodSock.ReadFrom(rbuf[:])
		if err != nil {
			break
		}
		if n == 21 && rbuf[4] == 0x02 {
			challenges++
		}
	}
	if challenges < floodCount-pendingLimit {
		t.Fatalf("got %d COOKIE_CHALLENGE packets, expected at least %d", challenges, floodCount-pendingLimit)
	}

	// Ensure handler was only invoked for pendingLimit (4) links, proving bounded pending state!
	if got := inboundCount.Load(); got != pendingLimit {
		t.Fatalf("inbound handler invoked %d times during DoS flood, want bounded %d", got, pendingLimit)
	}

	// Legitimate client must still complete handshake via COOKIE_CHALLENGE -> DATA_WITH_COOKIE.
	dialer := udp.New()
	dialer.BindNetworkHost(cliRT.Host)
	conn, _ := dialer.Connector(udp.PluginType)

	raw, err := conn.Connect(ctx, hostID.NodeID, &udp.DialSpec{Address: "10.0.0.2:17002"}, &udp.LocalOptions{Socket: "udp_cli"})
	if err != nil {
		t.Fatalf("legit udp Connect: %v", err)
	}
	outPL, _, err := cliRT.EstablishOutbound(ctx, hostID.NodeID, "legit", raw, nil, "")
	if err != nil {
		t.Fatalf("legit EstablishOutbound under DoS cookie mode: %v", err)
	}
	defer outPL.Carrier.Close()

	// Send confirmation and verify bidirectional encrypted exchange succeeds.
	b := model.AcquireBuffer(9)
	copy(b.Bytes(), "LEGIT_OK!")
	if err := outPL.Carrier.SendFrame(ctx, b); err != nil {
		t.Fatalf("legit SendFrame confirm: %v", err)
	}

	select {
	case res := <-acceptCh:
		if res.err != nil {
			t.Fatalf("legit AcceptInbound failed: %v", res.err)
		}
		defer res.pl.Carrier.Close()
		got, err := res.pl.Carrier.RecvFrame(ctx)
		if err != nil || !bytes.Equal(got.Bytes(), []byte("LEGIT_OK!")) {
			t.Fatalf("legit RecvFrame = (%v, %v)", got, err)
		}
		got.Release()
	case <-ctx.Done():
		t.Fatal("timed out waiting for legitimate client under cookie mode")
	}
}
