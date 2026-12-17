package testsim_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/model"
	"ConnectWithMe/internal/testsim"
)

func TestSimClockOrderAndTickers(t *testing.T) {
	start := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	clk := testsim.NewSimClock(start)

	var order []string
	var mu sync.Mutex
	record := func(s string) {
		mu.Lock()
		order = append(order, s)
		mu.Unlock()
	}

	t1 := clk.NewTimer(50 * time.Millisecond)
	t2 := clk.NewTimer(20 * time.Millisecond)
	t3 := clk.NewTimer(100 * time.Millisecond)
	t3.Stop()

	tk := clk.NewTicker(30 * time.Millisecond)
	defer tk.Stop()

	clk.AfterFunc(25*time.Millisecond, func() {
		record("afterfunc-25")
	})

	clk.Advance(100 * time.Millisecond)
	if got := clk.Now(); !got.Equal(start.Add(100 * time.Millisecond)) {
		t.Fatalf("Now() = %v, want %v", got, start.Add(100*time.Millisecond))
	}

	select {
	case <-t2.C:
	default:
		t.Fatal("t2 should have fired")
	}
	select {
	case <-t1.C:
	default:
		t.Fatal("t1 should have fired")
	}
	select {
	case <-t3.C:
		t.Fatal("stopped t3 should not have fired")
	default:
	}

	// Ticker had buffered 1 tick per Advance step if unconsumed; verify Reset works.
	select {
	case <-tk.C:
	default:
		t.Fatal("ticker should have fired")
	}

	// Test deterministic chronological stepping for ticker.
	tk2 := clk.NewTicker(25 * time.Millisecond)
	defer tk2.Stop()
	for i := 1; i <= 3; i++ {
		clk.Advance(25 * time.Millisecond)
		select {
		case got := <-tk2.C:
			want := start.Add(100*time.Millisecond + time.Duration(i)*25*time.Millisecond)
			if !got.Equal(want) {
				t.Fatalf("tick %d time = %v, want %v", i, got, want)
			}
		default:
			t.Fatalf("tick %d did not fire", i)
		}
	}

	mu.Lock()
	if len(order) != 1 || order[0] != "afterfunc-25" {
		t.Fatalf("unexpected AfterFunc order: %v", order)
	}
	mu.Unlock()
}

func TestPacketProfileImpairmentsAndRebind(t *testing.T) {
	netw := testsim.NewSimNetwork(testsim.WithSeed(42))
	profA := testsim.NewAtomicPacketProfile(testsim.PacketProfile{
		MaxDatagram: 100,
	})
	obA := netw.NewOutbound("a", netip.MustParseAddr("10.0.0.1"))
	obA.SetPacketProfile(profA)
	obB := netw.NewOutbound("b", netip.MustParseAddr("10.0.0.2"))

	ctx := context.Background()
	sockA, err := obA.ListenPacket(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	defer sockA.Close()

	sockB, err := obB.ListenPacket(ctx, "10.0.0.2:17002")
	if err != nil {
		t.Fatal(err)
	}
	defer sockB.Close()

	addrB, err := sockA.ResolveAddr(sockB.LocalEndpoint())
	if err != nil {
		t.Fatal(err)
	}

	// 1. Exceed MaxDatagram -> dropped silently
	if _, err := sockA.WriteTo(make([]byte, 101), addrB); err != nil {
		t.Fatal(err)
	}
	if got := netw.Stats().Snapshot().PacketsDroppedMTU; got != 1 {
		t.Fatalf("PacketsDroppedMTU = %d, want 1", got)
	}

	// 2. Normal packet -> delivered
	if _, err := sockA.WriteTo([]byte("hello"), addrB); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 256)
	_ = sockB.SetReadDeadline(time.Now().Add(time.Second))
	n, from1, err := sockB.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "hello" {
		t.Fatalf("ReadFrom = (%q, %v), want hello", buf[:n], err)
	}

	// 3. RebindSource -> next packet comes from a new source address
	profA.Update(func(p *testsim.PacketProfile) {
		p.RebindSource = true
	})
	if _, err := sockA.WriteTo([]byte("roamed"), addrB); err != nil {
		t.Fatal(err)
	}
	_ = sockB.SetReadDeadline(time.Now().Add(time.Second))
	n, from2, err := sockB.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "roamed" {
		t.Fatalf("ReadFrom roamed = (%q, %v)", buf[:n], err)
	}
	if from1.String() == from2.String() {
		t.Fatalf("expected source address to change on RebindSource, both %s", from1.String())
	}

	// Reply to new address reaches sockA.
	if _, err := sockB.WriteTo([]byte("ack"), from2); err != nil {
		t.Fatal(err)
	}
	_ = sockA.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err = sockA.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "ack" {
		t.Fatalf("sockA ReadFrom = (%q, %v), want ack", buf[:n], err)
	}

	// 4. Blackhole -> dropped
	profA.Update(func(p *testsim.PacketProfile) {
		p.Blackhole = true
	})
	if _, err := sockA.WriteTo([]byte("lost"), addrB); err != nil {
		t.Fatal(err)
	}
	if got := netw.Stats().Snapshot().PacketsDroppedBlackhole; got != 1 {
		t.Fatalf("PacketsDroppedBlackhole = %d, want 1", got)
	}

	// 5. Bandwidth tail drop (BDP * 2)
	profA.Set(testsim.PacketProfile{
		BaseLatency:  10 * time.Millisecond,
		BandwidthBps: 8000, // 1000 B/s -> RTT 20ms -> BDP=20B, floored to 64KiB queue
	})
	big := make([]byte, 1200)
	for i := 0; i < 80; i++ { // 96 KB burst > 64 KiB queue
		_, _ = sockA.WriteTo(big, addrB)
	}
	if got := netw.Stats().Snapshot().PacketsDroppedQueue; got == 0 {
		t.Fatal("expected queue tail drops under bandwidth saturation")
	}
}

func TestStreamProfileBlackholeAndFIFO(t *testing.T) {
	netw := testsim.NewSimNetwork(testsim.WithSeed(7))
	prof := testsim.NewAtomicStreamProfile(testsim.StreamProfile{
		BaseLatency: 5 * time.Millisecond,
		StallProb:   0.5,
		StallFor:    15 * time.Millisecond,
	})
	ln, err := netw.ListenStream(netip.MustParseAddrPort("10.0.0.2:9000"), prof)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ob := netw.NewOutbound("client", netip.MustParseAddr("10.0.0.1"))
	ob.SetStreamProfile(prof)

	ctx := context.Background()
	cStream, _, _, err := ob.DialStream(ctx, model.EndpointDesc{
		Kind:  model.EndpointKindIP,
		Value: ln.Addr().String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cStream.Close()

	sStream, _, _, err := ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer sStream.Close()

	// Enable Blackhole, write data, confirm read blocks, then disable Blackhole and verify FIFO intact.
	prof.Update(func(p *testsim.StreamProfile) {
		p.Blackhole = true
	})

	msg1 := []byte("first-segment-")
	msg2 := []byte("second-segment")
	if _, err := cStream.Write(msg1); err != nil {
		t.Fatal(err)
	}
	if _, err := cStream.Write(msg2); err != nil {
		t.Fatal(err)
	}

	_ = sStream.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	tmp := make([]byte, 64)
	if _, err := sStream.Read(tmp); err == nil {
		t.Fatal("expected deadline error while stream is blackholed")
	}

	prof.Update(func(p *testsim.StreamProfile) {
		p.Blackhole = false
	})

	_ = sStream.SetReadDeadline(time.Now().Add(2 * time.Second))
	want := append(append([]byte(nil), msg1...), msg2...)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(sStream, got); err != nil {
		t.Fatalf("ReadFull after blackhole recovery failed: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestSOCKS5ServerConnectAndUDPAssociate(t *testing.T) {
	// Echo TCP server
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Echo UDP server
	udpSrv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpSrv.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := udpSrv.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpSrv.WriteTo(buf[:n], from)
		}
	}()

	srv, err := testsim.StartSOCKS5Server(testsim.SOCKS5Config{
		Username: "alice",
		Password: "secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Test CONNECT via raw SOCKS5 handshake
	c, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte{0x05, 0x01, 0x02})
	var mresp [2]byte
	if _, err := io.ReadFull(c, mresp[:]); err != nil || mresp != [2]byte{0x05, 0x02} {
		t.Fatalf("method resp = %v, err = %v", mresp, err)
	}
	// Auth
	authReq := []byte{0x01, 5, 'a', 'l', 'i', 'c', 'e', 6, 's', 'e', 'c', 'r', 'e', 't'}
	_, _ = c.Write(authReq)
	var aresp [2]byte
	if _, err := io.ReadFull(c, aresp[:]); err != nil || aresp != [2]byte{0x01, 0x00} {
		t.Fatalf("auth resp = %v, err = %v", aresp, err)
	}
	// CONNECT to tcpLn
	tap := netip.MustParseAddrPort(tcpLn.Addr().String())
	a4 := tap.Addr().As4()
	creq := []byte{0x05, 0x01, 0x00, 0x01, a4[0], a4[1], a4[2], a4[3], byte(tap.Port() >> 8), byte(tap.Port())}
	_, _ = c.Write(creq)
	var crep [10]byte
	if _, err := io.ReadFull(c, crep[:]); err != nil || crep[1] != 0x00 {
		t.Fatalf("connect resp = %v, err = %v", crep, err)
	}
	_, _ = c.Write([]byte("ping"))
	var echo [4]byte
	if _, err := io.ReadFull(c, echo[:]); err != nil || string(echo[:]) != "ping" {
		t.Fatalf("tcp echo = %q, err = %v", echo[:], err)
	}

	// Test UDP ASSOCIATE
	uc, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	_, _ = uc.Write([]byte{0x05, 0x01, 0x02})
	_, _ = io.ReadFull(uc, mresp[:])
	_, _ = uc.Write(authReq)
	_, _ = io.ReadFull(uc, aresp[:])
	_, _ = uc.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	var urep [10]byte
	if _, err := io.ReadFull(uc, urep[:]); err != nil || urep[1] != 0x00 {
		t.Fatalf("udp assoc resp = %v, err = %v", urep, err)
	}
	relayPort := binary.BigEndian.Uint16(urep[8:10])
	relayIP := netip.AddrFrom4([4]byte(urep[4:8]))
	relayAddr := &net.UDPAddr{IP: relayIP.AsSlice(), Port: int(relayPort)}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	uap := netip.MustParseAddrPort(udpSrv.LocalAddr().String())
	ua4 := uap.Addr().As4()
	pkt := append([]byte{0x00, 0x00, 0x00, 0x01, ua4[0], ua4[1], ua4[2], ua4[3], byte(uap.Port() >> 8), byte(uap.Port())}, []byte("udp-ping")...)
	if _, err := pc.WriteTo(pkt, relayAddr); err != nil {
		t.Fatal(err)
	}
	// Also send a fragmented packet (FRAG=1) and ensure it's dropped.
	fragPkt := append([]byte{0x00, 0x00, 0x01, 0x01, ua4[0], ua4[1], ua4[2], ua4[3], byte(uap.Port() >> 8), byte(uap.Port())}, []byte("frag")...)
	_, _ = pc.WriteTo(fragPkt, relayAddr)

	rbuf := make([]byte, 256)
	_ = pc.SetReadDeadline(time.Now().Add(time.Second))
	rn, _, err := pc.ReadFrom(rbuf)
	if err != nil {
		t.Fatal(err)
	}
	if string(rbuf[10:rn]) != "udp-ping" {
		t.Fatalf("udp echo = %q, want udp-ping", rbuf[10:rn])
	}
	if srv.Stats().DroppedFrags.Load() != 1 {
		t.Fatalf("DroppedFrags = %d, want 1", srv.Stats().DroppedFrags.Load())
	}
}
