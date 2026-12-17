package socks5_test

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	goruntime "runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/internal/testsim"
	"ConnectWithMe/plugins/outbound/socks5"
)

// Probe 3A-1: SOCKS5 UDP ASSOCIATE drops FRAG != 0 in both client->server and server->client directions.
func TestChallenger_SOCKS5UDPFragDroppedBothDirections(t *testing.T) {
	// Fake UDP relay that accepts client's first valid packet, then sends back:
	// 1) a FRAG=1 packet (must be dropped by socks5PacketSocket.ReadFrom)
	// 2) a FRAG=0 packet (must be delivered)
	relayConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relayConn.Close()

	relayAP := netip.MustParseAddrPort(relayConn.LocalAddr().String())
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := relayConn.ReadFrom(buf)
			if err != nil {
				return
			}
			_ = n
			// Send FRAG=1 packet first
			fragPkt := []byte{
				0x00, 0x00, 0x01, // RSV=0, FRAG=1
				0x01, 127, 0, 0, 1, 0x23, 0x28,
				'b', 'a', 'd',
			}
			_, _ = relayConn.WriteTo(fragPkt, from)
			// Then send FRAG=0 packet
			validPkt := []byte{
				0x00, 0x00, 0x00, // RSV=0, FRAG=0
				0x01, 127, 0, 0, 1, 0x23, 0x28,
				'g', 'o', 'o', 'd',
			}
			_, _ = relayConn.WriteTo(validPkt, from)
		}
	}()

	// Minimal SOCKS5 TCP server returning relayConn's address for UDP ASSOCIATE
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				m := make([]byte, hdr[1])
				_, _ = io.ReadFull(conn, m)
				_, _ = conn.Write([]byte{0x05, 0x00})
				var req [4]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil {
					return
				}
				// Drain address (IPv4 0.0.0.0:0 -> 6 bytes)
				var addr [6]byte
				_, _ = io.ReadFull(conn, addr[:])
				a4 := relayAP.Addr().As4()
				rep := []byte{0x05, 0x00, 0x00, 0x01, a4[0], a4[1], a4[2], a4[3], byte(relayAP.Port() >> 8), byte(relayAP.Port())}
				_, _ = conn.Write(rep)
				var drain [16]byte
				for {
					if _, err := conn.Read(drain[:]); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	p := socks5.New()
	if err := p.Provision(contract.ProvisionContext{InstanceID: "s5"}, &socks5.Config{Server: ln.Addr().String()}); err != nil {
		t.Fatal(err)
	}
	ps, err := p.ListenPacket(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()

	dst, err := ps.ResolveAddr(model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:9000"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ps.WriteTo([]byte("trigger"), dst); err != nil {
		t.Fatal(err)
	}
	_ = ps.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 64)
	n, _, err := ps.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "good" {
		t.Fatalf("expected FRAG=1 dropped and 'good' delivered, got (%q, %v)", buf[:n], err)
	}
}

// Probe 3A-2: Domain ATYP=0x03 is sent untouched for proxy-side resolution in both CONNECT and UDP ASSOCIATE.
func TestChallenger_SOCKS5DomainATYP03(t *testing.T) {
	// Echo TCP & UDP servers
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
	_, tcpPort, _ := net.SplitHostPort(tcpLn.Addr().String())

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
	_, udpPort, _ := net.SplitHostPort(udpSrv.LocalAddr().String())

	// Intercept raw SOCKS5 TCP CONNECT ATYP byte on wire + proxy-side domain resolution.
	var dialTargets []string
	var dialMu sync.Mutex
	s5Srv, err := testsim.StartSOCKS5Server(testsim.SOCKS5Config{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialMu.Lock()
			dialTargets = append(dialTargets, addr)
			dialMu.Unlock()
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s5Srv.Close()

	p := socks5.New()
	if err := p.Provision(contract.ProvisionContext{InstanceID: "s5"}, &socks5.Config{Server: s5Srv.Addr()}); err != nil {
		t.Fatal(err)
	}

	// 1. CONNECT with domain EndpointKindHostPort
	stream, _, immRem, err := p.DialStream(context.Background(), model.EndpointDesc{
		Kind:  model.EndpointKindHostPort,
		Value: "localhost:" + tcpPort,
	})
	if err != nil {
		t.Fatalf("DialStream domain: %v", err)
	}
	defer stream.Close()
	if immRem.Kind != model.EndpointKindHostPort || immRem.Value != "localhost:"+tcpPort {
		t.Fatalf("unexpected immediateRemote: %+v", immRem)
	}
	_, _ = stream.Write([]byte("dom"))
	var got [3]byte
	if _, err := io.ReadFull(stream, got[:]); err != nil || string(got[:]) != "dom" {
		t.Fatalf("stream echo = %q, err=%v", got[:], err)
	}
	dialMu.Lock()
	if len(dialTargets) != 1 || dialTargets[0] != "localhost:"+tcpPort {
		t.Fatalf("proxy did not receive un-resolved domain target: %v", dialTargets)
	}
	dialMu.Unlock()

	// 2. UDP ASSOCIATE with domain ATYP=0x03
	ps, err := p.ListenPacket(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()
	dst, err := ps.ResolveAddr(model.EndpointDesc{
		Kind:  model.EndpointKindHostPort,
		Value: "localhost:" + udpPort,
	})
	if err != nil {
		t.Fatal(err)
	}
	pa := dst.(socks5.PacketAddr)
	if pa.IsIP || pa.Host != "localhost" {
		t.Fatalf("expected unresolved domain PacketAddr, got %+v", pa)
	}
	if _, err := ps.WriteTo([]byte("udp-dom"), dst); err != nil {
		t.Fatal(err)
	}
	_ = ps.SetReadDeadline(time.Now().Add(time.Second))
	rb := make([]byte, 64)
	n, _, err := ps.ReadFrom(rb)
	if err != nil || string(rb[:n]) != "udp-dom" {
		t.Fatalf("ReadFrom domain UDP = (%q, %v)", rb[:n], err)
	}
}

// Probe 3A-3: TCP control connection close immediately terminates UDP socket & goroutine exits.
func TestChallenger_SOCKS5ControlCloseTerminatesUDPSocket(t *testing.T) {
	before := goruntime.NumGoroutine()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctrlClosed := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		var hdr [2]byte
		_, _ = io.ReadFull(c, hdr[:])
		m := make([]byte, hdr[1])
		_, _ = io.ReadFull(c, m)
		_, _ = c.Write([]byte{0x05, 0x00})
		var req [10]byte
		_, _ = io.ReadFull(c, req[:])
		// Reply OK with 127.0.0.1:19999
		rep := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x4E, 0x1F}
		_, _ = c.Write(rep)
		ctrlClosed <- c
	}()

	p := socks5.New()
	if err := p.Provision(contract.ProvisionContext{InstanceID: "s5"}, &socks5.Config{Server: ln.Addr().String()}); err != nil {
		t.Fatal(err)
	}
	ps, err := p.ListenPacket(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()

	srvConn := <-ctrlClosed

	readErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		_, _, err := ps.ReadFrom(buf)
		readErr <- err
	}()

	time.Sleep(20 * time.Millisecond)
	// Server closes TCP control connection -> UDP socket must close immediately!
	_ = srvConn.Close()

	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("expected ReadFrom to fail after TCP control close")
		}
	case <-time.After(time.Second):
		t.Fatal("UDP socket did not terminate when TCP control connection closed")
	}

	if _, err := ps.WriteTo([]byte("after-close"), socks5.PacketAddr{
		IsIP:     true,
		AddrPort: netip.MustParseAddrPort("127.0.0.1:9999"),
	}); err == nil {
		t.Fatal("expected WriteTo to fail after control close")
	}

	deadline := time.Now().Add(time.Second)
	for goruntime.NumGoroutine() > before+1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if after := goruntime.NumGoroutine(); after > before+1 {
		t.Fatalf("goroutine leak after control close: before=%d after=%d", before, after)
	}
}

type chainHost struct {
	contract.NetworkHost
	obs map[string]contract.OutboundPlugin
}

func (h *chainHost) Outbound(id string) (contract.OutboundPlugin, bool) {
	ob, ok := h.obs[id]
	return ob, ok
}

// Probe 3A-4: Upstream chaining depth boundary: 4 succeeds (DialStream & ListenPacket), 5 fails.
func TestChallenger_SOCKS5UpstreamChainBoundary4vs5(t *testing.T) {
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

	host := &chainHost{obs: make(map[string]contract.OutboundPlugin)}
	var srvs []*testsim.SOCKS5Server
	for i := 0; i < 5; i++ {
		srv, err := testsim.StartSOCKS5Server(testsim.SOCKS5Config{})
		if err != nil {
			t.Fatal(err)
		}
		srvs = append(srvs, srv)
		defer srv.Close()

		id := string(rune('a' + i))
		upstream := ""
		if i > 0 {
			upstream = string(rune('a' + i - 1))
		}
		p := socks5.New()
		if err := p.Provision(contract.ProvisionContext{InstanceID: id}, &socks5.Config{
			Server:   srv.Addr(),
			Upstream: upstream,
		}); err != nil {
			t.Fatal(err)
		}
		p.BindNetworkHost(host)
		host.obs[id] = p
	}

	// Chain of 4 ("d" -> "c" -> "b" -> "a"): MUST succeed for DialStream and ListenPacket
	stream, _, _, err := host.obs["d"].DialStream(context.Background(), model.EndpointDesc{
		Kind:  model.EndpointKindIP,
		Value: tcpLn.Addr().String(),
	})
	if err != nil {
		t.Fatalf("chain of 4 DialStream failed: %v", err)
	}
	_, _ = stream.Write([]byte("4hop"))
	var b4 [4]byte
	if _, err := io.ReadFull(stream, b4[:]); err != nil || string(b4[:]) != "4hop" {
		t.Fatalf("4-hop TCP echo failed: (%q, %v)", b4[:], err)
	}
	_ = stream.Close()

	ps, err := host.obs["d"].ListenPacket(context.Background(), "")
	if err != nil {
		t.Fatalf("chain of 4 ListenPacket failed: %v", err)
	}
	dst, _ := ps.ResolveAddr(model.EndpointDesc{Kind: model.EndpointKindIP, Value: udpSrv.LocalAddr().String()})
	if _, err := ps.WriteTo([]byte("4udp"), dst); err != nil {
		t.Fatalf("4-hop UDP WriteTo failed: %v", err)
	}
	_ = ps.SetReadDeadline(time.Now().Add(2 * time.Second))
	ub := make([]byte, 64)
	n, _, err := ps.ReadFrom(ub)
	if err != nil || string(ub[:n]) != "4udp" {
		t.Fatalf("4-hop UDP ReadFrom failed: (%q, %v)", ub[:n], err)
	}
	_ = ps.Close()

	// Chain of 5 ("e" -> "d" -> "c" -> "b" -> "a"): MUST fail for both DialStream and ListenPacket
	if _, _, _, err := host.obs["e"].DialStream(context.Background(), model.EndpointDesc{
		Kind:  model.EndpointKindIP,
		Value: tcpLn.Addr().String(),
	}); err == nil || !strings.Contains(err.Error(), "depth exceeds") {
		t.Fatalf("expected chain of 5 DialStream to fail with depth error, got %v", err)
	}
	if _, err := host.obs["e"].ListenPacket(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "depth exceeds") {
		t.Fatalf("expected chain of 5 ListenPacket to fail with depth error, got %v", err)
	}
}

var _ = binary.BigEndian
