package acceptance_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"strings"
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
	"ConnectWithMe/plugins/outbound/socks5"
	"ConnectWithMe/plugins/transport/tcp"
	"ConnectWithMe/plugins/transport/udp"
)

func newSOCKS5Outbound(t *testing.T, netID model.NetworkID, serverAddr, user, pass string) *socks5.Plugin {
	t.Helper()
	ob := socks5.New()
	err := ob.Provision(contract.ProvisionContext{
		Context:    context.Background(),
		NetworkID:  netID,
		InstanceID: "socks5",
	}, &socks5.Config{
		Server:         serverAddr,
		Username:       user,
		Password:       schema.SecretString(pass),
		ConnectTimeout: schema.Duration(3 * time.Second),
	})
	if err != nil {
		t.Fatalf("socks5 Provision: %v", err)
	}
	return ob
}

func makeSTUNBindingPacket(txID [12]byte) []byte {
	// RFC 5389 STUN Binding Request: Type=0x0001, Length=0x0000, MagicCookie=0x2112A442, TxID[12]
	pkt := make([]byte, 20)
	binary.BigEndian.PutUint16(pkt[0:2], 0x0001)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0000)
	binary.BigEndian.PutUint32(pkt[4:8], 0x2112A442)
	copy(pkt[8:20], txID[:])
	return pkt
}

func TestSuite10_SOCKS5_TCPAndUDPAssociate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	socksSrv, err := testsim.StartSOCKS5Server(testsim.SOCKS5Config{
		Username: "cwm",
		Password: "secret",
	})
	if err != nil {
		t.Fatalf("StartSOCKS5Server: %v", err)
	}
	defer socksSrv.Close()

	hostID := newNoiseNodeIdentity(t, "s10-host", true)
	cliID := newNoiseNodeIdentity(t, "s10-cli", false)

	srvAuth := newNoiseAuth(t, "srv", hostID.KeyPath, nil, []noiseauth.PeerEntry{cliID.Entry}, 3*time.Second)
	cliAuth := newNoiseAuth(t, "cli", cliID.KeyPath, []noiseauth.PeerEntry{hostID.Entry}, nil, 3*time.Second)

	srvRT := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{ID: "srv", Auth: srvAuth, ConfirmTimeout: 3 * time.Second})
	cliRT := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{ID: "cli", Auth: cliAuth, ConfirmTimeout: 3 * time.Second})
	defer srvRT.Stop(context.Background())
	defer cliRT.Stop(context.Background())

	srvDirect := newDirectOutbound(t, "srv")
	srvRT.AddOutbound("direct", srvDirect)

	cliSocks := newSOCKS5Outbound(t, "cli", socksSrv.Addr(), "cwm", "secret")
	cliRT.AddOutbound("socks5", cliSocks)

	t.Run("transport.tcp over SOCKS5 CONNECT", func(t *testing.T) {
		tcpLn := tcp.New()
		if err := tcpLn.Provision(contract.ProvisionContext{InstanceID: "s10-tcp-in"}, &tcp.ListenerConfig{Listen: "127.0.0.1:0"}); err != nil {
			t.Fatalf("tcp Provision: %v", err)
		}
		tcpLn.BindNetworkHost(srvRT.Host)
		acceptCh := make(chan acceptResult, 2)
		if err := tcpLn.Listen(ctx, func(lCtx context.Context, link contract.RawLink) {
			pl, sess, err := srvRT.AcceptInbound(lCtx, link, nil, nil)
			acceptCh <- acceptResult{pl: pl, sess: sess, err: err}
		}); err != nil {
			t.Fatalf("tcp Listen: %v", err)
		}
		defer tcpLn.Close()

		tcpDialer := tcp.New()
		tcpDialer.BindNetworkHost(cliRT.Host)
		conn, _ := tcpDialer.Connector(tcp.PluginType)

		raw, err := conn.Connect(ctx, hostID.NodeID, &tcp.DialSpec{Address: tcpLn.Addr().String()}, &tcp.LocalOptions{
			CommonLocalOptions: contract.CommonLocalOptions{Outbound: "socks5"},
		})
		if err != nil {
			t.Fatalf("tcp Connect via SOCKS5: %v", err)
		}
		if via := raw.Meta().ImmediateRemote().Attributes["via_outbound"]; via != "socks5" {
			t.Fatalf("via_outbound = %q, want socks5", via)
		}

		outPL, _, err := cliRT.EstablishOutbound(ctx, hostID.NodeID, "socks-tcp", raw, nil, "")
		if err != nil {
			t.Fatalf("EstablishOutbound TCP via SOCKS5: %v", err)
		}
		defer outPL.Carrier.Close()

		res := acceptAndConfirmAndVerifyExchange(t, ctx, outPL, acceptCh)
		defer res.pl.Carrier.Close()

		if socksSrv.Stats().ConnectCount.Load() < 1 {
			t.Fatalf("expected SOCKS5 ConnectCount >= 1, got %d", socksSrv.Stats().ConnectCount.Load())
		}
	})

	t.Run("transport.udp over SOCKS5 UDP ASSOCIATE", func(t *testing.T) {
		srvRawSock, err := srvDirect.ListenPacket(ctx, "127.0.0.1:0")
		if err != nil {
			t.Fatalf("srv ListenPacket: %v", err)
		}
		srvShared, err := srvRT.AddPacketSocket("udp_srv", srvRawSock)
		if err != nil {
			t.Fatalf("AddPacketSocket srv: %v", err)
		}
		defer srvShared.Close()

		udpLn := udp.New()
		if err := udpLn.Provision(contract.ProvisionContext{InstanceID: "s10-udp-in"}, &udp.ListenerConfig{
			Socket: "udp_srv",
		}); err != nil {
			t.Fatalf("udp Provision: %v", err)
		}
		udpLn.BindNetworkHost(srvRT.Host)
		acceptCh := make(chan acceptResult, 2)
		if err := udpLn.Listen(ctx, func(lCtx context.Context, link contract.RawLink) {
			pl, sess, err := srvRT.AcceptInbound(lCtx, link, nil, nil)
			acceptCh <- acceptResult{pl: pl, sess: sess, err: err}
		}); err != nil {
			t.Fatalf("udp Listen: %v", err)
		}
		defer udpLn.Close()

		// Create client SharedPacketSocket backed by outbound.socks5 UDP ASSOCIATE!
		cliPktSock, err := cliSocks.ListenPacket(ctx, "127.0.0.1:0")
		if err != nil {
			t.Fatalf("cliSocks.ListenPacket: %v", err)
		}
		cliShared, err := cliRT.AddPacketSocket("udp_socks5", cliPktSock)
		if err != nil {
			t.Fatalf("AddPacketSocket cli_socks5: %v", err)
		}
		defer cliShared.Close()

		udpDialer := udp.New()
		udpDialer.BindNetworkHost(cliRT.Host)
		conn, _ := udpDialer.Connector(udp.PluginType)

		raw, err := conn.Connect(ctx, hostID.NodeID, &udp.DialSpec{Address: srvShared.LocalEndpoint().Value}, &udp.LocalOptions{
			Socket: "udp_socks5",
		})
		if err != nil {
			t.Fatalf("udp Connect via SOCKS5: %v", err)
		}

		outPL, _, err := cliRT.EstablishOutbound(ctx, hostID.NodeID, "socks-udp", raw, nil, "")
		if err != nil {
			t.Fatalf("EstablishOutbound UDP via SOCKS5: %v", err)
		}
		defer outPL.Carrier.Close()

		res := acceptAndConfirmAndVerifyExchange(t, ctx, outPL, acceptCh)
		defer res.pl.Carrier.Close()

		// Verify STUN consumer coexists on the SOCKS5-backed SharedPacketSocket too.
		stunMatch := func(pkt []byte, _ contract.PacketAddr) bool {
			return len(pkt) >= 20 && binary.BigEndian.Uint32(pkt[4:8]) == 0x2112A442
		}
		srvStun, err := srvShared.Subscribe("stun", 10, stunMatch)
		if err != nil {
			t.Fatalf("srvShared.Subscribe stun: %v", err)
		}
		defer srvStun.Close()
		cliStun, err := cliShared.Subscribe("stun", 10, stunMatch)
		if err != nil {
			t.Fatalf("cliShared.Subscribe stun: %v", err)
		}
		defer cliStun.Close()

		srvTarget, err := cliShared.ResolveAddr(srvShared.LocalEndpoint())
		if err != nil {
			t.Fatalf("cliShared.ResolveAddr: %v", err)
		}
		var txID [12]byte
		txID[0] = 0x42
		stunReq := makeSTUNBindingPacket(txID)
		if _, err := cliStun.WriteTo(stunReq, srvTarget); err != nil {
			t.Fatalf("cliStun.WriteTo over SOCKS5: %v", err)
		}
		var sbuf [64]byte
		n, from, err := srvStun.ReadFrom(sbuf[:])
		if err != nil || !bytes.Equal(sbuf[:n], stunReq) {
			t.Fatalf("srvStun.ReadFrom over SOCKS5: n=%d err=%v", n, err)
		}
		if _, err := srvStun.WriteTo(sbuf[:n], from); err != nil {
			t.Fatalf("srvStun.WriteTo over SOCKS5: %v", err)
		}
		n2, _, err := cliStun.ReadFrom(sbuf[:])
		if err != nil || !bytes.Equal(sbuf[:n2], stunReq) {
			t.Fatalf("cliStun.ReadFrom over SOCKS5: n=%d err=%v", n2, err)
		}

		if socksSrv.Stats().UDPAssociateCount.Load() < 1 || socksSrv.Stats().UDPRelayedPackets.Load() < 2 {
			t.Fatalf("unexpected SOCKS5 UDP stats: assoc=%d pkts=%d",
				socksSrv.Stats().UDPAssociateCount.Load(), socksSrv.Stats().UDPRelayedPackets.Load())
		}
	})

	t.Run("DisableUDP server rejects UDP ASSOCIATE with clear error", func(t *testing.T) {
		noUDPSrv, err := testsim.StartSOCKS5Server(testsim.SOCKS5Config{DisableUDP: true})
		if err != nil {
			t.Fatalf("StartSOCKS5Server DisableUDP: %v", err)
		}
		defer noUDPSrv.Close()

		ob := newSOCKS5Outbound(t, "noudp", noUDPSrv.Addr(), "", "")
		_, err = ob.ListenPacket(ctx, "127.0.0.1:0")
		if err == nil || !strings.Contains(err.Error(), "udp associate not supported") {
			t.Fatalf("expected 'udp associate not supported' error, got %v", err)
		}
	})
}

func TestSuite10_SharedPacketSocket_STUNAndPrimeDrop(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	hostID := newNoiseNodeIdentity(t, "s10-demux-host", true)
	cliID := newNoiseNodeIdentity(t, "s10-demux-cli", false)

	srvAuth := newNoiseAuth(t, "srv", hostID.KeyPath, nil, []noiseauth.PeerEntry{cliID.Entry}, 3*time.Second)
	cliAuth := newNoiseAuth(t, "cli", cliID.KeyPath, []noiseauth.PeerEntry{hostID.Entry}, nil, 3*time.Second)

	srvRT := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{ID: "srv", Auth: srvAuth, ConfirmTimeout: 3 * time.Second})
	cliRT := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{ID: "cli", Auth: cliAuth, ConfirmTimeout: 3 * time.Second})
	defer srvRT.Stop(context.Background())
	defer cliRT.Stop(context.Background())

	srvDirect := newDirectOutbound(t, "srv")
	cliDirect := newDirectOutbound(t, "cli")

	srvRawSock, err := srvDirect.ListenPacket(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("srv ListenPacket: %v", err)
	}
	srvShared, err := srvRT.AddPacketSocket("udp_srv", srvRawSock)
	if err != nil {
		t.Fatalf("AddPacketSocket srv: %v", err)
	}
	defer srvShared.Close()

	cliRawSock, err := cliDirect.ListenPacket(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("cli ListenPacket: %v", err)
	}
	cliShared, err := cliRT.AddPacketSocket("udp_cli", cliRawSock)
	if err != nil {
		t.Fatalf("AddPacketSocket cli: %v", err)
	}
	defer cliShared.Close()

	// Register high-priority STUN consumers on both SharedPacketSockets (RFC 5389 magic cookie 0x2112A442 at bytes 4..7).
	stunMatcher := func(pkt []byte, _ contract.PacketAddr) bool {
		return len(pkt) >= 20 && binary.BigEndian.Uint32(pkt[4:8]) == 0x2112A442
	}
	srvSTUNSub, err := srvShared.Subscribe("stun", 10, stunMatcher)
	if err != nil {
		t.Fatalf("srv Subscribe stun: %v", err)
	}
	defer srvSTUNSub.Close()

	cliSTUNSub, err := cliShared.Subscribe("stun", 10, stunMatcher)
	if err != nil {
		t.Fatalf("cli Subscribe stun: %v", err)
	}
	defer cliSTUNSub.Close()

	// Mount transport.udp listener on srvShared with small pending limit to also verify PRIME packets do not consume pending slots.
	var inboundCalls atomic.Int32
	acceptCh := make(chan acceptResult, 4)
	udpLn := udp.New()
	if err := udpLn.Provision(contract.ProvisionContext{InstanceID: "s10-demux-in"}, &udp.ListenerConfig{
		Socket:                "udp_srv",
		PendingHandshakeLimit: 2,
		PendingHandshakeTTL:   schema.Duration(5 * time.Second),
	}); err != nil {
		t.Fatalf("udp Provision: %v", err)
	}
	udpLn.BindNetworkHost(srvRT.Host)
	if err := udpLn.Listen(ctx, func(lCtx context.Context, link contract.RawLink) {
		inboundCalls.Add(1)
		pl, sess, err := srvRT.AcceptInbound(lCtx, link, nil, nil)
		acceptCh <- acceptResult{pl: pl, sess: sess, err: err}
	}); err != nil {
		t.Fatalf("udp Listen: %v", err)
	}
	defer udpLn.Close()

	// 1. Send 10 PRIME (0x04) packets to server's shared socket; receiver MUST silently drop them.
	rawSender, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.ListenPacket: %v", err)
	}
	defer rawSender.Close()
	srvUDPAddr, err := net.ResolveUDPAddr("udp", srvShared.LocalEndpoint().Value)
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}
	for i := 0; i < 10; i++ {
		prime := make([]byte, 5+i)
		binary.BigEndian.PutUint32(prime[:4], uint32(0x70000001+i))
		prime[4] = 0x04 // PRIME
		if _, err := rawSender.WriteTo(prime, srvUDPAddr); err != nil {
			t.Fatalf("WriteTo PRIME: %v", err)
		}
	}
	time.Sleep(30 * time.Millisecond)
	if got := inboundCalls.Load(); got != 0 {
		t.Fatalf("PRIME packets triggered %d inbound links, want 0", got)
	}
	if len(srvRT.Sessions()) != 0 {
		t.Fatalf("PRIME packets created %d sessions, want 0", len(srvRT.Sessions()))
	}

	// 2. Establish transport.udp + auth.noise link over the same SharedPacketSocket.
	udpDialer := udp.New()
	udpDialer.BindNetworkHost(cliRT.Host)
	conn, _ := udpDialer.Connector(udp.PluginType)
	raw, err := conn.Connect(ctx, hostID.NodeID, &udp.DialSpec{Address: srvShared.LocalEndpoint().Value}, &udp.LocalOptions{
		Socket: "udp_cli",
	})
	if err != nil {
		t.Fatalf("udp Connect: %v", err)
	}
	outPL, _, err := cliRT.EstablishOutbound(ctx, hostID.NodeID, "demux1", raw, nil, "")
	if err != nil {
		t.Fatalf("EstablishOutbound: %v", err)
	}
	defer outPL.Carrier.Close()

	res := acceptAndConfirmAndVerifyExchange(t, ctx, outPL, acceptCh)
	defer res.pl.Carrier.Close()

	// 3. Concurrently exchange STUN packets and authenticated UDP frames on the shared sockets!
	srvTarget, err := cliShared.ResolveAddr(srvShared.LocalEndpoint())
	if err != nil {
		t.Fatalf("ResolveAddr srv: %v", err)
	}

	const count = 20
	var wg sync.WaitGroup
	wg.Add(3)

	// Goroutine A: send STUN packets cli -> srv -> cli
	go func() {
		defer wg.Done()
		var buf [128]byte
		for i := 0; i < count; i++ {
			var tx [12]byte
			tx[0] = byte(i)
			stunPkt := makeSTUNBindingPacket(tx)
			if _, err := cliSTUNSub.WriteTo(stunPkt, srvTarget); err != nil {
				t.Errorf("cliSTUNSub.WriteTo[%d]: %v", i, err)
				return
			}
			n, from, err := srvSTUNSub.ReadFrom(buf[:])
			if err != nil {
				t.Errorf("srvSTUNSub.ReadFrom[%d]: %v", i, err)
				return
			}
			if !bytes.Equal(buf[:n], stunPkt) {
				t.Errorf("srvSTUNSub mismatch[%d]", i)
				return
			}
			if _, err := srvSTUNSub.WriteTo(buf[:n], from); err != nil {
				t.Errorf("srvSTUNSub.WriteTo[%d]: %v", i, err)
				return
			}
			n2, _, err := cliSTUNSub.ReadFrom(buf[:])
			if err != nil || !bytes.Equal(buf[:n2], stunPkt) {
				t.Errorf("cliSTUNSub echo mismatch[%d]: err=%v", i, err)
				return
			}
		}
	}()

	// Goroutine B: send authenticated UDP frames cli -> srv
	go func() {
		defer wg.Done()
		for i := 0; i < count; i++ {
			msg := []byte("CWM_SHARED_DATA_" + itoa(i))
			b := model.AcquireBuffer(len(msg))
			copy(b.Bytes(), msg)
			if err := outPL.Carrier.SendFrame(ctx, b); err != nil {
				t.Errorf("SendFrame[%d]: %v", i, err)
				return
			}
		}
	}()

	// Goroutine C: receive authenticated UDP frames on srv
	go func() {
		defer wg.Done()
		for i := 0; i < count; i++ {
			got, err := res.pl.Carrier.RecvFrame(ctx)
			if err != nil {
				t.Errorf("RecvFrame[%d]: %v", i, err)
				return
			}
			if !bytes.HasPrefix(got.Bytes(), []byte("CWM_SHARED_DATA_")) {
				t.Errorf("unexpected UDP frame %q (STUN leaked into UDP carrier?)", got.Bytes())
				got.Release()
				return
			}
			got.Release()
		}
	}()

	wg.Wait()
}
