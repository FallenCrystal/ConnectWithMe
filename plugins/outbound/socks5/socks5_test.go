package socks5_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/internal/testsim"
	"ConnectWithMe/plugins/outbound/socks5"
)

type mockHost struct {
	contract.NetworkHost
	outbounds map[string]contract.OutboundPlugin
}

func (m *mockHost) Outbound(id string) (contract.OutboundPlugin, bool) {
	ob, ok := m.outbounds[id]
	return ob, ok
}

func TestSOCKS5ConnectAndUDPAssociate(t *testing.T) {
	spec, ok := registry.Default().Lookup(socks5.PluginType)
	if !ok {
		t.Fatalf("%s not registered", socks5.PluginType)
	}
	if spec.SlotDefault {
		t.Fatal("outbound.socks5 must not be SlotDefault")
	}
	if !spec.OutboundCaps.Stream || !spec.OutboundCaps.Packet {
		t.Fatalf("unexpected OutboundCaps: %+v", spec.OutboundCaps)
	}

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
		Username: "u1",
		Password: "p1",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cfg := &socks5.Config{
		Server:         srv.Addr(),
		Username:       "u1",
		Password:       schema.SecretString("p1"),
		ConnectTimeout: schema.Duration(3 * time.Second),
	}
	p := spec.NewPlugin().(*socks5.Plugin)
	if err := p.Provision(contract.ProvisionContext{InstanceID: "s5"}, cfg); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	stream, _, immRemote, err := p.DialStream(ctx, model.EndpointDesc{
		Kind:  model.EndpointKindIP,
		Value: tcpLn.Addr().String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if immRemote.Attributes["via_outbound"] != "s5" {
		t.Fatalf("expected via_outbound=s5, got %+v", immRemote.Attributes)
	}
	if _, err := stream.Write([]byte("hello-s5")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	if _, err := io.ReadFull(stream, buf); err != nil || string(buf) != "hello-s5" {
		t.Fatalf("stream echo = %q, err=%v", buf, err)
	}

	// UDP ASSOCIATE
	ps, err := p.ListenPacket(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()
	if ps.LocalEndpoint().Attributes["via_outbound"] != "s5" {
		t.Fatalf("expected via_outbound=s5 on local endpoint, got %+v", ps.LocalEndpoint())
	}

	dst, err := ps.ResolveAddr(model.EndpointDesc{
		Kind:  model.EndpointKindIP,
		Value: udpSrv.LocalAddr().String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ps.WriteTo([]byte("udp-over-s5"), dst); err != nil {
		t.Fatal(err)
	}
	_ = ps.SetReadDeadline(time.Now().Add(time.Second))
	rbuf := make([]byte, 256)
	n, from, err := ps.ReadFrom(rbuf)
	if err != nil || string(rbuf[:n]) != "udp-over-s5" {
		t.Fatalf("ReadFrom = (%q, %v)", rbuf[:n], err)
	}
	if from.String() != udpSrv.LocalAddr().String() {
		t.Fatalf("from = %s, want %s", from.String(), udpSrv.LocalAddr().String())
	}
}

func TestSOCKS5UDPAssociateUnsupported(t *testing.T) {
	srv, err := testsim.StartSOCKS5Server(testsim.SOCKS5Config{
		DisableUDP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	p := socks5.New()
	if err := p.Provision(contract.ProvisionContext{InstanceID: "s5"}, &socks5.Config{
		Server: srv.Addr(),
	}); err != nil {
		t.Fatal(err)
	}

	_, err = p.ListenPacket(context.Background(), "")
	if err == nil || !strings.Contains(err.Error(), "socks5: udp associate not supported by server") {
		t.Fatalf("expected udp associate not supported error, got %v", err)
	}
}

func TestSOCKS5UpstreamChainDepthLimit(t *testing.T) {
	host := &mockHost{outbounds: make(map[string]contract.OutboundPlugin)}
	for i := 0; i < 6; i++ {
		id := fmt.Sprintf("s%d", i)
		upstream := ""
		if i > 0 {
			upstream = fmt.Sprintf("s%d", i-1)
		}
		p := socks5.New()
		if err := p.Provision(contract.ProvisionContext{
			InstanceID: id,
			Logger:     slog.Default(),
		}, &socks5.Config{
			Server:   "127.0.0.1:1",
			Upstream: upstream,
		}); err != nil {
			t.Fatal(err)
		}
		p.BindNetworkHost(host)
		host.outbounds[id] = p
	}

	// s5 -> s4 -> s3 -> s2 -> s1 -> s0 exceeds max depth 4 before even reaching s0.
	_, _, _, err := host.outbounds["s5"].DialStream(context.Background(), model.EndpointDesc{
		Kind:  model.EndpointKindIP,
		Value: "127.0.0.1:2",
	})
	if err == nil || !strings.Contains(err.Error(), "depth exceeds") {
		t.Fatalf("expected chain depth limit error, got %v", err)
	}
}
