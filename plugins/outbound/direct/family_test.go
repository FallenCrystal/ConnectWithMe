package direct

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

func dualStackStubResolver(gotNet *string) func(network, address string) (*net.UDPAddr, error) {
	return func(network, address string) (*net.UDPAddr, error) {
		*gotNet = network
		_, portStr, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		port, err := net.LookupPort("udp", portStr)
		if err != nil {
			return nil, err
		}
		switch network {
		case "udp4":
			return &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: port}, nil
		case "udp6":
			return &net.UDPAddr{IP: net.ParseIP("2001:db8::10"), Port: port}, nil
		case "udp":
			// Simulate a dual-stack resolver returning AAAA first when network is unspecified ("udp").
			return &net.UDPAddr{IP: net.ParseIP("2001:db8::10"), Port: port}, nil
		default:
			return nil, fmt.Errorf("unexpected network %q", network)
		}
	}
}

func TestDirect_ListenPacketFamilyBindingAndResolveAddr(t *testing.T) {
	ctx := context.Background()
	p := New()
	if err := p.Provision(contract.ProvisionContext{InstanceID: "direct"}, defaultConfig()); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	t.Run("ExplicitIPv4Wildcard0000UsesUDP4", func(t *testing.T) {
		sock, err := p.ListenPacket(ctx, "0.0.0.0:0")
		if err != nil {
			t.Fatalf("ListenPacket 0.0.0.0:0: %v", err)
		}
		defer sock.Close()

		us := sock.(*udpPacketSocket)
		ap, ok := sock.LocalEndpoint().TryAddrPort()
		if !ok || !ap.Addr().Is4() || !ap.Addr().IsUnspecified() || ap.Port() == 0 {
			t.Fatalf("expected IPv4 unspecified local endpoint 0.0.0.0:<port>, got %+v", sock.LocalEndpoint())
		}
		if us.family != socketFamilyIPv4 || us.family.resolveNetwork() != "udp4" {
			t.Fatalf("expected socketFamilyIPv4 (udp4), got %v (%q)", us.family, us.family.resolveNetwork())
		}

		// Stub dual-stack domain resolution: must resolve with "udp4", not "udp" (which returns AAAA first).
		var gotNet string
		us.resolveUDPAddr = dualStackStubResolver(&gotNet)
		pa, err := sock.ResolveAddr(model.EndpointDesc{
			Kind:  model.EndpointKindHostPort,
			Value: "dual.example:17002",
		})
		if err != nil {
			t.Fatalf("ResolveAddr dual.example: %v", err)
		}
		if gotNet != "udp4" {
			t.Fatalf("ResolveAddr used network %q, want udp4", gotNet)
		}
		if pa.String() != "198.51.100.10:17002" {
			t.Fatalf("resolved addr = %s, want 198.51.100.10:17002", pa.String())
		}

		// IPv6 literal must be rejected on an IPv4-only socket.
		if _, err := sock.ResolveAddr(model.EndpointDesc{
			Kind:  model.EndpointKindIP,
			Value: "[::1]:17002",
		}); err == nil {
			t.Fatal("expected error resolving IPv6 endpoint on IPv4-only socket")
		}

		// Restore real resolver and verify localhost hostport sends cleanly over IPv4.
		us.resolveUDPAddr = net.ResolveUDPAddr
		peer, err := p.ListenPacket(ctx, "127.0.0.1:0")
		if err != nil {
			t.Fatalf("ListenPacket peer: %v", err)
		}
		defer peer.Close()
		peerAP, _ := peer.LocalEndpoint().TryAddrPort()
		target, err := sock.ResolveAddr(model.EndpointDesc{
			Kind:  model.EndpointKindHostPort,
			Value: fmt.Sprintf("localhost:%d", peerAP.Port()),
		})
		if err != nil {
			t.Fatalf("ResolveAddr localhost: %v", err)
		}
		if !target.(PacketAddr).AddrPort.Addr().Is4() {
			t.Fatalf("expected IPv4 resolution for localhost on 0.0.0.0:0 socket, got %s", target.String())
		}
		if _, err := sock.WriteTo([]byte("v4-ok"), target); err != nil {
			t.Fatalf("WriteTo v4 peer: %v", err)
		}
		_ = peer.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 32)
		n, _, err := peer.ReadFrom(buf)
		if err != nil || string(buf[:n]) != "v4-ok" {
			t.Fatalf("ReadFrom = (%q, %v), want v4-ok", buf[:n], err)
		}
	})

	t.Run("ExplicitIPv4MappedNormalizedToUDP4", func(t *testing.T) {
		sock, err := p.ListenPacket(ctx, "[::ffff:127.0.0.1]:0")
		if err != nil {
			t.Fatalf("ListenPacket [::ffff:127.0.0.1]:0: %v", err)
		}
		defer sock.Close()
		us := sock.(*udpPacketSocket)
		if us.family != socketFamilyIPv4 {
			t.Fatalf("expected socketFamilyIPv4, got %v", us.family)
		}
		ap, ok := sock.LocalEndpoint().TryAddrPort()
		if !ok || !ap.Addr().Is4() {
			t.Fatalf("expected IPv4 local endpoint, got %+v", sock.LocalEndpoint())
		}
	})

	t.Run("ExplicitIPv6LoopbackUsesUDP6", func(t *testing.T) {
		sock, err := p.ListenPacket(ctx, "[::1]:0")
		if err != nil {
			t.Skipf("IPv6 loopback unavailable in this environment: %v", err)
		}
		defer sock.Close()

		us := sock.(*udpPacketSocket)
		ap, ok := sock.LocalEndpoint().TryAddrPort()
		if !ok || !ap.Addr().Is6() {
			t.Fatalf("expected IPv6 local endpoint, got %+v", sock.LocalEndpoint())
		}
		if us.family != socketFamilyIPv6 || us.family.resolveNetwork() != "udp6" {
			t.Fatalf("expected socketFamilyIPv6 (udp6), got %v (%q)", us.family, us.family.resolveNetwork())
		}

		var gotNet string
		us.resolveUDPAddr = dualStackStubResolver(&gotNet)
		pa, err := sock.ResolveAddr(model.EndpointDesc{
			Kind:  model.EndpointKindHostPort,
			Value: "dual.example:17002",
		})
		if err != nil {
			t.Fatalf("ResolveAddr dual.example on udp6: %v", err)
		}
		if gotNet != "udp6" {
			t.Fatalf("ResolveAddr used network %q, want udp6", gotNet)
		}
		if pa.String() != "[2001:db8::10]:17002" {
			t.Fatalf("resolved addr = %s, want [2001:db8::10]:17002", pa.String())
		}

		// IPv4 literal must be rejected on an IPv6-only socket.
		if _, err := sock.ResolveAddr(model.EndpointDesc{
			Kind:  model.EndpointKindIP,
			Value: "127.0.0.1:17002",
		}); err == nil {
			t.Fatal("expected error resolving IPv4 endpoint on IPv6-only socket")
		}

		// Real IPv6 datagram roundtrip.
		us.resolveUDPAddr = net.ResolveUDPAddr
		peer, err := p.ListenPacket(ctx, "[::1]:0")
		if err != nil {
			t.Fatalf("ListenPacket [::1]:0 peer: %v", err)
		}
		defer peer.Close()

		target, err := sock.ResolveAddr(peer.LocalEndpoint())
		if err != nil {
			t.Fatalf("ResolveAddr peer IPv6: %v", err)
		}
		if _, err := sock.WriteTo([]byte("v6-ok"), target); err != nil {
			t.Fatalf("WriteTo IPv6 peer: %v", err)
		}
		_ = peer.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 32)
		n, from, err := peer.ReadFrom(buf)
		if err != nil || string(buf[:n]) != "v6-ok" {
			t.Fatalf("ReadFrom IPv6 = (%q, %v), want v6-ok", buf[:n], err)
		}
		if from.String() != sock.LocalEndpoint().Value {
			t.Fatalf("from = %s, want %s", from.String(), sock.LocalEndpoint().Value)
		}
	})

	t.Run("WildcardIPv6AndEmptyBindDualStack", func(t *testing.T) {
		for _, bindAddr := range []string{"[::]:0", ""} {
			sock, err := p.ListenPacket(ctx, bindAddr)
			if err != nil {
				if bindAddr == "[::]:0" {
					t.Skipf("IPv6 wildcard unavailable: %v", err)
				}
				t.Fatalf("ListenPacket(%q): %v", bindAddr, err)
			}
			us := sock.(*udpPacketSocket)
			if us.family == socketFamilyDualStack {
				if us.family.resolveNetwork() != "udp" {
					sock.Close()
					t.Fatalf("dual-stack resolveNetwork = %q, want udp", us.family.resolveNetwork())
				}
				// Verify dual-stack socket can communicate with BOTH IPv4 and IPv6 peers.
				v4Peer, err := p.ListenPacket(ctx, "127.0.0.1:0")
				if err != nil {
					sock.Close()
					t.Fatalf("v4Peer: %v", err)
				}
				v4Target, err := sock.ResolveAddr(v4Peer.LocalEndpoint())
				if err != nil {
					v4Peer.Close()
					sock.Close()
					t.Fatalf("dual-stack ResolveAddr v4: %v", err)
				}
				if _, err := sock.WriteTo([]byte("dual-v4"), v4Target); err != nil {
					v4Peer.Close()
					sock.Close()
					t.Fatalf("dual-stack WriteTo v4: %v", err)
				}
				_ = v4Peer.SetReadDeadline(time.Now().Add(time.Second))
				buf := make([]byte, 32)
				n, _, err := v4Peer.ReadFrom(buf)
				v4Peer.Close()
				if err != nil || string(buf[:n]) != "dual-v4" {
					sock.Close()
					t.Fatalf("dual-stack v4 ReadFrom = (%q, %v)", buf[:n], err)
				}

				if v6Peer, err := p.ListenPacket(ctx, "[::1]:0"); err == nil {
					v6Target, err := sock.ResolveAddr(v6Peer.LocalEndpoint())
					if err != nil {
						v6Peer.Close()
						sock.Close()
						t.Fatalf("dual-stack ResolveAddr v6: %v", err)
					}
					if _, err := sock.WriteTo([]byte("dual-v6"), v6Target); err != nil {
						v6Peer.Close()
						sock.Close()
						t.Fatalf("dual-stack WriteTo v6: %v", err)
					}
					_ = v6Peer.SetReadDeadline(time.Now().Add(time.Second))
					n, _, err := v6Peer.ReadFrom(buf)
					v6Peer.Close()
					if err != nil || string(buf[:n]) != "dual-v6" {
						sock.Close()
						t.Fatalf("dual-stack v6 ReadFrom = (%q, %v)", buf[:n], err)
					}
				}
			}
			_ = sock.Close()
		}
	})

	t.Run("LocalBindIPDeterminesEmptyBindFamily", func(t *testing.T) {
		p4 := New()
		if err := p4.Provision(contract.ProvisionContext{InstanceID: "d4"}, &Config{LocalBindIP: "127.0.0.1"}); err != nil {
			t.Fatal(err)
		}
		s4, err := p4.ListenPacket(ctx, "")
		if err != nil {
			t.Fatalf("ListenPacket empty with LocalBindIP=127.0.0.1: %v", err)
		}
		defer s4.Close()
		if s4.(*udpPacketSocket).family != socketFamilyIPv4 {
			t.Fatalf("expected socketFamilyIPv4, got %v", s4.(*udpPacketSocket).family)
		}
		if ap, ok := s4.LocalEndpoint().TryAddrPort(); !ok || ap.Addr() != netip.MustParseAddr("127.0.0.1") {
			t.Fatalf("unexpected local endpoint: %+v", s4.LocalEndpoint())
		}

		p6 := New()
		if err := p6.Provision(contract.ProvisionContext{InstanceID: "d6"}, &Config{LocalBindIP: "::1"}); err != nil {
			t.Fatal(err)
		}
		s6, err := p6.ListenPacket(ctx, "")
		if err != nil {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		defer s6.Close()
		if s6.(*udpPacketSocket).family != socketFamilyIPv6 {
			t.Fatalf("expected socketFamilyIPv6, got %v", s6.(*udpPacketSocket).family)
		}
	})
}
