package ws_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/internal/testsim"
	"ConnectWithMe/plugins/outbound/direct"
	"ConnectWithMe/plugins/outbound/socks5"
	"ConnectWithMe/plugins/transport/ws"
)

type mockHost struct {
	contract.NetworkHost
	outbounds map[string]contract.OutboundPlugin
}

func (m *mockHost) Outbound(id string) (contract.OutboundPlugin, bool) {
	ob, ok := m.outbounds[id]
	return ob, ok
}

func TestWSClaimsHeadersAndSOCKS5(t *testing.T) {
	spec, ok := registry.Default().Lookup(ws.PluginType)
	if !ok {
		t.Fatalf("%s not registered", ws.PluginType)
	}
	if spec.LinkKinds != contract.LinkKindPacket {
		t.Fatalf("expected LinkKindPacket, got %d", spec.LinkKinds)
	}
	if spec.RequiredOutboundCaps != (contract.OutboundCaps{Stream: true}) {
		t.Fatalf("unexpected RequiredOutboundCaps: %+v", spec.RequiredOutboundCaps)
	}
	capProv, ok := spec.NewConfig().(contract.ReliableFrameCapacityProvider)
	if !ok {
		t.Fatal("ListenerConfig must implement ReliableFrameCapacityProvider")
	}
	if maxB, ok := capProv.MaxReliableFrameBytes(); !ok || maxB != 65535 {
		t.Fatalf("MaxReliableFrameBytes = (%d, %v), want (65535, true)", maxB, ok)
	}

	srv := spec.NewPlugin().(*ws.Plugin)
	if err := srv.Provision(contract.ProvisionContext{InstanceID: "ws-in"}, &ws.ListenerConfig{
		Listen:          "127.0.0.1:0",
		Path:            "/cwm",
		MaxMessageBytes: 65535,
	}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	inCh := make(chan contract.RawLink, 4)
	if err := srv.Listen(ctx, func(_ context.Context, link contract.RawLink) {
		inCh <- link
	}); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	dirOB := direct.New()
	_ = dirOB.Provision(contract.ProvisionContext{InstanceID: "direct"}, nil)

	s5Srv, err := testsim.StartSOCKS5Server(testsim.SOCKS5Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer s5Srv.Close()

	s5OB := socks5.New()
	_ = s5OB.Provision(contract.ProvisionContext{InstanceID: "s5"}, &socks5.Config{
		Server: s5Srv.Addr(),
	})

	host := &mockHost{
		outbounds: map[string]contract.OutboundPlugin{
			"":       dirOB,
			"direct": dirOB,
			"s5":     s5OB,
		},
	}

	cli := spec.NewPlugin().(*ws.Plugin)
	cli.BindNetworkHost(host)
	conn, ok := cli.Connector(ws.PluginType)
	if !ok {
		t.Fatal("Connector not found")
	}

	for _, tc := range []struct {
		name     string
		outbound string
	}{
		{name: "direct", outbound: ""},
		{name: "socks5", outbound: "s5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wsURL := "ws://" + srv.Addr().String() + "/cwm?v=1"
			outLink, err := conn.Connect(ctx, "n_peer", &ws.DialSpec{
				URL: wsURL,
			}, &ws.LocalOptions{
				CommonLocalOptions: contract.CommonLocalOptions{Outbound: tc.outbound},
				Headers: map[string]string{
					"X-Forwarded-For": "203.0.113.7",
					"X-Custom-Header": "abc",
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer outLink.Close()

			var inLink contract.RawLink
			select {
			case inLink = <-inCh:
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for inbound ws link")
			}
			defer inLink.Close()

			hdrAny, ok := inLink.Meta().Claim("transport.ws.http_headers")
			if !ok {
				t.Fatal("missing transport.ws.http_headers claim")
			}
			hdr := hdrAny.(http.Header)
			if hdr.Get("X-Forwarded-For") != "203.0.113.7" || hdr.Get("X-Custom-Header") != "abc" {
				t.Fatalf("unexpected headers claim: %+v", hdr)
			}
			if _, ok := inLink.Meta().Claim("transport.ws.host"); !ok {
				t.Fatal("missing transport.ws.host claim")
			}
			if uri, ok := inLink.Meta().Claim("transport.ws.uri"); !ok || uri != "/cwm?v=1" {
				t.Fatalf("unexpected transport.ws.uri claim: %v (%v)", uri, ok)
			}

			f := model.AcquireBuffer(7)
			copy(f.Bytes(), "ws-data")
			if err := outLink.Packet().SendFrame(ctx, f); err != nil {
				t.Fatal(err)
			}
			got, err := inLink.Packet().RecvFrame(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if string(got.Bytes()) != "ws-data" {
				t.Fatalf("got %q, want ws-data", got.Bytes())
			}
			got.Release()
		})
	}
}
