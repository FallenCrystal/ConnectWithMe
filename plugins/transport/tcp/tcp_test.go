package tcp_test

import (
	"context"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/internal/testsim"
	"ConnectWithMe/plugins/outbound/direct"
	"ConnectWithMe/plugins/outbound/socks5"
	"ConnectWithMe/plugins/transport/tcp"
)

type mockHost struct {
	contract.NetworkHost
	outbounds map[string]contract.OutboundPlugin
}

func (m *mockHost) Outbound(id string) (contract.OutboundPlugin, bool) {
	ob, ok := m.outbounds[id]
	return ob, ok
}

func TestTCPDirectAndViaSOCKS5(t *testing.T) {
	spec, ok := registry.Default().Lookup(tcp.PluginType)
	if !ok {
		t.Fatalf("%s not registered", tcp.PluginType)
	}
	if spec.LinkKinds != contract.LinkKindStream {
		t.Fatalf("expected LinkKindStream, got %d", spec.LinkKinds)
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

	srv := spec.NewPlugin().(*tcp.Plugin)
	if err := srv.Provision(contract.ProvisionContext{InstanceID: "tcp-in"}, &tcp.ListenerConfig{
		Listen:  "127.0.0.1:0",
		NoDelay: true,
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

	// Set up direct and socks5 outbounds
	dirOB := direct.New()
	if err := dirOB.Provision(contract.ProvisionContext{InstanceID: "direct"}, nil); err != nil {
		t.Fatal(err)
	}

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

	host := &mockHost{
		outbounds: map[string]contract.OutboundPlugin{
			"":       dirOB,
			"direct": dirOB,
			"s5":     s5OB,
		},
	}

	cli := spec.NewPlugin().(*tcp.Plugin)
	cli.BindNetworkHost(host)
	conn, ok := cli.Connector(tcp.PluginType)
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
			outLink, err := conn.Connect(ctx, "n_peer", &tcp.DialSpec{
				Address: srv.Addr().String(),
			}, &tcp.LocalOptions{
				CommonLocalOptions: contract.CommonLocalOptions{Outbound: tc.outbound},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer outLink.Close()

			var inLink contract.RawLink
			select {
			case inLink = <-inCh:
			case <-time.After(time.Second):
				t.Fatal("timed out waiting for inbound tcp link")
			}
			defer inLink.Close()

			outC := contract.NormalizeToFrameCarrier(outLink)
			inC := contract.NormalizeToFrameCarrier(inLink)

			f := model.AcquireBuffer(8)
			copy(f.Bytes(), "tcp-test")
			if err := outC.SendFrame(ctx, f); err != nil {
				t.Fatal(err)
			}
			got, err := inC.RecvFrame(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if string(got.Bytes()) != "tcp-test" {
				t.Fatalf("got %q, want tcp-test", got.Bytes())
			}
			got.Release()
		})
	}
}
