package direct_test

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/plugins/outbound/direct"
)

func TestDirectRegistrationAndStreamsAndPackets(t *testing.T) {
	spec, ok := registry.Default().Lookup(direct.PluginType)
	if !ok {
		t.Fatalf("%s not registered", direct.PluginType)
	}
	if !spec.SlotDefault {
		t.Fatal("outbound.direct must be SlotDefault")
	}
	if !spec.OutboundCaps.Stream || !spec.OutboundCaps.Packet {
		t.Fatalf("unexpected OutboundCaps: %+v", spec.OutboundCaps)
	}

	p := spec.NewPlugin().(*direct.Plugin)
	if err := p.Provision(contract.ProvisionContext{InstanceID: "direct"}, spec.NewConfig()); err != nil {
		t.Fatal(err)
	}

	// TCP DialStream
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()

	ctx := context.Background()
	stream, local, remote, err := p.DialStream(ctx, model.EndpointDesc{
		Kind:  model.EndpointKindIP,
		Value: ln.Addr().String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if local.Kind != model.EndpointKindIP || remote.Kind != model.EndpointKindIP {
		t.Fatalf("unexpected endpoints: local=%+v remote=%+v", local, remote)
	}
	if _, err := stream.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(stream, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("stream echo = %q, err=%v", buf, err)
	}

	// UDP ListenPacket
	sock1, err := p.ListenPacket(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sock1.Close()
	sock2, err := p.ListenPacket(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sock2.Close()

	addr2, err := sock1.ResolveAddr(sock2.LocalEndpoint())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sock1.WriteTo([]byte("udp-hi"), addr2); err != nil {
		t.Fatal(err)
	}
	_ = sock2.SetReadDeadline(time.Now().Add(time.Second))
	rbuf := make([]byte, 64)
	n, from, err := sock2.ReadFrom(rbuf)
	if err != nil || string(rbuf[:n]) != "udp-hi" {
		t.Fatalf("ReadFrom = (%q, %v)", rbuf[:n], err)
	}
	if from.String() != sock1.LocalEndpoint().Value {
		t.Fatalf("from = %s, want %s", from.String(), sock1.LocalEndpoint().Value)
	}
}
