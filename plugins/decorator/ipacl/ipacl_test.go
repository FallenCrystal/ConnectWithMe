package ipacl

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
)

type stubCarrier struct{ contract.FrameCarrier }

type stubRawLink struct {
	meta   *model.LinkMeta
	packet contract.FrameCarrier
}

func (l *stubRawLink) Meta() *model.LinkMeta         { return l.meta }
func (l *stubRawLink) Stream() contract.RawStream    { return nil }
func (l *stubRawLink) Packet() contract.FrameCarrier { return l.packet }
func (l *stubRawLink) Close() error                  { return nil }

func mustCIDRs(t *testing.T, raw ...string) schema.CIDRList {
	t.Helper()
	out := make(schema.CIDRList, 0, len(raw))
	for _, s := range raw {
		c, err := schema.ParseCIDR(s)
		if err != nil {
			t.Fatalf("ParseCIDR(%q): %v", s, err)
		}
		out = append(out, c)
	}
	return out
}

func TestRegistryAndDefaults(t *testing.T) {
	spec, ok := registry.Default().Lookup(PluginType)
	if !ok {
		t.Fatalf("plugin %q not registered", PluginType)
	}
	if spec.LinkKinds != (contract.LinkKindStream | contract.LinkKindPacket) {
		t.Fatalf("LinkKinds = %v, want Stream|Packet", spec.LinkKinds)
	}
	cfg := spec.NewConfig().(*Config)
	if cfg.NonIPPolicy != NonIPPolicyDeny {
		t.Fatalf("default NonIPPolicy = %q, want deny", cfg.NonIPPolicy)
	}
}

func TestIPACL_DenyBeforeAllowAndEffectiveRemote(t *testing.T) {
	p := New()
	err := p.Provision(contract.ProvisionContext{}, &Config{
		AllowCIDRs:  mustCIDRs(t, "10.0.0.0/8", "2001:db8::/32"),
		DenyCIDRs:   mustCIDRs(t, "10.1.0.0/16"),
		NonIPPolicy: NonIPPolicyDeny,
	})
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}

	makeLink := func(ep model.EndpointDesc) *stubRawLink {
		meta := model.NewLinkMeta(model.DirectionInbound, "test", ep, ep, model.LinkCapabilities{
			NativeReliability: model.ReliabilityOrderedStream,
			MaxFrameBytes:     65535,
		})
		return &stubRawLink{meta: meta, packet: &stubCarrier{}}
	}

	// Allowed IP
	l1 := makeLink(model.EndpointDesc{Kind: model.EndpointKindIP, Value: "10.2.3.4:1234", Transport: "tcp"})
	if _, err := p.Decorate(context.Background(), l1); err != nil {
		t.Fatalf("expected 10.2.3.4 to be allowed, got %v", err)
	}

	// Denied IP even though inside allow_cidrs
	l2 := makeLink(model.EndpointDesc{Kind: model.EndpointKindIP, Value: "10.1.2.3:1234", Transport: "tcp"})
	if _, err := p.Decorate(context.Background(), l2); err == nil {
		t.Fatal("expected 10.1.2.3 to be denied by deny_cidrs")
	}

	// IPv4-mapped IPv6 matching allow_cidrs
	l3 := makeLink(model.EndpointDesc{Kind: model.EndpointKindIP, Value: "[::ffff:10.2.3.4]:1234", Transport: "tcp"})
	if _, err := p.Decorate(context.Background(), l3); err != nil {
		t.Fatalf("expected ::ffff:10.2.3.4 to match 10.0.0.0/8, got %v", err)
	}

	// Unverified observation ignored; verified observation overrides ImmediateRemote
	l4 := makeLink(model.EndpointDesc{Kind: model.EndpointKindIP, Value: "10.2.3.4:1234", Transport: "tcp"})
	l4.Meta().AppendObservation(model.ObservedEndpoint{
		Endpoint:       model.EndpointDesc{Kind: model.EndpointKindIP, Value: "192.0.2.1:5555", Transport: "tcp"},
		Verified:       false,
		VerifierPlugin: "untrusted",
		ObservedAt:     time.Now(),
	})
	if _, err := p.Decorate(context.Background(), l4); err != nil {
		t.Fatalf("unverified observation must not affect EffectiveRemote: %v", err)
	}
	l4.Meta().AppendObservation(model.ObservedEndpoint{
		Endpoint:       model.EndpointDesc{Kind: model.EndpointKindIP, Value: "192.0.2.1:5555", Transport: "tcp"},
		Verified:       true,
		VerifierPlugin: "decorator.proxy_protocol",
		ObservedAt:     time.Now(),
	})
	if _, err := p.Decorate(context.Background(), l4); err == nil {
		t.Fatal("expected verified observation outside allow_cidrs to be rejected")
	}
}

func TestIPACL_NonIPPolicyAndEmptyAllow(t *testing.T) {
	p := New()
	if err := p.Provision(contract.ProvisionContext{}, &Config{
		DenyCIDRs:   mustCIDRs(t, "192.0.2.0/24"),
		NonIPPolicy: NonIPPolicyAllow,
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	nonIP := model.NewLinkMeta(model.DirectionInbound, "test",
		model.EndpointDesc{Kind: model.EndpointKindLoopback, Value: "inproc://main"},
		model.EndpointDesc{Kind: model.EndpointKindLoopback, Value: "inproc://main"},
		model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535},
	)
	if _, err := p.Decorate(context.Background(), &stubRawLink{meta: nonIP, packet: &stubCarrier{}}); err != nil {
		t.Fatalf("expected non-IP allowed when non_ip_policy=allow, got %v", err)
	}

	// Empty allow_cidrs allows anything not in deny_cidrs
	allowedIP := model.NewLinkMeta(model.DirectionInbound, "test",
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: netip.MustParseAddrPort("198.51.100.5:443").String()},
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: netip.MustParseAddrPort("198.51.100.5:443").String()},
		model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535},
	)
	if _, err := p.Decorate(context.Background(), &stubRawLink{meta: allowedIP, packet: &stubCarrier{}}); err != nil {
		t.Fatalf("expected non-denied IP allowed when allow_cidrs empty, got %v", err)
	}

	// Switch non_ip_policy to deny
	if err := p.Provision(contract.ProvisionContext{}, &Config{NonIPPolicy: NonIPPolicyDeny}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if _, err := p.Decorate(context.Background(), &stubRawLink{meta: nonIP, packet: &stubCarrier{}}); err == nil {
		t.Fatal("expected non-IP denied when non_ip_policy=deny")
	}
}
