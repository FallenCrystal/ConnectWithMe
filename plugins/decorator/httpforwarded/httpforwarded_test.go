package httpforwarded

import (
	"context"
	"errors"
	"net/http"
	"testing"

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

func mustCIDRs(t *testing.T, s ...string) schema.CIDRList {
	t.Helper()
	var out schema.CIDRList
	for _, item := range s {
		c, err := schema.ParseCIDR(item)
		if err != nil {
			t.Fatalf("ParseCIDR(%q): %v", item, err)
		}
		out = append(out, c)
	}
	return out
}

func newWSLink(remote string, hdr http.Header) *stubRawLink {
	local := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:8080", Transport: "ws"}
	rem := model.EndpointDesc{Kind: model.EndpointKindIP, Value: remote, Transport: "ws"}
	meta := model.NewLinkMeta(model.DirectionInbound, "ws_in", local, rem, model.LinkCapabilities{
		NativeReliability: model.ReliabilityOrderedStream,
		MaxFrameBytes:     65535,
	})
	if hdr != nil {
		meta.SetClaim(claimHTTPHeaders, hdr)
	}
	return &stubRawLink{meta: meta, packet: &stubCarrier{}}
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
	if cfg.UntrustedAction != ActionIgnore || len(cfg.HeaderPriority) != 3 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestHTTPForwarded_RightToLeftAntiSpoofing(t *testing.T) {
	p := New()
	if err := p.Provision(contract.ProvisionContext{}, &Config{
		TrustedCIDRs:    mustCIDRs(t, "127.0.0.0/8", "10.0.0.0/8"),
		UntrustedAction: ActionIgnore,
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	// Client forged "1.1.1.1" on the left; real client IP is 198.51.100.77, proxy is 10.0.0.5
	hdr := http.Header{}
	hdr.Add("X-Forwarded-For", "1.1.1.1, 198.51.100.77, 10.0.0.5")
	l1 := newWSLink("127.0.0.1:50000", hdr)
	if _, err := p.Decorate(context.Background(), l1); err != nil {
		t.Fatalf("Decorate XFF: %v", err)
	}
	if got := l1.Meta().EffectiveRemote().Value; got != "198.51.100.77" {
		t.Fatalf("EffectiveRemote = %q, want 198.51.100.77", got)
	}

	// RFC 7239 Forwarded header takes priority over X-Forwarded-For
	hdr2 := http.Header{}
	hdr2.Add("Forwarded", `for=9.9.9.9;proto=http, for="[2001:db8::42]:4321";by=proxy, for=10.1.2.3`)
	hdr2.Add("X-Forwarded-For", "203.0.113.9")
	l2 := newWSLink("127.0.0.1:50001", hdr2)
	if _, err := p.Decorate(context.Background(), l2); err != nil {
		t.Fatalf("Decorate Forwarded: %v", err)
	}
	if got := l2.Meta().EffectiveRemote().Value; got != "2001:db8::42" {
		t.Fatalf("EffectiveRemote Forwarded = %q, want 2001:db8::42", got)
	}

	// All hops trusted -> leftmost IP
	hdr3 := http.Header{}
	hdr3.Add("X-Forwarded-For", "10.9.9.9, 10.8.8.8")
	l3 := newWSLink("127.0.0.1:50002", hdr3)
	if _, err := p.Decorate(context.Background(), l3); err != nil {
		t.Fatalf("Decorate all-trusted: %v", err)
	}
	if got := l3.Meta().EffectiveRemote().Value; got != "10.9.9.9" {
		t.Fatalf("EffectiveRemote all-trusted = %q, want 10.9.9.9", got)
	}

	// X-Real-IP fallback
	hdr4 := http.Header{}
	hdr4.Set("X-Real-IP", "203.0.113.123")
	l4 := newWSLink("127.0.0.1:50003", hdr4)
	if _, err := p.Decorate(context.Background(), l4); err != nil {
		t.Fatalf("Decorate X-Real-IP: %v", err)
	}
	if got := l4.Meta().EffectiveRemote().Value; got != "203.0.113.123" {
		t.Fatalf("EffectiveRemote X-Real-IP = %q, want 203.0.113.123", got)
	}
}

func TestHTTPForwarded_MissingClaimAndUntrusted(t *testing.T) {
	pIgnore := New()
	if err := pIgnore.Provision(contract.ProvisionContext{}, &Config{
		TrustedCIDRs:    mustCIDRs(t, "127.0.0.0/8"),
		UntrustedAction: ActionIgnore,
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	// No claim -> passthrough even if remote is not in trusted_cidrs
	lNoClaim := newWSLink("198.51.100.1:1234", nil)
	if _, err := pIgnore.Decorate(context.Background(), lNoClaim); err != nil {
		t.Fatalf("missing claim should passthrough: %v", err)
	}
	if len(lNoClaim.Meta().Observations()) != 0 {
		t.Fatalf("expected no observations")
	}

	// Untrusted with ignore -> passthrough without observation
	hdr := http.Header{}
	hdr.Set("X-Forwarded-For", "1.2.3.4")
	lUntrusted := newWSLink("198.51.100.1:1234", hdr)
	if _, err := pIgnore.Decorate(context.Background(), lUntrusted); err != nil {
		t.Fatalf("untrusted ignore failed: %v", err)
	}
	if len(lUntrusted.Meta().Observations()) != 0 || lUntrusted.Meta().EffectiveRemote().Value != "198.51.100.1:1234" {
		t.Fatalf("untrusted ignore mutated EffectiveRemote")
	}

	// Untrusted with reject -> ErrUntrustedProxySource
	pReject := New()
	if err := pReject.Provision(contract.ProvisionContext{}, &Config{
		TrustedCIDRs:    mustCIDRs(t, "127.0.0.0/8"),
		UntrustedAction: ActionReject,
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if _, err := pReject.Decorate(context.Background(), newWSLink("198.51.100.1:1234", hdr)); !errors.Is(err, contract.ErrUntrustedProxySource) {
		t.Fatalf("expected ErrUntrustedProxySource, got %v", err)
	}
}
