package httpforwarded

import (
	"context"
	"net/http"
	"testing"

	"ConnectWithMe/core/contract"
)

func TestChallenger_HTTPForwarded_MixedIPv4IPv6QuotedWhitespaceAndSpoofing(t *testing.T) {
	p := New()
	if err := p.Provision(contract.ProvisionContext{}, &Config{
		TrustedCIDRs:    mustCIDRs(t, "127.0.0.0/8", "::1/128", "10.0.0.0/8", "fd00::/8"),
		UntrustedAction: ActionIgnore,
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	// 1. Mixed IPv4 & IPv6 with quoted values, ports, and whitespace in RFC 7239 Forwarded
	hdr1 := http.Header{}
	hdr1.Add("Forwarded", `for="1.1.1.1";proto=http, FOR="[2001:db8::99]:443" ; by="[fd00::1]", for=" 10.2.3.4 " , for="[fd00::5]:8080"`)
	l1 := newWSLink("[::1]:50000", hdr1)
	if _, err := p.Decorate(context.Background(), l1); err != nil {
		t.Fatalf("Decorate Forwarded mixed failed: %v", err)
	}
	// Right-to-left: fd00::5 (trusted) -> 10.2.3.4 (trusted) -> 2001:db8::99 (first untrusted!)
	if got := l1.Meta().EffectiveRemote().Value; got != "2001:db8::99" {
		t.Fatalf("EffectiveRemote = %q, want 2001:db8::99", got)
	}

	// 2. Anti-spoofing: if a hop is "unknown", "_obfuscated", or unparseable between a forged left IP and a trusted right proxy,
	// right-to-left traversal MUST NOT skip over the unknown/malformed hop to trust the client-forged IP on the left.
	spoofHeaders := []http.Header{
		func() http.Header {
			h := http.Header{}
			h.Add("Forwarded", `for=1.1.1.1, for=unknown, for=10.0.0.5`)
			return h
		}(),
		func() http.Header {
			h := http.Header{}
			h.Add("Forwarded", `for=1.1.1.1, for="_hidden", for=10.0.0.5`)
			return h
		}(),
		func() http.Header {
			h := http.Header{}
			h.Add("X-Forwarded-For", `1.1.1.1, bogus_untrusted_token, 10.0.0.5`)
			return h
		}(),
	}
	for i, h := range spoofHeaders {
		l := newWSLink("127.0.0.1:50001", h)
		if _, err := p.Decorate(context.Background(), l); err != nil {
			t.Fatalf("case %d: unexpected error: %v", i, err)
		}
		if got := l.Meta().EffectiveRemote().Value; got == "1.1.1.1" {
			t.Fatalf("case %d: spoofed leftmost IP 1.1.1.1 was erroneously trusted across unknown/unparseable hop", i)
		}
	}
}
