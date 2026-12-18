package httpforwarded

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
)

type reloadMockLink struct {
	meta *model.LinkMeta
}

func (l *reloadMockLink) Meta() *model.LinkMeta         { return l.meta }
func (l *reloadMockLink) Stream() contract.RawStream    { return nil }
func (l *reloadMockLink) Packet() contract.FrameCarrier { return nil }
func (l *reloadMockLink) Close() error                  { return nil }

func TestHTTPForwarded_ReloadAndWarnLogs(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	cidr1, _ := schema.ParseCIDR("127.0.0.0/8")
	cidr2, _ := schema.ParseCIDR("10.20.0.0/16")

	p := New()
	var _ interface {
		Reload(contract.ProvisionContext, any) error
	} = p

	if err := p.Provision(contract.ProvisionContext{Logger: logger}, &Config{
		TrustedCIDRs:    schema.CIDRList{cidr1},
		UntrustedAction: ActionReject,
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	makeLink := func() *reloadMockLink {
		meta := model.NewLinkMeta(
			model.DirectionInbound,
			"ws-in",
			model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:8080", Transport: "ws"},
			model.EndpointDesc{Kind: model.EndpointKindIP, Value: "10.20.1.9:51000", Transport: "ws"},
			model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535},
		)
		meta.SetClaim(claimHTTPHeaders, http.Header{
			"X-Forwarded-For": {"198.51.100.77"},
		})
		return &reloadMockLink{meta: meta}
	}

	// Untrusted proxy rejected + Warn logged.
	if _, err := p.Decorate(context.Background(), makeLink()); !errors.Is(err, contract.ErrUntrustedProxySource) {
		t.Fatalf("expected ErrUntrustedProxySource, got %v", err)
	}
	if !strings.Contains(logBuf.String(), `"level":"WARN"`) || !strings.Contains(logBuf.String(), "untrusted_source") {
		t.Fatalf("expected WARN log for untrusted proxy source, got:\n%s", logBuf.String())
	}

	// Invalid Reload fails without mutating state.
	if err := p.Reload(contract.ProvisionContext{Logger: logger}, &Config{
		TrustedCIDRs: nil,
	}); err == nil {
		t.Fatal("expected invalid Reload to fail")
	}
	if _, err := p.Decorate(context.Background(), makeLink()); !errors.Is(err, contract.ErrUntrustedProxySource) {
		t.Fatalf("expected prior config retained after failed Reload, got %v", err)
	}

	// Valid Reload trusts 10.20.0.0/16 -> verified observation added.
	if err := p.Reload(contract.ProvisionContext{Logger: logger}, &Config{
		TrustedCIDRs:    schema.CIDRList{cidr2},
		UntrustedAction: ActionReject,
	}); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	link := makeLink()
	if _, err := p.Decorate(context.Background(), link); err != nil {
		t.Fatalf("Decorate after Reload failed: %v", err)
	}
	if got := link.Meta().EffectiveRemote().Value; got != "198.51.100.77" {
		t.Fatalf("EffectiveRemote = %q, want 198.51.100.77", got)
	}
}
