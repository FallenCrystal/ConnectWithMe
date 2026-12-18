package proxyproto

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"testing"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
)

type reloadTestLink struct {
	meta   *model.LinkMeta
	stream contract.RawStream
}

func (l *reloadTestLink) Meta() *model.LinkMeta         { return l.meta }
func (l *reloadTestLink) Stream() contract.RawStream    { return l.stream }
func (l *reloadTestLink) Packet() contract.FrameCarrier { return nil }
func (l *reloadTestLink) Close() error                  { return l.stream.Close() }

func TestProxyProto_ReloadAndWarnLogs(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	cidr1, _ := schema.ParseCIDR("127.0.0.0/8")
	cidr2, _ := schema.ParseCIDR("10.10.0.0/16")

	p := New()
	// Structural check for Wave 2 contract.Reloadable
	var _ interface {
		Reload(contract.ProvisionContext, any) error
	} = p

	if err := p.Provision(contract.ProvisionContext{Logger: logger}, &Config{
		TrustedCIDRs:    schema.CIDRList{cidr1},
		UntrustedAction: ActionReject,
		RequireHeader:   true,
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	// Untrusted source 10.10.1.5 is rejected and logs Warn.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
	localEP := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:17001", Transport: "tcp"}
	remEP := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "10.10.1.5:43210", Transport: "tcp"}

	if _, err := p.Decorate(context.Background(), &reloadTestLink{
		meta:   model.NewLinkMeta(model.DirectionInbound, "in", localEP, remEP, caps),
		stream: c1,
	}); !errors.Is(err, contract.ErrUntrustedProxySource) {
		t.Fatalf("expected ErrUntrustedProxySource, got %v", err)
	}
	if !strings.Contains(logBuf.String(), `"level":"WARN"`) || !strings.Contains(logBuf.String(), "untrusted_source") {
		t.Fatalf("expected WARN log for untrusted proxy source, got:\n%s", logBuf.String())
	}

	// Invalid Reload must fail and leave existing config intact.
	if err := p.Reload(contract.ProvisionContext{Logger: logger}, &Config{
		TrustedCIDRs: nil, // invalid: empty
	}); err == nil {
		t.Fatal("expected invalid Reload to fail")
	}
	if _, err := p.Decorate(context.Background(), &reloadTestLink{
		meta:   model.NewLinkMeta(model.DirectionInbound, "in", localEP, remEP, caps),
		stream: c1,
	}); !errors.Is(err, contract.ErrUntrustedProxySource) {
		t.Fatalf("prior config should remain active after failed Reload, got %v", err)
	}

	// Valid Reload trusting 10.10.0.0/16 with RequireHeader=false lets 10.10.1.5 pass through.
	if err := p.Reload(contract.ProvisionContext{Logger: logger}, &Config{
		TrustedCIDRs:    schema.CIDRList{cidr2},
		UntrustedAction: ActionReject,
		RequireHeader:   false,
	}); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	s1, s2 := net.Pipe()
	defer s1.Close()
	defer s2.Close()
	go func() {
		_, _ = s2.Write([]byte("CWM1"))
	}()
	wrapped, err := p.Decorate(context.Background(), &reloadTestLink{
		meta:   model.NewLinkMeta(model.DirectionInbound, "in", localEP, remEP, caps),
		stream: s1,
	})
	if err != nil {
		t.Fatalf("Decorate after Reload failed: %v", err)
	}
	if wrapped == nil {
		t.Fatal("expected non-nil wrapped link")
	}
}
