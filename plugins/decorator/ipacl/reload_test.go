package ipacl

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

func TestIPACL_ReloadAtomicAndStructuredLogging(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	p := New()
	pctx := contract.ProvisionContext{Logger: logger}
	if err := p.Provision(pctx, &Config{
		AllowCIDRs:  mustCIDRs(t, "10.0.0.0/8"),
		NonIPPolicy: NonIPPolicyDeny,
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	makeLink := func(addr string) *stubRawLink {
		ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: addr, Transport: "tcp"}
		meta := model.NewLinkMeta(model.DirectionInbound, "test", ep, ep, model.LinkCapabilities{
			NativeReliability: model.ReliabilityOrderedStream,
			MaxFrameBytes:     65535,
		})
		return &stubRawLink{meta: meta, packet: &stubCarrier{}}
	}

	// Initially 10.1.2.3 allowed, 192.168.1.1 denied.
	if _, err := p.Decorate(context.Background(), makeLink("10.1.2.3:1000")); err != nil {
		t.Fatalf("expected 10.1.2.3 allowed: %v", err)
	}
	if _, err := p.Decorate(context.Background(), makeLink("192.168.1.1:1000")); err == nil {
		t.Fatal("expected 192.168.1.1 denied")
	}

	// Invalid reload must fail atomically and preserve prior allow_cidrs.
	if err := p.Reload(pctx, &Config{NonIPPolicy: "invalid_policy"}); err == nil {
		t.Fatal("expected invalid Reload to fail")
	}
	if _, err := p.Decorate(context.Background(), makeLink("10.1.2.3:1000")); err != nil {
		t.Fatalf("prior rule should survive failed Reload: %v", err)
	}

	// Valid live reload flips rules: deny 10.0.0.0/8, allow 192.168.0.0/16.
	if err := p.Reload(pctx, &Config{
		AllowCIDRs:  mustCIDRs(t, "192.168.0.0/16"),
		DenyCIDRs:   mustCIDRs(t, "10.0.0.0/8"),
		NonIPPolicy: NonIPPolicyDeny,
	}); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	if _, err := p.Decorate(context.Background(), makeLink("10.1.2.3:1000")); err == nil {
		t.Fatal("expected 10.1.2.3 denied after reload")
	}
	if _, err := p.Decorate(context.Background(), makeLink("192.168.1.1:1000")); err != nil {
		t.Fatalf("expected 192.168.1.1 allowed after reload: %v", err)
	}

	// Verify structured Warn log on denial and Info log on reload.
	foundDenyWarn := false
	foundReloadInfo := false
	for _, line := range strings.Split(strings.TrimSpace(logBuf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid JSON log line %q: %v", line, err)
		}
		if rec["level"] == "WARN" && rec["reason"] == "deny_cidrs" && rec["remote"] != nil && rec["immediate_remote"] != nil {
			foundDenyWarn = true
		}
		if rec["level"] == "INFO" && strings.Contains(rec["msg"].(string), "reloaded") {
			foundReloadInfo = true
		}
	}
	if !foundDenyWarn {
		t.Fatalf("expected structured WARN log on deny_cidr, got logs:\n%s", logBuf.String())
	}
	if !foundReloadInfo {
		t.Fatalf("expected structured INFO log on reload, got logs:\n%s", logBuf.String())
	}
}
