package direct

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/schema"
)

func TestDirect_ReloadAtomicAndLogging(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	p := New()
	var _ interface {
		Reload(contract.ProvisionContext, any) error
	} = p

	pctx := contract.ProvisionContext{Logger: logger}
	if err := p.Provision(pctx, &Config{
		LocalBindIP:  "127.0.0.1",
		SocketBuffer: schema.ByteSize(2 * 1024 * 1024),
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	// Invalid reload must fail and keep previous config.
	if err := p.Reload(pctx, &Config{LocalBindIP: "not-an-ip"}); err == nil {
		t.Fatal("expected invalid Reload to fail")
	}
	p.mu.RLock()
	if p.cfg.LocalBindIP != "127.0.0.1" || p.cfg.SocketBuffer != schema.ByteSize(2*1024*1024) {
		p.mu.RUnlock()
		t.Fatalf("previous config corrupted after failed Reload: %+v", p.cfg)
	}
	p.mu.RUnlock()

	// Valid reload updates state and emits Info log.
	if err := p.Reload(pctx, &Config{
		LocalBindIP:  "",
		SocketBuffer: schema.ByteSize(8 * 1024 * 1024),
	}); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	p.mu.RLock()
	if p.cfg.LocalBindIP != "" || p.cfg.SocketBuffer != schema.ByteSize(8*1024*1024) {
		p.mu.RUnlock()
		t.Fatalf("updated config not applied: %+v", p.cfg)
	}
	p.mu.RUnlock()

	if !strings.Contains(logBuf.String(), "outbound.direct reloaded") {
		t.Fatalf("expected reload info log, got:\n%s", logBuf.String())
	}
}
