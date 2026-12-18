package socks5

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/events"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
)

func TestSOCKS5_ReloadAndPasswordNeverLogged(t *testing.T) {
	const secretPass1 = "SOCKS5_SUPER_SECRET_PASS_1_XYZ!"
	const secretPass2 = "SOCKS5_SUPER_SECRET_PASS_2_ABC!"

	// Start a minimal mock SOCKS5 server that always rejects auth so handshake logs fire at Warn/Debug.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var buf [64]byte
				_, _ = conn.Read(buf[:])
				_, _ = conn.Write([]byte{0x05, 0x02}) // request username/password auth
				_, _ = conn.Read(buf[:])
				_, _ = conn.Write([]byte{0x01, 0x01}) // auth failed
			}(c)
		}
	}()

	var rawLogBuf bytes.Buffer
	var redactedLogBuf bytes.Buffer
	logger := slog.New(events.NewFanoutHandler(
		slog.NewJSONHandler(&rawLogBuf, &slog.HandlerOptions{Level: slog.LevelDebug}),
		events.NewRedactingHandler(slog.NewJSONHandler(&redactedLogBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
	))

	p := New()
	var _ interface {
		Reload(contract.ProvisionContext, any) error
	} = p

	pctx := contract.ProvisionContext{InstanceID: "s5", Logger: logger}
	if err := p.Provision(pctx, &Config{
		Server:         ln.Addr().String(),
		Username:       "alice",
		Password:       schema.SecretString(secretPass1),
		ConnectTimeout: schema.Duration(2 * time.Second),
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	// Trigger DialStream auth failure.
	_, _, _, err = p.DialStream(context.Background(), model.EndpointDesc{
		Kind:      model.EndpointKindIP,
		Value:     "127.0.0.1:80",
		Transport: "tcp",
	})
	if err == nil {
		t.Fatal("expected auth failure")
	}

	// Invalid reload must preserve old config.
	if err := p.Reload(pctx, &Config{Server: "bad-server-no-port"}); err == nil {
		t.Fatal("expected invalid Reload to fail")
	}
	cfg, _, _, _ := p.snapshot()
	if cfg.Server != ln.Addr().String() || cfg.Username != "alice" {
		t.Fatalf("prior config altered on failed Reload: %+v", cfg)
	}

	// Valid reload with a new password.
	if err := p.Reload(pctx, &Config{
		Server:         ln.Addr().String(),
		Username:       "bob",
		Password:       schema.SecretString(secretPass2),
		ConnectTimeout: schema.Duration(2 * time.Second),
	}); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	// Trigger ListenPacket auth failure too.
	if _, err := p.ListenPacket(context.Background(), ""); err == nil {
		t.Fatal("expected ListenPacket auth failure")
	}

	combinedLogs := rawLogBuf.String() + "\n" + redactedLogBuf.String()
	for _, secret := range []string{secretPass1, secretPass2} {
		if strings.Contains(combinedLogs, secret) {
			t.Fatalf("SOCKS5 plaintext password leaked into debug logs! found %q in:\n%s", secret, combinedLogs)
		}
	}
	if !strings.Contains(rawLogBuf.String(), "[REDACTED]") {
		t.Fatalf("expected SecretString to render as [REDACTED] even on raw handler:\n%s", rawLogBuf.String())
	}
	if !strings.Contains(rawLogBuf.String(), `"level":"WARN"`) || !strings.Contains(rawLogBuf.String(), "outbound.socks5 reloaded") {
		t.Fatalf("expected WARN handshake log and INFO reload log:\n%s", rawLogBuf.String())
	}
}
