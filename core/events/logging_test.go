package events_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ConnectWithMe/core/events"
	"ConnectWithMe/core/schema"
)

func TestParseLevelAndDefault(t *testing.T) {
	cases := []struct {
		in      string
		want    slog.Level
		wantErr bool
	}{
		{"debug", slog.LevelDebug, false},
		{"DEBUG", slog.LevelDebug, false},
		{"  Info  ", slog.LevelInfo, false},
		{"warn", slog.LevelWarn, false},
		{"WARN", slog.LevelWarn, false},
		{"error", slog.LevelError, false},
		{"Error", slog.LevelError, false},
		{"", slog.LevelInfo, true},
		{"trace", slog.LevelInfo, true},
		{"fatal", slog.LevelInfo, true},
	}

	for _, tc := range cases {
		got, err := events.ParseLevel(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseLevel(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && got != tc.want {
			t.Errorf("ParseLevel(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}

	if got := events.ParseLevelOrDefault("warn", slog.LevelDebug); got != slog.LevelWarn {
		t.Fatalf("ParseLevelOrDefault(warn) = %v, want warn", got)
	}
	if got := events.ParseLevelOrDefault("bogus", slog.LevelError); got != slog.LevelError {
		t.Fatalf("ParseLevelOrDefault(bogus) = %v, want fallback error", got)
	}
}

func TestDynamicLevelHotSwitch(t *testing.T) {
	var buf bytes.Buffer
	dl := events.NewDynamicLevel(slog.LevelInfo)
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: dl}))

	logger.Debug("hidden_before_switch")
	logger.Info("visible_info")

	if strings.Contains(buf.String(), "hidden_before_switch") {
		t.Fatalf("debug message should not appear at info level:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "visible_info") {
		t.Fatalf("info message missing:\n%s", buf.String())
	}

	// Invalid SetString leaves current level untouched.
	if err := dl.SetString("invalid"); err == nil {
		t.Fatal("expected error for invalid level string")
	}
	if dl.Level() != slog.LevelInfo {
		t.Fatalf("level changed on invalid SetString: got %v", dl.Level())
	}

	// Hot-switch to debug.
	if err := dl.SetString("DEBUG"); err != nil {
		t.Fatalf("SetString(DEBUG) failed: %v", err)
	}
	logger.Debug("visible_after_switch")
	if !strings.Contains(buf.String(), "visible_after_switch") {
		t.Fatalf("debug message should appear after hot-switch:\n%s", buf.String())
	}

	// Hot-switch to error.
	dl.Set(slog.LevelError)
	logger.Warn("hidden_warn")
	logger.Error("visible_error")
	if strings.Contains(buf.String(), "hidden_warn") {
		t.Fatalf("warn should be filtered at error level:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "visible_error") {
		t.Fatalf("error missing at error level:\n%s", buf.String())
	}

	// Concurrent reads/writes under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			levels := []slog.Level{slog.LevelDebug, slog.LevelInfo, slog.LevelWarn, slog.LevelError}
			for j := 0; j < 100; j++ {
				dl.Set(levels[(id+j)%len(levels)])
				_ = dl.Level()
				_ = dl.String()
			}
		}(i)
	}
	wg.Wait()

	// Nil receiver safety.
	var nilDL *events.DynamicLevel
	if nilDL.Level() != slog.LevelInfo {
		t.Fatalf("nil DynamicLevel.Level() = %v, want info", nilDL.Level())
	}
	nilDL.Set(slog.LevelDebug)
}

func TestContextualLoggersNoDuplicateNetworkID(t *testing.T) {
	var buf bytes.Buffer
	base := slog.New(slog.NewJSONHandler(&buf, nil))

	comp := events.ComponentLogger(base, "engine")
	netLog := events.NetworkLogger(comp, "net_alpha")
	plugLog := events.WithPlugin(netLog, "transport.udp", "udp_in_0")
	plugLog.Info("bound")

	line := strings.TrimSpace(buf.String())
	if strings.Count(line, `"network_id"`) != 1 {
		t.Fatalf("expected exactly one network_id field, got:\n%s", line)
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, line)
	}
	if rec["component"] != "engine" || rec["network_id"] != "net_alpha" ||
		rec["plugin_type"] != "transport.udp" || rec["plugin_id"] != "udp_in_0" {
		t.Fatalf("unexpected contextual fields: %+v", rec)
	}

	// Nil safety and empty component no-op.
	if events.ComponentLogger(nil, "") == nil {
		t.Fatal("ComponentLogger(nil, \"\") returned nil")
	}
	if events.WithComponent(base, "ctrl") == nil {
		t.Fatal("WithComponent returned nil")
	}
	if events.WithPlugin(nil, "a", "b") == nil {
		t.Fatal("WithPlugin(nil) returned nil")
	}
}

type failingHandler struct {
	slog.Handler
	err error
}

func (f *failingHandler) Handle(ctx context.Context, r slog.Record) error {
	_ = f.Handler.Handle(ctx, r)
	return f.err
}

func TestFanoutHandler(t *testing.T) {
	var consoleBuf, fileBuf bytes.Buffer
	consoleH := slog.NewTextHandler(&consoleBuf, &slog.HandlerOptions{Level: slog.LevelWarn})
	fileH := slog.NewJSONHandler(&fileBuf, &slog.HandlerOptions{Level: slog.LevelDebug})

	fan := events.NewFanoutHandler(nil, consoleH, fileH)
	logger := slog.New(fan).With("network_id", "net1").WithGroup("metrics")

	logger.Debug("debug_only", "rtt_ms", 12)
	logger.Warn("both_sinks", "reason", "degraded")

	if strings.Contains(consoleBuf.String(), "debug_only") {
		t.Fatalf("console sink should not receive debug record:\n%s", consoleBuf.String())
	}
	if !strings.Contains(consoleBuf.String(), "both_sinks") || !strings.Contains(consoleBuf.String(), "metrics.reason=degraded") {
		t.Fatalf("console sink missing warn record/group:\n%s", consoleBuf.String())
	}
	if !strings.Contains(fileBuf.String(), "debug_only") || !strings.Contains(fileBuf.String(), "both_sinks") {
		t.Fatalf("file sink should receive both debug and warn records:\n%s", fileBuf.String())
	}

	// Error propagation when a child handler fails.
	wantErr := errors.New("disk full")
	var sinkA, sinkB bytes.Buffer
	errFan := events.NewFanoutHandler(
		&failingHandler{Handler: slog.NewTextHandler(&sinkA, nil), err: wantErr},
		slog.NewTextHandler(&sinkB, nil),
	)
	rec := slog.NewRecord(time.Now(), slog.LevelInfo, "test_err", 0)
	if err := errFan.Handle(context.Background(), rec); !errors.Is(err, wantErr) {
		t.Fatalf("expected error %v, got %v", wantErr, err)
	}
	if !strings.Contains(sinkB.String(), "test_err") {
		t.Fatalf("second sink should still receive record when first sink fails")
	}
}

func TestRotatingFileWriter(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "sub", "cwm.log")

	w, err := events.NewRotatingFileWriter(logPath, 64, 3)
	if err != nil {
		t.Fatalf("NewRotatingFileWriter: %v", err)
	}

	// Write enough chunks to trigger multiple rotations.
	for i := 0; i < 12; i++ {
		line := fmt.Sprintf("entry-%02d-0123456789abcdef0123456789\n", i)
		n, err := w.Write([]byte(line))
		if err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
		if n != len(line) {
			t.Fatalf("short write %d != %d", n, len(line))
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Idempotent close.
	if err := w.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	// Writing after close returns os.ErrClosed.
	if _, err := w.Write([]byte("after-close\n")); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("expected os.ErrClosed after close, got %v", err)
	}

	// With maxFiles=3, active file + .1 + .2 exist, .3 must NOT exist.
	for _, p := range []string{logPath, logPath + ".1", logPath + ".2"} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("expected rotated file %s to exist: %v", p, err)
		}
		if info.Size() == 0 {
			t.Fatalf("rotated file %s is empty", p)
		}
	}
	if _, err := os.Stat(logPath + ".3"); !os.IsNotExist(err) {
		t.Fatalf("expected %s.3 not to exist (bounded maxFiles=3), got err=%v", logPath, err)
	}

	// Test maxFiles=1 (truncate/replace with no backup files) and concurrent writes under -race.
	singlePath := filepath.Join(dir, "single.log")
	sw, err := events.NewRotatingFileWriter(singlePath, 48, 1)
	if err != nil {
		t.Fatalf("NewRotatingFileWriter single: %v", err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_, _ = sw.Write([]byte(fmt.Sprintf("g%d-j%02d-payload-data\n", id, j)))
			}
		}(g)
	}
	wg.Wait()
	_ = sw.Close()
	if _, err := os.Stat(singlePath + ".1"); !os.IsNotExist(err) {
		t.Fatalf("maxFiles=1 must not leave .1 backup, got err=%v", err)
	}

	if _, err := events.NewRotatingFileWriter("", 64, 3); err == nil {
		t.Fatal("expected error for empty path")
	}
}

func TestRateLimiter(t *testing.T) {
	rl := events.NewRateLimiter(10 * time.Second)
	t0 := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	emit, sup := rl.Allow(t0)
	if !emit || sup != 0 {
		t.Fatalf("first Allow = (%v, %d), want (true, 0)", emit, sup)
	}

	for i := 1; i <= 5; i++ {
		emit, sup = rl.Allow(t0.Add(time.Duration(i) * time.Second))
		if emit || sup != 0 {
			t.Fatalf("within window Allow #%d = (%v, %d), want (false, 0)", i, emit, sup)
		}
	}

	// Exactly at 10s boundary -> emit and report 5 suppressed.
	emit, sup = rl.Allow(t0.Add(10 * time.Second))
	if !emit || sup != 5 {
		t.Fatalf("post-window Allow = (%v, %d), want (true, 5)", emit, sup)
	}

	// Next window with no suppressed events -> emit with 0 suppressed.
	emit, sup = rl.Allow(t0.Add(25 * time.Second))
	if !emit || sup != 0 {
		t.Fatalf("quiet next window Allow = (%v, %d), want (true, 0)", emit, sup)
	}

	// Concurrent safety under -race: emitted + suppressed must equal total calls.
	concRL := events.NewRateLimiter(10 * time.Second)
	const workers = 16
	const callsPerWorker = 50
	var emitted atomic.Uint64
	var totalSuppressed atomic.Uint64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < callsPerWorker; j++ {
				if ok, s := concRL.Allow(t0); ok {
					emitted.Add(1)
					totalSuppressed.Add(s)
				}
			}
		}()
	}
	wg.Wait()

	// Final flush after interval to collect remaining suppressed count.
	if ok, s := concRL.Allow(t0.Add(10 * time.Second)); !ok {
		t.Fatal("expected final Allow after interval to emit")
	} else {
		totalSuppressed.Add(s)
	}
	if emitted.Load() != 1 {
		t.Fatalf("expected exactly 1 emission during t0 burst, got %d", emitted.Load())
	}
	wantSup := uint64(workers*callsPerWorker - 1)
	if totalSuppressed.Load() != wantSup {
		t.Fatalf("suppressed = %d, want %d", totalSuppressed.Load(), wantSup)
	}

	// Disabled / nil limiter always emits.
	var nilRL *events.RateLimiter
	if ok, _ := nilRL.Allow(t0); !ok {
		t.Fatal("nil RateLimiter should always emit")
	}
	if ok, _ := events.NewRateLimiter(0).Allow(t0); !ok {
		t.Fatal("zero-interval RateLimiter should always emit")
	}
}

type secretLogValuer struct {
	pub  string
	priv string
}

func (s secretLogValuer) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("public_key", s.pub),
		slog.String("private_key", s.priv),
	)
}

func TestRedactingHandlerZeroSecretLeakAtDebugLevel(t *testing.T) {
	const (
		x25519PrivKey  = "base64:SUPER_SECRET_X25519_PRIVATE_KEY_DO_NOT_LEAK="
		x25519PubKey   = "base64:SAFE_PUBLIC_KEY_ALLOWED_IN_LOGS_1234567890A="
		socks5Password = "s0cks5-p@ssw0rd-plaintext!"
		bearerToken    = "deadbeef0123456789abcdef9876543210fedcba"
		apiKeyVal      = "sk-live-secret-api-key-9999"
		credVal        = "ultra-secret-credential-blob"
		nestedSecret   = "nested-group-secret-value"
		withAttrSecret = "with-attrs-secret-token"
		groupSecVal    = "inside-sensitive-group-value"
	)

	var jsonBuf, textBuf bytes.Buffer
	base := events.NewRedactingHandler(events.NewFanoutHandler(
		slog.NewJSONHandler(&jsonBuf, &slog.HandlerOptions{Level: slog.LevelDebug}),
		slog.NewTextHandler(&textBuf, &slog.HandlerOptions{Level: slog.LevelDebug}),
	))

	logger := slog.New(base).With(
		slog.String("network_id", "prod_net"),
		slog.String("auth_token", withAttrSecret),
		slog.String("public_key", x25519PubKey),
		slog.String("key_file", "./keys/node.cwmkey"),
		slog.String("key_path", "/etc/cwm/tls.key"),
	)

	// 1. Direct sensitive keys + allowlisted keys at Debug level.
	logger.Debug("handshake_and_auth_debug",
		slog.String("private_key", x25519PrivKey),
		slog.String("PRIV_KEY", x25519PrivKey),
		slog.String("password", socks5Password),
		slog.String("passwd", socks5Password),
		slog.Any("socks5_pass", schema.SecretString(socks5Password)),
		slog.String("secret", nestedSecret),
		slog.String("token", bearerToken),
		slog.String("Authorization", "Bearer "+bearerToken),
		slog.String("bearer", bearerToken),
		slog.String("X-API-Key", apiKeyVal),
		slog.String("credential", credVal),
		slog.Any("identity_valuer", secretLogValuer{pub: x25519PubKey, priv: x25519PrivKey}),
		slog.Any("http_headers", http.Header{
			"Authorization": {"Bearer " + bearerToken},
			"User-Agent":    {"cwm-client/1.0"},
		}),
		slog.Any("json_map", map[string]any{
			"nested": map[string]any{
				"private_key": x25519PrivKey,
				"public_key":  x25519PubKey,
			},
			"token": bearerToken,
		}),
		slog.Group("socks5_cfg",
			slog.String("username", "alice"),
			slog.String("password", socks5Password),
		),
	)

	// 2. WithGroup using a sensitive group name redacts all child attributes.
	logger.WithGroup("credentials").Debug("sensitive_group_log",
		slog.String("raw_blob", groupSecVal),
	)

	allLogs := jsonBuf.String() + "\n" + textBuf.String()

	// Assert ZERO occurrence of any sensitive secret plaintext in either JSON or text output.
	forbidden := []string{
		x25519PrivKey,
		socks5Password,
		bearerToken,
		apiKeyVal,
		credVal,
		nestedSecret,
		withAttrSecret,
		groupSecVal,
	}
	for _, secret := range forbidden {
		if strings.Contains(allLogs, secret) {
			t.Fatalf("SECRET LEAKED into debug logs! found %q in:\n%s", secret, allLogs)
		}
	}

	// Assert allowlisted safe fields and non-sensitive values ARE preserved verbatim.
	allowed := []string{
		x25519PubKey,
		"./keys/node.cwmkey",
		"/etc/cwm/tls.key",
		"cwm-client/1.0",
		"alice",
		events.RedactedValue,
	}
	for _, want := range allowed {
		if !strings.Contains(jsonBuf.String(), want) {
			t.Fatalf("expected safe value %q to be preserved in JSON logs:\n%s", want, jsonBuf.String())
		}
	}

	// Validate JSON structure of first log line explicitly.
	lines := strings.Split(strings.TrimSpace(jsonBuf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSON log lines, got %d:\n%s", len(lines), jsonBuf.String())
	}
	var first map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("invalid JSON line: %v", err)
	}
	for _, key := range []string{"private_key", "PRIV_KEY", "password", "passwd", "socks5_pass", "secret", "token", "Authorization", "bearer", "X-API-Key", "credential", "auth_token"} {
		if first[key] != events.RedactedValue {
			t.Errorf("expected key %q to be %q, got %#v", key, events.RedactedValue, first[key])
		}
	}
	if first["public_key"] != x25519PubKey {
		t.Errorf("public_key altered: got %#v", first["public_key"])
	}
	if first["key_file"] != "./keys/node.cwmkey" {
		t.Errorf("key_file altered: got %#v", first["key_file"])
	}
	if first["key_path"] != "/etc/cwm/tls.key" {
		t.Errorf("key_path altered: got %#v", first["key_path"])
	}
	if idGroup, ok := first["identity_valuer"].(map[string]any); !ok ||
		idGroup["public_key"] != x25519PubKey || idGroup["private_key"] != events.RedactedValue {
		t.Errorf("identity_valuer group unexpected: %#v", first["identity_valuer"])
	}
	if socksGroup, ok := first["socks5_cfg"].(map[string]any); !ok ||
		socksGroup["username"] != "alice" || socksGroup["password"] != events.RedactedValue {
		t.Errorf("socks5_cfg group unexpected: %#v", first["socks5_cfg"])
	}
}
