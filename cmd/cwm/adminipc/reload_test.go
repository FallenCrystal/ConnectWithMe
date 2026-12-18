package adminipc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/runtime"
)

type stubReloadProvider struct {
	mu    sync.Mutex
	fn    func(ctx context.Context, reason string) (contract.ConfigReloadedEvent, error)
	calls int
}

func (p *stubReloadProvider) Reload(ctx context.Context, reason string) (contract.ConfigReloadedEvent, error) {
	p.mu.Lock()
	p.calls++
	fn := p.fn
	p.mu.Unlock()
	if fn != nil {
		return fn(ctx, reason)
	}
	return contract.ConfigReloadedEvent{Generation: 1, Reason: reason}, nil
}

func TestServerReloadEndpoint_StatusCodes_AndZeroTokenLeak(t *testing.T) {
	runDir := t.TempDir()
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	rp := &stubReloadProvider{}
	srv, err := startWithRunDir(&staticProvider{
		snap: runtime.EngineSnapshot{Version: "0.1.0", StartedAt: time.Now().UTC()},
	}, "/abs/profile.jsonc", runDir, WithReloadProvider(rp), WithLogger(logger))
	if err != nil {
		t.Fatalf("startWithRunDir: %v", err)
	}
	defer func() { _ = srv.Close(context.Background()) }()

	rawRec, err := os.ReadFile(srv.DiscoveryPath())
	if err != nil {
		t.Fatal(err)
	}
	var rec InstanceRecord
	if err := json.Unmarshal(rawRec, &rec); err != nil {
		t.Fatal(err)
	}

	client := &http.Client{Timeout: 3 * time.Second}
	baseURL := "http://" + srv.Addr()

	// 1. Missing/invalid Bearer token -> 401
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/v1/reload", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing bearer status = %d, want 401", resp.StatusCode)
	}

	reqBad, _ := http.NewRequest(http.MethodPost, baseURL+"/v1/reload", nil)
	reqBad.Header.Set("Authorization", "Bearer wrong-token-value")
	respBad, err := client.Do(reqBad)
	if err != nil {
		t.Fatal(err)
	}
	_ = respBad.Body.Close()
	if respBad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong bearer status = %d, want 401", respBad.StatusCode)
	}

	// 2. Method enforcement: GET /v1/reload -> 405, POST /v1/health -> 405, POST /v1/status -> 405
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/v1/reload"},
		{http.MethodPost, "/v1/health"},
		{http.MethodPost, "/v1/status"},
	} {
		r, _ := http.NewRequest(tc.method, baseURL+tc.path, nil)
		r.Header.Set("Authorization", "Bearer "+rec.Token)
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s %s status = %d, want 405", tc.method, tc.path, res.StatusCode)
		}
	}

	// 3. 200 OK via TriggerReload client helper
	rp.mu.Lock()
	rp.fn = func(_ context.Context, reason string) (contract.ConfigReloadedEvent, error) {
		return contract.ConfigReloadedEvent{
			Generation:      2,
			Reason:          reason,
			NetworksUpdated: []string{"main"},
			RevokedPeers:    []string{"n_revoked"},
			LogLevelChanged: true,
		}, nil
	}
	rp.mu.Unlock()

	reloadResp, rawBody, err := TriggerReload(context.Background(), rec)
	if err != nil {
		t.Fatalf("TriggerReload 200: %v", err)
	}
	if len(rawBody) == 0 || reloadResp == nil || reloadResp.Summary.Generation != 2 || reloadResp.Summary.Reason != "ipc" || !reloadResp.Summary.LogLevelChanged {
		t.Fatalf("unexpected ReloadResponse: %+v", reloadResp)
	}

	// 4. 422 Unprocessable Entity on *config.ConfigError with diagnostics
	rp.mu.Lock()
	rp.fn = func(context.Context, string) (contract.ConfigReloadedEvent, error) {
		return contract.ConfigReloadedEvent{}, &config.ConfigError{
			Diagnostics: []config.Diagnostic{
				{Stage: config.StageSemantic, File: "/abs/profile.jsonc", Line: 7, Column: 3, Message: "unexpected token"},
			},
		}
	}
	rp.mu.Unlock()

	_, _, err = TriggerReload(context.Background(), rec)
	var httpErr *ReloadHTTPError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 ReloadHTTPError, got %v", err)
	}
	if len(httpErr.Diagnostics) != 1 || httpErr.Diagnostics[0].Line != 7 || httpErr.Diagnostics[0].Column != 3 {
		t.Fatalf("expected diagnostics with line 7 col 3, got %+v", httpErr.Diagnostics)
	}

	// 5. 422 Unprocessable Entity on runtime.ErrReloadRejected
	rp.mu.Lock()
	rp.fn = func(context.Context, string) (contract.ConfigReloadedEvent, error) {
		return contract.ConfigReloadedEvent{}, fmt.Errorf("%w: bad key", runtime.ErrReloadRejected)
	}
	rp.mu.Unlock()

	_, _, err = TriggerReload(context.Background(), rec)
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on ErrReloadRejected, got %v", err)
	}

	// 6. 409 Conflict on ErrReloadConflict & contract.ErrClosed
	for _, cerr := range []error{ErrReloadConflict, contract.ErrClosed} {
		rp.mu.Lock()
		rp.fn = func(context.Context, string) (contract.ConfigReloadedEvent, error) {
			return contract.ConfigReloadedEvent{}, cerr
		}
		rp.mu.Unlock()
		_, _, err = TriggerReload(context.Background(), rec)
		if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusConflict {
			t.Fatalf("expected 409 on %v, got %v", cerr, err)
		}
	}

	// 7. 500 Internal Server Error on unexpected error
	rp.mu.Lock()
	rp.fn = func(context.Context, string) (contract.ConfigReloadedEvent, error) {
		return contract.ConfigReloadedEvent{}, errors.New("boom")
	}
	rp.mu.Unlock()
	_, _, err = TriggerReload(context.Background(), rec)
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 on generic error, got %v", err)
	}

	// 8. Security Red Line: Bearer token must NEVER appear in slog output!
	logs := logBuf.String()
	if strings.Contains(logs, rec.Token) || strings.Contains(logs, "wrong-token-value") {
		t.Fatalf("SECURITY VIOLATION: Bearer token leaked into adminipc logs!\n%s", logs)
	}
}

func TestServerReloadEndpoint_NotImplementedWithoutProvider(t *testing.T) {
	runDir := t.TempDir()
	srv, err := startWithRunDir(&staticProvider{
		snap: runtime.EngineSnapshot{Version: "0.1.0"},
	}, "/abs/profile.jsonc", runDir)
	if err != nil {
		t.Fatalf("startWithRunDir: %v", err)
	}
	defer func() { _ = srv.Close(context.Background()) }()

	rawRec, err := os.ReadFile(srv.DiscoveryPath())
	if err != nil {
		t.Fatal(err)
	}
	var rec InstanceRecord
	if err := json.Unmarshal(rawRec, &rec); err != nil {
		t.Fatal(err)
	}

	_, _, err = TriggerReload(context.Background(), rec)
	var httpErr *ReloadHTTPError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusNotImplemented {
		t.Fatalf("expected 501 ReloadHTTPError without ReloadProvider, got %v", err)
	}
}
