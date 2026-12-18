package adminipc

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"ConnectWithMe/core/config"
)

const (
	defaultStatusTimeout = 5 * time.Second
	maxStatusBodyBytes   = 16 << 20 // 16 MiB
)

// ReloadHTTPError represents a non-200 HTTP response returned by POST /v1/reload.
type ReloadHTTPError struct {
	StatusCode  int
	Message     string
	Diagnostics []config.Diagnostic
}

func (e *ReloadHTTPError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("adminipc: /v1/reload returned HTTP %d: %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("adminipc: /v1/reload returned HTTP %d", e.StatusCode)
}

// FetchStatus queries GET /v1/status on inst using Bearer authentication and returns
// the decoded StatusSnapshot along with the raw JSON payload.
func FetchStatus(ctx context.Context, inst InstanceRecord) (*StatusSnapshot, []byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, defaultStatusTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+inst.Addr+"/v1/status", nil)
	if err != nil {
		return nil, nil, fmt.Errorf("adminipc: build status request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+inst.Token)

	client := &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("adminipc: request /v1/status: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxStatusBodyBytes))
	if err != nil {
		return nil, nil, fmt.Errorf("adminipc: read /v1/status response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, raw, fmt.Errorf("adminipc: /v1/status returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	var snap StatusSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, raw, fmt.Errorf("adminipc: decode /v1/status JSON: %w", err)
	}
	return &snap, raw, nil
}

// FetchMetrics queries GET /v1/metrics on inst using Bearer authentication and returns
// the Prometheus exposition text payload.
func FetchMetrics(ctx context.Context, inst InstanceRecord) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, defaultStatusTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+inst.Addr+"/v1/metrics", nil)
	if err != nil {
		return "", fmt.Errorf("adminipc: build metrics request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+inst.Token)

	client := &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("adminipc: request /v1/metrics: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxStatusBodyBytes))
	if err != nil {
		return "", fmt.Errorf("adminipc: read /v1/metrics response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("adminipc: /v1/metrics returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return string(raw), nil
}

// TriggerReload sends an authenticated POST /v1/reload request to inst and returns
// the decoded ReloadResponse along with the raw JSON payload.
func TriggerReload(ctx context.Context, inst InstanceRecord) (*ReloadResponse, []byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultReloadTimeout)
		defer cancel()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+inst.Addr+"/v1/reload", nil)
	if err != nil {
		return nil, nil, fmt.Errorf("adminipc: build reload request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+inst.Token)

	client := &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("adminipc: request /v1/reload: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxStatusBodyBytes))
	if err != nil {
		return nil, nil, fmt.Errorf("adminipc: read /v1/reload response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		var errResp ReloadErrorResponse
		_ = json.Unmarshal(raw, &errResp)
		msg := errResp.Error
		if msg == "" {
			msg = strings.TrimSpace(string(raw))
		}
		return nil, raw, &ReloadHTTPError{
			StatusCode:  resp.StatusCode,
			Message:     msg,
			Diagnostics: errResp.Diagnostics,
		}
	}

	var out ReloadResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, raw, fmt.Errorf("adminipc: decode /v1/reload JSON: %w", err)
	}
	return &out, raw, nil
}
