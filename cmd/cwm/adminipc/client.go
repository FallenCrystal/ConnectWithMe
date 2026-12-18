package adminipc

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	defaultStatusTimeout = 5 * time.Second
	maxStatusBodyBytes   = 16 << 20 // 16 MiB
)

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
