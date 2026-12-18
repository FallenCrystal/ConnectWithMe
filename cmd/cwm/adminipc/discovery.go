package adminipc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const healthProbeTimeout = 500 * time.Millisecond

// DiscoverInstances reads instance-*.json discovery records from RunDir, verifies OS process
// liveness and probes GET /v1/health on each, removes stale records, and returns live instances
// sorted by PID.
func DiscoverInstances() ([]InstanceRecord, error) {
	runDir, err := RunDir()
	if err != nil {
		return nil, err
	}
	return discoverInstancesInDir(runDir)
}

func discoverInstancesInDir(runDir string) ([]InstanceRecord, error) {
	entries, err := os.ReadDir(runDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}

	httpClient := &http.Client{
		Timeout: healthProbeTimeout,
		Transport: &http.Transport{
			DisableKeepAlives: true,
		},
	}

	var live []InstanceRecord
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, "instance-") || !strings.HasSuffix(name, ".json") {
			continue
		}

		filePath := filepath.Join(runDir, name)
		raw, err := os.ReadFile(filePath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			continue
		}

		var rec InstanceRecord
		if err := json.Unmarshal(raw, &rec); err != nil || rec.PID <= 0 || rec.Addr == "" || rec.Token == "" {
			_ = os.Remove(filePath)
			continue
		}

		if !isProcessAlive(rec.PID) {
			_ = os.Remove(filePath)
			continue
		}

		if !probeHealth(httpClient, rec) {
			_ = os.Remove(filePath)
			continue
		}

		live = append(live, rec)
	}

	slices.SortFunc(live, func(a, b InstanceRecord) int {
		if a.PID < b.PID {
			return -1
		}
		if a.PID > b.PID {
			return 1
		}
		return strings.Compare(a.Addr, b.Addr)
	})

	return live, nil
}

func probeHealth(client *http.Client, rec InstanceRecord) bool {
	ctx, cancel := context.WithTimeout(context.Background(), healthProbeTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+rec.Addr+"/v1/health", nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+rec.Token)

	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return false
	}

	var body struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return false
	}
	return body.Status == "ok"
}
