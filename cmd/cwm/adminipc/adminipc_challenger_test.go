package adminipc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ConnectWithMe/core/runtime"
)

func TestChallenger_AdminIPC_MethodsAndStaleHealthVariants(t *testing.T) {
	runDir := t.TempDir()
	srv, err := startWithRunDir(&staticProvider{
		snap: runtime.EngineSnapshot{
			Version:   "0.1.0",
			StartedAt: time.Now().UTC(),
			Profile:   "/abs/challenger.jsonc",
		},
	}, "/abs/challenger.jsonc", runDir)
	if err != nil {
		t.Fatalf("startWithRunDir: %v", err)
	}
	defer func() { _ = srv.Close(context.Background()) }()

	rawRec, err := os.ReadFile(srv.DiscoveryPath())
	if err != nil {
		t.Fatal(err)
	}
	// Read token via discoverInstancesInDir.
	insts, err := discoverInstancesInDir(runDir)
	if err != nil || len(insts) != 1 {
		t.Fatalf("discoverInstancesInDir = (%+v, %v), want 1 (%s)", insts, err, string(rawRec))
	}
	tok := insts[0].Token
	baseURL := "http://" + srv.Addr()
	client := &http.Client{Timeout: 2 * time.Second}

	// Verify all non-GET HTTP methods return 405 with valid token, and 401 without token.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodHead} {
		reqNoAuth, _ := http.NewRequest(method, baseURL+"/v1/status", nil)
		resp, err := client.Do(reqNoAuth)
		if err != nil {
			t.Fatalf("%s without auth: %v", method, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s without auth status=%d, want 401", method, resp.StatusCode)
		}

		reqAuth, _ := http.NewRequest(method, baseURL+"/v1/status", nil)
		reqAuth.Header.Set("Authorization", "Bearer "+tok)
		resp, err = client.Do(reqAuth)
		if err != nil {
			t.Fatalf("%s with auth: %v", method, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s with auth status=%d, want 405", method, resp.StatusCode)
		}
	}

	// Plant various PID-reuse and corrupt discovery files; all must be cleaned up.
	notFoundSrv := httptest.NewServer(http.NotFoundHandler())
	defer notFoundSrv.Close()

	unauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer unauthSrv.Close()

	nonJSONSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("not json"))
	}))
	defer nonJSONSrv.Close()

	staleFiles := []string{
		filepath.Join(runDir, "instance-empty.json"),
		filepath.Join(runDir, "instance-missing-fields.json"),
		filepath.Join(runDir, fmt.Sprintf("instance-%d-404.json", os.Getpid())),
		filepath.Join(runDir, fmt.Sprintf("instance-%d-401.json", os.Getpid())),
		filepath.Join(runDir, fmt.Sprintf("instance-%d-nonjson.json", os.Getpid())),
	}
	_ = os.WriteFile(staleFiles[0], []byte(""), 0o600)
	_ = os.WriteFile(staleFiles[1], []byte(`{"pid":1,"addr":"","token":""}`), 0o600)
	_ = writeInstanceFileAtomic(runDir, staleFiles[2], InstanceRecord{
		PID: os.Getpid(), Addr: strings.TrimPrefix(notFoundSrv.URL, "http://"), Token: strings.Repeat("1", 64),
	})
	_ = writeInstanceFileAtomic(runDir, staleFiles[3], InstanceRecord{
		PID: os.Getpid(), Addr: strings.TrimPrefix(unauthSrv.URL, "http://"), Token: strings.Repeat("2", 64),
	})
	_ = writeInstanceFileAtomic(runDir, staleFiles[4], InstanceRecord{
		PID: os.Getpid(), Addr: strings.TrimPrefix(nonJSONSrv.URL, "http://"), Token: strings.Repeat("3", 64),
	})

	live, err := discoverInstancesInDir(runDir)
	if err != nil {
		t.Fatalf("discoverInstancesInDir: %v", err)
	}
	if len(live) != 1 || live[0].PID != os.Getpid() || live[0].Addr != srv.Addr() {
		t.Fatalf("expected only real server live, got %+v", live)
	}
	for _, f := range staleFiles {
		if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected stale file %s cleaned up, stat err=%v", f, err)
		}
	}
}
