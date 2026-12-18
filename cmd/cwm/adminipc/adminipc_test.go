package adminipc

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	stdruntime "runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/runtime"
)

type staticProvider struct {
	snap runtime.EngineSnapshot
}

func (p *staticProvider) Snapshot() runtime.EngineSnapshot {
	return p.snap
}

func TestRunDir(t *testing.T) {
	dir, err := RunDir()
	if err != nil {
		t.Fatalf("RunDir() error = %v", err)
	}
	suffix := filepath.Join("cwm", "run")
	if !strings.HasSuffix(dir, suffix) {
		t.Fatalf("RunDir() = %q, expected suffix %q", dir, suffix)
	}
}

func TestStartValidation(t *testing.T) {
	if _, err := startWithRunDir(nil, "/tmp/p.jsonc", t.TempDir()); err == nil {
		t.Fatal("expected error for nil provider")
	}
}

func TestServerAuthMethodsAndHealth(t *testing.T) {
	runDir := t.TempDir()
	srv, err := startWithRunDir(&staticProvider{
		snap: runtime.EngineSnapshot{
			Version:   "0.1.0",
			StartedAt: time.Now().UTC().Truncate(time.Second),
			Profile:   "/abs/profile.jsonc",
		},
	}, "/abs/profile.jsonc", runDir)
	if err != nil {
		t.Fatalf("startWithRunDir() error = %v", err)
	}
	defer func() {
		_ = srv.Close(context.Background())
	}()

	if !strings.HasPrefix(srv.Addr(), "127.0.0.1:") {
		t.Fatalf("unexpected addr %q", srv.Addr())
	}

	rawRec, err := os.ReadFile(srv.DiscoveryPath())
	if err != nil {
		t.Fatalf("read discovery file: %v", err)
	}
	var rec InstanceRecord
	if err := json.Unmarshal(rawRec, &rec); err != nil {
		t.Fatalf("unmarshal discovery file: %v", err)
	}
	if rec.PID != os.Getpid() || rec.Addr != srv.Addr() || rec.Profile != "/abs/profile.jsonc" {
		t.Fatalf("unexpected InstanceRecord: %+v", rec)
	}
	if len(rec.Token) != 64 {
		t.Fatalf("expected 64-char hex token, got len=%d (%q)", len(rec.Token), rec.Token)
	}
	if _, err := hex.DecodeString(rec.Token); err != nil {
		t.Fatalf("token is not valid hex: %v", err)
	}

	if stdruntime.GOOS != "windows" {
		info, err := os.Stat(srv.DiscoveryPath())
		if err != nil {
			t.Fatalf("stat discovery file: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected discovery file perm 0600, got %o", perm)
		}
	}

	client := &http.Client{Timeout: 2 * time.Second}
	baseURL := "http://" + srv.Addr()

	// 1. Missing Authorization header -> 401
	resp, err := client.Get(baseURL + "/v1/health")
	if err != nil {
		t.Fatalf("GET /v1/health without auth: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing auth status = %d, want 401", resp.StatusCode)
	}

	// 2. Wrong Bearer token -> 401
	req, _ := http.NewRequest(http.MethodGet, baseURL+"/v1/status", nil)
	req.Header.Set("Authorization", "Bearer "+strings.Repeat("0", 64))
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("GET /v1/status wrong token: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", resp.StatusCode)
	}

	// 3. Non-Bearer scheme -> 401
	req, _ = http.NewRequest(http.MethodGet, baseURL+"/v1/health", nil)
	req.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("GET /v1/health basic auth: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("non-bearer status = %d, want 401", resp.StatusCode)
	}

	// 4. Non-GET method with valid token -> 405
	req, _ = http.NewRequest(http.MethodPost, baseURL+"/v1/status", nil)
	req.Header.Set("Authorization", "Bearer "+rec.Token)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("POST /v1/status: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /v1/status status = %d, want 405", resp.StatusCode)
	}

	// 5. Unknown path with valid token -> 404
	req, _ = http.NewRequest(http.MethodGet, baseURL+"/v1/nope", nil)
	req.Header.Set("Authorization", "Bearer "+rec.Token)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("GET /v1/nope: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /v1/nope status = %d, want 404", resp.StatusCode)
	}

	// 6. Valid GET /v1/health -> 200 {"status":"ok"}
	req, _ = http.NewRequest(http.MethodGet, baseURL+"/v1/health", nil)
	req.Header.Set("Authorization", "Bearer "+rec.Token)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("GET /v1/health: %v", err)
	}
	var healthBody map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&healthBody); err != nil {
		resp.Body.Close()
		t.Fatalf("decode health: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || healthBody["status"] != "ok" {
		t.Fatalf("health response = %d %+v", resp.StatusCode, healthBody)
	}

	// 7. Close removes discovery file and is idempotent
	if err := srv.Close(context.Background()); err != nil {
		t.Fatalf("first Close() error = %v", err)
	}
	if _, err := os.Stat(srv.DiscoveryPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected discovery file removed, stat err = %v", err)
	}
	if err := srv.Close(context.Background()); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
}

func TestFetchStatusRoundTripAndLinkMetaDTO(t *testing.T) {
	runDir := t.TempDir()
	now := time.Date(2026, 12, 17, 16, 55, 0, 0, time.UTC)
	sid, err := model.ParseSessionID("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("ParseSessionID: %v", err)
	}

	meta := model.NewLinkMeta(
		model.DirectionInbound,
		"tcp-in-1",
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:17001", Transport: "tcp"},
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "10.0.0.2:44321", Transport: "tcp"},
		model.LinkCapabilities{
			NativeReliability: model.ReliabilityOrderedStream,
			MaxFrameBytes:     65535,
			SupportsRoaming:   false,
			IsRelay:           false,
			CostWeight:        100,
		},
	)
	meta.AppendObservation(model.ObservedEndpoint{
		Endpoint:       model.EndpointDesc{Kind: model.EndpointKindIP, Value: "198.51.100.42:55000", Transport: "tcp"},
		Verified:       true,
		VerifierPlugin: "decorator.proxy_protocol",
		ObservedAt:     now,
	})
	// Unverified observation must NOT affect EffectiveRemote in serialized output.
	meta.AppendObservation(model.ObservedEndpoint{
		Endpoint:       model.EndpointDesc{Kind: model.EndpointKindIP, Value: "192.0.2.99:9999", Transport: "tcp"},
		Verified:       false,
		VerifierPlugin: "decorator.http_forwarded",
		ObservedAt:     now.Add(time.Second),
	})
	meta.SetClaim("decorator.tls.secret_token", "must-not-leak")

	snap := runtime.EngineSnapshot{
		Version:   "0.1.0",
		StartedAt: now,
		Profile:   "/abs/host.jsonc",
		Networks: []runtime.NetworkSnapshot{
			{
				ID: "default",
				Local: model.PeerIdentity{
					NodeID:      "n_localnode12345678901234",
					DisplayName: "Host",
					Grants: model.PeerGrants{
						AllowRelay: true,
						IsAnchor:   true,
						Tags:       []string{"anchor"},
					},
				},
				Sessions: []contract.SessionInfo{
					{
						Peer: model.PeerIdentity{
							NodeID:      "n_peernode123456789012345",
							DisplayName: "PlayerB",
							Grants: model.PeerGrants{
								PublishServices: []string{"svc-*"},
							},
						},
						SessionID:       sid,
						State:           contract.SessionActive,
						StreamPrimary:   7,
						DatagramPrimary: 8,
						Standby:         []model.LinkID{9},
						ActiveChannels:  2,
						Migrations:      4,
						DatagramDrops:   1,
						Links: []contract.LinkMetricsSnapshot{
							{
								LinkID:         7,
								Meta:           meta,
								State:          contract.LinkActive,
								ConnectedAt:    now,
								LastRecvAt:     now.Add(2 * time.Second),
								ProbeSamples:   12,
								SmoothedRTT:    17 * time.Millisecond,
								RTTJitter:      2 * time.Millisecond,
								LossRate:       0.005,
								InFlightFrames: 3,
								Score:          94.5,
								TxBytes:        2048,
								RxBytes:        4096,
								TxFrames:       20,
								RxFrames:       35,
							},
						},
					},
				},
				Catalog: []model.ServiceDescriptor{
					{
						ServiceID:      "demo-service",
						OwnerNode:      "n_localnode12345678901234",
						Kind:           "tcp.forward",
						Delivery:       model.DeliveryReliableOrdered,
						AcceptedProtos: []string{model.ProtoRawBytes},
						Metadata:       map[string]any{"label": "Minecraft"},
						Version:        3,
					},
				},
				LocalEndpoints: []runtime.LocalEndpointInfo{
					{
						PluginID: "svc-in",
						Name:     "listen",
						Endpoint: model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:18080", Transport: "tcp"},
					},
				},
				PacketSockets: []runtime.PacketSocketSnapshot{
					{
						ID:               "udp_main",
						Local:            model.EndpointDesc{Kind: model.EndpointKindIP, Value: "0.0.0.0:17002", Transport: "udp"},
						DroppedUnmatched: 5,
						DroppedOverflow:  2,
					},
				},
			},
		},
	}

	srv, err := startWithRunDir(&staticProvider{snap: snap}, snap.Profile, runDir)
	if err != nil {
		t.Fatalf("startWithRunDir: %v", err)
	}
	defer func() { _ = srv.Close(context.Background()) }()

	insts, err := discoverInstancesInDir(runDir)
	if err != nil {
		t.Fatalf("discoverInstancesInDir: %v", err)
	}
	if len(insts) != 1 {
		t.Fatalf("expected 1 discovered instance, got %d", len(insts))
	}

	got, raw, err := FetchStatus(context.Background(), insts[0])
	if err != nil {
		t.Fatalf("FetchStatus: %v", err)
	}
	if strings.Contains(string(raw), "must-not-leak") {
		t.Fatal("raw status JSON leaked LinkMeta claim")
	}

	if got.Version != "0.1.0" || got.Profile != "/abs/host.jsonc" {
		t.Fatalf("unexpected top-level snapshot: %+v", got)
	}
	if len(got.Networks) != 1 {
		t.Fatalf("expected 1 network, got %d", len(got.Networks))
	}
	net := got.Networks[0]
	if net.ID != "default" || net.Local.DisplayName != "Host" || !net.Local.Grants.IsAnchor {
		t.Fatalf("unexpected network local: %+v", net)
	}
	if len(net.Sessions) != 1 {
		t.Fatalf("expected 1 session, got %d", len(net.Sessions))
	}
	sess := net.Sessions[0]
	if sess.SessionID != sid || sess.StreamPrimary != 7 || sess.DatagramPrimary != 8 || len(sess.Standby) != 1 || sess.Standby[0] != 9 {
		t.Fatalf("unexpected session routing fields: %+v", sess)
	}
	if sess.ActiveChannels != 2 || sess.Migrations != 4 || sess.DatagramDrops != 1 {
		t.Fatalf("unexpected session telemetry fields: %+v", sess)
	}
	if len(sess.Links) != 1 || sess.Links[0].Meta == nil {
		t.Fatalf("expected 1 link with Meta, got %+v", sess.Links)
	}
	lm := sess.Links[0]
	if lm.LinkID != 7 || lm.SmoothedRTT != 17*time.Millisecond || lm.Score != 94.5 || lm.TxBytes != 2048 || lm.RxBytes != 4096 || lm.TxFrames != 20 || lm.RxFrames != 35 {
		t.Fatalf("unexpected link metrics: %+v", lm)
	}
	if lm.Meta.Local.Value != "127.0.0.1:17001" || lm.Meta.ImmediateRemote.Value != "10.0.0.2:44321" {
		t.Fatalf("unexpected Meta endpoints: %+v", lm.Meta)
	}
	if lm.Meta.EffectiveRemote.Value != "198.51.100.42:55000" {
		t.Fatalf("EffectiveRemote = %q, want 198.51.100.42:55000", lm.Meta.EffectiveRemote.Value)
	}
	if lm.Meta.Capabilities.MaxFrameBytes != 65535 || lm.Meta.Capabilities.CostWeight != 100 {
		t.Fatalf("unexpected Meta capabilities: %+v", lm.Meta.Capabilities)
	}
	if len(net.Catalog) != 1 || net.Catalog[0].ServiceID != "demo-service" || net.Catalog[0].Version != 3 {
		t.Fatalf("unexpected catalog: %+v", net.Catalog)
	}
	if len(net.LocalEndpoints) != 1 || net.LocalEndpoints[0].Endpoint.Value != "127.0.0.1:18080" {
		t.Fatalf("unexpected local endpoints: %+v", net.LocalEndpoints)
	}
	if len(net.PacketSockets) != 1 || net.PacketSockets[0].ID != "udp_main" || net.PacketSockets[0].DroppedUnmatched != 5 || net.PacketSockets[0].DroppedOverflow != 2 {
		t.Fatalf("unexpected packet sockets: %+v", net.PacketSockets)
	}

	// Verify FetchStatus surfaces HTTP error status cleanly.
	badInst := insts[0]
	badInst.Token = strings.Repeat("f", 64)
	if _, _, err := FetchStatus(context.Background(), badInst); err == nil {
		t.Fatal("expected FetchStatus error on bad token")
	}
}

func TestDiscoverInstancesStaleAndPIDReuseCleanup(t *testing.T) {
	// Missing run dir -> empty slice, nil error.
	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	got, err := discoverInstancesInDir(missingDir)
	if err != nil || len(got) != 0 {
		t.Fatalf("missing dir = (%v, %v), want empty/nil", got, err)
	}

	runDir := t.TempDir()

	// 1. Real live server (uses os.Getpid()).
	srv, err := startWithRunDir(&staticProvider{}, "/abs/live.jsonc", runDir)
	if err != nil {
		t.Fatalf("startWithRunDir: %v", err)
	}
	defer func() { _ = srv.Close(context.Background()) }()

	// 2. Dead PID stale file -> must be removed.
	deadFile := filepath.Join(runDir, "instance-99999999.json")
	if err := writeInstanceFileAtomic(runDir, deadFile, InstanceRecord{
		PID:     99999999,
		Addr:    srv.Addr(),
		Token:   strings.Repeat("a", 64),
		Profile: "/abs/dead.jsonc",
	}); err != nil {
		t.Fatalf("write dead record: %v", err)
	}

	// 3. PID reuse case A: alive PID (os.Getpid()) with closed port -> health probe fails -> removed.
	closedSrv := httptest.NewServer(http.NewServeMux())
	closedAddr := strings.TrimPrefix(closedSrv.URL, "http://")
	closedSrv.Close()

	reuseClosedFile := filepath.Join(runDir, fmt.Sprintf("instance-%d-reuse-closed.json", os.Getpid()))
	if err := writeInstanceFileAtomic(runDir, reuseClosedFile, InstanceRecord{
		PID:     os.Getpid(),
		Addr:    closedAddr,
		Token:   strings.Repeat("b", 64),
		Profile: "/abs/reuse-closed.jsonc",
	}); err != nil {
		t.Fatalf("write reuse-closed record: %v", err)
	}

	// 4. PID reuse case B: alive PID (os.Getpid()) with non-ok HTTP server -> health probe fails -> removed.
	badHealthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"starting"}`))
	}))
	defer badHealthSrv.Close()
	badHealthFile := filepath.Join(runDir, fmt.Sprintf("instance-%d-reuse-bad.json", os.Getpid()))
	if err := writeInstanceFileAtomic(runDir, badHealthFile, InstanceRecord{
		PID:     os.Getpid(),
		Addr:    strings.TrimPrefix(badHealthSrv.URL, "http://"),
		Token:   strings.Repeat("c", 64),
		Profile: "/abs/reuse-bad.jsonc",
	}); err != nil {
		t.Fatalf("write reuse-bad record: %v", err)
	}

	// 5. Corrupt JSON file -> removed.
	corruptFile := filepath.Join(runDir, "instance-12345.json")
	if err := os.WriteFile(corruptFile, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}

	// 6. Unrelated file -> untouched.
	unrelatedFile := filepath.Join(runDir, "notes.txt")
	if err := os.WriteFile(unrelatedFile, []byte("keep"), 0o600); err != nil {
		t.Fatalf("write unrelated file: %v", err)
	}

	// 7. Second healthy server with lower synthetic PID (os.Getpid() is alive; use pid=1? No, on some systems pid=1
	// might return EPERM which isProcessAlive treats as alive! Wait: let's test sorting with another alive PID, e.g. os.Getppid()).
	ppid := os.Getppid()
	if ppid > 0 && ppid != os.Getpid() {
		tok2 := strings.Repeat("d", 64)
		healthySrv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+tok2 || r.URL.Path != "/v1/health" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		}))
		defer healthySrv2.Close()
		secondFile := filepath.Join(runDir, fmt.Sprintf("instance-%d.json", ppid))
		if err := writeInstanceFileAtomic(runDir, secondFile, InstanceRecord{
			PID:     ppid,
			Addr:    strings.TrimPrefix(healthySrv2.URL, "http://"),
			Token:   tok2,
			Profile: "/abs/parent.jsonc",
		}); err != nil {
			t.Fatalf("write second healthy record: %v", err)
		}
	}

	live, err := discoverInstancesInDir(runDir)
	if err != nil {
		t.Fatalf("discoverInstancesInDir: %v", err)
	}

	for _, stale := range []string{deadFile, reuseClosedFile, badHealthFile, corruptFile} {
		if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected stale file %s to be removed, stat err = %v", stale, err)
		}
	}
	if _, err := os.Stat(unrelatedFile); err != nil {
		t.Fatalf("expected unrelated file to remain: %v", err)
	}

	wantCount := 1
	if ppid > 0 && ppid != os.Getpid() {
		wantCount = 2
	}
	if len(live) != wantCount {
		t.Fatalf("live count = %d, want %d (%+v)", len(live), wantCount, live)
	}
	for i := 1; i < len(live); i++ {
		if live[i-1].PID > live[i].PID {
			t.Fatalf("instances not sorted by PID: %+v", live)
		}
	}
}

func TestConcurrentFetchAndCloseRace(t *testing.T) {
	runDir := t.TempDir()
	srv, err := startWithRunDir(&staticProvider{
		snap: runtime.EngineSnapshot{
			Version: "0.1.0",
			Profile: "/abs/race.jsonc",
		},
	}, "/abs/race.jsonc", runDir)
	if err != nil {
		t.Fatalf("startWithRunDir: %v", err)
	}

	insts, err := discoverInstancesInDir(runDir)
	if err != nil || len(insts) != 1 {
		t.Fatalf("discoverInstancesInDir = (%+v, %v)", insts, err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				_, _, _ = FetchStatus(context.Background(), insts[0])
			}
		}()
	}

	time.Sleep(5 * time.Millisecond)
	if err := srv.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	wg.Wait()
}
