package static_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/plugins/discovery/static"
)

type countingHost struct {
	*stubHost
	mu           sync.Mutex
	publishCalls map[string]int
	withdrawLog  []string
}

func newCountingHost(local model.NodeID) *countingHost {
	return &countingHost{
		stubHost:     newStubHost(local),
		publishCalls: make(map[string]int),
	}
}

func (h *countingHost) PublishCandidate(c model.Candidate) {
	h.stubHost.PublishCandidate(c)
	h.mu.Lock()
	h.publishCalls[c.ID]++
	h.mu.Unlock()
}

func (h *countingHost) WithdrawCandidate(id string) {
	h.stubHost.WithdrawCandidate(id)
	h.mu.Lock()
	h.withdrawLog = append(h.withdrawLog, id)
	h.mu.Unlock()
}

func TestStaticDiscovery_IncrementalReloadAndAtomicReject(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	p := static.New()
	host := newCountingHost("n_local_static")
	pctx := contract.ProvisionContext{Logger: logger}

	cfg1 := &static.Config{
		Candidates: []static.StaticCandidate{
			{
				ID:          "keep-me",
				HandlerType: "transport.tcp",
				Priority:    10,
				Spec:        json.RawMessage(`{"address":"10.0.0.1:443"}`),
			},
			{
				ID:          "update-me",
				HandlerType: "transport.tcp",
				Priority:    20,
				Spec:        json.RawMessage(`{"address":"10.0.0.2:443"}`),
			},
			{
				ID:          "remove-me",
				HandlerType: "transport.tcp",
				Priority:    30,
				Spec:        json.RawMessage(`{"address":"10.0.0.3:443"}`),
			},
		},
	}

	if err := p.Provision(pctx, cfg1); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	p.BindNetworkHost(host)
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Verify initial publish count == 1 for all three.
	host.mu.Lock()
	if host.publishCalls["keep-me"] != 1 || host.publishCalls["update-me"] != 1 || host.publishCalls["remove-me"] != 1 {
		t.Fatalf("unexpected initial publish counts: %+v", host.publishCalls)
	}
	host.mu.Unlock()

	// Invalid Reload (duplicate candidate ID) must fail atomically with zero withdrawals.
	badCfg := &static.Config{
		Candidates: []static.StaticCandidate{
			{ID: "dup", HandlerType: "transport.tcp", Spec: json.RawMessage(`{"address":"10.0.0.1:1"}`)},
			{ID: "dup", HandlerType: "transport.tcp", Spec: json.RawMessage(`{"address":"10.0.0.2:2"}`)},
		},
	}
	if err := p.Reload(pctx, badCfg); err == nil {
		t.Fatal("expected invalid Reload with duplicate IDs to fail")
	}
	host.mu.Lock()
	if len(host.withdrawLog) != 0 {
		t.Fatalf("failed Reload must not withdraw candidates, got %v", host.withdrawLog)
	}
	host.mu.Unlock()

	// Valid Reload: keep-me unchanged, update-me modified, remove-me dropped, add-me added.
	cfg2 := &static.Config{
		Candidates: []static.StaticCandidate{
			{
				ID:          "keep-me",
				HandlerType: "transport.tcp",
				Priority:    10,
				Spec:        json.RawMessage(`{"address":"10.0.0.1:443"}`),
			},
			{
				ID:          "update-me",
				HandlerType: "transport.tcp",
				Priority:    25,
				Spec:        json.RawMessage(`{"address":"10.0.0.22:443"}`),
			},
			{
				ID:          "add-me",
				HandlerType: "transport.tcp",
				Priority:    40,
				Spec:        json.RawMessage(`{"address":"10.0.0.4:443"}`),
			},
		},
	}
	if err := p.Reload(pctx, cfg2); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	host.mu.Lock()
	keepCalls := host.publishCalls["keep-me"]
	updateCalls := host.publishCalls["update-me"]
	addCalls := host.publishCalls["add-me"]
	withdraws := append([]string(nil), host.withdrawLog...)
	host.mu.Unlock()

	if keepCalls != 1 {
		t.Errorf("unchanged candidate keep-me should NOT be republished (calls=%d)", keepCalls)
	}
	if updateCalls != 2 {
		t.Errorf("changed candidate update-me should be republished once (calls=%d)", updateCalls)
	}
	if addCalls != 1 {
		t.Errorf("added candidate add-me should be published once (calls=%d)", addCalls)
	}

	hasRemoveWithdraw := false
	hasUpdateWithdraw := false
	for _, id := range withdraws {
		if id == "keep-me" {
			t.Errorf("unchanged candidate keep-me must NOT be withdrawn")
		}
		if id == "remove-me" {
			hasRemoveWithdraw = true
		}
		if id == "update-me" {
			hasUpdateWithdraw = true
		}
	}
	if !hasRemoveWithdraw || !hasUpdateWithdraw {
		t.Fatalf("expected withdrawals for remove-me and update-me, got %v", withdraws)
	}

	host.stubHost.mu.Lock()
	if len(host.stubHost.published) != 3 || host.stubHost.published["add-me"].Priority != 40 || host.stubHost.published["update-me"].Priority != 25 {
		t.Fatalf("unexpected live published map after reload: %+v", host.stubHost.published)
	}
	if _, stillHasRemoved := host.stubHost.published["remove-me"]; stillHasRemoved {
		t.Fatal("remove-me should be gone from published map")
	}
	host.stubHost.mu.Unlock()

	if !strings.Contains(logBuf.String(), "discovery.static reloaded") {
		t.Fatalf("expected structured reload log, got:\n%s", logBuf.String())
	}

	if err := p.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
}

func TestStaticDiscovery_ConcurrentStartReloadStopNoZombies(t *testing.T) {
	p := static.New()
	host := newCountingHost("n_race_static")
	p.BindNetworkHost(host)

	cfgA := &static.Config{
		Candidates: []static.StaticCandidate{
			{ID: "c1", HandlerType: "transport.tcp", Priority: 10, Spec: json.RawMessage(`{"address":"10.0.0.1:443"}`)},
			{ID: "c2", HandlerType: "transport.tcp", Priority: 20, Spec: json.RawMessage(`{"address":"10.0.0.2:443"}`)},
		},
	}
	cfgB := &static.Config{
		Candidates: []static.StaticCandidate{
			{ID: "c2", HandlerType: "transport.tcp", Priority: 25, Spec: json.RawMessage(`{"address":"10.0.0.22:443"}`)},
			{ID: "c3", HandlerType: "transport.tcp", Priority: 30, Spec: json.RawMessage(`{"address":"10.0.0.3:443"}`)},
		},
	}
	if err := p.Provision(contract.ProvisionContext{}, cfgA); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				switch (id + i) % 4 {
				case 0:
					_ = p.Start(context.Background())
				case 1:
					_ = p.Reload(contract.ProvisionContext{}, cfgA)
				case 2:
					_ = p.Reload(contract.ProvisionContext{}, cfgB)
				case 3:
					_ = p.Stop(context.Background())
				}
			}
		}(g)
	}
	wg.Wait()

	// Final Stop must leave ZERO zombie candidates in the host!
	if err := p.Stop(context.Background()); err != nil {
		t.Fatalf("final Stop: %v", err)
	}
	host.stubHost.mu.Lock()
	remaining := len(host.stubHost.published)
	host.stubHost.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("zombie candidates leaked after Stop: remaining=%d", remaining)
	}
}

func TestStaticDiscovery_DerivedVsExplicitIDCollision(t *testing.T) {
	// Step 1: Discover the auto-derived ID for candidate 0 (with empty ID).
	spec0 := json.RawMessage(`{"address":"10.10.0.1:443"}`)
	probeHost := newCountingHost("n_collision_node")
	probe := static.New()
	if err := probe.Provision(contract.ProvisionContext{}, &static.Config{
		Candidates: []static.StaticCandidate{
			{HandlerType: "transport.tcp", Priority: 10, Spec: spec0},
		},
	}); err != nil {
		t.Fatal(err)
	}
	probe.BindNetworkHost(probeHost)
	if err := probe.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	probeHost.stubHost.mu.Lock()
	var derivedID string
	for id := range probeHost.stubHost.published {
		derivedID = id
	}
	probeHost.stubHost.mu.Unlock()
	if derivedID == "" {
		t.Fatal("failed to capture auto-derived candidate ID")
	}

	// Step 2: Configure entry 0 with omitted ID (would hash to derivedID) AND entry 1 with explicit ID == derivedID.
	host := newCountingHost("n_collision_node")
	p := static.New()
	cfg := &static.Config{
		Candidates: []static.StaticCandidate{
			{HandlerType: "transport.tcp", Priority: 10, Spec: spec0},
			{ID: derivedID, HandlerType: "transport.tcp", Priority: 99, Spec: json.RawMessage(`{"address":"10.10.0.2:443"}`)},
		},
	}
	if err := p.Provision(contract.ProvisionContext{}, cfg); err != nil {
		t.Fatal(err)
	}
	// Mutating caller slice after Provision must not affect plugin state.
	cfg.Candidates[0].Priority = 777
	p.BindNetworkHost(host)
	if err := p.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Stop(context.Background()) }()

	host.stubHost.mu.Lock()
	defer host.stubHost.mu.Unlock()
	if len(host.stubHost.published) != 2 {
		t.Fatalf("expected 2 distinct published candidates (no collision overwrite), got %d: %+v", len(host.stubHost.published), host.stubHost.published)
	}
	explicitCand, ok := host.stubHost.published[derivedID]
	if !ok || explicitCand.Priority != 99 {
		t.Fatalf("explicit candidate %q missing or overwritten: %+v", derivedID, explicitCand)
	}
	host.mu.Lock()
	if host.publishCalls[derivedID] != 1 {
		host.mu.Unlock()
		t.Fatalf("explicit candidate %q published %d times, want 1", derivedID, host.publishCalls[derivedID])
	}
	host.mu.Unlock()
}
