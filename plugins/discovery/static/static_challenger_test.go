package static_test

import (
	"context"
	"encoding/json"
	"sync"
	"testing"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/plugins/discovery/static"
)

func TestChallenger_Static_IdempotentStartStopAndDuplicateDerivedIDs(t *testing.T) {
	h := newStubHost("n_local")
	p := static.New()

	cfg := &static.Config{
		Candidates: []static.StaticCandidate{
			{
				HandlerType: "transport.tcp",
				Priority:    100,
				Spec:        json.RawMessage(`{"address":"203.0.113.10:7001"}`),
			},
			{
				// Identical handler_type & spec without explicit ID must derive distinct IDs.
				HandlerType: "transport.tcp",
				Priority:    90,
				Spec:        json.RawMessage(`{"address":"203.0.113.10:7001"}`),
			},
		},
	}
	if err := p.Provision(contract.ProvisionContext{InstanceID: "st"}, cfg); err != nil {
		t.Fatal(err)
	}
	p.BindNetworkHost(h)

	if err := p.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Idempotent Start
	if err := p.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	h.mu.Lock()
	if len(h.published) != 2 {
		t.Fatalf("expected 2 distinct published candidates, got %d: %+v", len(h.published), h.published)
	}
	for _, c := range h.published {
		if c.Scope != model.ScopeNetwork || c.TargetNode != "n_local" {
			t.Fatalf("unexpected candidate metadata: %+v", c)
		}
	}
	h.mu.Unlock()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = p.Stop(context.Background())
		}()
	}
	wg.Wait()

	h.mu.Lock()
	if len(h.published) != 0 {
		t.Fatalf("expected all candidates withdrawn on Stop, remaining %+v", h.published)
	}
	h.mu.Unlock()
}

func TestChallenger_Static_ConfigValidationEdgeCases(t *testing.T) {
	badCfgs := []static.Config{
		{Candidates: []static.StaticCandidate{{ID: "bad/id", HandlerType: "transport.tcp", Spec: json.RawMessage(`{}`)}}},
		{Candidates: []static.StaticCandidate{{ID: "dup", HandlerType: "transport.tcp", Spec: json.RawMessage(`{}`)}, {ID: "dup", HandlerType: "transport.tcp", Spec: json.RawMessage(`{}`)}}},
		{Candidates: []static.StaticCandidate{{HandlerType: "transport.tcp", TTLMs: -1, Spec: json.RawMessage(`{}`)}}},
		{Candidates: []static.StaticCandidate{{HandlerType: "transport.tcp", CostWeight: -1, Spec: json.RawMessage(`{}`)}}},
		{Candidates: []static.StaticCandidate{{HandlerType: "transport.tcp", Scope: "bad_scope", Spec: json.RawMessage(`{}`)}}},
		{Candidates: []static.StaticCandidate{{HandlerType: "transport.tcp", Spec: json.RawMessage(`[]`)}}},
	}
	for i, c := range badCfgs {
		if err := c.Validate(); err == nil {
			t.Fatalf("case %d: expected Validate error, got nil", i)
		}
	}
}
