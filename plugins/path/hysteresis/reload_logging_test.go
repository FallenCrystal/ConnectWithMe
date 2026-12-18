package hysteresis

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
)

func TestHysteresis_ReloadAndDecisionLogging(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	p := New()
	var _ interface {
		Reload(contract.ProvisionContext, any) error
	} = p

	pctx := contract.ProvisionContext{Logger: logger}
	if err := p.Provision(pctx, &Config{
		MinProbeSamples:           5,
		SwitchScoreRatio:          0.80,
		MinScoreDeltaMs:           10,
		HoldDownDuration:          schema.Duration(5 * time.Second),
		KeepStandbyLinks:          2,
		ReliableDatagramPenaltyMs: 30,
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	t0 := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	mkLink := func(id model.LinkID, rttMs int) contract.LinkMetricsSnapshot {
		return contract.LinkMetricsSnapshot{
			LinkID:       id,
			State:        contract.LinkActive,
			ProbeSamples: 10,
			SmoothedRTT:  time.Duration(rttMs) * time.Millisecond,
			RTTJitter:    time.Millisecond,
		}
	}

	// 1. Initial selection
	dec := p.Evaluate(t0, []contract.LinkMetricsSnapshot{mkLink(1, 100)}, contract.PathDecision{})
	if dec.StreamPrimary != 1 {
		t.Fatalf("initial StreamPrimary = %d, want 1", dec.StreamPrimary)
	}

	// 2. Quality hysteresis switch (100ms -> 20ms)
	dec = p.Evaluate(t0.Add(time.Second), []contract.LinkMetricsSnapshot{mkLink(1, 100), mkLink(2, 20)}, dec)
	if dec.StreamPrimary != 2 {
		t.Fatalf("switched StreamPrimary = %d, want 2", dec.StreamPrimary)
	}

	// 3. Better link 3 (5ms) arrives during 5s hold_down -> skipped + logged once
	dec = p.Evaluate(t0.Add(2*time.Second), []contract.LinkMetricsSnapshot{mkLink(1, 100), mkLink(2, 20), mkLink(3, 5)}, dec)
	if dec.StreamPrimary != 2 {
		t.Fatalf("expected hold_down to keep StreamPrimary=2, got %d", dec.StreamPrimary)
	}

	// 4. Invalid Reload must fail and keep previous config.
	if err := p.Reload(pctx, &Config{MinProbeSamples: 0, SwitchScoreRatio: 0.8}); err == nil {
		t.Fatal("expected invalid Reload to fail")
	}
	if p.MinProbeSamples() != 5 {
		t.Fatalf("MinProbeSamples altered on failed Reload: got %d", p.MinProbeSamples())
	}

	// 5. Valid Reload shortening hold_down to 500ms takes effect immediately on next Evaluate!
	if err := p.Reload(pctx, &Config{
		MinProbeSamples:           5,
		SwitchScoreRatio:          0.80,
		MinScoreDeltaMs:           10,
		HoldDownDuration:          schema.Duration(500 * time.Millisecond),
		KeepStandbyLinks:          2,
		ReliableDatagramPenaltyMs: 30,
	}); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	dec = p.Evaluate(t0.Add(2*time.Second), []contract.LinkMetricsSnapshot{mkLink(1, 100), mkLink(2, 20), mkLink(3, 5)}, dec)
	if dec.StreamPrimary != 3 {
		t.Fatalf("expected StreamPrimary=3 after Reload lowered hold_down_duration, got %d", dec.StreamPrimary)
	}

	logs := logBuf.String()
	for _, want := range []string{
		"selected primary link",
		"switched primary link",
		"quality_hysteresis",
		"skipped switch during hold_down cooldown",
		"path.quality_hysteresis reloaded",
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("expected log substring %q, got:\n%s", want, logs)
		}
	}
}
