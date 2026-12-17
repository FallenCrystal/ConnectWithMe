package hysteresis_test

import (
	"math"
	"slices"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/plugins/path/hysteresis"
)

func TestChallenger_HysteresisNaNInfAndZeroConfigBounds(t *testing.T) {
	invalidCases := []struct {
		name string
		mod  func(*hysteresis.Config)
	}{
		{"min_probe_samples_0", func(c *hysteresis.Config) { c.MinProbeSamples = 0 }},
		{"switch_score_ratio_0", func(c *hysteresis.Config) { c.SwitchScoreRatio = 0 }},
		{"switch_score_ratio_below_min", func(c *hysteresis.Config) { c.SwitchScoreRatio = 0.099999 }},
		{"switch_score_ratio_above_max", func(c *hysteresis.Config) { c.SwitchScoreRatio = 0.990001 }},
		{"switch_score_ratio_nan", func(c *hysteresis.Config) { c.SwitchScoreRatio = math.NaN() }},
		{"switch_score_ratio_pos_inf", func(c *hysteresis.Config) { c.SwitchScoreRatio = math.Inf(1) }},
		{"switch_score_ratio_neg_inf", func(c *hysteresis.Config) { c.SwitchScoreRatio = math.Inf(-1) }},
		{"min_score_delta_nan", func(c *hysteresis.Config) { c.MinScoreDeltaMs = math.NaN() }},
		{"min_score_delta_pos_inf", func(c *hysteresis.Config) { c.MinScoreDeltaMs = math.Inf(1) }},
		{"min_score_delta_neg_inf", func(c *hysteresis.Config) { c.MinScoreDeltaMs = math.Inf(-1) }},
		{"min_score_delta_neg", func(c *hysteresis.Config) { c.MinScoreDeltaMs = -1e-9 }},
		{"hold_down_neg", func(c *hysteresis.Config) { c.HoldDownDuration = schema.Duration(-time.Nanosecond) }},
		{"keep_standby_neg", func(c *hysteresis.Config) { c.KeepStandbyLinks = -1 }},
		{"penalty_nan", func(c *hysteresis.Config) { c.ReliableDatagramPenaltyMs = math.NaN() }},
		{"penalty_pos_inf", func(c *hysteresis.Config) { c.ReliableDatagramPenaltyMs = math.Inf(1) }},
		{"penalty_neg_inf", func(c *hysteresis.Config) { c.ReliableDatagramPenaltyMs = math.Inf(-1) }},
		{"penalty_neg", func(c *hysteresis.Config) { c.ReliableDatagramPenaltyMs = -1e-9 }},
	}

	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			cfg := hysteresis.NewConfig()
			tc.mod(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("Validate() succeeded for %s: %+v", tc.name, cfg)
			}
			p := hysteresis.New()
			if err := p.Provision(contract.ProvisionContext{}, cfg); err == nil {
				t.Fatalf("Provision() succeeded for %s: %+v", tc.name, cfg)
			}
		})
	}

	// Valid exact boundary & zero configs must be accepted and preserved.
	for _, tc := range []struct {
		name string
		cfg  *hysteresis.Config
	}{
		{
			name: "min_boundaries_and_zeros",
			cfg: &hysteresis.Config{
				MinProbeSamples:           1,
				SwitchScoreRatio:          0.1,
				MinScoreDeltaMs:           0,
				HoldDownDuration:          0,
				KeepStandbyLinks:          0,
				ReliableDatagramPenaltyMs: 0,
			},
		},
		{
			name: "max_switch_ratio_0.99",
			cfg: &hysteresis.Config{
				MinProbeSamples:           1,
				SwitchScoreRatio:          0.99,
				MinScoreDeltaMs:           0,
				HoldDownDuration:          0,
				KeepStandbyLinks:          0,
				ReliableDatagramPenaltyMs: 0,
			},
		},
	} {
		t.Run("valid_"+tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); err != nil {
				t.Fatalf("Validate() failed: %v", err)
			}
			p := hysteresis.New()
			if err := p.Provision(contract.ProvisionContext{}, tc.cfg); err != nil {
				t.Fatalf("Provision() failed: %v", err)
			}
			if p.MinProbeSamples() != tc.cfg.MinProbeSamples {
				t.Fatalf("MinProbeSamples = %d, want %d", p.MinProbeSamples(), tc.cfg.MinProbeSamples)
			}
		})
	}

	// Probe NaN/Inf LossRate in LinkMetricsSnapshot during Evaluate:
	// A broken link metric with NaN LossRate must NEVER hijack a healthy primary.
	t.Run("nan_loss_rate_candidate_must_not_hijack", func(t *testing.T) {
		p := hysteresis.New()
		t0 := time.Unix(1000, 0)
		l1 := makeSnap(1, contract.LinkActive, 5, 20, 0, 0, model.ReliabilityUnreliablePacket, 100)
		dec := p.Evaluate(t0, []contract.LinkMetricsSnapshot{l1}, contract.PathDecision{})
		if dec.StreamPrimary != 1 {
			t.Fatalf("initial primary = %d, want 1", dec.StreamPrimary)
		}
		l2NaN := makeSnap(2, contract.LinkActive, 5, 1, 0, math.NaN(), model.ReliabilityUnreliablePacket, 100)
		dec = p.Evaluate(t0.Add(10*time.Second), []contract.LinkMetricsSnapshot{l1, l2NaN}, dec)
		if dec.StreamPrimary != 1 {
			t.Fatalf("candidate with NaN LossRate hijacked primary! got %d, want 1", dec.StreamPrimary)
		}

		// With default KeepStandbyLinks=2, finite link 3 must sort before NaN link 2 in Standby.
		l3Finite := makeSnap(3, contract.LinkActive, 5, 50, 0, 0, model.ReliabilityUnreliablePacket, 100)
		dec = p.Evaluate(t0.Add(20*time.Second), []contract.LinkMetricsSnapshot{l1, l2NaN, l3Finite}, dec)
		if dec.StreamPrimary != 1 {
			t.Fatalf("primary = %d, want 1", dec.StreamPrimary)
		}
		if !slices.Equal(dec.Standby, []model.LinkID{3, 2}) {
			t.Fatalf("Standby = %v, want [3 2] (finite link sorted before NaN)", dec.Standby)
		}
	})
}

func TestChallenger_HysteresisExactTiesNegativeAndZeroScores(t *testing.T) {
	p := hysteresis.New()
	if err := p.Provision(contract.ProvisionContext{}, &hysteresis.Config{
		MinProbeSamples:           1,
		SwitchScoreRatio:          0.80,
		MinScoreDeltaMs:           0,
		HoldDownDuration:          0,
		KeepStandbyLinks:          0,
		ReliableDatagramPenaltyMs: 0,
	}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(2000, 0)

	// Negative scores (CostWeight < 100) and exact ties:
	// Link 10 and Link 4 both have score = 0 + 0 + 0 + 0.2*(50-100) = -10.
	l10 := makeSnap(10, contract.LinkActive, 1, 0, 0, 0, model.ReliabilityUnreliablePacket, 50)
	l4 := makeSnap(4, contract.LinkActive, 1, 0, 0, 0, model.ReliabilityUnreliablePacket, 50)
	dec := p.Evaluate(t0, []contract.LinkMetricsSnapshot{l10, l4}, contract.PathDecision{})
	if dec.StreamPrimary != 4 || dec.DatagramPrimary != 4 {
		t.Fatalf("initial negative tie: got (%d, %d), want (4, 4)", dec.StreamPrimary, dec.DatagramPrimary)
	}

	// Lower LinkID (1) appears with identical negative score -10 -> current primary 4 MUST be preserved.
	l1Tie := makeSnap(1, contract.LinkActive, 1, 0, 0, 0, model.ReliabilityUnreliablePacket, 50)
	dec = p.Evaluate(t0.Add(time.Millisecond), []contract.LinkMetricsSnapshot{l10, l4, l1Tie}, dec)
	if dec.StreamPrimary != 4 || dec.DatagramPrimary != 4 {
		t.Fatalf("exact negative score tie did not preserve current primary 4: got (%d, %d)", dec.StreamPrimary, dec.DatagramPrimary)
	}
}

func TestChallenger_HysteresisRapidWarmingUpZeroHoldDownZeroStandbyNilMeta(t *testing.T) {
	p := hysteresis.New()
	if err := p.Provision(contract.ProvisionContext{}, &hysteresis.Config{
		MinProbeSamples:           1,
		SwitchScoreRatio:          0.80,
		MinScoreDeltaMs:           0,
		HoldDownDuration:          0,
		KeepStandbyLinks:          0,
		ReliableDatagramPenaltyMs: 30,
	}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(3000, 0)

	// LinkID == 0 must be ignored; Meta == nil defaults CostWeight=100 and non-reliable datagram penalty.
	lZero := contract.LinkMetricsSnapshot{LinkID: 0, State: contract.LinkActive, ProbeSamples: 10}
	l1WarmNilMeta := contract.LinkMetricsSnapshot{
		LinkID:       1,
		Meta:         nil,
		State:        contract.LinkWarmingUp,
		ProbeSamples: 0,
		SmoothedRTT:  50 * time.Millisecond,
	}
	l2WarmTCP := makeSnap(2, contract.LinkWarmingUp, 0, 10, 0, 0, model.ReliabilityOrderedStream, 100)

	dec := p.Evaluate(t0, []contract.LinkMetricsSnapshot{lZero, l1WarmNilMeta, l2WarmTCP}, contract.PathDecision{})
	if _, hasZero := dec.Scores[0]; hasZero {
		t.Fatal("LinkID 0 must not appear in Scores")
	}
	// Stream: Link 2 (10ms) < Link 1 (50ms). Datagram: Link 1 (nil Meta -> 50ms, no penalty) vs Link 2 (TCP -> 10+30=40ms).
	if dec.StreamPrimary != 2 || dec.DatagramPrimary != 2 {
		t.Fatalf("WarmingUp primaries = (%d, %d), want (2, 2)", dec.StreamPrimary, dec.DatagramPrimary)
	}

	// Rapid WarmingUp -> Active on Link 1 (even worse stream score 50ms vs Link 2 WarmingUp 10ms) upgrades immediately!
	l1ActiveNilMeta := contract.LinkMetricsSnapshot{
		LinkID:       1,
		Meta:         nil,
		State:        contract.LinkActive,
		ProbeSamples: 1,
		SmoothedRTT:  50 * time.Millisecond,
	}
	dec = p.Evaluate(t0, []contract.LinkMetricsSnapshot{l1ActiveNilMeta, l2WarmTCP}, dec)
	if dec.StreamPrimary != 1 || dec.DatagramPrimary != 1 {
		t.Fatalf("rapid WarmingUp->Active upgrade = (%d, %d), want (1, 1)", dec.StreamPrimary, dec.DatagramPrimary)
	}

	// Same timestamp t0 with HoldDownDuration == 0: Link 2 becomes Active (10ms <= 50*0.80), switches immediately!
	// Link 3 (Active, 100ms) with KeepStandbyLinks == 0 goes straight to Prune (Standby empty).
	l2ActiveTCP := makeSnap(2, contract.LinkActive, 1, 10, 0, 0, model.ReliabilityOrderedStream, 100)
	l3ActiveTCP := makeSnap(3, contract.LinkActive, 1, 100, 0, 0, model.ReliabilityOrderedStream, 100)
	dec = p.Evaluate(t0, []contract.LinkMetricsSnapshot{l1ActiveNilMeta, l2ActiveTCP, l3ActiveTCP}, dec)
	if dec.StreamPrimary != 2 {
		t.Fatalf("expected rapid switch 1->2 at same timestamp with HoldDownDuration=0, got %d", dec.StreamPrimary)
	}
	// DatagramPrimary: l1 nil Meta (50ms) vs l2 TCP (10+30=40ms) -> 40 <= 50*0.80 (40)! Switches to 2!
	if dec.DatagramPrimary != 2 {
		t.Fatalf("expected DatagramPrimary switch 1->2 (nil Meta vs TCP 40<=50*0.80), got %d", dec.DatagramPrimary)
	}
	if len(dec.Standby) != 0 {
		t.Fatalf("KeepStandbyLinks=0 produced non-empty Standby: %v", dec.Standby)
	}
	if !slices.Equal(dec.Prune, []model.LinkID{1, 3}) {
		t.Fatalf("KeepStandbyLinks=0 Prune = %v, want [1 3]", dec.Prune)
	}
}
