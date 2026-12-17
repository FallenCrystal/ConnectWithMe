package hysteresis_test

import (
	"bytes"
	"encoding/json"
	"math"
	"slices"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/plugins/path/hysteresis"
	jv6 "github.com/santhosh-tekuri/jsonschema/v6"
)

func makeMeta(rel model.ReliabilityKind, costWeight int) *model.LinkMeta {
	return model.NewLinkMeta(
		model.DirectionOutbound,
		"test",
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:1000"},
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:2000"},
		model.LinkCapabilities{
			NativeReliability: rel,
			MaxFrameBytes:     1200,
			CostWeight:        costWeight,
		},
	)
}

func makeSnap(id model.LinkID, st contract.LinkState, samples uint32, srttMs, jitterMs float64, loss float64, rel model.ReliabilityKind, costWeight int) contract.LinkMetricsSnapshot {
	return contract.LinkMetricsSnapshot{
		LinkID:       id,
		Meta:         makeMeta(rel, costWeight),
		State:        st,
		ProbeSamples: samples,
		SmoothedRTT:  time.Duration(srttMs * float64(time.Millisecond)),
		RTTJitter:    time.Duration(jitterMs * float64(time.Millisecond)),
		LossRate:     loss,
	}
}

func TestRegistrationAndInterfaces(t *testing.T) {
	spec, ok := registry.Default().Lookup(hysteresis.PluginType)
	if !ok {
		t.Fatalf("%s is not registered", hysteresis.PluginType)
	}
	if spec.Category != contract.CategoryPathPolicy {
		t.Fatalf("category = %q, want %q", spec.Category, contract.CategoryPathPolicy)
	}
	if !spec.SlotDefault {
		t.Fatal("path.quality_hysteresis must declare SlotDefault: true")
	}

	defSpec, ok := registry.Default().SlotDefault(contract.CategoryPathPolicy)
	if !ok || defSpec.Type != hysteresis.PluginType {
		t.Fatalf("SlotDefault(path) = (%q, %v), want %q", defSpec.Type, ok, hysteresis.PluginType)
	}

	cfg := spec.NewConfig().(*hysteresis.Config)
	if cfg.MinProbeSamples != 5 ||
		cfg.SwitchScoreRatio != 0.80 ||
		cfg.MinScoreDeltaMs != 10 ||
		cfg.HoldDownDuration != schema.Duration(5*time.Second) ||
		cfg.KeepStandbyLinks != 2 ||
		cfg.ReliableDatagramPenaltyMs != 30 {
		t.Fatalf("unexpected default config: %+v", cfg)
	}

	inst := spec.NewPlugin()
	if inst.Type() != hysteresis.PluginType {
		t.Fatalf("Type() = %q, want %q", inst.Type(), hysteresis.PluginType)
	}
	if _, ok := inst.(contract.PathPolicyPlugin); !ok {
		t.Fatal("plugin must implement contract.PathPolicyPlugin")
	}
	prov, ok := inst.(contract.MinProbeSamplesProvider)
	if !ok {
		t.Fatal("plugin must implement contract.MinProbeSamplesProvider")
	}
	if prov.MinProbeSamples() != 5 {
		t.Fatalf("default MinProbeSamples() = %d, want 5", prov.MinProbeSamples())
	}
}

func TestScoringAndDeadExclusion(t *testing.T) {
	p := hysteresis.New()
	now := time.Unix(1000, 0)

	// Link 1: Meta == nil (CostWeight defaults to 100):
	// score = 10 + 2*5 + 500*0.02 + 0.2*(100-100) = 10 + 10 + 10 + 0 = 30
	l1 := contract.LinkMetricsSnapshot{
		LinkID:       1,
		State:        contract.LinkActive,
		ProbeSamples: 5,
		SmoothedRTT:  10 * time.Millisecond,
		RTTJitter:    5 * time.Millisecond,
		LossRate:     0.02,
	}
	// Link 2: CostWeight == 0 (defaults to 100):
	// score = 20 + 2*2 + 500*0 + 0 = 24
	l2 := makeSnap(2, contract.LinkWarmingUp, 2, 20, 2, 0, model.ReliabilityUnreliablePacket, 0)
	// Link 3: CostWeight == 250:
	// score = 15 + 2*0 + 500*0 + 0.2*(250-100) = 15 + 30 = 45
	l3 := makeSnap(3, contract.LinkSuspect, 5, 15, 0, 0, model.ReliabilityOrderedStream, 250)
	// Link 4: LinkDraining
	l4 := makeSnap(4, contract.LinkDraining, 5, 5, 0, 0, model.ReliabilityOrderedStream, 100)
	// Link 5: LinkDead -> excluded from Scores
	l5 := makeSnap(5, contract.LinkDead, 5, 1, 0, 0, model.ReliabilityUnreliablePacket, 100)

	dec := p.Evaluate(now, []contract.LinkMetricsSnapshot{l1, l2, l3, l4, l5}, contract.PathDecision{})

	checkScore := func(id model.LinkID, want float64) {
		t.Helper()
		got, ok := dec.Scores[id]
		if !ok {
			t.Fatalf("missing score for link %d", id)
		}
		if math.Abs(got-want) > 1e-9 {
			t.Fatalf("score[%d] = %v, want %v", id, got, want)
		}
	}
	checkScore(1, 30)
	checkScore(2, 24)
	checkScore(3, 45)
	checkScore(4, 5)
	if _, ok := dec.Scores[5]; ok {
		t.Fatal("LinkDead link 5 must not appear in Scores")
	}
}

func TestInitialSelectionNoHoldDownLockIn(t *testing.T) {
	p := hysteresis.New()
	t0 := time.Unix(1000, 0)

	// t0: 0 -> Link 1 (Active, score 100)
	l1 := makeSnap(1, contract.LinkActive, 5, 100, 0, 0, model.ReliabilityOrderedStream, 100)
	dec := p.Evaluate(t0, []contract.LinkMetricsSnapshot{l1}, contract.PathDecision{})
	if dec.StreamPrimary != 1 || dec.DatagramPrimary != 1 {
		t.Fatalf("initial selection = (%d, %d), want (1, 1)", dec.StreamPrimary, dec.DatagramPrimary)
	}

	// t0 + 500ms (well below 5s hold_down_duration): Link 2 (Active, score 10, ProbeSamples 5)
	// Because 0 -> 1 was initial selection, hold-down must NOT be armed.
	t1 := t0.Add(500 * time.Millisecond)
	l2 := makeSnap(2, contract.LinkActive, 5, 10, 0, 0, model.ReliabilityOrderedStream, 100)
	dec = p.Evaluate(t1, []contract.LinkMetricsSnapshot{l1, l2}, dec)
	if dec.StreamPrimary != 2 || dec.DatagramPrimary != 2 {
		t.Fatalf("expected immediate switch from initial primary without hold-down, got (%d, %d)", dec.StreamPrimary, dec.DatagramPrimary)
	}

	// Now 1 -> 2 WAS an active switch, so hold-down IS armed at t1.
	// At t1 + 1s, even a better Link 3 (score 1) must be blocked by hold-down.
	t2 := t1.Add(1 * time.Second)
	l3 := makeSnap(3, contract.LinkActive, 5, 1, 0, 0, model.ReliabilityOrderedStream, 100)
	dec = p.Evaluate(t2, []contract.LinkMetricsSnapshot{l1, l2, l3}, dec)
	if dec.StreamPrimary != 2 || dec.DatagramPrimary != 2 {
		t.Fatalf("expected hold-down to block switch at t1+1s, got (%d, %d)", dec.StreamPrimary, dec.DatagramPrimary)
	}
}

func TestWarmingUpUpgradeWithoutHoldDown(t *testing.T) {
	p := hysteresis.New()
	t0 := time.Unix(2000, 0)

	// Only WarmingUp links available: fallback picks lowest score (Link 1: 10 vs Link 2: 20).
	l1 := makeSnap(1, contract.LinkWarmingUp, 1, 10, 0, 0, model.ReliabilityUnreliablePacket, 100)
	l2 := makeSnap(2, contract.LinkWarmingUp, 1, 20, 0, 0, model.ReliabilityUnreliablePacket, 100)
	dec := p.Evaluate(t0, []contract.LinkMetricsSnapshot{l1, l2}, contract.PathDecision{})
	if dec.StreamPrimary != 1 || dec.DatagramPrimary != 1 {
		t.Fatalf("WarmingUp fallback = (%d, %d), want (1, 1)", dec.StreamPrimary, dec.DatagramPrimary)
	}

	// While no Active link exists, stay on current WarmingUp Link 1 even if Link 2 has better score now.
	t1 := t0.Add(100 * time.Millisecond)
	l1Slow := makeSnap(1, contract.LinkWarmingUp, 2, 50, 0, 0, model.ReliabilityUnreliablePacket, 100)
	l2Fast := makeSnap(2, contract.LinkWarmingUp, 2, 5, 0, 0, model.ReliabilityUnreliablePacket, 100)
	dec = p.Evaluate(t1, []contract.LinkMetricsSnapshot{l1Slow, l2Fast}, dec)
	if dec.StreamPrimary != 1 || dec.DatagramPrimary != 1 {
		t.Fatalf("WarmingUp should stay on Link 1 when no Active exists, got (%d, %d)", dec.StreamPrimary, dec.DatagramPrimary)
	}

	// Link 2 becomes Active even with higher score (100ms) than Link 1 (50ms):
	// immediate upgrade WarmingUp -> Active!
	t2 := t1.Add(100 * time.Millisecond)
	l2ActiveSlow := makeSnap(2, contract.LinkActive, 5, 100, 0, 0, model.ReliabilityUnreliablePacket, 100)
	dec = p.Evaluate(t2, []contract.LinkMetricsSnapshot{l1Slow, l2ActiveSlow}, dec)
	if dec.StreamPrimary != 2 || dec.DatagramPrimary != 2 {
		t.Fatalf("WarmingUp -> Active upgrade = (%d, %d), want (2, 2)", dec.StreamPrimary, dec.DatagramPrimary)
	}

	// Upgrading from WarmingUp -> Active must NOT arm hold-down:
	// Link 3 becomes Active at t2 + 100ms with score 10 -> immediately switches 2 -> 3.
	t3 := t2.Add(100 * time.Millisecond)
	l3ActiveFast := makeSnap(3, contract.LinkActive, 5, 10, 0, 0, model.ReliabilityUnreliablePacket, 100)
	dec = p.Evaluate(t3, []contract.LinkMetricsSnapshot{l2ActiveSlow, l3ActiveFast}, dec)
	if dec.StreamPrimary != 3 || dec.DatagramPrimary != 3 {
		t.Fatalf("expected no hold-down after WarmingUp->Active upgrade, got (%d, %d)", dec.StreamPrimary, dec.DatagramPrimary)
	}
}

func TestImmediateFailoverOnSuspectDeadDrainingMissing(t *testing.T) {
	failStates := []struct {
		name  string
		state contract.LinkState
		omit  bool
	}{
		{name: "suspect", state: contract.LinkSuspect},
		{name: "dead", state: contract.LinkDead},
		{name: "draining", state: contract.LinkDraining},
		{name: "missing", omit: true},
	}

	for _, tc := range failStates {
		t.Run(tc.name, func(t *testing.T) {
			p := hysteresis.New()
			t0 := time.Unix(3000, 0)

			// Establish Link 1 and actively switch 1 -> 2 to arm hold-down at t1.
			l1 := makeSnap(1, contract.LinkActive, 5, 100, 0, 0, model.ReliabilityUnreliablePacket, 100)
			l2 := makeSnap(2, contract.LinkActive, 5, 10, 0, 0, model.ReliabilityUnreliablePacket, 100)
			dec := p.Evaluate(t0, []contract.LinkMetricsSnapshot{l1}, contract.PathDecision{})
			t1 := t0.Add(100 * time.Millisecond)
			dec = p.Evaluate(t1, []contract.LinkMetricsSnapshot{l1, l2}, dec)
			if dec.StreamPrimary != 2 {
				t.Fatalf("setup failed: StreamPrimary=%d, want 2", dec.StreamPrimary)
			}

			// Failover inside hold-down window (t1 + 500ms) to worse Link 1 (fails ratio/delta too).
			t2 := t1.Add(500 * time.Millisecond)
			l1Worse := makeSnap(1, contract.LinkActive, 5, 200, 0, 0, model.ReliabilityUnreliablePacket, 100)
			links := []contract.LinkMetricsSnapshot{l1Worse}
			if !tc.omit {
				l2Failed := makeSnap(2, tc.state, 5, 10, 0, 0, model.ReliabilityUnreliablePacket, 100)
				links = append(links, l2Failed)
			}
			dec = p.Evaluate(t2, links, dec)
			if dec.StreamPrimary != 1 || dec.DatagramPrimary != 1 {
				t.Fatalf("expected immediate failover to 1, got (%d, %d)", dec.StreamPrimary, dec.DatagramPrimary)
			}

			// Failover to Active must set lastSwitchAt = t2:
			// at t2 + 1s (< 5s hold-down), a better Link 3 must be blocked.
			t3 := t2.Add(1 * time.Second)
			l3 := makeSnap(3, contract.LinkActive, 5, 5, 0, 0, model.ReliabilityUnreliablePacket, 100)
			dec = p.Evaluate(t3, []contract.LinkMetricsSnapshot{l1Worse, l3}, dec)
			if dec.StreamPrimary != 1 {
				t.Fatalf("expected failover to arm hold-down at t2, got switch to %d", dec.StreamPrimary)
			}

			// After hold-down (t2 + 5s), healthy switch 1 -> 3 succeeds.
			t4 := t2.Add(5 * time.Second)
			dec = p.Evaluate(t4, []contract.LinkMetricsSnapshot{l1Worse, l3}, dec)
			if dec.StreamPrimary != 3 {
				t.Fatalf("expected switch to 3 after hold-down, got %d", dec.StreamPrimary)
			}
		})
	}

	// Failover fallback to WarmingUp when no Active link exists, then immediate upgrade when Active appears.
	p := hysteresis.New()
	t0 := time.Unix(4000, 0)
	l1 := makeSnap(1, contract.LinkActive, 5, 20, 0, 0, model.ReliabilityUnreliablePacket, 100)
	dec := p.Evaluate(t0, []contract.LinkMetricsSnapshot{l1}, contract.PathDecision{})

	t1 := t0.Add(time.Second)
	l1Dead := makeSnap(1, contract.LinkDead, 5, 20, 0, 0, model.ReliabilityUnreliablePacket, 100)
	l2Warm := makeSnap(2, contract.LinkWarmingUp, 2, 50, 0, 0, model.ReliabilityUnreliablePacket, 100)
	dec = p.Evaluate(t1, []contract.LinkMetricsSnapshot{l1Dead, l2Warm}, dec)
	if dec.StreamPrimary != 2 {
		t.Fatalf("expected fallback to WarmingUp link 2, got %d", dec.StreamPrimary)
	}

	// Even 100ms later, an Active link upgrades immediately.
	t2 := t1.Add(100 * time.Millisecond)
	l3Active := makeSnap(3, contract.LinkActive, 5, 60, 0, 0, model.ReliabilityUnreliablePacket, 100)
	dec = p.Evaluate(t2, []contract.LinkMetricsSnapshot{l2Warm, l3Active}, dec)
	if dec.StreamPrimary != 3 {
		t.Fatalf("expected immediate upgrade from WarmingUp fallback to Active 3, got %d", dec.StreamPrimary)
	}

	// When no Active and no WarmingUp links exist -> primary becomes 0.
	t3 := t2.Add(time.Second)
	l3Suspect := makeSnap(3, contract.LinkSuspect, 5, 60, 0, 0, model.ReliabilityUnreliablePacket, 100)
	dec = p.Evaluate(t3, []contract.LinkMetricsSnapshot{l3Suspect}, dec)
	if dec.StreamPrimary != 0 || dec.DatagramPrimary != 0 {
		t.Fatalf("expected (0, 0) when all links Suspect, got (%d, %d)", dec.StreamPrimary, dec.DatagramPrimary)
	}
}

func TestHealthyHysteresisThresholds(t *testing.T) {
	p := hysteresis.New()
	t0 := time.Unix(5000, 0)

	// Current primary: Link 1, score = 100.
	// With defaults (ratio=0.80, delta=10, minSamples=5, holdDown=5s):
	// Candidate must have: Active, ProbeSamples >= 5, score <= 80, and 100-score >= 10.
	l1 := makeSnap(1, contract.LinkActive, 5, 100, 0, 0, model.ReliabilityUnreliablePacket, 100)
	dec := p.Evaluate(t0, []contract.LinkMetricsSnapshot{l1}, contract.PathDecision{})

	// 1) ProbeSamples < 5: blocked even with score=10
	l2LowSamples := makeSnap(2, contract.LinkActive, 4, 10, 0, 0, model.ReliabilityUnreliablePacket, 100)
	dec = p.Evaluate(t0.Add(10*time.Second), []contract.LinkMetricsSnapshot{l1, l2LowSamples}, dec)
	if dec.StreamPrimary != 1 {
		t.Fatalf("expected ProbeSamples < 5 to block switch, got %d", dec.StreamPrimary)
	}

	// 2) Ratio check: candScore = 81 > 100*0.80 (80), even though delta = 19 >= 10 -> blocked.
	l2RatioFail := makeSnap(2, contract.LinkActive, 5, 81, 0, 0, model.ReliabilityUnreliablePacket, 100)
	dec = p.Evaluate(t0.Add(10*time.Second), []contract.LinkMetricsSnapshot{l1, l2RatioFail}, dec)
	if dec.StreamPrimary != 1 {
		t.Fatalf("expected ratio fail (81 > 80) to block switch, got %d", dec.StreamPrimary)
	}

	// 3) Delta check: curScore = 40, candScore = 31 (31 <= 40*0.80=32, but 40-31=9 < 10) -> blocked.
	l1Low := makeSnap(1, contract.LinkActive, 5, 40, 0, 0, model.ReliabilityUnreliablePacket, 100)
	l2DeltaFail := makeSnap(2, contract.LinkActive, 5, 31, 0, 0, model.ReliabilityUnreliablePacket, 100)
	dec = p.Evaluate(t0.Add(10*time.Second), []contract.LinkMetricsSnapshot{l1Low, l2DeltaFail}, dec)
	if dec.StreamPrimary != 1 {
		t.Fatalf("expected delta fail (9 < 10) to block switch, got %d", dec.StreamPrimary)
	}

	// 4) Exact boundary: curScore = 50, candScore = 40 (40 <= 50*0.80=40 and 50-40=10 >= 10) -> switches!
	tSwitch := t0.Add(10 * time.Second)
	l1Mid := makeSnap(1, contract.LinkActive, 5, 50, 0, 0, model.ReliabilityUnreliablePacket, 100)
	l2Exact := makeSnap(2, contract.LinkActive, 5, 40, 0, 0, model.ReliabilityUnreliablePacket, 100)
	dec = p.Evaluate(tSwitch, []contract.LinkMetricsSnapshot{l1Mid, l2Exact}, dec)
	if dec.StreamPrimary != 2 {
		t.Fatalf("expected switch at exact boundary, got %d", dec.StreamPrimary)
	}

	// 5) Hold-down boundary: at tSwitch + 4.999s, blocked; at tSwitch + 5s, allowed.
	l3Great := makeSnap(3, contract.LinkActive, 5, 10, 0, 0, model.ReliabilityUnreliablePacket, 100)
	dec = p.Evaluate(tSwitch.Add(4999*time.Millisecond), []contract.LinkMetricsSnapshot{l2Exact, l3Great}, dec)
	if dec.StreamPrimary != 2 {
		t.Fatalf("expected hold-down to block before 5s, got %d", dec.StreamPrimary)
	}
	dec = p.Evaluate(tSwitch.Add(5*time.Second), []contract.LinkMetricsSnapshot{l2Exact, l3Great}, dec)
	if dec.StreamPrimary != 3 {
		t.Fatalf("expected switch at exact hold-down boundary 5s, got %d", dec.StreamPrimary)
	}
}

func TestTieBreaking(t *testing.T) {
	p := hysteresis.New()
	if err := p.Provision(contract.ProvisionContext{}, &hysteresis.Config{
		MinProbeSamples:           5,
		SwitchScoreRatio:          0.80,
		MinScoreDeltaMs:           0,
		HoldDownDuration:          0,
		KeepStandbyLinks:          2,
		ReliableDatagramPenaltyMs: 30,
	}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(6000, 0)

	// Initial tie between Link 5 and Link 2 -> lowest LinkID (2).
	l5 := makeSnap(5, contract.LinkActive, 5, 20, 0, 0, model.ReliabilityUnreliablePacket, 100)
	l2 := makeSnap(2, contract.LinkActive, 5, 20, 0, 0, model.ReliabilityUnreliablePacket, 100)
	dec := p.Evaluate(t0, []contract.LinkMetricsSnapshot{l5, l2}, contract.PathDecision{})
	if dec.StreamPrimary != 2 || dec.DatagramPrimary != 2 {
		t.Fatalf("expected lowest LinkID 2 on initial tie, got (%d, %d)", dec.StreamPrimary, dec.DatagramPrimary)
	}

	// Preserve current primary (Link 5) on exact tie even if lower LinkID (1) exists and score <= 0 with delta=0.
	l5Zero := makeSnap(5, contract.LinkActive, 5, 0, 0, 0, model.ReliabilityUnreliablePacket, 100)
	l1Zero := makeSnap(1, contract.LinkActive, 5, 0, 0, 0, model.ReliabilityUnreliablePacket, 100)
	dec = p.Evaluate(t0.Add(time.Second), []contract.LinkMetricsSnapshot{l5Zero, l1Zero}, contract.PathDecision{
		StreamPrimary:   5,
		DatagramPrimary: 5,
	})
	if dec.StreamPrimary != 5 || dec.DatagramPrimary != 5 {
		t.Fatalf("expected current primary 5 preserved on exact tie, got (%d, %d)", dec.StreamPrimary, dec.DatagramPrimary)
	}

	// Multi-candidate healthy switch tie -> picks lowest qualifying LinkID (3 < 4).
	l5Slow := makeSnap(5, contract.LinkActive, 5, 100, 0, 0, model.ReliabilityUnreliablePacket, 100)
	l4Fast := makeSnap(4, contract.LinkActive, 5, 20, 0, 0, model.ReliabilityUnreliablePacket, 100)
	l3Fast := makeSnap(3, contract.LinkActive, 5, 20, 0, 0, model.ReliabilityUnreliablePacket, 100)
	dec = p.Evaluate(t0.Add(2*time.Second), []contract.LinkMetricsSnapshot{l5Slow, l4Fast, l3Fast}, dec)
	if dec.StreamPrimary != 3 || dec.DatagramPrimary != 3 {
		t.Fatalf("expected lowest qualifying LinkID 3 on candidate tie, got (%d, %d)", dec.StreamPrimary, dec.DatagramPrimary)
	}
}

func TestIndependentStreamAndDatagramPrimaries(t *testing.T) {
	p := hysteresis.New()
	t0 := time.Unix(7000, 0)

	// Link 1: TCP (reliable), stream=10, datagram=10+30=40
	// Link 2: UDP (unreliable), stream=25, datagram=25
	l1TCP := makeSnap(1, contract.LinkActive, 5, 10, 0, 0, model.ReliabilityOrderedStream, 100)
	l2UDP := makeSnap(2, contract.LinkActive, 5, 25, 0, 0, model.ReliabilityUnreliablePacket, 100)

	dec := p.Evaluate(t0, []contract.LinkMetricsSnapshot{l1TCP, l2UDP}, contract.PathDecision{})
	if dec.StreamPrimary != 1 {
		t.Fatalf("StreamPrimary = %d, want 1 (TCP)", dec.StreamPrimary)
	}
	if dec.DatagramPrimary != 2 {
		t.Fatalf("DatagramPrimary = %d, want 2 (UDP)", dec.DatagramPrimary)
	}
	if dec.Scores[1] != 10 || dec.Scores[2] != 25 {
		t.Fatalf("unexpected Scores: %+v", dec.Scores)
	}

	// Switch StreamPrimary (1 -> 3) at t1, arming stream hold-down ONLY.
	t1 := t0.Add(1 * time.Second)
	l1Slow := makeSnap(1, contract.LinkActive, 5, 100, 0, 0, model.ReliabilityOrderedStream, 100)
	l3TCP := makeSnap(3, contract.LinkActive, 5, 5, 0, 0, model.ReliabilityOrderedStream, 100) // datagram = 35
	dec = p.Evaluate(t1, []contract.LinkMetricsSnapshot{l1Slow, l2UDP, l3TCP}, dec)
	if dec.StreamPrimary != 3 {
		t.Fatalf("expected StreamPrimary switch 1->3, got %d", dec.StreamPrimary)
	}
	if dec.DatagramPrimary != 2 {
		t.Fatalf("expected DatagramPrimary stay on 2, got %d", dec.DatagramPrimary)
	}

	// At t1 + 1s (stream hold-down active!), DatagramPrimary can still switch independently (2 -> 4)!
	t2 := t1.Add(1 * time.Second)
	l4UDP := makeSnap(4, contract.LinkActive, 5, 2, 0, 0, model.ReliabilityUnreliablePacket, 100)
	dec = p.Evaluate(t2, []contract.LinkMetricsSnapshot{l3TCP, l2UDP, l4UDP}, dec)
	if dec.StreamPrimary != 3 {
		t.Fatalf("expected stream hold-down to keep StreamPrimary on 3, got %d", dec.StreamPrimary)
	}
	if dec.DatagramPrimary != 4 {
		t.Fatalf("expected DatagramPrimary independent switch 2->4, got %d", dec.DatagramPrimary)
	}
}

func TestStandbyAndPrune(t *testing.T) {
	p := hysteresis.New()
	t0 := time.Unix(8000, 0)

	// Link 1: StreamPrimary (TCP, score 10, dgram 40)
	// Link 2: DatagramPrimary (UDP, score 20, dgram 20)
	// Remaining Active:
	// - Link 3: score 25, samples 5
	// - Link 4: score 30, samples 5
	// - Link 5: score 30, samples 5 (tie with 4 -> 4 before 5)
	// - Link 6: score 40, samples 4 (< MinProbeSamples -> NOT pruned!)
	// - Link 7: score 50, samples 5 -> pruned
	// - Link 8: WarmingUp, score 5 -> neither Standby nor Prune
	// - Link 9: Draining, score 5 -> neither Standby nor Prune
	links := []contract.LinkMetricsSnapshot{
		makeSnap(1, contract.LinkActive, 5, 10, 0, 0, model.ReliabilityOrderedStream, 100),
		makeSnap(2, contract.LinkActive, 5, 20, 0, 0, model.ReliabilityUnreliablePacket, 100),
		makeSnap(3, contract.LinkActive, 5, 25, 0, 0, model.ReliabilityUnreliablePacket, 100),
		makeSnap(5, contract.LinkActive, 5, 30, 0, 0, model.ReliabilityUnreliablePacket, 100),
		makeSnap(4, contract.LinkActive, 5, 30, 0, 0, model.ReliabilityUnreliablePacket, 100),
		makeSnap(6, contract.LinkActive, 4, 40, 0, 0, model.ReliabilityUnreliablePacket, 100),
		makeSnap(7, contract.LinkActive, 5, 50, 0, 0, model.ReliabilityUnreliablePacket, 100),
		makeSnap(8, contract.LinkWarmingUp, 2, 5, 0, 0, model.ReliabilityUnreliablePacket, 100),
		makeSnap(9, contract.LinkDraining, 5, 5, 0, 0, model.ReliabilityUnreliablePacket, 100),
	}

	dec := p.Evaluate(t0, links, contract.PathDecision{})
	if dec.StreamPrimary != 1 || dec.DatagramPrimary != 2 {
		t.Fatalf("primaries = (%d, %d), want (1, 2)", dec.StreamPrimary, dec.DatagramPrimary)
	}
	wantStandby := []model.LinkID{3, 4}
	if !slices.Equal(dec.Standby, wantStandby) {
		t.Fatalf("Standby = %v, want %v", dec.Standby, wantStandby)
	}
	wantPrune := []model.LinkID{5, 7}
	if !slices.Equal(dec.Prune, wantPrune) {
		t.Fatalf("Prune = %v, want %v", dec.Prune, wantPrune)
	}
}

func TestZeroValueConfigPreservation(t *testing.T) {
	// 1. JSON unmarshal onto NewConfig() preserves explicit zeroes.
	raw := []byte(`{
		"keep_standby_links": 0,
		"hold_down_duration": "0s",
		"min_score_delta_ms": 0,
		"reliable_datagram_penalty_ms": 0
	}`)
	cfg := hysteresis.NewConfig()
	if err := json.Unmarshal(raw, cfg); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if cfg.MinProbeSamples != 5 || cfg.SwitchScoreRatio != 0.80 {
		t.Fatalf("expected non-zero fields to retain defaults, got %+v", cfg)
	}
	if cfg.KeepStandbyLinks != 0 || cfg.HoldDownDuration != 0 || cfg.MinScoreDeltaMs != 0 || cfg.ReliableDatagramPenaltyMs != 0 {
		t.Fatalf("explicit zeroes overwritten on unmarshal: %+v", cfg)
	}

	p := hysteresis.New()
	if err := p.Provision(contract.ProvisionContext{InstanceID: "zero-test"}, cfg); err != nil {
		t.Fatalf("Provision failed: %v", err)
	}
	if p.MinProbeSamples() != 5 {
		t.Fatalf("MinProbeSamples() = %d, want 5", p.MinProbeSamples())
	}

	// Verify runtime behavior reflects all 4 zero settings:
	// - ReliableDatagramPenaltyMs == 0: TCP (10ms) wins both StreamPrimary and DatagramPrimary over UDP (20ms).
	// - KeepStandbyLinks == 0: Standby empty, Link 2 and Link 3 go straight to Prune.
	t0 := time.Unix(9000, 0)
	l1 := makeSnap(1, contract.LinkActive, 5, 10, 0, 0, model.ReliabilityOrderedStream, 100)
	l2 := makeSnap(2, contract.LinkActive, 5, 20, 0, 0, model.ReliabilityUnreliablePacket, 100)
	l3 := makeSnap(3, contract.LinkActive, 5, 30, 0, 0, model.ReliabilityUnreliablePacket, 100)
	dec := p.Evaluate(t0, []contract.LinkMetricsSnapshot{l1, l2, l3}, contract.PathDecision{})
	if dec.StreamPrimary != 1 || dec.DatagramPrimary != 1 {
		t.Fatalf("with penalty=0, expected (1, 1), got (%d, %d)", dec.StreamPrimary, dec.DatagramPrimary)
	}
	if len(dec.Standby) != 0 {
		t.Fatalf("with keep_standby_links=0, expected empty Standby, got %v", dec.Standby)
	}
	if !slices.Equal(dec.Prune, []model.LinkID{2, 3}) {
		t.Fatalf("with keep_standby_links=0, expected Prune=[2,3], got %v", dec.Prune)
	}

	// - HoldDownDuration == 0 & MinScoreDeltaMs == 0: immediate consecutive switches at same t0.
	// Switch 1 -> 2 (5ms <= 10*0.80, delta=5 >= 0).
	l2Better := makeSnap(2, contract.LinkActive, 5, 5, 0, 0, model.ReliabilityUnreliablePacket, 100)
	dec = p.Evaluate(t0, []contract.LinkMetricsSnapshot{l1, l2Better}, dec)
	if dec.StreamPrimary != 2 {
		t.Fatalf("expected switch 1->2 with delta=0, got %d", dec.StreamPrimary)
	}
	// Immediately switch 2 -> 3 at same t0 (hold_down=0, 1ms <= 5*0.80=4, delta=4 >= 0).
	l3Best := makeSnap(3, contract.LinkActive, 5, 1, 0, 0, model.ReliabilityUnreliablePacket, 100)
	dec = p.Evaluate(t0, []contract.LinkMetricsSnapshot{l2Better, l3Best}, dec)
	if dec.StreamPrimary != 3 {
		t.Fatalf("expected immediate switch 2->3 with hold_down=0, got %d", dec.StreamPrimary)
	}

	// Also test passing Config value (non-pointer) and nil to Provision.
	if err := p.Provision(contract.ProvisionContext{}, *cfg); err != nil {
		t.Fatalf("Provision(Config value) failed: %v", err)
	}
	if err := p.Provision(contract.ProvisionContext{}, nil); err != nil {
		t.Fatalf("Provision(nil) failed: %v", err)
	}
	if p.MinProbeSamples() != 5 {
		t.Fatalf("Provision(nil) MinProbeSamples = %d, want 5", p.MinProbeSamples())
	}
}

func TestInvalidConfigRejection(t *testing.T) {
	valid := func(mod func(*hysteresis.Config)) *hysteresis.Config {
		c := hysteresis.NewConfig()
		mod(c)
		return c
	}

	cases := []struct {
		name string
		cfg  *hysteresis.Config
	}{
		{"nil_config", nil},
		{"min_probe_samples_zero", valid(func(c *hysteresis.Config) { c.MinProbeSamples = 0 })},
		{"min_probe_samples_neg", valid(func(c *hysteresis.Config) { c.MinProbeSamples = -1 })},
		{"switch_ratio_low", valid(func(c *hysteresis.Config) { c.SwitchScoreRatio = 0.09 })},
		{"switch_ratio_high", valid(func(c *hysteresis.Config) { c.SwitchScoreRatio = 1.0 })},
		{"switch_ratio_nan", valid(func(c *hysteresis.Config) { c.SwitchScoreRatio = math.NaN() })},
		{"switch_ratio_inf", valid(func(c *hysteresis.Config) { c.SwitchScoreRatio = math.Inf(1) })},
		{"min_delta_neg", valid(func(c *hysteresis.Config) { c.MinScoreDeltaMs = -0.1 })},
		{"min_delta_nan", valid(func(c *hysteresis.Config) { c.MinScoreDeltaMs = math.NaN() })},
		{"hold_down_neg", valid(func(c *hysteresis.Config) { c.HoldDownDuration = -1 })},
		{"standby_neg", valid(func(c *hysteresis.Config) { c.KeepStandbyLinks = -1 })},
		{"penalty_neg", valid(func(c *hysteresis.Config) { c.ReliableDatagramPenaltyMs = -1 })},
		{"penalty_inf", valid(func(c *hysteresis.Config) { c.ReliableDatagramPenaltyMs = math.Inf(-1) })},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); err == nil {
				t.Fatalf("expected Validate() error for %s", tc.name)
			}
			if tc.cfg != nil {
				p := hysteresis.New()
				if err := p.Provision(contract.ProvisionContext{}, tc.cfg); err == nil {
					t.Fatalf("expected Provision() error for %s", tc.name)
				}
			}
		})
	}

	p := hysteresis.New()
	if err := p.Provision(contract.ProvisionContext{}, "wrong-type"); err == nil {
		t.Fatal("expected error for wrong config type")
	}
}

func TestSchemaGenerationAndDraft202012Validation(t *testing.T) {
	if err := schema.ValidateStructTags(hysteresis.NewConfig()); err != nil {
		t.Fatalf("ValidateStructTags failed: %v", err)
	}

	spec, ok := registry.Default().Lookup(hysteresis.PluginType)
	if !ok {
		t.Fatalf("%s not registered", hysteresis.PluginType)
	}

	inputs := []schema.PluginSchemaInput{
		{
			Type:         spec.Type,
			Category:     string(spec.Category),
			Summary:      spec.Summary,
			ConfigSample: spec.NewConfig(),
		},
	}

	bundle, err := schema.GenerateSchemas(&config.RootConfig{}, inputs)
	if err != nil {
		t.Fatalf("GenerateSchemas failed: %v", err)
	}

	strictCompiled, err := schema.CompileAndValidateDraft202012(bundle.Strict)
	if err != nil {
		t.Fatalf("Strict Draft 2020-12 compile failed: %v", err)
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Editor); err != nil {
		t.Fatalf("Editor Draft 2020-12 compile failed: %v", err)
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Template); err != nil {
		t.Fatalf("Template Draft 2020-12 compile failed: %v", err)
	}

	// Validate a sample RootConfig with path.quality_hysteresis including explicit zero fields.
	validProfile := []byte(`{
		"schema_version": "cwm.config/v1",
		"kind": "profile",
		"networks": [
			{
				"id": "net1",
				"auth": {
					"type": "auth.mock",
					"config": {}
				},
				"path_policy": {
					"type": "path.quality_hysteresis",
					"config": {
						"min_probe_samples": 3,
						"switch_score_ratio": 0.75,
						"min_score_delta_ms": 0,
						"hold_down_duration": "0s",
						"keep_standby_links": 0,
						"reliable_datagram_penalty_ms": 0
					}
				}
			}
		]
	}`)
	inst, err := jv6.UnmarshalJSON(bytes.NewReader(validProfile))
	if err != nil {
		t.Fatalf("UnmarshalJSON validProfile: %v", err)
	}
	if err := strictCompiled.Validate(inst); err != nil {
		t.Fatalf("Strict schema rejected valid path.quality_hysteresis profile: %v", err)
	}

	// Invalid switch_score_ratio (> 0.99) must be rejected by Strict schema.
	invalidProfile := []byte(`{
		"schema_version": "cwm.config/v1",
		"kind": "profile",
		"networks": [
			{
				"id": "net1",
				"auth": {
					"type": "auth.mock",
					"config": {}
				},
				"path_policy": {
					"type": "path.quality_hysteresis",
					"config": {
						"switch_score_ratio": 1.05
					}
				}
			}
		]
	}`)
	badInst, err := jv6.UnmarshalJSON(bytes.NewReader(invalidProfile))
	if err != nil {
		t.Fatalf("UnmarshalJSON invalidProfile: %v", err)
	}
	if err := strictCompiled.Validate(badInst); err == nil {
		t.Fatal("Strict schema should reject switch_score_ratio=1.05")
	}
}

func TestConcurrentEvaluateAndMinProbeSamples(t *testing.T) {
	p := hysteresis.New()
	if err := p.Provision(contract.ProvisionContext{}, hysteresis.NewConfig()); err != nil {
		t.Fatal(err)
	}

	links := []contract.LinkMetricsSnapshot{
		makeSnap(1, contract.LinkActive, 5, 100, 0, 0, model.ReliabilityOrderedStream, 100),
		makeSnap(2, contract.LinkActive, 5, 10, 0, 0, model.ReliabilityUnreliablePacket, 100),
		makeSnap(3, contract.LinkActive, 5, 30, 0, 0, model.ReliabilityUnreliablePacket, 100),
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(offset int) {
			defer wg.Done()
			now := time.Unix(10000, 0).Add(time.Duration(offset) * time.Second)
			cur := contract.PathDecision{}
			for i := 0; i < 50; i++ {
				cur = p.Evaluate(now.Add(time.Duration(i)*time.Second), links, cur)
				if p.MinProbeSamples() != 5 {
					t.Errorf("MinProbeSamples() = %d, want 5", p.MinProbeSamples())
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestNonFiniteScoresNeverBeatFinite(t *testing.T) {
	p := hysteresis.New()
	t0 := time.Unix(11000, 0)

	// Initial selection with NaN/+Inf appearing BEFORE finite link in input slice:
	// Link 1 (NaN) and Link 2 (+Inf) must lose to Link 3 (finite 25ms), and sort after Link 4 (40ms) in Standby/Prune.
	l1NaN := makeSnap(1, contract.LinkActive, 5, 1, 0, math.NaN(), model.ReliabilityUnreliablePacket, 100)
	l2Inf := makeSnap(2, contract.LinkActive, 5, 1, 0, math.Inf(1), model.ReliabilityUnreliablePacket, 100)
	l3 := makeSnap(3, contract.LinkActive, 5, 25, 0, 0, model.ReliabilityUnreliablePacket, 100)
	l4 := makeSnap(4, contract.LinkActive, 5, 40, 0, 0, model.ReliabilityUnreliablePacket, 100)
	l5 := makeSnap(5, contract.LinkActive, 5, 50, 0, 0, model.ReliabilityUnreliablePacket, 100)

	dec := p.Evaluate(t0, []contract.LinkMetricsSnapshot{l1NaN, l2Inf, l3, l4, l5}, contract.PathDecision{})
	if dec.StreamPrimary != 3 || dec.DatagramPrimary != 3 {
		t.Fatalf("expected finite Link 3 over NaN/Inf, got (%d, %d)", dec.StreamPrimary, dec.DatagramPrimary)
	}
	if !slices.Equal(dec.Standby, []model.LinkID{4, 5}) {
		t.Fatalf("expected finite Standby [4 5], got %v", dec.Standby)
	}
	if !slices.Equal(dec.Prune, []model.LinkID{1, 2}) {
		t.Fatalf("expected NaN/Inf links pruned [1 2], got %v", dec.Prune)
	}

	// If current primary becomes NaN, a finite candidate replaces it.
	dec = p.Evaluate(t0.Add(10*time.Second), []contract.LinkMetricsSnapshot{l1NaN, l3}, contract.PathDecision{
		StreamPrimary:   1,
		DatagramPrimary: 1,
	})
	if dec.StreamPrimary != 3 || dec.DatagramPrimary != 3 {
		t.Fatalf("expected finite Link 3 to replace NaN current primary, got (%d, %d)", dec.StreamPrimary, dec.DatagramPrimary)
	}
}
