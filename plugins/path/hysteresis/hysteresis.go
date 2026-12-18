package hysteresis

import (
	"fmt"
	"log/slog"
	"math"
	"slices"
	"sync"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
)

func init() {
	registry.Register(contract.PluginSpec{
		Type:        PluginType,
		Category:    contract.CategoryPathPolicy,
		Summary:     "Link quality scoring and hysteresis-based multipath selection policy",
		SlotDefault: true,
		NewConfig:   func() any { return NewConfig() },
		NewPlugin:   func() contract.Plugin { return New() },
	})
}

var (
	_ contract.PathPolicyPlugin        = (*Plugin)(nil)
	_ contract.Provisioner             = (*Plugin)(nil)
	_ contract.MinProbeSamplesProvider = (*Plugin)(nil)
)

// Plugin implements contract.PathPolicyPlugin for path.quality_hysteresis (04 §4.5).
type Plugin struct {
	mu                     sync.Mutex
	cfg                    Config
	logger                 *slog.Logger
	lastStreamSwitchAt     time.Time
	lastDatagramSwitchAt   time.Time
	streamCooldownLogged   bool
	datagramCooldownLogged bool
}

// New creates an unprovisioned path.quality_hysteresis instance with default settings.
func New() *Plugin {
	return &Plugin{
		cfg:    *NewConfig(),
		logger: slog.Default(),
	}
}

// Type returns PluginType.
func (p *Plugin) Type() string {
	return PluginType
}

// MinProbeSamples implements contract.MinProbeSamplesProvider.
func (p *Plugin) MinProbeSamples() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cfg.MinProbeSamples
}

func parseAndValidateConfig(rawCfg any) (Config, error) {
	var cfg Config
	switch v := rawCfg.(type) {
	case nil:
		cfg = *NewConfig()
	case *Config:
		if v != nil {
			cfg = *v
		} else {
			cfg = *NewConfig()
		}
	case Config:
		cfg = v
	default:
		return Config{}, fmt.Errorf("path.quality_hysteresis: unexpected config type %T", rawCfg)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Provision validates and applies cfg. Explicit zero values for zero-valid fields
// (MinScoreDeltaMs, HoldDownDuration, KeepStandbyLinks, ReliableDatagramPenaltyMs)
// are preserved untouched.
func (p *Plugin) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	cfg, err := parseAndValidateConfig(rawCfg)
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.cfg = cfg
	if ctx.Logger != nil {
		p.logger = ctx.Logger
	}
	p.lastStreamSwitchAt = time.Time{}
	p.lastDatagramSwitchAt = time.Time{}
	p.streamCooldownLogged = false
	p.datagramCooldownLogged = false
	p.mu.Unlock()
	return nil
}

// Reload atomically validates and applies updated scoring and hysteresis settings
// to an active session without resetting hold-down timers or interrupting connections.
func (p *Plugin) Reload(ctx contract.ProvisionContext, rawCfg any) error {
	cfg, err := parseAndValidateConfig(rawCfg)
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.cfg = cfg
	if ctx.Logger != nil {
		p.logger = ctx.Logger
	}
	logger := p.logger
	p.mu.Unlock()

	if logger != nil {
		logger.Info("path.quality_hysteresis reloaded",
			"min_probe_samples", cfg.MinProbeSamples,
			"switch_score_ratio", cfg.SwitchScoreRatio,
			"min_score_delta_ms", cfg.MinScoreDeltaMs,
			"hold_down_duration", cfg.HoldDownDuration.String(),
			"keep_standby_links", cfg.KeepStandbyLinks,
		)
	}
	return nil
}

type scoredLink struct {
	snap          contract.LinkMetricsSnapshot
	streamScore   float64
	datagramScore float64
}

type primaryLogEvent struct {
	kind      string // "select" | "switch" | "cooldown_skip"
	role      string // "stream" | "datagram"
	reason    string
	prevID    model.LinkID
	linkID    model.LinkID
	prevScore float64
	score     float64
	snap      contract.LinkMetricsSnapshot
}

// Evaluate computes per-link scores and selects StreamPrimary, DatagramPrimary,
// Standby, and Prune candidates according to 04 §4.5.
func (p *Plugin) Evaluate(now time.Time, links []contract.LinkMetricsSnapshot, current contract.PathDecision) contract.PathDecision {
	p.mu.Lock()
	cfg := p.cfg
	logger := p.logger

	scores := make(map[model.LinkID]float64, len(links))
	live := make([]scoredLink, 0, len(links))
	byID := make(map[model.LinkID]scoredLink, len(links))

	for _, l := range links {
		if l.LinkID == 0 || l.State == contract.LinkDead {
			continue
		}
		sScore, dScore := computeScores(l, cfg.ReliableDatagramPenaltyMs)
		scores[l.LinkID] = sScore
		sl := scoredLink{
			snap:          l,
			streamScore:   sScore,
			datagramScore: dScore,
		}
		live = append(live, sl)
		byID[l.LinkID] = sl
	}

	streamPrimary, streamEv := selectPrimary(
		now,
		"stream",
		current.StreamPrimary,
		live,
		byID,
		cfg,
		&p.lastStreamSwitchAt,
		&p.streamCooldownLogged,
		func(s scoredLink) float64 { return s.streamScore },
	)

	datagramPrimary, datagramEv := selectPrimary(
		now,
		"datagram",
		current.DatagramPrimary,
		live,
		byID,
		cfg,
		&p.lastDatagramSwitchAt,
		&p.datagramCooldownLogged,
		func(s scoredLink) float64 { return s.datagramScore },
	)
	p.mu.Unlock()

	emitPrimaryLog(logger, streamEv)
	emitPrimaryLog(logger, datagramEv)

	var nonPrimaryActive []scoredLink
	for _, sl := range live {
		if sl.snap.State != contract.LinkActive {
			continue
		}
		if sl.snap.LinkID == streamPrimary || sl.snap.LinkID == datagramPrimary {
			continue
		}
		nonPrimaryActive = append(nonPrimaryActive, sl)
	}

	slices.SortFunc(nonPrimaryActive, func(a, b scoredLink) int {
		return compareScore(a.streamScore, a.snap.LinkID, b.streamScore, b.snap.LinkID)
	})

	standbyCap := cfg.KeepStandbyLinks
	if standbyCap < 0 {
		standbyCap = 0
	}
	if standbyCap > len(nonPrimaryActive) {
		standbyCap = len(nonPrimaryActive)
	}

	var standby []model.LinkID
	if standbyCap > 0 {
		standby = make([]model.LinkID, 0, standbyCap)
		for i := 0; i < standbyCap; i++ {
			standby = append(standby, nonPrimaryActive[i].snap.LinkID)
		}
	}

	var prune []model.LinkID
	minSamples := uint32(cfg.MinProbeSamples)
	for i := standbyCap; i < len(nonPrimaryActive); i++ {
		if nonPrimaryActive[i].snap.ProbeSamples >= minSamples {
			prune = append(prune, nonPrimaryActive[i].snap.LinkID)
		}
	}

	return contract.PathDecision{
		StreamPrimary:   streamPrimary,
		DatagramPrimary: datagramPrimary,
		Standby:         standby,
		Prune:           prune,
		Scores:          scores,
	}
}

func computeScores(l contract.LinkMetricsSnapshot, reliableDatagramPenaltyMs float64) (streamScore, datagramScore float64) {
	srttMs := float64(l.SmoothedRTT) / float64(time.Millisecond)
	jitterMs := float64(l.RTTJitter) / float64(time.Millisecond)
	costWeight := 100
	isReliable := false
	if l.Meta != nil {
		caps := l.Meta.Capabilities()
		if caps.CostWeight != 0 {
			costWeight = caps.CostWeight
		}
		if caps.NativeReliability == model.ReliabilityOrderedStream {
			isReliable = true
		}
	}
	streamScore = srttMs + 2.0*jitterMs + 500.0*l.LossRate + 0.2*float64(costWeight-100)
	datagramScore = streamScore
	if isReliable {
		datagramScore += reliableDatagramPenaltyMs
	}
	return streamScore, datagramScore
}

func isNonFiniteScore(s float64) bool {
	return math.IsNaN(s) || math.IsInf(s, 0)
}

// compareScore defines a strict total order where finite scores precede non-finite (NaN/Inf)
// scores, lower finite scores precede higher ones, and ties break by lowest LinkID.
func compareScore(aScore float64, aID model.LinkID, bScore float64, bID model.LinkID) int {
	aBad := isNonFiniteScore(aScore)
	bBad := isNonFiniteScore(bScore)
	if aBad != bBad {
		if !aBad {
			return -1
		}
		return 1
	}
	if !aBad {
		if aScore < bScore {
			return -1
		}
		if aScore > bScore {
			return 1
		}
	}
	if aID < bID {
		return -1
	}
	if aID > bID {
		return 1
	}
	return 0
}

func bestInState(live []scoredLink, state contract.LinkState, scoreFn func(scoredLink) float64) (scoredLink, bool) {
	var best scoredLink
	found := false
	for _, sl := range live {
		if sl.snap.State != state {
			continue
		}
		if !found {
			best = sl
			found = true
			continue
		}
		if compareScore(scoreFn(sl), sl.snap.LinkID, scoreFn(best), best.snap.LinkID) < 0 {
			best = sl
		}
	}
	return best, found
}

func emitPrimaryLog(logger *slog.Logger, ev *primaryLogEvent) {
	if logger == nil || ev == nil {
		return
	}
	rttMs := float64(ev.snap.SmoothedRTT) / float64(time.Millisecond)
	jitterMs := float64(ev.snap.RTTJitter) / float64(time.Millisecond)
	switch ev.kind {
	case "select":
		logger.Debug("path.quality_hysteresis selected primary link",
			"role", ev.role,
			"link_id", ev.linkID,
			"reason", ev.reason,
			"score", ev.score,
			"rtt_ms", rttMs,
			"jitter_ms", jitterMs,
			"loss_rate", ev.snap.LossRate,
		)
	case "switch":
		logger.Debug("path.quality_hysteresis switched primary link",
			"role", ev.role,
			"previous_link_id", ev.prevID,
			"link_id", ev.linkID,
			"reason", ev.reason,
			"previous_score", ev.prevScore,
			"score", ev.score,
			"rtt_ms", rttMs,
			"jitter_ms", jitterMs,
			"loss_rate", ev.snap.LossRate,
		)
	case "cooldown_skip":
		logger.Debug("path.quality_hysteresis skipped switch during hold_down cooldown",
			"role", ev.role,
			"link_id", ev.prevID,
			"candidate_link_id", ev.linkID,
			"reason", ev.reason,
			"score", ev.prevScore,
			"candidate_score", ev.score,
			"rtt_ms", rttMs,
			"jitter_ms", jitterMs,
			"loss_rate", ev.snap.LossRate,
		)
	}
}

func findBestSwitchCandidate(
	curID model.LinkID,
	curScore float64,
	live []scoredLink,
	cfg Config,
	scoreFn func(scoredLink) float64,
) (scoredLink, bool) {
	minSamples := uint32(cfg.MinProbeSamples)
	var bestCand scoredLink
	foundCand := false
	for _, cand := range live {
		if cand.snap.LinkID == curID || cand.snap.State != contract.LinkActive {
			continue
		}
		if cand.snap.ProbeSamples < minSamples {
			continue
		}
		candScore := scoreFn(cand)
		if isNonFiniteScore(candScore) {
			continue
		}
		// If current primary has a finite score, enforce strict improvement, ratio, and delta.
		// If current primary has a non-finite score (NaN/Inf), any finite candidate is eligible.
		if !isNonFiniteScore(curScore) {
			// Preserve current primary on exact score tie even if curScore <= 0 and MinScoreDeltaMs == 0.
			if !(candScore < curScore) {
				continue
			}
			if !(candScore <= curScore*cfg.SwitchScoreRatio) {
				continue
			}
			if !(curScore-candScore >= cfg.MinScoreDeltaMs) {
				continue
			}
		}
		if !foundCand {
			bestCand = cand
			foundCand = true
			continue
		}
		if compareScore(candScore, cand.snap.LinkID, scoreFn(bestCand), bestCand.snap.LinkID) < 0 {
			bestCand = cand
		}
	}
	return bestCand, foundCand
}

func selectPrimary(
	now time.Time,
	role string,
	curID model.LinkID,
	live []scoredLink,
	byID map[model.LinkID]scoredLink,
	cfg Config,
	lastSwitchAt *time.Time,
	cooldownLogged *bool,
	scoreFn func(scoredLink) float64,
) (model.LinkID, *primaryLogEvent) {
	// 1. Initial selection (0 -> primary) does NOT arm hold_down_duration.
	if curID == 0 {
		if best, ok := bestInState(live, contract.LinkActive, scoreFn); ok {
			return best.snap.LinkID, &primaryLogEvent{
				kind:   "select",
				role:   role,
				reason: "initial_active",
				linkID: best.snap.LinkID,
				score:  scoreFn(best),
				snap:   best.snap,
			}
		}
		if best, ok := bestInState(live, contract.LinkWarmingUp, scoreFn); ok {
			return best.snap.LinkID, &primaryLogEvent{
				kind:   "select",
				role:   role,
				reason: "initial_warming_up",
				linkID: best.snap.LinkID,
				score:  scoreFn(best),
				snap:   best.snap,
			}
		}
		return 0, nil
	}

	cur, exists := byID[curID]
	var curScore float64
	if exists {
		curScore = scoreFn(cur)
	}

	// 2. Failover when current primary is missing / Suspect / Dead / Draining.
	// Bypasses hold-down, ratio, and delta; sets lastSwitchAt = now when moving to Active.
	if !exists || cur.snap.State == contract.LinkSuspect || cur.snap.State == contract.LinkDead || cur.snap.State == contract.LinkDraining {
		if best, ok := bestInState(live, contract.LinkActive, scoreFn); ok {
			*lastSwitchAt = now
			*cooldownLogged = false
			return best.snap.LinkID, &primaryLogEvent{
				kind:      "switch",
				role:      role,
				reason:    "failover",
				prevID:    curID,
				linkID:    best.snap.LinkID,
				prevScore: curScore,
				score:     scoreFn(best),
				snap:      best.snap,
			}
		}
		if best, ok := bestInState(live, contract.LinkWarmingUp, scoreFn); ok {
			return best.snap.LinkID, &primaryLogEvent{
				kind:      "switch",
				role:      role,
				reason:    "failover_warming_up",
				prevID:    curID,
				linkID:    best.snap.LinkID,
				prevScore: curScore,
				score:     scoreFn(best),
				snap:      best.snap,
			}
		}
		return 0, nil
	}

	// 3. Immediate upgrade from LinkWarmingUp primary to any LinkActive link
	// without starting a hold-down cooldown.
	if cur.snap.State == contract.LinkWarmingUp {
		if best, ok := bestInState(live, contract.LinkActive, scoreFn); ok {
			return best.snap.LinkID, &primaryLogEvent{
				kind:      "switch",
				role:      role,
				reason:    "warmup_upgrade",
				prevID:    curID,
				linkID:    best.snap.LinkID,
				prevScore: curScore,
				score:     scoreFn(best),
				snap:      best.snap,
			}
		}
		return curID, nil
	}

	// 4. Healthy LinkActive -> LinkActive hysteresis switch.
	if cur.snap.State != contract.LinkActive {
		return curID, nil
	}

	holdDown := cfg.HoldDownDuration.AsDuration()
	if !lastSwitchAt.IsZero() && now.Sub(*lastSwitchAt) < holdDown {
		if !*cooldownLogged {
			if bestCand, ok := findBestSwitchCandidate(curID, curScore, live, cfg, scoreFn); ok {
				*cooldownLogged = true
				return curID, &primaryLogEvent{
					kind:      "cooldown_skip",
					role:      role,
					reason:    "hold_down",
					prevID:    curID,
					linkID:    bestCand.snap.LinkID,
					prevScore: curScore,
					score:     scoreFn(bestCand),
					snap:      bestCand.snap,
				}
			}
		}
		return curID, nil
	}
	*cooldownLogged = false

	if bestCand, ok := findBestSwitchCandidate(curID, curScore, live, cfg, scoreFn); ok {
		*lastSwitchAt = now
		*cooldownLogged = false
		return bestCand.snap.LinkID, &primaryLogEvent{
			kind:      "switch",
			role:      role,
			reason:    "quality_hysteresis",
			prevID:    curID,
			linkID:    bestCand.snap.LinkID,
			prevScore: curScore,
			score:     scoreFn(bestCand),
			snap:      bestCand.snap,
		}
	}
	return curID, nil
}
