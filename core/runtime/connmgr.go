package runtime

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"slices"
	"sync"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/control"
	"ConnectWithMe/core/events"
	"ConnectWithMe/core/model"
)

const (
	defaultMaxConcurrentDials   = 4
	defaultDialStagger          = 250 * time.Millisecond
	defaultRecheckInterval      = 60 * time.Second
	defaultPeerIdleTimeout      = 5 * time.Minute
	defaultReconnectBackoffMin  = 500 * time.Millisecond
	defaultReconnectBackoffMax  = 15 * time.Second
	maxUnauthorizedRetries      = 3
	maxCooldownMultiplier       = 10
	dialAttemptTimeout          = 15 * time.Second
	idleCheckPollInterval       = 250 * time.Millisecond
)

type dialMode uint8

const (
	dialModeNew dialMode = iota + 1
	dialModeBindOrphaned
	dialModeActiveSupp
)

type cooldownState struct {
	failures    int
	nextRetryAt time.Time
}

type upstreamEntry struct {
	cfg                     provisionedUpstream
	targetNode              model.NodeID
	backoffMin              time.Duration
	backoffMax              time.Duration
	consecutiveUnauthorized int
}

type targetState struct {
	key             string
	lastSessionID   model.SessionID
	lastState       contract.SessionState
	sessionNonce    string
	roundBackoff    time.Duration
	nextRoundDialAt time.Time
	goingAwayUntil  time.Time
	nextStaggerAt   time.Time

	activeDials    map[string]bool
	triedOnSession map[string]bool
	candCooldown   map[string]cooldownState
	roundAttempted map[string]bool
	roundResults   []error
}

func newTargetState(key string) *targetState {
	return &targetState{
		key:            key,
		activeDials:    make(map[string]bool),
		triedOnSession: make(map[string]bool),
		candCooldown:   make(map[string]cooldownState),
		roundAttempted: make(map[string]bool),
	}
}

// ConnectionManager schedules bootstrap and remote candidate dialing for upstreams and on-demand peers (03 §5).
type ConnectionManager struct {
	rt                 *NetworkRuntime
	logger             *slog.Logger
	maxConcurrentDials int
	dialStagger        time.Duration
	recheckInterval    time.Duration
	peerIdleTimeout    time.Duration
	lookupIP           ipLookupFunc
	dnsCache           *dnsCache

	mu                 sync.Mutex
	running            bool
	stopped            bool
	ctx                context.Context
	cancel             context.CancelFunc
	unsubEvents        func()
	wakeupCh           chan struct{}
	upstreams          []*upstreamEntry
	onDemand           map[model.NodeID]bool
	waiters            map[model.NodeID][]chan error
	targets            map[string]*targetState
	idleSince          map[model.NodeID]time.Time
	linkCands          map[model.LinkID]string
	linkSessions       map[model.LinkID]model.SessionID
	sessionLinks       map[model.SessionID][]model.LinkID
	inFlightTotal      int
	fatalAuthTriggered bool
	wg                 sync.WaitGroup
}

// NewConnectionManager constructs a ConnectionManager for rt from its ConnectionCfg and Upstreams.
func NewConnectionManager(rt *NetworkRuntime) *ConnectionManager {
	cfg := rt.ConnectionCfg
	maxDials := cfg.MaxConcurrentDials
	if maxDials <= 0 {
		maxDials = defaultMaxConcurrentDials
	}
	stagger := cfg.DialStagger.AsDuration()
	if stagger <= 0 {
		stagger = defaultDialStagger
	}
	recheck := cfg.CandidateRecheckInterval.AsDuration()
	if recheck <= 0 {
		recheck = defaultRecheckInterval
	}
	idleTimeout := cfg.PeerSessionIdleTimeout.AsDuration()
	if idleTimeout <= 0 {
		idleTimeout = defaultPeerIdleTimeout
	}

	var logger *slog.Logger
	if rt.Logger != nil {
		logger = events.ComponentLogger(rt.Logger, "connmgr")
	}

	cm := &ConnectionManager{
		rt:                 rt,
		logger:             logger,
		maxConcurrentDials: maxDials,
		dialStagger:        stagger,
		recheckInterval:    recheck,
		peerIdleTimeout:    idleTimeout,
		lookupIP:           defaultIPLookup,
		dnsCache:           newDNSCache(dnsCacheTTL),
		wakeupCh:           make(chan struct{}, 1),
		onDemand:           make(map[model.NodeID]bool),
		waiters:            make(map[model.NodeID][]chan error),
		targets:            make(map[string]*targetState),
		idleSince:          make(map[model.NodeID]time.Time),
		linkCands:          make(map[model.LinkID]string),
		linkSessions:       make(map[model.LinkID]model.SessionID),
		sessionLinks:       make(map[model.SessionID][]model.LinkID),
	}

	for _, u := range rt.Upstreams {
		bMin := u.ReconnectBackoffMin
		if bMin <= 0 {
			bMin = defaultReconnectBackoffMin
		}
		bMax := u.ReconnectBackoffMax
		if bMax <= 0 {
			bMax = defaultReconnectBackoffMax
		}
		if bMax < bMin {
			bMax = bMin
		}
		cm.upstreams = append(cm.upstreams, &upstreamEntry{
			cfg:        u,
			targetNode: u.TargetNode,
			backoffMin: bMin,
			backoffMax: bMax,
		})
	}
	return cm
}

// Start begins ConnectionManager background scheduling without blocking.
func (cm *ConnectionManager) Start(ctx context.Context) {
	cm.mu.Lock()
	if cm.running {
		cm.mu.Unlock()
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cm.ctx, cm.cancel = context.WithCancel(ctx)
	cm.stopped = false
	cm.running = true

	var evCh <-chan contract.RuntimeEvent
	if cm.rt.Events != nil {
		evCh, cm.unsubEvents = cm.rt.Events.Subscribe(
			cm.rt.ID,
			contract.EventCandidates,
			contract.EventSessionUp,
			contract.EventSessionOrphaned,
			contract.EventSessionDown,
			contract.EventLinkDown,
		)
	}
	cm.mu.Unlock()

	if evCh != nil {
		cm.wg.Add(1)
		go cm.eventLoop(evCh)
	}

	cm.wg.Add(1)
	go cm.runLoop()
}

// Stop stops ConnectionManager and waits for all background dial and scheduler goroutines.
func (cm *ConnectionManager) Stop() {
	cm.mu.Lock()
	if !cm.running && cm.stopped {
		cm.mu.Unlock()
		return
	}
	cm.stopped = true
	cm.running = false
	cancel := cm.cancel
	unsub := cm.unsubEvents
	cm.unsubEvents = nil

	for peer, list := range cm.waiters {
		for _, ch := range list {
			select {
			case ch <- contract.ErrClosed:
			default:
			}
		}
		delete(cm.waiters, peer)
	}
	cm.mu.Unlock()

	if unsub != nil {
		unsub()
	}
	if cancel != nil {
		cancel()
	}
	cm.wg.Wait()
}

// NotifyWakeup triggers an immediate scheduling pass.
func (cm *ConnectionManager) NotifyWakeup() {
	select {
	case cm.wakeupCh <- struct{}{}:
	default:
	}
}

// UpdateConfig atomically reconciles ConnectionConfig, upstreams, and dial_profiles on live reload (07 §2.4 Step 2.7, §5.2).
func (cm *ConnectionManager) UpdateConfig(cfg config.ConnectionConfig, upstreams []provisionedUpstream, dialProfiles []provisionedDialProfile) {
	maxDials := cfg.MaxConcurrentDials
	if maxDials <= 0 {
		maxDials = defaultMaxConcurrentDials
	}
	stagger := cfg.DialStagger.AsDuration()
	if stagger <= 0 {
		stagger = defaultDialStagger
	}
	recheck := cfg.CandidateRecheckInterval.AsDuration()
	if recheck <= 0 {
		recheck = defaultRecheckInterval
	}
	idleTimeout := cfg.PeerSessionIdleTimeout.AsDuration()
	if idleTimeout <= 0 {
		idleTimeout = defaultPeerIdleTimeout
	}

	cm.mu.Lock()
	cm.maxConcurrentDials = maxDials
	cm.dialStagger = stagger
	cm.recheckInterval = recheck
	cm.peerIdleTimeout = idleTimeout
	cm.dnsCache.clear()

	oldByID := make(map[string]*upstreamEntry, len(cm.upstreams))
	for _, old := range cm.upstreams {
		oldByID[old.cfg.ID] = old
	}

	nextUpstreams := make([]*upstreamEntry, 0, len(upstreams))
	keptKeys := make(map[string]bool, len(upstreams))
	for _, u := range upstreams {
		bMin := u.ReconnectBackoffMin
		if bMin <= 0 {
			bMin = defaultReconnectBackoffMin
		}
		bMax := u.ReconnectBackoffMax
		if bMax <= 0 {
			bMax = defaultReconnectBackoffMax
		}
		if bMax < bMin {
			bMax = bMin
		}
		targetNode := u.TargetNode
		old := oldByID[u.ID]
		if targetNode == "" && old != nil && old.targetNode != "" {
			// Preserve resolved targetNode for existing upstream only while it remains authorized in Auth.
			if cm.rt == nil || cm.rt.Auth == nil {
				targetNode = old.targetNode
			} else if _, authorized := cm.rt.Auth.LookupPeer(old.targetNode); authorized {
				targetNode = old.targetNode
			}
		}
		nextUpstreams = append(nextUpstreams, &upstreamEntry{
			cfg:                     u,
			targetNode:              targetNode,
			backoffMin:              bMin,
			backoffMax:              bMax,
			consecutiveUnauthorized: 0,
		})
		key := "up:" + u.ID
		keptKeys[key] = true
		if ts, ok := cm.targets[key]; ok {
			oldCands := make(map[string]provisionedCandidate)
			if old != nil {
				for _, bc := range old.cfg.Bootstrap {
					oldCands[bc.ID] = bc
				}
			}
			targetChanged := old != nil && old.targetNode != targetNode
			for _, bc := range u.Bootstrap {
				prev, existed := oldCands[bc.ID]
				if targetChanged || !existed || !provisionedCandidateEqual(prev, bc) {
					delete(ts.candCooldown, bc.ID)
					delete(ts.triedOnSession, bc.ID)
				}
			}
			ts.nextRoundDialAt = time.Time{}
			ts.roundBackoff = 0
		}
	}

	for key := range cm.targets {
		if len(key) > 3 && key[:3] == "up:" && !keptKeys[key] {
			delete(cm.targets, key)
		}
	}

	// Clear cooldowns across remaining targets so newly eligible remote candidates or updated dial_profiles retry promptly.
	for _, ts := range cm.targets {
		clear(ts.candCooldown)
		ts.nextRoundDialAt = time.Time{}
		ts.roundBackoff = 0
	}

	cm.upstreams = nextUpstreams
	cm.fatalAuthTriggered = false
	cm.mu.Unlock()

	if cm.rt != nil {
		cm.rt.clearFatalAuth()
	}
	if cm.logger != nil {
		cm.logger.Info("connection manager config updated",
			"upstreams", len(nextUpstreams),
			"dial_profiles", len(dialProfiles),
			"max_concurrent_dials", maxDials)
	}
	cm.NotifyWakeup()
}

func provisionedCandidateEqual(a, b provisionedCandidate) bool {
	if a.ID != b.ID ||
		a.HandlerType != b.HandlerType ||
		a.Priority != b.Priority ||
		a.IsRelay != b.IsRelay ||
		a.CostWeight != b.CostWeight ||
		!slices.Equal(a.Tags, b.Tags) {
		return false
	}
	return canonicalConfigEqual(a.DialSpec, b.DialSpec) && canonicalConfigEqual(a.LocalOptions, b.LocalOptions)
}

func (cm *ConnectionManager) notifyPeerResolved(candidateID string, peer model.NodeID) {
	if candidateID == "" || peer == "" {
		return
	}
	cm.mu.Lock()
	for _, u := range cm.upstreams {
		if u.targetNode == "" {
			for _, bc := range u.cfg.Bootstrap {
				if bc.ID == candidateID {
					u.targetNode = peer
					break
				}
			}
		}
	}
	cm.mu.Unlock()
}

// NotifyGoingAway applies going_away reconnect behavior (04 §5.2):
// upstream targets wait reconnect_backoff_min before new_session redial; on-demand peers do not rebuild.
func (cm *ConnectionManager) NotifyGoingAway(peer model.NodeID) {
	if peer == "" {
		return
	}
	now := time.Now()
	cm.mu.Lock()
	defer cm.mu.Unlock()

	delete(cm.onDemand, peer)
	delete(cm.idleSince, peer)

	for _, u := range cm.upstreams {
		if u.targetNode == peer {
			ts := cm.getOrCreateTargetLocked("up:" + u.cfg.ID)
			ts.goingAwayUntil = now.Add(u.backoffMin)
			ts.nextRoundDialAt = ts.goingAwayUntil
			ts.roundBackoff = 0
			ts.sessionNonce = ""
			ts.roundAttempted = make(map[string]bool)
			ts.roundResults = nil
		}
	}
	cm.NotifyWakeup()
}

// EnsureSession triggers dialing for target if no Active session exists and waits until Active or ctx done.
func (cm *ConnectionManager) EnsureSession(ctx context.Context, target model.NodeID) error {
	if target == "" {
		return errors.New("runtime: empty target node for EnsureSession")
	}
	if s := cm.rt.GetSession(target); s != nil {
		s.mu.RLock()
		st := s.State
		s.mu.RUnlock()
		if st == contract.SessionActive {
			return nil
		}
	}

	cm.mu.Lock()
	if !cm.running || cm.stopped {
		cm.mu.Unlock()
		return contract.ErrNoSession
	}
	if cm.fatalAuthTriggered && cm.isUpstreamPeerLocked(target) {
		cm.mu.Unlock()
		return contract.ErrUnauthorized
	}

	waitCh := make(chan error, 1)
	cm.waiters[target] = append(cm.waiters[target], waitCh)
	if !cm.isUpstreamPeerLocked(target) {
		cm.onDemand[target] = true
		if ts, ok := cm.targets["peer:"+string(target)]; ok {
			ts.nextRoundDialAt = time.Time{}
		}
	}
	runCtx := cm.ctx
	cm.mu.Unlock()

	cm.NotifyWakeup()

	select {
	case err := <-waitCh:
		return err
	case <-ctx.Done():
		cm.removeWaiter(target, waitCh)
		return ctx.Err()
	case <-runCtx.Done():
		cm.removeWaiter(target, waitCh)
		return contract.ErrClosed
	}
}

func (cm *ConnectionManager) removeWaiter(target model.NodeID, targetCh chan error) {
	cm.mu.Lock()
	list := cm.waiters[target]
	for i, ch := range list {
		if ch == targetCh {
			cm.waiters[target] = append(list[:i], list[i+1:]...)
			break
		}
	}
	shouldCheckCleanup := false
	if len(cm.waiters[target]) == 0 {
		delete(cm.waiters, target)
		shouldCheckCleanup = !cm.isUpstreamPeerLocked(target)
	}
	cm.mu.Unlock()

	if shouldCheckCleanup && cm.rt != nil && cm.rt.GetSession(target) == nil {
		cm.mu.Lock()
		if len(cm.waiters[target]) == 0 && !cm.isUpstreamPeerLocked(target) && cm.rt.GetSession(target) == nil {
			delete(cm.onDemand, target)
		}
		cm.mu.Unlock()
	}
}

func (cm *ConnectionManager) eventLoop(evCh <-chan contract.RuntimeEvent) {
	defer cm.wg.Done()
	for {
		select {
		case <-cm.ctx.Done():
			return
		case ev, ok := <-evCh:
			if !ok {
				return
			}
			cm.handleEvent(ev)
		}
	}
}

func (cm *ConnectionManager) handleEvent(ev contract.RuntimeEvent) {
	now := time.Now()
	cm.mu.Lock()
	switch ev.Type {
	case contract.EventLinkDown:
		candID := cm.linkCands[ev.LinkID]
		delete(cm.linkCands, ev.LinkID)
		if sid, ok := cm.linkSessions[ev.LinkID]; ok {
			delete(cm.linkSessions, ev.LinkID)
			links := cm.sessionLinks[sid]
			for i, lid := range links {
				if lid == ev.LinkID {
					links = append(links[:i], links[i+1:]...)
					break
				}
			}
			if len(links) == 0 {
				delete(cm.sessionLinks, sid)
			} else {
				cm.sessionLinks[sid] = links
			}
		}
		reason, _ := ev.Data.(string)
		if candID != "" && ev.Peer != "" && (reason == "pruned" || reason == "dead") {
			if sess := cm.rt.GetSession(ev.Peer); sess != nil {
				sess.mu.RLock()
				st := sess.State
				sess.mu.RUnlock()
				if st == contract.SessionActive {
					key := cm.targetKeyForPeerLocked(ev.Peer)
					if key != "" {
						ts := cm.getOrCreateTargetLocked(key)
						if reason == "pruned" {
							// Healthy standby link voluntarily pruned by path policy: flat recheck cooldown, no failure escalation (03 §5.3 #4, 04 §3.6).
							ts.candCooldown[candID] = cooldownState{
								failures:    0,
								nextRetryAt: now.Add(cm.recheckInterval),
							}
						} else {
							cd := ts.candCooldown[candID]
							cd.failures++
							cd.nextRetryAt = now.Add(cm.cooldownDelay(cd.failures))
							ts.candCooldown[candID] = cd
						}
						delete(ts.triedOnSession, candID)
					}
				}
			}
		}

	case contract.EventCandidates:
		for _, ts := range cm.targets {
			if ts.goingAwayUntil.IsZero() || !now.Before(ts.goingAwayUntil) {
				ts.nextRoundDialAt = time.Time{}
			}
		}

	case contract.EventSessionUp:
		if ev.Peer != "" {
			cm.resolveWaitersLocked(ev.Peer, nil)
		}

	case contract.EventSessionDown:
		if sid, ok := ev.Data.(model.SessionID); ok {
			for _, lid := range cm.sessionLinks[sid] {
				delete(cm.linkCands, lid)
				delete(cm.linkSessions, lid)
			}
			delete(cm.sessionLinks, sid)
		}
	}
	cm.mu.Unlock()
	cm.NotifyWakeup()
}

func (cm *ConnectionManager) runLoop() {
	defer cm.wg.Done()

	var timer *time.Timer
	for {
		nextWake := cm.scheduleOnce(time.Now())
		waitDur := idleCheckPollInterval
		if !nextWake.IsZero() {
			if d := time.Until(nextWake); d < waitDur {
				waitDur = d
			}
		}
		if waitDur < 5*time.Millisecond {
			waitDur = 5 * time.Millisecond
		}

		if timer == nil {
			timer = time.NewTimer(waitDur)
		} else {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(waitDur)
		}

		select {
		case <-cm.ctx.Done():
			timer.Stop()
			return
		case <-cm.wakeupCh:
		case <-timer.C:
		}
	}
}

type dialJob struct {
	ts           *targetState
	upstream     *upstreamEntry
	targetNode   model.NodeID
	mode         dialMode
	sessionID    model.SessionID
	sessionNonce string
	cand         resolvedDialCandidate
}

func (cm *ConnectionManager) scheduleOnce(now time.Time) time.Time {
	cm.sweepIdleOnDemandSessions(now)

	type targetSpec struct {
		key      string
		upstream *upstreamEntry
		peer     model.NodeID
	}

	cm.mu.Lock()
	if !cm.running || cm.stopped {
		cm.mu.Unlock()
		return time.Time{}
	}

	// Resolve any EnsureSession waiters whose sessions are already Active.
	for peer := range cm.waiters {
		if s := cm.rt.GetSession(peer); s != nil {
			s.mu.RLock()
			st := s.State
			s.mu.RUnlock()
			if st == contract.SessionActive {
				cm.resolveWaitersLocked(peer, nil)
			}
		}
	}

	var specs []targetSpec
	coveredPeers := make(map[model.NodeID]bool)
	for _, u := range cm.upstreams {
		specs = append(specs, targetSpec{
			key:      "up:" + u.cfg.ID,
			upstream: u,
			peer:     u.targetNode,
		})
		if u.targetNode != "" {
			coveredPeers[u.targetNode] = true
		}
	}
	for peer := range cm.onDemand {
		if coveredPeers[peer] {
			continue
		}
		coveredPeers[peer] = true
		specs = append(specs, targetSpec{
			key:  "peer:" + string(peer),
			peer: peer,
		})
	}
	cm.mu.Unlock()

	// Also recover any Orphaned inbound sessions that aren't in upstreams/onDemand (01 §7.1).
	cm.rt.sessionsMu.RLock()
	for peer, s := range cm.rt.sessions {
		if coveredPeers[peer] {
			continue
		}
		s.mu.RLock()
		st := s.State
		s.mu.RUnlock()
		if st == contract.SessionOrphaned {
			coveredPeers[peer] = true
			specs = append(specs, targetSpec{
				key:  "peer:" + string(peer),
				peer: peer,
			})
		}
	}
	cm.rt.sessionsMu.RUnlock()

	var earliestWake time.Time
	recordWake := func(t time.Time) {
		if t.IsZero() {
			return
		}
		if earliestWake.IsZero() || t.Before(earliestWake) {
			earliestWake = t
		}
	}

	var jobsToLaunch []dialJob

	for _, sp := range specs {
		var sess *PeerSession
		if sp.peer != "" {
			sess = cm.rt.GetSession(sp.peer)
		}

		// Gather eligible candidates outside cm.mu (may perform bounded DNS lookup for remote candidates).
		eligible := cm.collectEligibleCandidates(sp.upstream, sp.peer)

		cm.mu.Lock()
		if !cm.running || cm.stopped {
			cm.mu.Unlock()
			return time.Time{}
		}
		ts := cm.getOrCreateTargetLocked(sp.key)

		var curSID model.SessionID
		var curState contract.SessionState
		var liveCandIDs map[string]bool
		if sess != nil {
			sess.mu.RLock()
			curSID = sess.SessionID
			curState = sess.State
			sess.mu.RUnlock()
			liveCandIDs = liveLinkCandidateIDs(sess)
		}

		prevState := ts.lastState
		if curSID != ts.lastSessionID {
			ts.lastSessionID = curSID
			ts.triedOnSession = make(map[string]bool)
			ts.candCooldown = make(map[string]cooldownState)
			ts.roundAttempted = make(map[string]bool)
			ts.roundResults = nil
			ts.roundBackoff = 0
			ts.nextRoundDialAt = time.Time{}
			ts.nextStaggerAt = time.Time{}
			ts.sessionNonce = ""
			prevState = 0
		}

		if curState == contract.SessionOrphaned && prevState != contract.SessionOrphaned {
			// Entering Orphaned: immediately re-dial all candidates via bind_session (03 §5.3 #3).
			ts.triedOnSession = make(map[string]bool)
			ts.candCooldown = make(map[string]cooldownState)
			ts.roundAttempted = make(map[string]bool)
			ts.roundResults = nil
			ts.roundBackoff = 0
			ts.nextRoundDialAt = time.Time{}
		}
		if curState == contract.SessionActive && prevState != contract.SessionActive {
			// Entering Active: stagger the first supplementary dial by dial_stagger (03 §5.3 #2).
			ts.nextStaggerAt = now.Add(cm.dialStagger)
		}
		ts.lastState = curState

		// Clear expired cooldown windows while preserving failures count for exponential backoff.
		for cid, cd := range ts.candCooldown {
			if !cd.nextRetryAt.IsZero() && !now.Before(cd.nextRetryAt) {
				if cd.failures == 0 {
					delete(ts.candCooldown, cid)
				} else {
					cd.nextRetryAt = time.Time{}
					ts.candCooldown[cid] = cd
				}
				delete(ts.triedOnSession, cid)
			}
		}

		var mode dialMode
		switch {
		case sess == nil:
			mode = dialModeNew
		case curState == contract.SessionOrphaned:
			mode = dialModeBindOrphaned
		case curState == contract.SessionActive:
			mode = dialModeActiveSupp
		default:
			// SessionEstablishing: wait briefly.
			cm.mu.Unlock()
			continue
		}

		if mode == dialModeNew || mode == dialModeBindOrphaned {
			// Check if an ongoing round just finished with all failures.
			if len(ts.activeDials) == 0 && len(ts.roundResults) > 0 {
				hasUntried := false
				for _, c := range eligible {
					if !ts.roundAttempted[c.ID] && !liveCandIDs[c.ID] {
						hasUntried = true
						break
					}
				}
				if !hasUntried {
					cm.finalizeFailedRoundLocked(ts, sp.upstream, now)
				}
			}

			if !ts.goingAwayUntil.IsZero() {
				if now.Before(ts.goingAwayUntil) {
					recordWake(ts.goingAwayUntil)
					cm.mu.Unlock()
					continue
				}
				ts.goingAwayUntil = time.Time{}
			}
			if !ts.nextRoundDialAt.IsZero() && now.Before(ts.nextRoundDialAt) {
				recordWake(ts.nextRoundDialAt)
				cm.mu.Unlock()
				continue
			}

			if mode == dialModeNew && ts.sessionNonce == "" {
				nonce, err := newRandomNonceHex()
				if err == nil {
					ts.sessionNonce = nonce
				}
			}

			for _, c := range eligible {
				if cm.inFlightTotal >= cm.maxConcurrentDials {
					break
				}
				if ts.activeDials[c.ID] || ts.roundAttempted[c.ID] || liveCandIDs[c.ID] {
					continue
				}
				ts.activeDials[c.ID] = true
				ts.roundAttempted[c.ID] = true
				cm.inFlightTotal++
				jobsToLaunch = append(jobsToLaunch, dialJob{
					ts:           ts,
					upstream:     sp.upstream,
					targetNode:   sp.peer,
					mode:         mode,
					sessionID:    curSID,
					sessionNonce: ts.sessionNonce,
					cand:         c,
				})
			}
		} else if mode == dialModeActiveSupp {
			// Supplementary candidates on SessionActive: staggered by dial_stagger (03 §5.3 #2/#4).
			for _, c := range eligible {
				if ts.activeDials[c.ID] || ts.triedOnSession[c.ID] || liveCandIDs[c.ID] {
					continue
				}
				if cd, ok := ts.candCooldown[c.ID]; ok && !cd.nextRetryAt.IsZero() && now.Before(cd.nextRetryAt) {
					recordWake(cd.nextRetryAt)
					continue
				}
				if !ts.nextStaggerAt.IsZero() && now.Before(ts.nextStaggerAt) {
					recordWake(ts.nextStaggerAt)
					break
				}
				if cm.inFlightTotal >= cm.maxConcurrentDials {
					break
				}
				ts.activeDials[c.ID] = true
				ts.triedOnSession[c.ID] = true
				ts.nextStaggerAt = now.Add(cm.dialStagger)
				cm.inFlightTotal++
				jobsToLaunch = append(jobsToLaunch, dialJob{
					ts:         ts,
					upstream:   sp.upstream,
					targetNode: sp.peer,
					mode:       mode,
					sessionID:  curSID,
					cand:       c,
				})
				recordWake(ts.nextStaggerAt)
				break // One supplementary dial per dial_stagger interval
			}
			// Also record earliest cooldown wakeup if any candidate is cooling down.
			for _, c := range eligible {
				if cd, ok := ts.candCooldown[c.ID]; ok && !cd.nextRetryAt.IsZero() && now.Before(cd.nextRetryAt) {
					recordWake(cd.nextRetryAt)
				}
			}
		}
		cm.mu.Unlock()
	}

	for _, job := range jobsToLaunch {
		cm.wg.Add(1)
		go cm.runDialJob(job)
	}

	return earliestWake
}

func (cm *ConnectionManager) finalizeFailedRoundLocked(ts *targetState, u *upstreamEntry, now time.Time) {
	allUnauthorized := len(ts.roundResults) > 0
	for _, err := range ts.roundResults {
		if !isUnauthorizedErr(err) {
			allUnauthorized = false
			break
		}
	}

	bMin := defaultReconnectBackoffMin
	bMax := defaultReconnectBackoffMax
	if u != nil {
		bMin = u.backoffMin
		bMax = u.backoffMax
		if allUnauthorized {
			u.consecutiveUnauthorized++
			cm.checkFatalAuthLocked()
		} else {
			u.consecutiveUnauthorized = 0
		}
	}

	if ts.roundBackoff <= 0 {
		ts.roundBackoff = bMin
	} else {
		ts.roundBackoff *= 2
		if ts.roundBackoff > bMax {
			ts.roundBackoff = bMax
		}
	}
	ts.nextRoundDialAt = now.Add(ts.roundBackoff)
	ts.roundAttempted = make(map[string]bool)
	ts.roundResults = nil
	ts.sessionNonce = ""
}

func (cm *ConnectionManager) checkFatalAuthLocked() {
	if cm.fatalAuthTriggered || len(cm.upstreams) == 0 {
		return
	}
	for _, u := range cm.upstreams {
		if u.consecutiveUnauthorized <= maxUnauthorizedRetries {
			return
		}
	}
	cm.fatalAuthTriggered = true
	if cm.logger != nil {
		cm.logger.Error("all upstreams exceeded consecutive unauthorized retries", "retries", maxUnauthorizedRetries)
	}
	for _, u := range cm.upstreams {
		if u.targetNode != "" {
			cm.resolveWaitersLocked(u.targetNode, contract.ErrUnauthorized)
		}
	}
	go cm.rt.recordFatalAuthRejected(contract.ErrUnauthorized)
}

func (cm *ConnectionManager) runDialJob(job dialJob) {
	defer cm.wg.Done()

	dialCtx, cancel := context.WithTimeout(cm.ctx, dialAttemptTimeout)
	defer cancel()

	if cm.logger != nil {
		cm.logger.Debug("dialing candidate",
			"peer", job.targetNode,
			"candidate_id", job.cand.ID,
			"handler_type", job.cand.HandlerType,
			"mode", job.mode)
	}

	raw, err := job.cand.Connector.Connect(dialCtx, job.targetNode, job.cand.DialSpec, job.cand.LocalOptions)
	var pl *PhysicalLink
	var sess *PeerSession
	if err == nil {
		explicitSID := model.SessionID{}
		bindInit := true
		if job.mode == dialModeBindOrphaned || job.mode == dialModeActiveSupp {
			explicitSID = job.sessionID
		}
		pl, sess, err = cm.rt.establishOutboundWithBind(
			dialCtx,
			job.targetNode,
			job.cand.ID,
			raw,
			job.cand.Decorators,
			job.sessionNonce,
			explicitSID,
			bindInit,
		)

		var hsErr *HandshakeError
		if errors.As(err, &hsErr) {
			if hsErr.Code == HandshakeCodeSessionExists && !hsErr.SessionID.IsZero() && cm.ctx.Err() == nil {
				// 01 §7.2 Case 4: simultaneous dial responder won -> dial fresh link and bind_session with isInitiator=false.
				raw2, dialErr := job.cand.Connector.Connect(dialCtx, job.targetNode, job.cand.DialSpec, job.cand.LocalOptions)
				if dialErr == nil {
					pl, sess, err = cm.rt.establishOutboundWithBind(
						dialCtx,
						job.targetNode,
						job.cand.ID,
						raw2,
						job.cand.Decorators,
						"",
						hsErr.SessionID,
						false,
					)
				} else {
					err = dialErr
				}
			} else if hsErr.Code == HandshakeCodeSessionNotFound && job.mode == dialModeBindOrphaned && job.targetNode != "" {
				// 04 §2.3: Orphaned session rejected with session_not_found -> evict and switch to new_session.
				cm.rt.CloseSession(job.targetNode, hsErr)
			}
		}
	}

	now := time.Now()
	cm.mu.Lock()
	cm.inFlightTotal--
	delete(job.ts.activeDials, job.cand.ID)

	if err == nil && pl != nil && sess != nil {
		cm.linkCands[pl.ID] = job.cand.ID
		cm.linkSessions[pl.ID] = sess.SessionID
		cm.sessionLinks[sess.SessionID] = append(cm.sessionLinks[sess.SessionID], pl.ID)
		delete(job.ts.candCooldown, job.cand.ID)
		job.ts.roundBackoff = 0
		job.ts.nextRoundDialAt = time.Time{}
		job.ts.roundAttempted = make(map[string]bool)
		job.ts.roundResults = nil
		job.ts.sessionNonce = ""
		if job.upstream != nil {
			if job.upstream.targetNode == "" {
				job.upstream.targetNode = sess.Peer.NodeID
			}
			job.upstream.consecutiveUnauthorized = 0
		}
		sess.mu.RLock()
		st := sess.State
		peerID := sess.Peer.NodeID
		sess.mu.RUnlock()
		if st == contract.SessionActive {
			cm.resolveWaitersLocked(peerID, nil)
		}
		if cm.logger != nil {
			cm.logger.Debug("candidate dial succeeded",
				"peer", peerID,
				"candidate_id", job.cand.ID,
				"handler_type", job.cand.HandlerType,
				"link_id", pl.ID)
		}
	} else {
		if cm.logger != nil {
			cm.logger.Debug("candidate dial failed",
				"peer", job.targetNode,
				"candidate_id", job.cand.ID,
				"handler_type", job.cand.HandlerType,
				"err", err)
		}
		if job.mode == dialModeActiveSupp {
			cd := job.ts.candCooldown[job.cand.ID]
			cd.failures++
			cd.nextRetryAt = now.Add(cm.cooldownDelay(cd.failures))
			job.ts.candCooldown[job.cand.ID] = cd
			delete(job.ts.triedOnSession, job.cand.ID)
		} else if job.ts.lastSessionID == job.sessionID {
			job.ts.roundResults = append(job.ts.roundResults, err)
		}
	}
	cm.mu.Unlock()
	cm.NotifyWakeup()
}

func (cm *ConnectionManager) sweepIdleOnDemandSessions(now time.Time) {
	cm.mu.Lock()
	idleTimeout := cm.peerIdleTimeout
	cm.mu.Unlock()
	if idleTimeout <= 0 {
		return
	}
	cm.rt.sessionsMu.RLock()
	list := make([]*PeerSession, 0, len(cm.rt.sessions))
	for _, s := range cm.rt.sessions {
		list = append(list, s)
	}
	cm.rt.sessionsMu.RUnlock()

	var toClose []*PeerSession

	cm.mu.Lock()
	idleTimeout = cm.peerIdleTimeout
	for _, s := range list {
		if idleTimeout <= 0 {
			break
		}
		s.mu.RLock()
		peer := s.Peer.NodeID
		st := s.State
		mux := s.Mux
		s.mu.RUnlock()

		if cm.isUpstreamPeerLocked(peer) {
			delete(cm.idleSince, peer)
			continue
		}
		if st != contract.SessionActive {
			delete(cm.idleSince, peer)
			continue
		}
		if len(cm.waiters[peer]) > 0 {
			delete(cm.idleSince, peer)
			continue
		}

		activeChans := -1
		if cnt, ok := mux.(contract.ActiveChannelCounter); ok {
			activeChans = cnt.ActiveChannelCount()
		}
		if activeChans != 0 {
			delete(cm.idleSince, peer)
			continue
		}

		since := cm.idleSince[peer]
		if since.IsZero() {
			cm.idleSince[peer] = now
			continue
		}
		if now.Sub(since) >= idleTimeout {
			delete(cm.idleSince, peer)
			delete(cm.onDemand, peer)
			toClose = append(toClose, s)
		}
	}
	cm.mu.Unlock()

	for _, s := range toClose {
		s.mu.RLock()
		ctrl := s.Control
		peer := s.Peer.NodeID
		s.mu.RUnlock()
		if cm.logger != nil {
			cm.logger.Info("closing idle on-demand peer session",
				"peer", peer,
				"idle_timeout_ms", idleTimeout.Milliseconds())
		}
		if ctrl != nil {
			// Best-effort going_away so remote peer does not wait 60s in Orphaned.
			if env, err := control.EncodeEnvelope(control.TypeGoingAway, control.GoingAwayPayload{Reason: "idle_timeout"}); err == nil {
				sCtx, cancel := context.WithTimeout(context.Background(), time.Second)
				_ = ctrl.SendEnvelope(sCtx, env)
				cancel()
			}
		}
		cm.rt.CloseSession(peer, errors.New("peer session idle timeout"))
	}
}

func (cm *ConnectionManager) collectEligibleCandidates(u *upstreamEntry, target model.NodeID) []resolvedDialCandidate {
	var all []resolvedDialCandidate
	seen := make(map[string]bool)

	if u != nil {
		for _, bc := range u.cfg.Bootstrap {
			conn, ok := cm.rt.host.Connector(bc.HandlerType)
			if !ok {
				if cm.logger != nil {
					cm.logger.Debug("skipping bootstrap candidate: no connector for handler_type",
						"upstream_id", u.cfg.ID, "candidate_id", bc.ID, "handler_type", bc.HandlerType)
				}
				continue
			}
			seen[bc.ID] = true
			all = append(all, resolvedDialCandidate{
				ID:           bc.ID,
				HandlerType:  bc.HandlerType,
				Priority:     bc.Priority,
				IsRelay:      bc.IsRelay,
				CostWeight:   bc.CostWeight,
				IsBootstrap:  true,
				Connector:    conn,
				DialSpec:     bc.DialSpec,
				LocalOptions: bc.LocalOptions,
				Decorators:   bc.Decorators,
			})
		}
	}

	if target != "" {
		remote := filterRemoteCandidates(cm.ctx, cm.rt, target, func(ctx context.Context, host string) ([]net.IP, error) {
			return cm.dnsCache.lookup(ctx, host, cm.lookupIP)
		})
		for _, rc := range remote {
			if seen[rc.ID] {
				continue
			}
			seen[rc.ID] = true
			all = append(all, rc)
		}
	}

	slices.SortFunc(all, func(a, b resolvedDialCandidate) int {
		if a.Priority != b.Priority {
			if a.Priority > b.Priority {
				return -1
			}
			return 1
		}
		if a.IsRelay != b.IsRelay {
			if !a.IsRelay {
				return -1
			}
			return 1
		}
		cwA, cwB := a.CostWeight, b.CostWeight
		if cwA == 0 {
			cwA = 100
		}
		if cwB == 0 {
			cwB = 100
		}
		if cwA != cwB {
			if cwA < cwB {
				return -1
			}
			return 1
		}
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	return all
}

func liveLinkCandidateIDs(s *PeerSession) map[string]bool {
	if s == nil {
		return nil
	}
	info := s.SnapshotInfo()
	if len(info.Links) == 0 {
		return nil
	}
	out := make(map[string]bool, len(info.Links))
	for _, l := range info.Links {
		if l.State == contract.LinkDead || l.Meta == nil {
			continue
		}
		if cid := l.Meta.CandidateID(); cid != "" {
			out[cid] = true
		}
	}
	return out
}

func (cm *ConnectionManager) cooldownDelay(failures int) time.Duration {
	if failures <= 1 {
		return cm.recheckInterval
	}
	mult := 1 << min(failures-1, 4)
	if mult > maxCooldownMultiplier {
		mult = maxCooldownMultiplier
	}
	d := cm.recheckInterval * time.Duration(mult)
	maxD := cm.recheckInterval * maxCooldownMultiplier
	if d > maxD {
		d = maxD
	}
	return d
}

func (cm *ConnectionManager) getOrCreateTargetLocked(key string) *targetState {
	ts, ok := cm.targets[key]
	if !ok {
		ts = newTargetState(key)
		cm.targets[key] = ts
	}
	return ts
}

func (cm *ConnectionManager) isUpstreamPeerLocked(peer model.NodeID) bool {
	if peer == "" {
		return false
	}
	for _, u := range cm.upstreams {
		if u.targetNode == peer {
			return true
		}
	}
	return false
}

func (cm *ConnectionManager) targetKeyForPeerLocked(peer model.NodeID) string {
	for _, u := range cm.upstreams {
		if u.targetNode == peer {
			return "up:" + u.cfg.ID
		}
	}
	if cm.onDemand[peer] {
		return "peer:" + string(peer)
	}
	return "peer:" + string(peer)
}

func (cm *ConnectionManager) resolveWaitersLocked(peer model.NodeID, err error) {
	list := cm.waiters[peer]
	if len(list) == 0 {
		return
	}
	delete(cm.waiters, peer)
	for _, ch := range list {
		select {
		case ch <- err:
		default:
		}
	}
}

func isUnauthorizedErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, contract.ErrUnauthorized) {
		return true
	}
	var ae contract.AuthError
	return errors.As(err, &ae) && ae.AuthCode() == "unauthorized"
}
