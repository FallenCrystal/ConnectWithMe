package multipath

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/events"
	"ConnectWithMe/core/model"
)

type controlEnvelope struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

type chanOpenPayload struct {
	ChannelID     model.ChannelID          `json:"channel_id"`
	Spec          contract.ChannelOpenSpec `json:"spec"`
	InitialWindow uint32                   `json:"initial_window"`
}

type chanOpenAckPayload struct {
	ChannelID     model.ChannelID `json:"channel_id"`
	OK            bool            `json:"ok"`
	InitialWindow uint32          `json:"initial_window,omitempty"`
	Code          string          `json:"code,omitempty"`
}

type chanResetPayload struct {
	ChannelID model.ChannelID `json:"channel_id"`
	Code      uint32          `json:"code"`
}

type fallbackPolicy struct{}

func (fallbackPolicy) Type() string { return "path.fallback" }

func (fallbackPolicy) Evaluate(_ time.Time, links []contract.LinkMetricsSnapshot, current contract.PathDecision) contract.PathDecision {
	var bestStream, bestDgram model.LinkID
	var firstWarm model.LinkID
	scores := make(map[model.LinkID]float64, len(links))
	for _, l := range links {
		if l.State == contract.LinkDead {
			continue
		}
		scores[l.LinkID] = float64(l.SmoothedRTT.Milliseconds())
		if l.State == contract.LinkDraining || l.State == contract.LinkSuspect {
			continue
		}
		if l.State == contract.LinkWarmingUp {
			if firstWarm == 0 {
				firstWarm = l.LinkID
			}
			continue
		}
		if bestStream == 0 {
			bestStream = l.LinkID
		}
		if bestDgram == 0 {
			bestDgram = l.LinkID
		}
	}
	if bestStream == 0 {
		bestStream = firstWarm
	}
	if bestDgram == 0 {
		bestDgram = firstWarm
	}
	// Preserve current primary if still healthy Active.
	for _, l := range links {
		if l.LinkID == current.StreamPrimary && l.State == contract.LinkActive {
			bestStream = current.StreamPrimary
		}
		if l.LinkID == current.DatagramPrimary && l.State == contract.LinkActive {
			bestDgram = current.DatagramPrimary
		}
	}
	return contract.PathDecision{
		StreamPrimary:   bestStream,
		DatagramPrimary: bestDgram,
		Scores:          scores,
	}
}

// MultipathMux implements contract.SessionMuxPlugin and contract.Provisioner for mux.multipath.
type MultipathMux struct {
	cfg             Config
	logger          atomic.Pointer[slog.Logger]
	peerNodeID      atomic.Pointer[model.NodeID]
	dropLogLimiter  *events.RateLimiter
	kcpLogLimiter   *events.RateLimiter
	binding         contract.SessionBinding
	policy          contract.PathPolicyPlugin
	minProbeSamples int

	mu         sync.Mutex
	bound      bool
	closed     bool
	closeOnce  sync.Once
	closedCh   chan struct{}
	links      map[model.LinkID]*link
	channels   map[model.ChannelID]*multipathChannel
	control    *multipathChannel
	nextChanID uint32
	decision   contract.PathDecision
	lastEvalAt time.Time

	evalWG sync.WaitGroup

	migrations    atomic.Uint64
	datagramDrops atomic.Uint64
}

var _ contract.SessionMetricsProvider = (*MultipathMux)(nil)

// New creates a new unprovisioned MultipathMux with default Config.
func New() *MultipathMux {
	m := &MultipathMux{
		cfg:             *NewConfig(),
		dropLogLimiter:  events.NewRateLimiter(events.DefaultRateLimitInterval),
		kcpLogLimiter:   events.NewRateLimiter(events.DefaultRateLimitInterval),
		minProbeSamples: defaultMinProbeSamples,
		closedCh:        make(chan struct{}),
		links:           make(map[model.LinkID]*link),
		channels:        make(map[model.ChannelID]*multipathChannel),
	}
	m.logger.Store(slog.Default())
	return m
}

func (m *MultipathMux) log() *slog.Logger {
	if l := m.logger.Load(); l != nil {
		return l
	}
	return slog.Default()
}

func (m *MultipathMux) peerID() model.NodeID {
	if p := m.peerNodeID.Load(); p != nil {
		return *p
	}
	return ""
}

func linkDirectionString(d model.LinkDirection) string {
	switch d {
	case model.DirectionInbound:
		return "inbound"
	case model.DirectionOutbound:
		return "outbound"
	default:
		return "unknown"
	}
}

func (m *MultipathMux) logHotPathDrop(now time.Time, reason string, linkID model.LinkID, channelID model.ChannelID) {
	if emit, sup := m.dropLogLimiter.Allow(now); emit {
		args := []any{
			"peer", m.peerID(),
			"reason", reason,
			"suppressed", sup,
		}
		if linkID != 0 {
			args = append(args, "link_id", linkID)
		}
		if channelID != 0 {
			args = append(args, "channel_id", channelID)
		}
		m.log().Debug("multipath dropped frame", args...)
	}
}

func (m *MultipathMux) logKCPDebug(now time.Time, msg string, linkID model.LinkID, err error) {
	if emit, sup := m.kcpLogLimiter.Allow(now); emit {
		args := []any{
			"peer", m.peerID(),
			"link_id", linkID,
			"suppressed", sup,
		}
		if err != nil {
			args = append(args, "err", err)
		}
		m.log().Debug(msg, args...)
	}
}

func (m *MultipathMux) Type() string     { return PluginType }
func (m *MultipathMux) Protocol() string { return ProtocolID }

// Provision validates and configures the mux instance.
func (m *MultipathMux) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	var cfg Config
	switch v := rawCfg.(type) {
	case nil:
		cfg = *NewConfig()
	case *Config:
		if v == nil {
			cfg = *NewConfig()
		} else {
			cfg = *v
		}
	case Config:
		cfg = v
	default:
		return fmt.Errorf("mux.multipath: unexpected config type %T", rawCfg)
	}
	cfg = applyProvisionDefaults(cfg)
	if err := cfg.Validate(); err != nil {
		return err
	}

	m.mu.Lock()
	m.cfg = cfg
	if ctx.Logger != nil {
		m.logger.Store(ctx.Logger)
	}
	m.mu.Unlock()
	return nil
}

// BindSession binds the mux to a PeerSession and returns ControlChannel #0.
func (m *MultipathMux) BindSession(b contract.SessionBinding) (contract.Channel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, contract.ErrClosed
	}
	if m.bound {
		return nil, errors.New("mux.multipath: BindSession already called")
	}
	m.bound = true
	m.binding = b
	peerCopy := b.Peer.NodeID
	m.peerNodeID.Store(&peerCopy)
	if b.Policy != nil {
		m.policy = b.Policy
	} else {
		m.policy = fallbackPolicy{}
	}
	m.minProbeSamples = defaultMinProbeSamples
	if prov, ok := m.policy.(contract.MinProbeSamplesProvider); ok && prov.MinProbeSamples() > 0 {
		m.minProbeSamples = prov.MinProbeSamples()
	}

	if b.IsInitiator {
		m.nextChanID = 1
	} else {
		m.nextChanID = 2
	}

	ctrlSpec := contract.ChannelOpenSpec{
		TargetNode:   b.Peer.NodeID,
		Delivery:     model.DeliveryReliableMessage,
		PayloadProto: "cwm/control-v1",
	}
	m.control = newMultipathChannel(m, 0, ctrlSpec, b.Peer, controlChannelWindow, controlChannelWindow, true)
	m.channels[0] = m.control

	m.evalWG.Add(1)
	go m.evalAndProbeLoop()
	m.log().Info("multipath session opened",
		"peer", b.Peer.NodeID,
		"initiator", b.IsInitiator,
		"min_probe_samples", m.minProbeSamples,
	)
	return m.control, nil
}

// AddLink adds a secured link carrier to the session and initiates probing immediately.
func (m *MultipathMux) AddLink(h contract.MuxLinkHandle) error {
	if h.Carrier == nil || h.Meta == nil {
		return errors.New("mux.multipath: nil carrier or meta in AddLink")
	}
	reliable := h.Meta.Capabilities().NativeReliability == model.ReliabilityOrderedStream
	maxFrame := h.Carrier.MaxFrameBytes()

	var kp *kcpPipe
	if reliable {
		req := m.cfg.MaxStreamFramePayload + streamDataHdrSize
		if maxFrame < req {
			err := fmt.Errorf("%w: reliable link max frame %d < required %d", contract.ErrFrameTooLarge, maxFrame, req)
			m.log().Warn("multipath rejected link in AddLink",
				"peer", m.peerID(),
				"link_id", h.ID,
				"max_frame_bytes", maxFrame,
				"err", err,
			)
			return err
		}
	} else {
		var err error
		kp, err = newKCPPipe(maxFrame, m.cfg.ARQWindowPackets)
		if err != nil {
			wrapErr := fmt.Errorf("%w: %v", contract.ErrFrameTooLarge, err)
			m.log().Warn("multipath rejected unreliable link in AddLink",
				"peer", m.peerID(),
				"link_id", h.ID,
				"max_frame_bytes", maxFrame,
				"err", wrapErr,
			)
			return wrapErr
		}
	}

	now := time.Now()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		if kp != nil {
			kp.close()
		}
		return contract.ErrClosed
	}
	if _, exists := m.links[h.ID]; exists {
		m.mu.Unlock()
		if kp != nil {
			kp.close()
		}
		return fmt.Errorf("mux.multipath: duplicate link id %d", h.ID)
	}
	l := newLink(m, h, reliable, kp, now)
	m.links[h.ID] = l
	linkCount := len(m.links)
	actions := m.evaluateLocked(now)
	// Start link loops BEFORE releasing m.mu so l.wg.Add(...) always happens-before
	// any concurrent Close() or RemoveLink() observes l in m.links and calls l.wg.Wait().
	l.startLoops()
	m.mu.Unlock()

	m.log().Info("multipath link attached",
		"peer", m.peerID(),
		"link_id", h.ID,
		"direction", linkDirectionString(h.Meta.Direction()),
		"remote", h.Meta.EffectiveRemote().String(),
		"reliable", reliable,
		"max_frame_bytes", maxFrame,
		"links", linkCount,
	)
	if !reliable && kp != nil {
		m.log().Debug("multipath kcp arq initialized",
			"peer", m.peerID(),
			"link_id", h.ID,
			"kcp_mtu", kp.mtu,
			"kcp_mss", kp.mss,
			"arq_window_packets", m.cfg.ARQWindowPackets,
		)
	}

	l.sendPingNow(now)
	m.runPostEvalActions(actions)
	return nil
}

// RemoveLink removes a link from the session, migrating any unacked frames.
func (m *MultipathMux) RemoveLink(id model.LinkID, reason error) {
	now := time.Now()

	m.mu.Lock()
	l, ok := m.links[id]
	if !ok {
		m.mu.Unlock()
		return
	}
	delete(m.links, id)
	l.stateMu.Lock()
	l.state = contract.LinkDead
	l.stateMu.Unlock()

	actions := m.evaluateLocked(now)
	migrated := m.migrateLinkFramesLocked(id, m.decision.StreamPrimary)
	targetPrimary := m.decision.StreamPrimary
	remaining := len(m.links)
	empty := remaining == 0 && !m.closed
	onState := m.binding.OnLinkState
	onEmpty := m.binding.OnEmpty
	m.mu.Unlock()

	var pendingKCP int
	if !l.reliable && l.kcp != nil {
		pendingKCP = l.kcp.waitSnd()
	}
	l.shutdown(true)
	l.wg.Wait()

	reasonStr := "removed"
	if reason != nil {
		reasonStr = reason.Error()
	}
	m.log().Info("multipath link detached",
		"peer", m.peerID(),
		"link_id", id,
		"reason", reasonStr,
		"remaining_links", remaining,
	)
	if migrated > 0 {
		m.log().Debug("multipath migrated unacked frames",
			"peer", m.peerID(),
			"from_link_id", id,
			"to_link_id", targetPrimary,
			"frames", migrated,
		)
	}
	if !l.reliable && pendingKCP > 0 {
		m.log().Debug("multipath kcp arq closed with pending segments",
			"peer", m.peerID(),
			"link_id", id,
			"wait_snd", pendingKCP,
		)
	}

	m.runPostEvalActions(actions)
	if onState != nil {
		onState(id, contract.LinkDead)
	}
	if empty && onEmpty != nil {
		onEmpty()
	}
}

// SnapshotLinks returns metrics snapshots for all links currently held by the mux.
func (m *MultipathMux) SnapshotLinks() []contract.LinkMetricsSnapshot {
	m.mu.Lock()
	inFlight := m.countInFlightByLinkLocked()
	out := make([]contract.LinkMetricsSnapshot, 0, len(m.links))
	for _, l := range m.links {
		out = append(out, l.snapshot(inFlight[l.id]))
	}
	m.mu.Unlock()

	slices.SortFunc(out, func(a, b contract.LinkMetricsSnapshot) int {
		if a.LinkID < b.LinkID {
			return -1
		}
		if a.LinkID > b.LinkID {
			return 1
		}
		return 0
	})
	return out
}

func clonePathDecision(d contract.PathDecision) contract.PathDecision {
	return contract.PathDecision{
		StreamPrimary:   d.StreamPrimary,
		DatagramPrimary: d.DatagramPrimary,
		Standby:         slices.Clone(d.Standby),
		Prune:           slices.Clone(d.Prune),
		Scores:          maps.Clone(d.Scores),
	}
}

// CurrentPathDecision implements contract.PathDecisionProvider, returning a deep clone
// of the current path selection decision.
func (m *MultipathMux) CurrentPathDecision() contract.PathDecision {
	m.mu.Lock()
	defer m.mu.Unlock()
	return clonePathDecision(m.decision)
}

// OpenChannel initiates a new multiplexed channel and waits for peer chan_open_ack.
func (m *MultipathMux) OpenChannel(ctx context.Context, spec contract.ChannelOpenSpec) (contract.Channel, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch spec.Delivery {
	case model.DeliveryReliableOrdered, model.DeliveryReliableMessage, model.DeliveryUnreliableMessage:
	default:
		return nil, fmt.Errorf("mux.multipath: invalid delivery semantic %q", spec.Delivery)
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, contract.ErrClosed
	}
	if m.control == nil {
		m.mu.Unlock()
		return nil, errors.New("mux.multipath: session not bound")
	}
	if m.businessChannelCountLocked() >= m.cfg.MaxConcurrentChannels {
		limit := m.cfg.MaxConcurrentChannels
		m.mu.Unlock()
		m.log().Warn("multipath rejected outbound channel open",
			"peer", m.peerID(),
			"service_id", spec.ServiceID,
			"code", "busy",
			"max_concurrent_channels", limit,
		)
		return nil, errors.New("mux.multipath: max_concurrent_channels reached")
	}

	id, ok := m.allocChannelIDLocked()
	if !ok {
		m.mu.Unlock()
		return nil, errors.New("mux.multipath: channel ID space exhausted")
	}
	localWin := uint32(m.cfg.ChannelRecvWindow)
	if spec.Delivery == model.DeliveryUnreliableMessage {
		localWin = 0
	}
	ch := newMultipathChannel(m, id, spec, m.binding.Peer, localWin, 0, false)
	m.channels[id] = ch
	ctrl := m.control
	m.mu.Unlock()

	if err := m.sendControlJSON(ctx, ctrl, "chan_open", chanOpenPayload{
		ChannelID:     id,
		Spec:          spec,
		InitialWindow: localWin,
	}); err != nil {
		ch.localReset(resetCodeCancelled, err)
		m.removeChannel(id)
		return nil, err
	}

	if err := ch.waitOpen(ctx); err != nil {
		ch.localReset(resetCodeCancelled, err)
		m.removeChannel(id)
		if ctx.Err() != nil {
			m.sendControlChanReset(id, resetCodeCancelled)
		}
		m.log().Debug("multipath outbound channel open failed",
			"peer", m.peerID(),
			"channel_id", id,
			"service_id", spec.ServiceID,
			"err", err,
		)
		return nil, err
	}
	m.log().Debug("multipath channel opened",
		"peer", m.peerID(),
		"channel_id", id,
		"service_id", spec.ServiceID,
		"delivery", spec.Delivery,
	)
	return ch, nil
}

// SendExtDatagram transmits an unreliable session-level extension datagram on DatagramPrimary.
func (m *MultipathMux) SendExtDatagram(id model.ExtFrameID, payload *model.Buffer) error {
	if payload == nil {
		return errors.New("mux.multipath: nil payload passed to SendExtDatagram")
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		payload.Release()
		return contract.ErrClosed
	}
	dpID := m.decision.DatagramPrimary
	dl := m.links[dpID]
	m.mu.Unlock()

	if dl == nil {
		payload.Release()
		m.datagramDrops.Add(1)
		m.logHotPathDrop(time.Now(), "no_datagram_primary_ext", 0, 0)
		return nil
	}

	frame := encodeExtDatagramFrame(id, payload)
	if frame.Len() > dl.maxFrame {
		frame.Release()
		m.datagramDrops.Add(1)
		return contract.ErrFrameTooLarge
	}
	dl.enqueueDatagram(frame)
	return nil
}

// Close idempotently closes the mux, resetting all channels locally with code 6
// without sending wire frames and without invoking OnEmpty().
func (m *MultipathMux) Close(reason error) error {
	m.closeOnce.Do(func() {
		if reason == nil {
			reason = contract.ErrClosed
		}

		m.mu.Lock()
		m.closed = true
		close(m.closedCh)

		links := make([]*link, 0, len(m.links))
		for _, l := range m.links {
			links = append(links, l)
		}
		clear(m.links)

		chans := make([]*multipathChannel, 0, len(m.channels))
		for _, ch := range m.channels {
			chans = append(chans, ch)
		}
		clear(m.channels)
		m.mu.Unlock()

		for _, ch := range chans {
			ch.localReset(resetCodeSessionDown, reason)
		}
		for _, l := range links {
			l.shutdown(true)
		}
		m.evalWG.Wait()
		for _, l := range links {
			l.wg.Wait()
		}
		m.log().Info("multipath session closed",
			"peer", m.peerID(),
			"links", len(links),
			"channels", len(chans),
			"reason", reason.Error(),
		)
	})
	return nil
}

func (m *MultipathMux) allocChannelIDLocked() (model.ChannelID, bool) {
	start := m.nextChanID
	for {
		cand := model.ChannelID(m.nextChanID)
		m.nextChanID += 2
		if cand != 0 {
			if _, exists := m.channels[cand]; !exists {
				return cand, true
			}
		}
		if m.nextChanID == start {
			return 0, false
		}
	}
}

// ActiveChannelCount implements contract.ActiveChannelCounter, returning the number of
// active business channels excluding ControlChannel #0.
func (m *MultipathMux) ActiveChannelCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0
	}
	return m.businessChannelCountLocked()
}

// SessionMetrics implements contract.SessionMetricsProvider, returning cumulative
// session-level frame migration and datagram drop counters.
func (m *MultipathMux) SessionMetrics() contract.SessionMetricsSnapshot {
	return contract.SessionMetricsSnapshot{
		Migrations:    m.migrations.Load(),
		DatagramDrops: m.datagramDrops.Load(),
	}
}

func (m *MultipathMux) businessChannelCountLocked() int {
	n := len(m.channels)
	if _, hasCtrl := m.channels[0]; hasCtrl {
		n--
	}
	return n
}

func (m *MultipathMux) removeChannel(id model.ChannelID) {
	if id == 0 {
		return
	}
	m.mu.Lock()
	delete(m.channels, id)
	m.mu.Unlock()
}

func (m *MultipathMux) countInFlightByLinkLocked() map[model.LinkID]int {
	counts := make(map[model.LinkID]int)
	for _, ch := range m.channels {
		if ch.isUnreliable {
			continue
		}
		ch.sendMu.Lock()
		for i := range ch.unacked {
			if ch.unacked[i].sentOn != 0 {
				counts[ch.unacked[i].sentOn]++
			}
		}
		ch.sendMu.Unlock()
	}
	return counts
}

type primaryLogMetrics struct {
	streamPrimary   model.LinkID
	datagramPrimary model.LinkID
	rttMs           float64
	jitterMs        float64
	lossRate        float64
	score           float64
}

type migrationLogEvent struct {
	fromLinkID model.LinkID
	toLinkID   model.LinkID
	frames     int
}

type postEvalActions struct {
	stateChanges   []linkStateEvent
	pruneFinish    []*link
	deadLinks      []*link
	remoteDead     []*link
	onEmpty        bool
	primaryChanged *contract.PathDecision
	primaryMetrics *primaryLogMetrics
	migrations     []migrationLogEvent
}

type linkStateEvent struct {
	id model.LinkID
	st contract.LinkState
}

func (m *MultipathMux) evaluateLocked(now time.Time) postEvalActions {
	var actions postEvalActions
	if m.closed || m.policy == nil {
		return actions
	}

	prevStreamPrimary := m.decision.StreamPrimary
	prevDatagramPrimary := m.decision.DatagramPrimary
	inFlight := m.countInFlightByLinkLocked()

	snaps := make([]contract.LinkMetricsSnapshot, 0, len(m.links))
	for _, l := range m.links {
		snaps = append(snaps, l.snapshot(inFlight[l.id]))
	}
	slices.SortFunc(snaps, func(a, b contract.LinkMetricsSnapshot) int {
		if a.LinkID < b.LinkID {
			return -1
		}
		if a.LinkID > b.LinkID {
			return 1
		}
		return 0
	})

	decision := m.policy.Evaluate(now, snaps, m.decision)
	for _, l := range m.links {
		if sc, ok := decision.Scores[l.id]; ok {
			l.stateMu.Lock()
			l.score = sc
			l.stateMu.Unlock()
		}
	}
	m.decision = decision
	m.lastEvalAt = now

	// Prune only outbound links (04 §4.5).
	for _, pruneID := range decision.Prune {
		l, ok := m.links[pruneID]
		if !ok || l.meta.Direction() != model.DirectionOutbound {
			continue
		}
		l.stateMu.Lock()
		if l.state != contract.LinkDraining && l.state != contract.LinkDead {
			l.state = contract.LinkDraining
			l.drainStartedAt = now
			actions.stateChanges = append(actions.stateChanges, linkStateEvent{id: l.id, st: contract.LinkDraining})
		}
		l.stateMu.Unlock()
	}

	newStreamPrimary := m.decision.StreamPrimary
	// If StreamPrimary changed or recovered from Orphaned, migrate unacked frames from failed/draining links
	// and emit updated STREAM_ACK for zero-window failover safety.
	if newStreamPrimary != 0 {
		if prevStreamPrimary == 0 {
			if migrated := m.migrateLinkFramesLocked(0, newStreamPrimary); migrated > 0 {
				actions.migrations = append(actions.migrations, migrationLogEvent{fromLinkID: 0, toLinkID: newStreamPrimary, frames: migrated})
			}
		} else {
			for id, l := range m.links {
				l.stateMu.Lock()
				st := l.state
				remGoaway := l.remoteGoaway
				l.stateMu.Unlock()
				if st == contract.LinkSuspect || st == contract.LinkDead || (st == contract.LinkDraining && remGoaway) {
					if migrated := m.migrateLinkFramesLocked(id, newStreamPrimary); migrated > 0 {
						actions.migrations = append(actions.migrations, migrationLogEvent{fromLinkID: id, toLinkID: newStreamPrimary, frames: migrated})
					}
				}
			}
			if migrated := m.migrateOrphanedFramesLocked(newStreamPrimary); migrated > 0 {
				actions.migrations = append(actions.migrations, migrationLogEvent{fromLinkID: 0, toLinkID: newStreamPrimary, frames: migrated})
			}
		}
		if newStreamPrimary != prevStreamPrimary {
			m.emitFailoverAcksLocked(newStreamPrimary)
		}
	}

	// Check local outbound draining completion or drain_timeout, and remote goaway drain_timeout.
	drainTimeout := m.cfg.DrainTimeout.AsDuration()
	for id, l := range m.links {
		l.stateMu.Lock()
		st := l.state
		drainAt := l.drainStartedAt
		remGoaway := l.remoteGoaway
		l.stateMu.Unlock()

		if st != contract.LinkDraining {
			continue
		}
		timedOut := !drainAt.IsZero() && now.Sub(drainAt) >= drainTimeout
		if remGoaway {
			if timedOut {
				delete(m.links, id)
				l.stateMu.Lock()
				l.state = contract.LinkDead
				l.stateMu.Unlock()
				m.migrateLinkFramesLocked(id, m.decision.StreamPrimary)
				actions.remoteDead = append(actions.remoteDead, l)
			}
			continue
		}

		// Local outbound prune: drained when migration in-flight == 0 and KCP WaitSnd == 0.
		if inFlight[id] == 0 && !l.hasPendingKCPOrQueue() {
			delete(m.links, id)
			l.prunedOut.Store(true)
			actions.pruneFinish = append(actions.pruneFinish, l)
		} else if timedOut {
			// Migrate remaining frames before closing pruned link.
			m.migrateLinkFramesLocked(id, m.decision.StreamPrimary)
			delete(m.links, id)
			l.prunedOut.Store(true)
			actions.pruneFinish = append(actions.pruneFinish, l)
		}
	}

	if (len(actions.pruneFinish) > 0 || len(actions.remoteDead) > 0) && len(m.links) > 0 {
		// Re-evaluate immediately so StreamPrimary/DatagramPrimary don't point to removed links.
		sub := m.evaluateSimpleLocked(now)
		actions.stateChanges = append(actions.stateChanges, sub.stateChanges...)
	} else if len(m.links) == 0 && (len(actions.pruneFinish) > 0 || len(actions.remoteDead) > 0) {
		m.decision.StreamPrimary = 0
		m.decision.DatagramPrimary = 0
		actions.onEmpty = true
	}

	if m.decision.StreamPrimary != prevStreamPrimary || m.decision.DatagramPrimary != prevDatagramPrimary {
		cp := clonePathDecision(m.decision)
		actions.primaryChanged = &cp
		pm := &primaryLogMetrics{
			streamPrimary:   cp.StreamPrimary,
			datagramPrimary: cp.DatagramPrimary,
		}
		primaryLinkID := cp.StreamPrimary
		if primaryLinkID == 0 {
			primaryLinkID = cp.DatagramPrimary
		}
		if pl := m.links[primaryLinkID]; pl != nil {
			snap := pl.snapshot(0)
			pm.rttMs = float64(snap.SmoothedRTT) / float64(time.Millisecond)
			pm.jitterMs = float64(snap.RTTJitter) / float64(time.Millisecond)
			pm.lossRate = snap.LossRate
			pm.score = snap.Score
		}
		actions.primaryMetrics = pm
	}

	return actions
}

func (m *MultipathMux) evaluateSimpleLocked(now time.Time) postEvalActions {
	var actions postEvalActions
	inFlight := m.countInFlightByLinkLocked()
	snaps := make([]contract.LinkMetricsSnapshot, 0, len(m.links))
	for _, l := range m.links {
		snaps = append(snaps, l.snapshot(inFlight[l.id]))
	}
	slices.SortFunc(snaps, func(a, b contract.LinkMetricsSnapshot) int {
		if a.LinkID < b.LinkID {
			return -1
		}
		if a.LinkID > b.LinkID {
			return 1
		}
		return 0
	})
	prev := m.decision.StreamPrimary
	m.decision = m.policy.Evaluate(now, snaps, m.decision)
	m.lastEvalAt = now
	if m.decision.StreamPrimary != 0 && m.decision.StreamPrimary != prev {
		m.emitFailoverAcksLocked(m.decision.StreamPrimary)
	}
	return actions
}

// migrateLinkFramesLocked resends unacked frames belonging to failedLinkID onto targetPrimary.
// If failedLinkID == 0, ALL unacked frames across all reliable channels are resent (Orphaned recovery).
// Caller MUST hold m.mu.
func (m *MultipathMux) migrateLinkFramesLocked(failedLinkID, targetPrimary model.LinkID) int {
	var targetLink *link
	if targetPrimary != 0 {
		targetLink = m.links[targetPrimary]
		if targetLink == nil {
			targetPrimary = 0
		}
	}

	migrated := 0
	for _, ch := range m.channels {
		if ch.isUnreliable {
			continue
		}
		ch.sendMu.Lock()
		for i := range ch.unacked {
			e := &ch.unacked[i]
			if failedLinkID != 0 && e.sentOn != failedLinkID {
				continue
			}
			if targetLink == nil {
				e.sentOn = 0
				continue
			}
			e.sentOn = targetPrimary
			dup := e.frame.Retain()
			if !targetLink.enqueueReliable(dup) {
				e.sentOn = 0
			} else {
				migrated++
			}
		}
		ch.sendMu.Unlock()
	}
	if migrated > 0 {
		m.migrations.Add(uint64(migrated))
	}
	return migrated
}

// migrateOrphanedFramesLocked resends any unacked frames whose sentOn link is 0 or no longer in m.links.
// Caller MUST hold m.mu.
func (m *MultipathMux) migrateOrphanedFramesLocked(targetPrimary model.LinkID) int {
	targetLink := m.links[targetPrimary]
	if targetLink == nil {
		return 0
	}
	migrated := 0
	for _, ch := range m.channels {
		if ch.isUnreliable {
			continue
		}
		ch.sendMu.Lock()
		for i := range ch.unacked {
			e := &ch.unacked[i]
			if e.sentOn != 0 {
				if _, alive := m.links[e.sentOn]; alive {
					continue
				}
			}
			e.sentOn = targetPrimary
			dup := e.frame.Retain()
			if !targetLink.enqueueReliable(dup) {
				e.sentOn = 0
			} else {
				migrated++
			}
		}
		ch.sendMu.Unlock()
	}
	if migrated > 0 {
		m.migrations.Add(uint64(migrated))
	}
	return migrated
}

func (m *MultipathMux) emitFailoverAcksLocked(targetPrimary model.LinkID) {
	targetLink := m.links[targetPrimary]
	if targetLink == nil {
		return
	}
	for _, ch := range m.channels {
		if active, cum, win := ch.currentAckSnapshot(); active {
			ackBuf := encodeStreamAckFrame(ch.id, cum, win)
			targetLink.enqueueReliable(ackBuf)
		}
	}
}

func (m *MultipathMux) runPostEvalActions(actions postEvalActions) {
	onState := m.binding.OnLinkState
	onPrune := m.binding.OnLinkPrune
	onPrimaryChanged := m.binding.OnPrimaryChanged
	onEmpty := m.binding.OnEmpty
	peer := m.peerID()
	logger := m.log()

	for _, ev := range actions.stateChanges {
		logger.Debug("multipath link state changed",
			"peer", peer,
			"link_id", ev.id,
			"state", ev.st.String(),
		)
		if onState != nil {
			onState(ev.id, ev.st)
		}
	}
	for _, mig := range actions.migrations {
		logger.Debug("multipath migrated unacked frames",
			"peer", peer,
			"from_link_id", mig.fromLinkID,
			"to_link_id", mig.toLinkID,
			"frames", mig.frames,
		)
	}
	for _, l := range actions.pruneFinish {
		logger.Debug("multipath outbound link pruned",
			"peer", peer,
			"link_id", l.id,
		)
		m.finishPruneLink(l, onPrune)
	}
	for _, l := range actions.remoteDead {
		logger.Debug("multipath remote draining link timed out",
			"peer", peer,
			"link_id", l.id,
		)
		l.shutdown(true)
		l.wg.Wait()
		if onState != nil {
			onState(l.id, contract.LinkDead)
		}
	}
	for _, l := range actions.deadLinks {
		logger.Debug("multipath link timed out dead",
			"peer", peer,
			"link_id", l.id,
			"state", contract.LinkDead.String(),
		)
		l.shutdown(true)
		l.wg.Wait()
		if onState != nil {
			onState(l.id, contract.LinkDead)
		}
	}
	if actions.primaryChanged != nil {
		if pm := actions.primaryMetrics; pm != nil {
			logger.Info("multipath primary path switched",
				"peer", peer,
				"stream_primary", pm.streamPrimary,
				"datagram_primary", pm.datagramPrimary,
				"rtt_ms", pm.rttMs,
				"jitter_ms", pm.jitterMs,
				"loss_rate", pm.lossRate,
				"score", pm.score,
			)
		} else {
			logger.Info("multipath primary path switched",
				"peer", peer,
				"stream_primary", actions.primaryChanged.StreamPrimary,
				"datagram_primary", actions.primaryChanged.DatagramPrimary,
				"rtt_ms", 0.0,
				"loss_rate", 0.0,
			)
		}
		if onPrimaryChanged != nil {
			onPrimaryChanged(*actions.primaryChanged)
		}
	}
	if actions.onEmpty && onEmpty != nil {
		onEmpty()
	}
}

func (m *MultipathMux) finishPruneLink(l *link, onPrune func(model.LinkID)) {
	l.stopWriterGraceful(200 * time.Millisecond)

	// Send 3x LINK_GOAWAY(reason=1 pruned) before closing the carrier (04 §3, 05 §0.2).
	goawayCtx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	for i := 0; i < goawaySendCount; i++ {
		if err := l.carrier.SendFrame(goawayCtx, encodeLinkGoawayFrame(goawayReasonPruned)); err != nil {
			break
		}
	}
	cancel()

	l.shutdown(false)
	if onPrune != nil {
		onPrune(l.id)
	}
	if l.carrier != nil {
		_ = l.carrier.Close()
	}
	l.wg.Wait()
}

func (m *MultipathMux) evalAndProbeLoop() {
	defer m.evalWG.Done()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-m.closedCh:
			return
		case now := <-ticker.C:
			m.onPeriodicTick(now)
		}
	}
}

func (m *MultipathMux) onPeriodicTick(now time.Time) {
	var linksToPing []*link
	var chans []*multipathChannel
	var actions postEvalActions
	var anyStateChanged bool

	suspectTimeout := m.cfg.LinkSuspectTimeout.AsDuration()
	deadTimeout := m.cfg.LinkDeadTimeout.AsDuration()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}

	var deadIDs []model.LinkID
	for id, l := range m.links {
		l.stateMu.Lock()
		l.sweepExpiredProbesLocked(now)

		if l.state != contract.LinkDead && l.state != contract.LinkDraining {
			silence := now.Sub(l.lastRecvAt)
			if silence > deadTimeout {
				l.state = contract.LinkDead
				deadIDs = append(deadIDs, id)
				anyStateChanged = true
			} else if silence > suspectTimeout && l.state != contract.LinkSuspect {
				l.preSuspectState = l.state
				l.state = contract.LinkSuspect
				actions.stateChanges = append(actions.stateChanges, linkStateEvent{id: id, st: contract.LinkSuspect})
				anyStateChanged = true
			}
		} else if l.state == contract.LinkDraining && now.Sub(l.lastRecvAt) > deadTimeout {
			l.state = contract.LinkDead
			deadIDs = append(deadIDs, id)
			anyStateChanged = true
		}

		if l.state != contract.LinkDead && !now.Before(l.nextProbeAt) {
			linksToPing = append(linksToPing, l)
		}
		l.stateMu.Unlock()
	}

	for _, id := range deadIDs {
		l := m.links[id]
		delete(m.links, id)
		actions.deadLinks = append(actions.deadLinks, l)
	}

	if anyStateChanged || now.Sub(m.lastEvalAt) >= 250*time.Millisecond {
		sub := m.evaluateLocked(now)
		actions.stateChanges = append(actions.stateChanges, sub.stateChanges...)
		actions.pruneFinish = append(actions.pruneFinish, sub.pruneFinish...)
		actions.remoteDead = append(actions.remoteDead, sub.remoteDead...)
		if sub.onEmpty {
			actions.onEmpty = true
		}
		if sub.primaryChanged != nil {
			actions.primaryChanged = sub.primaryChanged
			actions.primaryMetrics = sub.primaryMetrics
		}
		actions.migrations = append(actions.migrations, sub.migrations...)
	}

	for _, id := range deadIDs {
		if migrated := m.migrateLinkFramesLocked(id, m.decision.StreamPrimary); migrated > 0 {
			actions.migrations = append(actions.migrations, migrationLogEvent{fromLinkID: id, toLinkID: m.decision.StreamPrimary, frames: migrated})
		}
	}
	if len(deadIDs) > 0 && len(m.links) == 0 {
		prevSP := m.decision.StreamPrimary
		prevDP := m.decision.DatagramPrimary
		m.decision.StreamPrimary = 0
		m.decision.DatagramPrimary = 0
		actions.onEmpty = true
		if prevSP != 0 || prevDP != 0 {
			cp := clonePathDecision(m.decision)
			actions.primaryChanged = &cp
			actions.primaryMetrics = &primaryLogMetrics{}
		}
	}

	for _, ch := range m.channels {
		chans = append(chans, ch)
	}
	m.mu.Unlock()

	for _, l := range linksToPing {
		l.sendPingNow(now)
	}
	for _, ch := range chans {
		if ch.isUnreliable {
			ch.sweepDatagramReasm(now)
		} else if sendNow, cum, win := ch.maybeFlushDelayedAck(now); sendNow {
			m.sendStreamAck(ch.id, cum, win)
		}
	}

	m.runPostEvalActions(actions)
}

func (m *MultipathMux) triggerEvalNow(now time.Time) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	actions := m.evaluateLocked(now)
	m.mu.Unlock()
	m.runPostEvalActions(actions)
}

func (m *MultipathMux) handleLinkIOError(id model.LinkID, ioErr error) {
	now := time.Now()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	l, ok := m.links[id]
	if !ok {
		m.mu.Unlock()
		return
	}
	delete(m.links, id)
	wasPruned := l.prunedOut.Load()
	l.stateMu.Lock()
	l.state = contract.LinkDead
	l.stateMu.Unlock()

	actions := m.evaluateLocked(now)
	migrated := m.migrateLinkFramesLocked(id, m.decision.StreamPrimary)
	targetPrimary := m.decision.StreamPrimary
	remaining := len(m.links)
	empty := remaining == 0 && !m.closed
	onState := m.binding.OnLinkState
	onEmpty := m.binding.OnEmpty
	m.mu.Unlock()

	l.shutdown(true)

	m.log().Debug("multipath link carrier io error",
		"peer", m.peerID(),
		"link_id", id,
		"pruned", wasPruned,
		"remaining_links", remaining,
		"err", ioErr,
	)
	if migrated > 0 {
		m.log().Debug("multipath migrated unacked frames",
			"peer", m.peerID(),
			"from_link_id", id,
			"to_link_id", targetPrimary,
			"frames", migrated,
		)
	}

	m.runPostEvalActions(actions)
	if !wasPruned && onState != nil {
		onState(id, contract.LinkDead)
	}
	if empty && onEmpty != nil {
		onEmpty()
	}
}

func (m *MultipathMux) handleIncomingL1Frame(l *link, buf *model.Buffer) {
	if buf == nil {
		return
	}
	raw := buf.Bytes()
	frameLen := len(raw)
	if frameLen == 0 {
		buf.Release()
		m.logHotPathDrop(time.Now(), "empty_frame", l.id, 0)
		return
	}
	typ, err := parseVersionType(raw[0])
	if err != nil {
		buf.Release()
		m.logHotPathDrop(time.Now(), "invalid_frame_header", l.id, 0)
		return
	}
	now := time.Now()

	switch typ {
	case frameTypeProbePing:
		p, err := decodeProbeFrame(raw)
		buf.Release()
		if err != nil || p.IsPong {
			m.logHotPathDrop(now, "malformed_probe_ping", l.id, 0)
			return
		}
		l.recordRxFrame(frameLen)
		m.notifyLinkReceived(l, now)
		// 04 §3: PONG must be sent back on the exact same link that received PING.
		l.sendPong(p)

	case frameTypeProbePong:
		p, err := decodeProbeFrame(raw)
		buf.Release()
		if err != nil || !p.IsPong {
			m.logHotPathDrop(now, "malformed_probe_pong", l.id, 0)
			return
		}
		l.recordRxFrame(frameLen)
		m.notifyLinkReceived(l, now)
		changed, newState := l.handlePong(p, now)
		if changed {
			m.log().Debug("multipath link state changed",
				"peer", m.peerID(),
				"link_id", l.id,
				"state", newState.String(),
			)
			if m.binding.OnLinkState != nil {
				m.binding.OnLinkState(l.id, newState)
			}
		}
		m.triggerEvalNow(now)

	case frameTypeStreamData, frameTypeStreamAck:
		if !l.reliable {
			buf.Release()
			m.logHotPathDrop(now, "unexpected_raw_stream_frame_on_unreliable_link", l.id, 0)
			return
		}
		l.recordRxFrame(frameLen)
		m.notifyLinkReceived(l, now)
		m.handleReliableL2Frame(buf, now)

	case frameTypeARQSegment:
		if l.reliable || l.kcp == nil {
			buf.Release()
			m.logHotPathDrop(now, "unexpected_arq_segment_on_reliable_link", l.id, 0)
			return
		}
		l.recordRxFrame(frameLen)
		m.notifyLinkReceived(l, now)
		outFrames, inFrames, err := l.kcp.input(raw[arqSegmentHdrSize:])
		buf.Release()
		if len(outFrames) > 0 {
			l.enqueueARQSegments(outFrames)
		}
		if err != nil {
			m.logKCPDebug(now, "multipath kcp arq input rejected", l.id, err)
			return
		}
		for _, l2 := range inFrames {
			m.handleReliableL2Frame(l2, now)
		}

	case frameTypeDatagram:
		hdr, err := decodeDatagramHeader(raw)
		if err != nil {
			buf.Release()
			m.datagramDrops.Add(1)
			m.logHotPathDrop(now, "malformed_datagram", l.id, 0)
			return
		}
		l.recordRxFrame(frameLen)
		m.notifyLinkReceived(l, now)
		m.mu.Lock()
		ch := m.channels[hdr.ChannelID]
		m.mu.Unlock()
		if ch == nil {
			buf.Release()
			m.datagramDrops.Add(1)
			m.logHotPathDrop(now, "unknown_datagram_channel", l.id, hdr.ChannelID)
			return
		}
		ch.handleIncomingDatagram(hdr, buf, now)

	case frameTypeExtDatagram:
		_, extID, err := decodeExtDatagramHeader(raw)
		if err != nil {
			buf.Release()
			m.datagramDrops.Add(1)
			m.logHotPathDrop(now, "malformed_ext_datagram", l.id, 0)
			return
		}
		l.recordRxFrame(frameLen)
		m.notifyLinkReceived(l, now)
		if err := buf.TrimHead(extDatagramHdrSize); err != nil {
			buf.Release()
			m.datagramDrops.Add(1)
			return
		}
		if m.binding.OnExtDatagram != nil {
			m.binding.OnExtDatagram(extID, buf)
		} else {
			buf.Release()
			m.datagramDrops.Add(1)
		}

	case frameTypeLinkGoaway:
		reasonCode, err := decodeLinkGoawayFrame(raw)
		buf.Release()
		if err != nil {
			m.logHotPathDrop(now, "malformed_link_goaway", l.id, 0)
			return
		}
		l.recordRxFrame(frameLen)
		m.notifyLinkReceived(l, now)
		m.log().Debug("multipath received remote link goaway",
			"peer", m.peerID(),
			"link_id", l.id,
			"code", reasonCode,
		)
		m.handleRemoteLinkGoaway(l, now)

	default:
		buf.Release()
		m.logHotPathDrop(now, "unknown_frame_type", l.id, 0)
	}
}

func (m *MultipathMux) notifyLinkReceived(l *link, now time.Time) {
	restored, st := l.markReceived(now)
	if restored {
		m.log().Debug("multipath link state changed",
			"peer", m.peerID(),
			"link_id", l.id,
			"state", st.String(),
		)
		if m.binding.OnLinkState != nil {
			m.binding.OnLinkState(l.id, st)
		}
		m.triggerEvalNow(now)
	}
}

func (m *MultipathMux) handleRemoteLinkGoaway(l *link, now time.Time) {
	var stateChanged bool
	l.stateMu.Lock()
	if l.state != contract.LinkDead && l.state != contract.LinkDraining {
		l.state = contract.LinkDraining
		l.drainStartedAt = now
		l.remoteGoaway = true
		stateChanged = true
	} else if l.state == contract.LinkDraining {
		l.remoteGoaway = true
	}
	l.stateMu.Unlock()

	if stateChanged && m.binding.OnLinkState != nil {
		m.binding.OnLinkState(l.id, contract.LinkDraining)
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	actions := m.evaluateLocked(now)
	m.migrateLinkFramesLocked(l.id, m.decision.StreamPrimary)
	m.mu.Unlock()
	m.runPostEvalActions(actions)
}

func (m *MultipathMux) handleReliableL2Frame(buf *model.Buffer, now time.Time) {
	raw := buf.Bytes()
	if len(raw) == 0 {
		buf.Release()
		return
	}
	typ, err := parseVersionType(raw[0])
	if err != nil {
		buf.Release()
		return
	}

	switch typ {
	case frameTypeStreamData:
		hdr, err := decodeStreamDataHeader(raw)
		if err != nil {
			buf.Release()
			return
		}
		if err := buf.TrimHead(streamDataHdrSize); err != nil {
			buf.Release()
			return
		}
		m.mu.Lock()
		ch := m.channels[hdr.ChannelID]
		m.mu.Unlock()
		if ch == nil {
			buf.Release()
			return
		}
		ch.handleIncomingStreamData(hdr, buf, now)

	case frameTypeStreamAck:
		ack, err := decodeStreamAckFrame(raw)
		buf.Release()
		if err != nil {
			return
		}
		m.mu.Lock()
		ch := m.channels[ack.ChannelID]
		m.mu.Unlock()
		if ch == nil {
			return
		}
		if bothClosed := ch.handleStreamAck(ack.CumSeq, ack.WindowBytes); bothClosed {
			m.removeChannel(ack.ChannelID)
		}

	default:
		buf.Release()
	}
}

func (m *MultipathMux) sendStreamAck(channelID model.ChannelID, cumSeq uint64, windowBytes uint32) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	primary := m.links[m.decision.StreamPrimary]
	m.mu.Unlock()
	if primary == nil {
		return
	}
	ack := encodeStreamAckFrame(channelID, cumSeq, windowBytes)
	primary.enqueueReliable(ack)
}

func (m *MultipathMux) sendDatagram(ctx context.Context, ch *multipathChannel, data []byte) error {
	if len(data) > maxDatagramPayloadBytes {
		m.datagramDrops.Add(1)
		return contract.ErrFrameTooLarge
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return contract.ErrClosed
	}
	dl := m.links[m.decision.DatagramPrimary]
	m.mu.Unlock()

	if dl == nil {
		// 04 §4.3: drop immediately when no DatagramPrimary is available.
		m.datagramDrops.Add(1)
		m.logHotPathDrop(time.Now(), "no_datagram_primary", 0, ch.id)
		return nil
	}

	maxFrag := dl.maxFrame - datagramHdrSize
	if maxFrag <= 0 {
		m.datagramDrops.Add(1)
		return contract.ErrFrameTooLarge
	}

	fragTotal := 1
	if len(data) > maxFrag {
		fragTotal = (len(data) + maxFrag - 1) / maxFrag
	}
	if fragTotal > maxDatagramFragments {
		m.datagramDrops.Add(1)
		return contract.ErrFrameTooLarge
	}

	dgramID := uint16(ch.nextDgramID.Add(1))
	if len(data) == 0 {
		frame := encodeDatagramFrame(ch.id, dgramID, 0, 1, nil)
		dl.enqueueDatagram(frame)
		return nil
	}

	for idx := 0; idx < fragTotal; idx++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		start := idx * maxFrag
		end := min(start+maxFrag, len(data))
		frame := encodeDatagramFrame(ch.id, dgramID, uint8(idx), uint8(fragTotal), data[start:end])
		if !dl.enqueueDatagram(frame) {
			return nil
		}
	}
	return nil
}

func isInternalControlJSON(raw []byte) bool {
	var env struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return false
	}
	switch env.Type {
	case "chan_open", "chan_open_ack", "chan_reset":
		return true
	default:
		return false
	}
}

func (m *MultipathMux) sendControlJSON(ctx context.Context, ctrl *multipathChannel, typ string, payload any) error {
	if ctrl == nil {
		return contract.ErrClosed
	}
	pBytes, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(controlEnvelope{
		Type:    typ,
		Payload: pBytes,
	})
	if err != nil {
		return err
	}
	buf := model.AcquireBuffer(len(raw))
	copy(buf.Bytes(), raw)
	return ctrl.SendEnvelope(ctx, contract.Envelope{
		Proto:   "cwm/control-v1",
		Payload: buf,
	})
}

func (m *MultipathMux) sendControlChanReset(channelID model.ChannelID, code uint32) {
	m.mu.Lock()
	ctrl := m.control
	closed := m.closed
	m.mu.Unlock()
	if closed || ctrl == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = m.sendControlJSON(ctx, ctrl, "chan_reset", chanResetPayload{
			ChannelID: channelID,
			Code:      code,
		})
	}()
}

func (m *MultipathMux) handleInternalControlJSON(raw []byte) {
	var env controlEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return
	}

	switch env.Type {
	case "chan_open":
		var p chanOpenPayload
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return
		}
		m.handleInboundChanOpen(p)

	case "chan_open_ack":
		var p chanOpenAckPayload
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return
		}
		m.handleInboundChanOpenAck(p)

	case "chan_reset":
		var p chanResetPayload
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return
		}
		m.handleInboundChanReset(p)
	}
}

func (m *MultipathMux) handleInboundChanOpen(p chanOpenPayload) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	ctrl := m.control
	sendAck := func(ack chanOpenAckPayload, ch *multipathChannel, onAccept func(contract.Channel)) {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := m.sendControlJSON(ctx, ctrl, "chan_open_ack", ack); err != nil {
				if ch != nil {
					ch.localReset(resetCodeCancelled, err)
					m.removeChannel(ch.id)
				}
				return
			}
			if onAccept != nil && ch != nil {
				onAccept(ch)
			}
		}()
	}

	// Validate parity (remote must allocate opposite parity > 0).
	remoteShouldBeOdd := !m.binding.IsInitiator
	isOdd := (uint32(p.ChannelID) % 2) == 1
	validDelivery := p.Spec.Delivery == model.DeliveryReliableOrdered ||
		p.Spec.Delivery == model.DeliveryReliableMessage ||
		p.Spec.Delivery == model.DeliveryUnreliableMessage

	if p.ChannelID == 0 || isOdd != remoteShouldBeOdd || !validDelivery {
		m.mu.Unlock()
		m.log().Warn("multipath rejected inbound channel open",
			"peer", m.peerID(),
			"channel_id", p.ChannelID,
			"service_id", p.Spec.ServiceID,
			"code", "protocol_error",
		)
		sendAck(chanOpenAckPayload{ChannelID: p.ChannelID, OK: false, Code: "protocol_error"}, nil, nil)
		return
	}
	if _, exists := m.channels[p.ChannelID]; exists {
		m.mu.Unlock()
		m.log().Warn("multipath rejected inbound channel open",
			"peer", m.peerID(),
			"channel_id", p.ChannelID,
			"service_id", p.Spec.ServiceID,
			"code", "protocol_error",
		)
		sendAck(chanOpenAckPayload{ChannelID: p.ChannelID, OK: false, Code: "protocol_error"}, nil, nil)
		return
	}
	if m.businessChannelCountLocked() >= m.cfg.MaxConcurrentChannels {
		m.mu.Unlock()
		m.log().Warn("multipath rejected inbound channel open",
			"peer", m.peerID(),
			"channel_id", p.ChannelID,
			"service_id", p.Spec.ServiceID,
			"code", "busy",
		)
		sendAck(chanOpenAckPayload{ChannelID: p.ChannelID, OK: false, Code: "busy"}, nil, nil)
		return
	}

	localWin := uint32(m.cfg.ChannelRecvWindow)
	if p.Spec.Delivery == model.DeliveryUnreliableMessage {
		localWin = 0
	}
	ch := newMultipathChannel(m, p.ChannelID, p.Spec, m.binding.Peer, localWin, p.InitialWindow, true)
	m.channels[p.ChannelID] = ch
	onAccept := m.binding.OnAcceptChannel
	m.mu.Unlock()

	m.log().Debug("multipath inbound channel accepted",
		"peer", m.peerID(),
		"channel_id", p.ChannelID,
		"service_id", p.Spec.ServiceID,
		"delivery", p.Spec.Delivery,
	)

	sendAck(chanOpenAckPayload{
		ChannelID:     p.ChannelID,
		OK:            true,
		InitialWindow: localWin,
	}, ch, onAccept)
}

func (m *MultipathMux) handleInboundChanOpenAck(p chanOpenAckPayload) {
	if p.ChannelID == 0 {
		return
	}
	// chan_open_ack is only valid for channels initiated by the local side.
	localShouldBeOdd := m.binding.IsInitiator
	isOdd := (uint32(p.ChannelID) % 2) == 1
	if isOdd != localShouldBeOdd {
		return
	}

	m.mu.Lock()
	ch := m.channels[p.ChannelID]
	m.mu.Unlock()
	if ch == nil {
		return
	}
	ch.tryResolveOpen(p)
}

func (m *MultipathMux) handleInboundChanReset(p chanResetPayload) {
	if p.ChannelID == 0 {
		return
	}
	m.mu.Lock()
	ch := m.channels[p.ChannelID]
	delete(m.channels, p.ChannelID)
	m.mu.Unlock()
	if ch == nil {
		return
	}
	m.log().Debug("multipath channel reset by peer",
		"peer", m.peerID(),
		"channel_id", p.ChannelID,
		"code", p.Code,
	)
	ch.localReset(p.Code, fmt.Errorf("%w: remote reset (%d)", contract.ErrClosed, p.Code))
}
