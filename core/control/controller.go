package control

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"path"
	"sync"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

const sendTimeout = 5 * time.Second

// ActiveSession represents a session with an active ControlChannel #0.
type ActiveSession struct {
	Peer      model.PeerIdentity
	SessionID model.SessionID
	Control   contract.Channel
}

// RuntimeHost decouples core/control from core/runtime to prevent import cycles.
type RuntimeHost interface {
	Local() model.PeerIdentity
	LookupPeer(id model.NodeID) (model.PeerIdentity, bool)

	LocalCandidates() []model.Candidate
	OwnerOriginatedRemoteCandidates() []model.Candidate
	UpsertRemoteCandidate(sourcePeer model.NodeID, sessionID model.SessionID, c model.Candidate)
	WithdrawRemoteCandidate(sourcePeer model.NodeID, sessionID model.SessionID, candidateID string) (removed model.Candidate, ok bool)

	LocalServices() []model.ServiceDescriptor
	OwnerOriginatedRemoteServices() []model.ServiceDescriptor
	UpsertRemoteService(sourcePeer model.NodeID, sessionID model.SessionID, desc model.ServiceDescriptor)
	RemoveRemoteService(sourcePeer model.NodeID, sessionID model.SessionID, owner model.NodeID, id model.ServiceID) (removed model.ServiceDescriptor, ok bool)

	ActiveSessions() []ActiveSession
	GetActiveSession(peer model.NodeID) (ActiveSession, bool)

	DispatchSignal(ctx context.Context, msg contract.SignalMessage)
	CloseSessionGoingAway(peer model.NodeID, sessionID model.SessionID, reason string)
}

type queuedSignal struct {
	ctx context.Context
	msg contract.SignalMessage
}

// Controller drives ControlChannel #0 synchronization, signal routing, and authorization enforcement.
type Controller struct {
	host   RuntimeHost
	logger *slog.Logger

	mu       sync.Mutex
	closed   bool
	baseCtx  context.Context
	cancel   context.CancelFunc
	sigCh    chan queuedSignal
	sigOnce  sync.Once
	wg       sync.WaitGroup
}

// NewController creates a new ControlChannel #0 Controller over host.
func NewController(host RuntimeHost, logger *slog.Logger) *Controller {
	if logger == nil {
		logger = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &Controller{
		host:    host,
		logger:  logger,
		baseCtx: ctx,
		cancel:  cancel,
		sigCh:   make(chan queuedSignal, 256),
	}
	return c
}

func (c *Controller) ensureSignalWorker() {
	c.sigOnce.Do(func() {
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			for {
				select {
				case <-c.baseCtx.Done():
					return
				case qs := <-c.sigCh:
					c.host.DispatchSignal(qs.ctx, qs.msg)
				}
			}
		}()
	})
}

// Close cancels background control loops and waits for goroutines to exit.
func (c *Controller) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.cancel()
	c.mu.Unlock()
	c.wg.Wait()
}

// OnSessionActive launches the ControlChannel #0 pump and performs initial sync for sess.
func (c *Controller) OnSessionActive(ctx context.Context, sess ActiveSession) {
	if sess.Control == nil {
		return
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.ensureSignalWorker()
	c.wg.Add(1)
	c.mu.Unlock()

	sessCtx, cancelSess := context.WithCancel(c.baseCtx)
	var stopAfter func() bool
	if ctx != nil && ctx != c.baseCtx {
		stopAfter = context.AfterFunc(ctx, cancelSess)
	}

	go func() {
		defer c.wg.Done()
		if stopAfter != nil {
			defer stopAfter()
		}
		defer cancelSess()

		c.sendInitialSync(sessCtx, sess)

		for {
			env, err := sess.Control.RecvEnvelope(sessCtx)
			if err != nil {
				if sessCtx.Err() == nil && !errors.Is(err, io.EOF) && !errors.Is(err, contract.ErrClosed) {
					c.logger.Debug("control: recv loop exited",
						"peer", sess.Peer.NodeID, "session_id", sess.SessionID.String(), "err", err)
				}
				return
			}
			c.HandleInboundEnvelope(sessCtx, sess, env)
		}
	}()
}

// HandleInboundEnvelope processes a single inbound ControlChannel #0 envelope and releases its payload.
func (c *Controller) HandleInboundEnvelope(ctx context.Context, sess ActiveSession, env contract.Envelope) {
	if env.Payload != nil {
		defer env.Payload.Release()
	}
	ce, err := DecodeEnvelope(env)
	if err != nil {
		c.logger.Debug("control: invalid envelope", "peer", sess.Peer.NodeID, "err", err)
		return
	}

	switch ce.Type {
	case TypeCandidateSync:
		var p CandidateSyncPayload
		if err := json.Unmarshal(ce.Payload, &p); err != nil {
			c.logger.Debug("control: invalid candidate_sync", "peer", sess.Peer.NodeID, "err", err)
			return
		}
		c.handleCandidateSync(sess, p)

	case TypeServiceSync:
		var p ServiceSyncPayload
		if err := json.Unmarshal(ce.Payload, &p); err != nil {
			c.logger.Debug("control: invalid service_sync", "peer", sess.Peer.NodeID, "err", err)
			return
		}
		c.handleServiceSync(sess, p)

	case TypeSignal:
		var p SignalPayload
		if err := json.Unmarshal(ce.Payload, &p); err != nil {
			c.logger.Debug("control: invalid signal", "peer", sess.Peer.NodeID, "err", err)
			return
		}
		c.handleSignal(ctx, sess, p)

	case TypeGoingAway:
		var p GoingAwayPayload
		if err := json.Unmarshal(ce.Payload, &p); err != nil {
			c.logger.Debug("control: invalid going_away", "peer", sess.Peer.NodeID, "err", err)
			return
		}
		c.logger.Warn("control: received going_away",
			"peer", sess.Peer.NodeID, "session_id", sess.SessionID.String(), "reason", p.Reason)
		c.host.CloseSessionGoingAway(sess.Peer.NodeID, sess.SessionID, p.Reason)

	default:
		c.logger.Debug("control: ignoring unknown control message type", "peer", sess.Peer.NodeID, "type", ce.Type)
	}
}

func (c *Controller) peerGrants(peer model.PeerIdentity) model.PeerGrants {
	grants := peer.Grants
	if lp, ok := c.host.LookupPeer(peer.NodeID); ok {
		grants = lp.Grants
	}
	return grants
}

func (c *Controller) isActingAsAnchor() bool {
	for _, s := range c.host.ActiveSessions() {
		if !c.peerGrants(s.Peer).IsAnchor {
			return true
		}
	}
	return false
}

func candidateEligibleForPeer(cand model.Candidate, peerIsAnchor bool) bool {
	switch cand.Scope {
	case "", model.ScopeNetwork:
		return true
	case model.ScopeHostOnly:
		return peerIsAnchor
	case model.ScopeDirectPeers:
		return !peerIsAnchor
	default:
		return false
	}
}

// MatchesPublishServices checks whether serviceID matches any path.Match wildcard pattern in patterns.
func MatchesPublishServices(serviceID model.ServiceID, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	sid := string(serviceID)
	for _, pat := range patterns {
		if pat == "" {
			continue
		}
		if matched, err := path.Match(pat, sid); err == nil && matched {
			return true
		}
	}
	return false
}

func (c *Controller) sendInitialSync(ctx context.Context, sess ActiveSession) {
	localID := c.host.Local().NodeID
	grants := c.peerGrants(sess.Peer)
	actingAsAnchor := c.isActingAsAnchor()

	// Candidates: local eligible + owner-originated ScopeNetwork remote candidates (when acting as anchor).
	var candUpserts []model.Candidate
	for _, lc := range c.host.LocalCandidates() {
		if lc.TargetNode == "" {
			lc.TargetNode = localID
		}
		if candidateEligibleForPeer(lc, grants.IsAnchor) {
			candUpserts = append(candUpserts, lc)
		}
	}
	if actingAsAnchor {
		for _, rc := range c.host.OwnerOriginatedRemoteCandidates() {
			if rc.Scope != model.ScopeNetwork {
				continue
			}
			if rc.TargetNode == sess.Peer.NodeID || rc.TargetNode == localID {
				continue
			}
			if ownerPeer, ok := c.host.LookupPeer(rc.TargetNode); ok && ownerPeer.Grants.IsAnchor {
				continue
			}
			candUpserts = append(candUpserts, rc)
		}
	}
	if len(candUpserts) > 0 {
		if err := c.sendPayload(ctx, sess.Peer.NodeID, sess.Control, TypeCandidateSync, CandidateSyncPayload{Upserts: candUpserts}); err != nil {
			if ctx.Err() == nil && !errors.Is(err, contract.ErrClosed) {
				c.logger.Warn("control: initial candidate_sync failed",
					"peer", sess.Peer.NodeID, "session_id", sess.SessionID.String(), "count", len(candUpserts), "err", err)
			}
		} else {
			c.logger.Debug("control: sent initial candidate_sync",
				"peer", sess.Peer.NodeID, "session_id", sess.SessionID.String(), "count", len(candUpserts))
		}
	}

	// Services: local + owner-originated remote services (when acting as anchor, filtered by PublishServices).
	var svcUpserts []model.ServiceDescriptor
	for _, ls := range c.host.LocalServices() {
		if ls.OwnerNode == "" {
			ls.OwnerNode = localID
		}
		svcUpserts = append(svcUpserts, ls)
	}
	if actingAsAnchor {
		for _, rs := range c.host.OwnerOriginatedRemoteServices() {
			if rs.OwnerNode == sess.Peer.NodeID || rs.OwnerNode == localID {
				continue
			}
			ownerPeer, ok := c.host.LookupPeer(rs.OwnerNode)
			if !ok || ownerPeer.Grants.IsAnchor {
				continue
			}
			if !MatchesPublishServices(rs.ServiceID, ownerPeer.Grants.PublishServices) {
				continue
			}
			svcUpserts = append(svcUpserts, rs)
		}
	}
	if len(svcUpserts) > 0 {
		if err := c.sendPayload(ctx, sess.Peer.NodeID, sess.Control, TypeServiceSync, ServiceSyncPayload{Upserts: svcUpserts}); err != nil {
			if ctx.Err() == nil && !errors.Is(err, contract.ErrClosed) {
				c.logger.Warn("control: initial service_sync failed",
					"peer", sess.Peer.NodeID, "session_id", sess.SessionID.String(), "count", len(svcUpserts), "err", err)
			}
		} else {
			c.logger.Debug("control: sent initial service_sync",
				"peer", sess.Peer.NodeID, "session_id", sess.SessionID.String(), "count", len(svcUpserts))
		}
	}
}

// SyncLocalCandidateUpsert broadcasts a newly published/updated local candidate to eligible active sessions.
func (c *Controller) SyncLocalCandidateUpsert(cand model.Candidate) {
	if cand.TargetNode == "" {
		cand.TargetNode = c.host.Local().NodeID
	}
	for _, sess := range c.host.ActiveSessions() {
		if sess.Control == nil {
			continue
		}
		grants := c.peerGrants(sess.Peer)
		if !candidateEligibleForPeer(cand, grants.IsAnchor) {
			continue
		}
		_ = c.sendPayload(c.baseCtx, sess.Peer.NodeID, sess.Control, TypeCandidateSync, CandidateSyncPayload{
			Upserts: []model.Candidate{cand},
		})
	}
}

// SyncLocalCandidateWithdraw broadcasts a withdrawn local candidate ID to all active sessions.
func (c *Controller) SyncLocalCandidateWithdraw(candidateID string) {
	if candidateID == "" {
		return
	}
	for _, sess := range c.host.ActiveSessions() {
		if sess.Control == nil {
			continue
		}
		_ = c.sendPayload(c.baseCtx, sess.Peer.NodeID, sess.Control, TypeCandidateSync, CandidateSyncPayload{
			WithdrawIDs: []string{candidateID},
		})
	}
}

// SyncLocalServiceUpsert broadcasts a locally published service descriptor to all active sessions.
func (c *Controller) SyncLocalServiceUpsert(desc model.ServiceDescriptor) {
	if desc.OwnerNode == "" {
		desc.OwnerNode = c.host.Local().NodeID
	}
	for _, sess := range c.host.ActiveSessions() {
		if sess.Control == nil {
			continue
		}
		_ = c.sendPayload(c.baseCtx, sess.Peer.NodeID, sess.Control, TypeServiceSync, ServiceSyncPayload{
			Upserts: []model.ServiceDescriptor{desc},
		})
	}
}

// SyncLocalServiceWithdraw broadcasts a locally unpublished service to all active sessions.
func (c *Controller) SyncLocalServiceWithdraw(owner model.NodeID, id model.ServiceID) {
	if owner == "" {
		owner = c.host.Local().NodeID
	}
	if id == "" {
		return
	}
	for _, sess := range c.host.ActiveSessions() {
		if sess.Control == nil {
			continue
		}
		_ = c.sendPayload(c.baseCtx, sess.Peer.NodeID, sess.Control, TypeServiceSync, ServiceSyncPayload{
			Withdraw: []ServiceWithdraw{{OwnerNode: owner, ServiceID: id}},
		})
	}
}

func (c *Controller) handleCandidateSync(sess ActiveSession, p CandidateSyncPayload) {
	localID := c.host.Local().NodeID
	grants := c.peerGrants(sess.Peer)
	actingAsAnchor := c.isActingAsAnchor()

	var relayUpserts []model.Candidate
	var relayWithdraws []string

	for _, cand := range p.Upserts {
		if cand.ID == "" || cand.TargetNode == "" || cand.TargetNode == localID {
			continue
		}
		if !grants.IsAnchor {
			if cand.TargetNode != sess.Peer.NodeID {
				c.logger.Warn("control: rejected candidate_sync from non-anchor for third-party target",
					"peer", sess.Peer.NodeID, "target", cand.TargetNode, "candidate_id", cand.ID, "reason", "unauthorized")
				continue
			}
			c.host.UpsertRemoteCandidate(sess.Peer.NodeID, sess.SessionID, cand)
			if actingAsAnchor && cand.Scope == model.ScopeNetwork {
				relayUpserts = append(relayUpserts, cand)
			}
		} else {
			if cand.TargetNode != sess.Peer.NodeID && cand.Scope != model.ScopeNetwork {
				continue
			}
			c.host.UpsertRemoteCandidate(sess.Peer.NodeID, sess.SessionID, cand)
		}
	}

	for _, id := range p.WithdrawIDs {
		if id == "" {
			continue
		}
		removed, ok := c.host.WithdrawRemoteCandidate(sess.Peer.NodeID, sess.SessionID, id)
		if ok && actingAsAnchor && !grants.IsAnchor && removed.TargetNode == sess.Peer.NodeID && removed.Scope == model.ScopeNetwork {
			relayWithdraws = append(relayWithdraws, id)
		}
	}

	if len(relayUpserts) == 0 && len(relayWithdraws) == 0 {
		return
	}

	for _, other := range c.host.ActiveSessions() {
		if other.Control == nil || other.Peer.NodeID == sess.Peer.NodeID {
			continue
		}
		var outUpserts []model.Candidate
		for _, cand := range relayUpserts {
			if cand.TargetNode != other.Peer.NodeID {
				outUpserts = append(outUpserts, cand)
			}
		}
		if len(outUpserts) == 0 && len(relayWithdraws) == 0 {
			continue
		}
		_ = c.sendPayload(c.baseCtx, other.Peer.NodeID, other.Control, TypeCandidateSync, CandidateSyncPayload{
			Upserts:     outUpserts,
			WithdrawIDs: relayWithdraws,
		})
	}
}

func (c *Controller) handleServiceSync(sess ActiveSession, p ServiceSyncPayload) {
	localID := c.host.Local().NodeID
	grants := c.peerGrants(sess.Peer)
	actingAsAnchor := c.isActingAsAnchor()

	var relayUpserts []model.ServiceDescriptor
	var relayWithdraws []ServiceWithdraw

	for _, desc := range p.Upserts {
		if desc.ServiceID == "" || desc.OwnerNode == "" || desc.OwnerNode == localID {
			continue
		}
		if !grants.IsAnchor {
			if desc.OwnerNode != sess.Peer.NodeID {
				c.logger.Warn("control: rejected service_sync from non-anchor for third-party owner",
					"peer", sess.Peer.NodeID, "owner", desc.OwnerNode, "service_id", desc.ServiceID, "reason", "unauthorized")
				continue
			}
			if !MatchesPublishServices(desc.ServiceID, grants.PublishServices) {
				c.logger.Warn("control: rejected unauthorized service_sync",
					"peer", sess.Peer.NodeID, "service_id", desc.ServiceID, "allowed", grants.PublishServices, "reason", "unauthorized")
				continue
			}
			c.host.UpsertRemoteService(sess.Peer.NodeID, sess.SessionID, desc)
			if actingAsAnchor {
				relayUpserts = append(relayUpserts, desc)
			}
		} else {
			c.host.UpsertRemoteService(sess.Peer.NodeID, sess.SessionID, desc)
		}
	}

	for _, w := range p.Withdraw {
		if w.ServiceID == "" || w.OwnerNode == "" || w.OwnerNode == localID {
			continue
		}
		if !grants.IsAnchor {
			if w.OwnerNode != sess.Peer.NodeID {
				c.logger.Warn("control: rejected service_sync withdraw from non-anchor for third-party owner",
					"peer", sess.Peer.NodeID, "owner", w.OwnerNode, "service_id", w.ServiceID, "reason", "unauthorized")
				continue
			}
			if _, ok := c.host.RemoveRemoteService(sess.Peer.NodeID, sess.SessionID, w.OwnerNode, w.ServiceID); ok && actingAsAnchor {
				relayWithdraws = append(relayWithdraws, w)
			}
		} else {
			c.host.RemoveRemoteService(sess.Peer.NodeID, sess.SessionID, w.OwnerNode, w.ServiceID)
		}
	}

	if len(relayUpserts) == 0 && len(relayWithdraws) == 0 {
		return
	}

	for _, other := range c.host.ActiveSessions() {
		if other.Control == nil || other.Peer.NodeID == sess.Peer.NodeID {
			continue
		}
		var outUpserts []model.ServiceDescriptor
		for _, desc := range relayUpserts {
			if desc.OwnerNode != other.Peer.NodeID {
				outUpserts = append(outUpserts, desc)
			}
		}
		var outWithdraws []ServiceWithdraw
		for _, w := range relayWithdraws {
			if w.OwnerNode != other.Peer.NodeID {
				outWithdraws = append(outWithdraws, w)
			}
		}
		if len(outUpserts) == 0 && len(outWithdraws) == 0 {
			continue
		}
		_ = c.sendPayload(c.baseCtx, other.Peer.NodeID, other.Control, TypeServiceSync, ServiceSyncPayload{
			Upserts:  outUpserts,
			Withdraw: outWithdraws,
		})
	}
}

func (c *Controller) handleSignal(ctx context.Context, sess ActiveSession, p SignalPayload) {
	data, err := base64.StdEncoding.DecodeString(p.DataB64)
	if err != nil {
		c.logger.Debug("control: invalid signal base64 payload",
			"peer", sess.Peer.NodeID, "namespace", p.Namespace, "err", err)
		return
	}
	grants := c.peerGrants(sess.Peer)
	localID := c.host.Local().NodeID

	if p.To == localID {
		if !grants.IsAnchor && p.From != sess.Peer.NodeID {
			c.logger.Warn("control: rejected spoofed signal from non-anchor",
				"peer", sess.Peer.NodeID, "claimed_from", p.From, "namespace", p.Namespace, "reason", "spoofed_from")
			return
		}
		c.enqueueSignal(ctx, contract.SignalMessage{
			From:      p.From,
			To:        p.To,
			Namespace: p.Namespace,
			Payload:   data,
		})
		return
	}

	// Relay forward once if ttl > 1 and active direct session to target exists (04 §5.3).
	if p.TTL <= 1 || p.To == "" {
		c.logger.Debug("control: dropped signal without remaining ttl or target",
			"peer", sess.Peer.NodeID, "target", p.To, "namespace", p.Namespace, "ttl", p.TTL, "reason", "ttl_exhausted")
		return
	}
	dst, ok := c.host.GetActiveSession(p.To)
	if !ok || dst.Control == nil {
		c.logger.Debug("control: dropped signal for unreachable target",
			"peer", sess.Peer.NodeID, "target", p.To, "namespace", p.Namespace, "reason", "no_session")
		return
	}
	fwd := SignalPayload{
		From:      sess.Peer.NodeID, // Rewrite From to authenticated sender (04 §5.3)
		To:        p.To,
		Namespace: p.Namespace,
		DataB64:   p.DataB64,
		TTL:       p.TTL - 1,
	}
	c.logger.Debug("control: forwarding signal",
		"peer", sess.Peer.NodeID, "target", p.To, "namespace", p.Namespace, "ttl", fwd.TTL)
	_ = c.sendPayload(c.baseCtx, dst.Peer.NodeID, dst.Control, TypeSignal, fwd)
}

func (c *Controller) enqueueSignal(ctx context.Context, msg contract.SignalMessage) {
	if ctx == nil {
		ctx = c.baseCtx
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.ensureSignalWorker()
	c.mu.Unlock()

	select {
	case c.sigCh <- queuedSignal{ctx: ctx, msg: msg}:
	case <-c.baseCtx.Done():
	}
}

func (c *Controller) sendPayload(ctx context.Context, peer model.NodeID, ch contract.Channel, typ string, payload any) error {
	if ch == nil {
		return contract.ErrClosed
	}
	env, err := EncodeEnvelope(typ, payload)
	if err != nil {
		c.logger.Warn("control: failed to encode envelope", "peer", peer, "type", typ, "err", err)
		return err
	}
	if ctx == nil {
		ctx = c.baseCtx
	}
	sCtx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	if err := ch.SendEnvelope(sCtx, env); err != nil {
		if ctx.Err() == nil && !errors.Is(err, contract.ErrClosed) {
			c.logger.Debug("control: send envelope failed", "peer", peer, "type", typ, "err", err)
		}
		return err
	}
	return nil
}
