package runtime

import (
	"maps"
	"slices"
	"sync"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

type sourceKey struct {
	peer      model.NodeID
	sessionID model.SessionID
}

type remoteCandidateSource struct {
	cand       model.Candidate
	sourcePeer model.NodeID
	sessionID  model.SessionID
	receivedAt time.Time
}

type remoteCandidateBucket struct {
	effective  model.Candidate
	receivedAt time.Time
	sources    map[sourceKey]remoteCandidateSource
}

// RemoteCandidateRecord pairs a remote Candidate with its local reception timestamp for clock-skew-free TTL checks.
type RemoteCandidateRecord struct {
	Candidate  model.Candidate
	ReceivedAt time.Time
}

// CandidateStore is a thread-safe store of locally published and remotely received candidates.
type CandidateStore struct {
	mu     sync.RWMutex
	local  map[string]model.Candidate
	remote map[model.NodeID]map[string]*remoteCandidateBucket
}

// NewCandidateStore creates an empty CandidateStore.
func NewCandidateStore() *CandidateStore {
	return &CandidateStore{
		local:  make(map[string]model.Candidate),
		remote: make(map[model.NodeID]map[string]*remoteCandidateBucket),
	}
}

func cloneCandidate(c model.Candidate) model.Candidate {
	if c.Spec != nil {
		c.Spec = slices.Clone(c.Spec)
	}
	if c.Tags != nil {
		c.Tags = slices.Clone(c.Tags)
	}
	return c
}

// PublishLocal stores or updates a locally published candidate.
func (s *CandidateStore) PublishLocal(c model.Candidate) {
	s.mu.Lock()
	s.local[c.ID] = cloneCandidate(c)
	s.mu.Unlock()
}

// WithdrawLocal removes a locally published candidate by ID.
func (s *CandidateStore) WithdrawLocal(id string) {
	s.mu.Lock()
	delete(s.local, id)
	s.mu.Unlock()
}

// LocalCandidates returns a snapshot of all locally published candidates.
func (s *CandidateStore) LocalCandidates() []model.Candidate {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.Candidate, 0, len(s.local))
	for _, c := range s.local {
		out = append(out, cloneCandidate(c))
	}
	return out
}

// UpsertRemote stores or updates a remote candidate for c.TargetNode.
func (s *CandidateStore) UpsertRemote(c model.Candidate) {
	s.UpsertRemoteFrom("", model.SessionID{}, c)
}

// UpsertRemoteFrom stores or updates a remote candidate scoped to (sourcePeer, sessionID).
func (s *CandidateStore) UpsertRemoteFrom(sourcePeer model.NodeID, sessionID model.SessionID, c model.Candidate) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.remote[c.TargetNode]
	if !ok {
		m = make(map[string]*remoteCandidateBucket)
		s.remote[c.TargetNode] = m
	}
	b, ok := m[c.ID]
	if !ok {
		b = &remoteCandidateBucket{
			sources: make(map[sourceKey]remoteCandidateSource),
		}
		m[c.ID] = b
	}
	sk := sourceKey{peer: sourcePeer, sessionID: sessionID}
	b.sources[sk] = remoteCandidateSource{
		cand:       cloneCandidate(c),
		sourcePeer: sourcePeer,
		sessionID:  sessionID,
		receivedAt: now,
	}
	recomputeCandidateBucket(b)
}

func recomputeCandidateBucket(b *remoteCandidateBucket) {
	var best remoteCandidateSource
	hasBest := false
	for _, src := range b.sources {
		if !hasBest {
			best = src
			hasBest = true
			continue
		}
		srcOwner := src.sourcePeer != "" && src.sourcePeer == src.cand.TargetNode
		bestOwner := best.sourcePeer != "" && best.sourcePeer == best.cand.TargetNode
		if srcOwner && !bestOwner {
			best = src
			continue
		}
		if srcOwner == bestOwner && src.receivedAt.After(best.receivedAt) {
			best = src
		}
	}
	if hasBest {
		b.effective = cloneCandidate(best.cand)
		b.receivedAt = best.receivedAt
	}
}

// WithdrawRemote removes a remote candidate by ID across all target nodes and sources.
func (s *CandidateStore) WithdrawRemote(candidateID string) {
	s.mu.Lock()
	for node, m := range s.remote {
		delete(m, candidateID)
		if len(m) == 0 {
			delete(s.remote, node)
		}
	}
	s.mu.Unlock()
}

// WithdrawRemoteFrom removes the entry for (sourcePeer, sessionID, candidateID), retaining entries
// still backed by other active sources. Returns the removed candidate and whether that source existed.
func (s *CandidateStore) WithdrawRemoteFrom(sourcePeer model.NodeID, sessionID model.SessionID, candidateID string) (model.Candidate, bool) {
	sk := sourceKey{peer: sourcePeer, sessionID: sessionID}
	s.mu.Lock()
	defer s.mu.Unlock()
	for node, m := range s.remote {
		b, ok := m[candidateID]
		if !ok {
			continue
		}
		src, found := b.sources[sk]
		if !found {
			continue
		}
		removed := cloneCandidate(src.cand)
		delete(b.sources, sk)
		if len(b.sources) == 0 {
			delete(m, candidateID)
			if len(m) == 0 {
				delete(s.remote, node)
			}
		} else {
			recomputeCandidateBucket(b)
		}
		return removed, true
	}
	return model.Candidate{}, false
}

// RemoveRemoteBySourceSession removes all candidate advertisements received from (sourcePeer, sessionID),
// retaining entries still advertised by other active sources.
func (s *CandidateStore) RemoveRemoteBySourceSession(sourcePeer model.NodeID, sessionID model.SessionID) int {
	sk := sourceKey{peer: sourcePeer, sessionID: sessionID}
	removed := 0
	s.mu.Lock()
	defer s.mu.Unlock()
	for node, m := range s.remote {
		for id, b := range m {
			if _, found := b.sources[sk]; !found {
				continue
			}
			delete(b.sources, sk)
			if len(b.sources) == 0 {
				delete(m, id)
				removed++
			} else {
				recomputeCandidateBucket(b)
			}
		}
		if len(m) == 0 {
			delete(s.remote, node)
		}
	}
	return removed
}

// RemoteCandidates returns a snapshot of known non-expired remote candidates for target.
func (s *CandidateStore) RemoteCandidates(target model.NodeID) []model.Candidate {
	now := time.Now()
	s.mu.RLock()
	defer s.mu.RUnlock()
	m := s.remote[target]
	if len(m) == 0 {
		return nil
	}
	out := make([]model.Candidate, 0, len(m))
	for _, b := range m {
		if b.effective.TTLMs > 0 && now.Sub(b.receivedAt) > time.Duration(b.effective.TTLMs)*time.Millisecond {
			continue
		}
		out = append(out, cloneCandidate(b.effective))
	}
	return out
}

// RemoteCandidatesWithMeta returns all stored remote candidates for target paired with local receivedAt.
func (s *CandidateStore) RemoteCandidatesWithMeta(target model.NodeID) []RemoteCandidateRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m := s.remote[target]
	if len(m) == 0 {
		return nil
	}
	out := make([]RemoteCandidateRecord, 0, len(m))
	for _, b := range m {
		out = append(out, RemoteCandidateRecord{
			Candidate:  cloneCandidate(b.effective),
			ReceivedAt: b.receivedAt,
		})
	}
	return out
}

// OwnerOriginatedRemoteCandidates returns remote candidates whose sourcePeer equals TargetNode.
func (s *CandidateStore) OwnerOriginatedRemoteCandidates() []model.Candidate {
	now := time.Now()
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []model.Candidate
	for _, m := range s.remote {
		for _, b := range m {
			for _, src := range b.sources {
				if src.sourcePeer != "" && src.sourcePeer == src.cand.TargetNode {
					if src.cand.TTLMs > 0 && now.Sub(src.receivedAt) > time.Duration(src.cand.TTLMs)*time.Millisecond {
						continue
					}
					out = append(out, cloneCandidate(src.cand))
					break
				}
			}
		}
	}
	return out
}

// ServiceKey uniquely identifies a ServiceDescriptor in the ServiceCatalog.
type ServiceKey struct {
	OwnerNode model.NodeID
	ServiceID model.ServiceID
}

type publishedService struct {
	desc    model.ServiceDescriptor
	codecs  []contract.ProtocolCodecPlugin
	handler contract.InboundServiceHandler
}

type catalogWatcher struct {
	id     uint64
	filter contract.ServiceFilter
	ch     chan contract.ServiceCatalogEvent
	closed bool
}

// ServiceCatalog is a thread-safe directory of local and remote services keyed by (OwnerNode, ServiceID).
type ServiceCatalog struct {
	mu            sync.RWMutex
	entries       map[ServiceKey]model.ServiceDescriptor
	remoteSources map[ServiceKey]map[sourceKey]model.ServiceDescriptor
	local         map[model.ServiceID]publishedService
	watchers      map[uint64]*catalogWatcher
	nextID        uint64
}

// NewServiceCatalog creates an empty ServiceCatalog.
func NewServiceCatalog() *ServiceCatalog {
	return &ServiceCatalog{
		entries:       make(map[ServiceKey]model.ServiceDescriptor),
		remoteSources: make(map[ServiceKey]map[sourceKey]model.ServiceDescriptor),
		local:         make(map[model.ServiceID]publishedService),
		watchers:      make(map[uint64]*catalogWatcher),
	}
}

func cloneServiceDesc(d model.ServiceDescriptor) model.ServiceDescriptor {
	d.AcceptedProtos = slices.Clone(d.AcceptedProtos)
	if d.Metadata != nil {
		d.Metadata = maps.Clone(d.Metadata)
	}
	return d
}

func matchesServiceFilter(d model.ServiceDescriptor, f contract.ServiceFilter) bool {
	if f.ServiceID != "" && d.ServiceID != f.ServiceID {
		return false
	}
	if f.Kind != "" && d.Kind != f.Kind {
		return false
	}
	if f.Owner != "" && d.OwnerNode != f.Owner {
		return false
	}
	return true
}

// Upsert inserts or updates a service descriptor and notifies matching watchers.
func (c *ServiceCatalog) Upsert(desc model.ServiceDescriptor) {
	c.UpsertFrom("", model.SessionID{}, desc)
}

// UpsertFrom inserts or updates a remote service descriptor scoped to (sourcePeer, sessionID).
func (c *ServiceCatalog) UpsertFrom(sourcePeer model.NodeID, sessionID model.SessionID, desc model.ServiceDescriptor) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ps, isLocal := c.local[desc.ServiceID]; isLocal && ps.desc.OwnerNode == desc.OwnerNode {
		return
	}

	key := ServiceKey{OwnerNode: desc.OwnerNode, ServiceID: desc.ServiceID}
	sk := sourceKey{peer: sourcePeer, sessionID: sessionID}
	cloned := cloneServiceDesc(desc)

	srcs, ok := c.remoteSources[key]
	if !ok {
		srcs = make(map[sourceKey]model.ServiceDescriptor)
		c.remoteSources[key] = srcs
	}
	srcs[sk] = cloned

	prev, existed := c.entries[key]
	if existed && desc.Version != 0 && desc.Version <= prev.Version {
		return
	}
	c.entries[key] = cloneServiceDesc(cloned)

	evType := "up"
	if existed {
		evType = "update"
	}
	ev := contract.ServiceCatalogEvent{Type: evType, Service: cloneServiceDesc(cloned)}
	c.notifyLocked(ev)
}

// Remove deletes a service descriptor and notifies matching watchers.
func (c *ServiceCatalog) Remove(owner model.NodeID, id model.ServiceID) {
	c.mu.Lock()
	key := ServiceKey{OwnerNode: owner, ServiceID: id}
	delete(c.remoteSources, key)
	prev, existed := c.entries[key]
	if !existed {
		c.mu.Unlock()
		return
	}
	delete(c.entries, key)
	ev := contract.ServiceCatalogEvent{Type: "down", Service: cloneServiceDesc(prev)}
	c.notifyLocked(ev)
	c.mu.Unlock()
}

// RemoveFrom removes a remote service advertisement scoped to (sourcePeer, sessionID),
// retaining the entry if still advertised by another active source.
func (c *ServiceCatalog) RemoveFrom(sourcePeer model.NodeID, sessionID model.SessionID, owner model.NodeID, id model.ServiceID) (model.ServiceDescriptor, bool) {
	key := ServiceKey{OwnerNode: owner, ServiceID: id}
	sk := sourceKey{peer: sourcePeer, sessionID: sessionID}

	c.mu.Lock()
	defer c.mu.Unlock()
	srcs, ok := c.remoteSources[key]
	if !ok {
		return model.ServiceDescriptor{}, false
	}
	removed, found := srcs[sk]
	if !found {
		return model.ServiceDescriptor{}, false
	}
	delete(srcs, sk)
	if len(srcs) == 0 {
		delete(c.remoteSources, key)
		if ps, isLocal := c.local[id]; isLocal && ps.desc.OwnerNode == owner {
			return cloneServiceDesc(removed), true
		}
		if prev, existed := c.entries[key]; existed {
			delete(c.entries, key)
			c.notifyLocked(contract.ServiceCatalogEvent{Type: "down", Service: cloneServiceDesc(prev)})
		}
	} else {
		best := pickBestServiceDesc(srcs)
		c.entries[key] = cloneServiceDesc(best)
	}
	return cloneServiceDesc(removed), true
}

// RemoveBySourceSession removes all remote service advertisements from (sourcePeer, sessionID),
// retaining entries still backed by other active sources.
func (c *ServiceCatalog) RemoveBySourceSession(sourcePeer model.NodeID, sessionID model.SessionID) {
	sk := sourceKey{peer: sourcePeer, sessionID: sessionID}
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, srcs := range c.remoteSources {
		if _, found := srcs[sk]; !found {
			continue
		}
		delete(srcs, sk)
		if len(srcs) == 0 {
			delete(c.remoteSources, key)
			if ps, isLocal := c.local[key.ServiceID]; isLocal && ps.desc.OwnerNode == key.OwnerNode {
				continue
			}
			if prev, existed := c.entries[key]; existed {
				delete(c.entries, key)
				c.notifyLocked(contract.ServiceCatalogEvent{Type: "down", Service: cloneServiceDesc(prev)})
			}
		} else {
			best := pickBestServiceDesc(srcs)
			c.entries[key] = cloneServiceDesc(best)
		}
	}
}

func pickBestServiceDesc(srcs map[sourceKey]model.ServiceDescriptor) model.ServiceDescriptor {
	var best model.ServiceDescriptor
	hasBest := false
	for _, d := range srcs {
		if !hasBest || d.Version > best.Version {
			best = d
			hasBest = true
		}
	}
	return best
}

// RegisterLocal stores a local service's handler/codecs alongside its catalog descriptor.
func (c *ServiceCatalog) RegisterLocal(desc model.ServiceDescriptor, codecs []contract.ProtocolCodecPlugin, handler contract.InboundServiceHandler) {
	_ = c.registerLocalReturning(desc, codecs, handler)
}

func (c *ServiceCatalog) registerLocalReturning(desc model.ServiceDescriptor, codecs []contract.ProtocolCodecPlugin, handler contract.InboundServiceHandler) model.ServiceDescriptor {
	c.mu.Lock()
	key := ServiceKey{OwnerNode: desc.OwnerNode, ServiceID: desc.ServiceID}
	prev, existed := c.entries[key]
	if desc.Version == 0 {
		desc.Version = prev.Version + 1
	}
	cloned := cloneServiceDesc(desc)
	c.entries[key] = cloned
	c.local[desc.ServiceID] = publishedService{
		desc:    cloned,
		codecs:  slices.Clone(codecs),
		handler: handler,
	}
	evType := "up"
	if existed {
		evType = "update"
	}
	c.notifyLocked(contract.ServiceCatalogEvent{Type: evType, Service: cloneServiceDesc(cloned)})
	c.mu.Unlock()
	return cloneServiceDesc(cloned)
}

// UnregisterLocal removes a local service.
func (c *ServiceCatalog) UnregisterLocal(owner model.NodeID, id model.ServiceID) {
	c.mu.Lock()
	delete(c.local, id)
	key := ServiceKey{OwnerNode: owner, ServiceID: id}
	if prev, ok := c.entries[key]; ok {
		delete(c.entries, key)
		c.notifyLocked(contract.ServiceCatalogEvent{Type: "down", Service: cloneServiceDesc(prev)})
	}
	c.mu.Unlock()
}

// Lookup returns a ServiceDescriptor by (owner, id).
func (c *ServiceCatalog) Lookup(owner model.NodeID, id model.ServiceID) (model.ServiceDescriptor, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	d, ok := c.entries[ServiceKey{OwnerNode: owner, ServiceID: id}]
	if !ok {
		return model.ServiceDescriptor{}, false
	}
	return cloneServiceDesc(d), true
}

// LocalDescriptors returns snapshots of all locally registered service descriptors.
func (c *ServiceCatalog) LocalDescriptors() []model.ServiceDescriptor {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]model.ServiceDescriptor, 0, len(c.local))
	for _, ps := range c.local {
		out = append(out, cloneServiceDesc(ps.desc))
	}
	return out
}

// OwnerOriginatedRemote returns remote service descriptors advertised directly by their OwnerNode.
func (c *ServiceCatalog) OwnerOriginatedRemote() []model.ServiceDescriptor {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var out []model.ServiceDescriptor
	for key, srcs := range c.remoteSources {
		for sk, d := range srcs {
			if sk.peer != "" && sk.peer == d.OwnerNode {
				if cur, ok := c.entries[key]; ok {
					out = append(out, cloneServiceDesc(cur))
				} else {
					out = append(out, cloneServiceDesc(d))
				}
				break
			}
		}
	}
	return out
}

// LookupLocal returns the local published service handler and codecs, if registered.
func (c *ServiceCatalog) LookupLocal(id model.ServiceID) (model.ServiceDescriptor, []contract.ProtocolCodecPlugin, contract.InboundServiceHandler, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	ps, ok := c.local[id]
	if !ok {
		return model.ServiceDescriptor{}, nil, nil, false
	}
	return cloneServiceDesc(ps.desc), slices.Clone(ps.codecs), ps.handler, true
}

// Snapshot returns a slice of all known ServiceDescriptors.
func (c *ServiceCatalog) Snapshot() []model.ServiceDescriptor {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]model.ServiceDescriptor, 0, len(c.entries))
	for _, d := range c.entries {
		out = append(out, cloneServiceDesc(d))
	}
	return out
}

// Watch pushes all current matching entries as "up" events followed by live updates.
func (c *ServiceCatalog) Watch(filter contract.ServiceFilter) (<-chan contract.ServiceCatalogEvent, func()) {
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	ch := make(chan contract.ServiceCatalogEvent, 256)
	for _, d := range c.entries {
		if matchesServiceFilter(d, filter) {
			select {
			case ch <- contract.ServiceCatalogEvent{Type: "up", Service: cloneServiceDesc(d)}:
			default:
			}
		}
	}
	w := &catalogWatcher{id: id, filter: filter, ch: ch}
	c.watchers[id] = w
	c.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			c.mu.Lock()
			if cur, ok := c.watchers[id]; ok {
				delete(c.watchers, id)
				if !cur.closed {
					cur.closed = true
					close(cur.ch)
				}
			}
			c.mu.Unlock()
		})
	}
	return ch, unsub
}

func (c *ServiceCatalog) notifyLocked(ev contract.ServiceCatalogEvent) {
	for _, w := range c.watchers {
		if w.closed || !matchesServiceFilter(ev.Service, w.filter) {
			continue
		}
		select {
		case w.ch <- ev:
		default:
			select {
			case <-w.ch:
			default:
			}
			select {
			case w.ch <- ev:
			default:
			}
		}
	}
}

// PhysicalLink represents an authenticated link bound to a PeerSession.
type PhysicalLink struct {
	ID          model.LinkID
	Meta        *model.LinkMeta
	Carrier     contract.FrameCarrier
	State       contract.LinkState
	ConnectedAt time.Time
}

// LinkSet is a thread-safe collection of PhysicalLinks belonging to a PeerSession.
type LinkSet struct {
	mu    sync.RWMutex
	links map[model.LinkID]*PhysicalLink
}

// NewLinkSet creates an empty LinkSet.
func NewLinkSet() *LinkSet {
	return &LinkSet{
		links: make(map[model.LinkID]*PhysicalLink),
	}
}

// Add inserts or replaces a PhysicalLink in the set.
func (ls *LinkSet) Add(l *PhysicalLink) {
	ls.mu.Lock()
	ls.links[l.ID] = l
	ls.mu.Unlock()
}

// Remove deletes a PhysicalLink by ID and returns it if present.
func (ls *LinkSet) Remove(id model.LinkID) (*PhysicalLink, bool) {
	ls.mu.Lock()
	l, ok := ls.links[id]
	if ok {
		delete(ls.links, id)
	}
	ls.mu.Unlock()
	return l, ok
}

// Count returns the number of links in the set.
func (ls *LinkSet) Count() int {
	ls.mu.RLock()
	n := len(ls.links)
	ls.mu.RUnlock()
	return n
}

// Snapshot returns a copy of all PhysicalLinks in the set.
func (ls *LinkSet) Snapshot() []*PhysicalLink {
	ls.mu.RLock()
	defer ls.mu.RUnlock()
	out := make([]*PhysicalLink, 0, len(ls.links))
	for _, l := range ls.links {
		out = append(out, l)
	}
	return out
}

// PeerSession represents a logical multipath session with a single authenticated peer NodeID.
type PeerSession struct {
	mu            sync.RWMutex
	SessionID     model.SessionID
	Peer          model.PeerIdentity
	IsInitiator   bool
	State         contract.SessionState
	SessionNonce  string
	Links         *LinkSet
	Mux           contract.SessionMuxPlugin
	Policy        contract.PathPolicyPlugin
	Control       contract.Channel
	OrphanedSince time.Time

	graceTimer     *time.Timer
	orphanGen      uint64
	controlStarted bool
}

// SnapshotInfo converts PeerSession into a contract.SessionInfo snapshot.
func (s *PeerSession) SnapshotInfo() contract.SessionInfo {
	s.mu.RLock()
	id := s.SessionID
	peer := s.Peer
	st := s.State
	mux := s.Mux
	ls := s.Links
	s.mu.RUnlock()

	var links []contract.LinkMetricsSnapshot
	var streamPrimary, dgramPrimary model.LinkID
	var standby []model.LinkID
	var activeChannels int
	var migrations, datagramDrops uint64
	if mux != nil {
		links = mux.SnapshotLinks()
		if pdp, ok := mux.(contract.PathDecisionProvider); ok {
			dec := pdp.CurrentPathDecision()
			streamPrimary = dec.StreamPrimary
			dgramPrimary = dec.DatagramPrimary
			standby = slices.Clone(dec.Standby)
		}
		if acc, ok := mux.(contract.ActiveChannelCounter); ok {
			activeChannels = acc.ActiveChannelCount()
		}
		if smp, ok := mux.(contract.SessionMetricsProvider); ok {
			sm := smp.SessionMetrics()
			migrations = sm.Migrations
			datagramDrops = sm.DatagramDrops
		}
	} else if ls != nil {
		rawLinks := ls.Snapshot()
		links = make([]contract.LinkMetricsSnapshot, 0, len(rawLinks))
		for _, pl := range rawLinks {
			links = append(links, contract.LinkMetricsSnapshot{
				LinkID:      pl.ID,
				Meta:        pl.Meta,
				State:       pl.State,
				ConnectedAt: pl.ConnectedAt,
			})
		}
	}
	return contract.SessionInfo{
		Peer:            peer,
		SessionID:       id,
		State:           st,
		StreamPrimary:   streamPrimary,
		DatagramPrimary: dgramPrimary,
		Standby:         standby,
		ActiveChannels:  activeChannels,
		Migrations:      migrations,
		DatagramDrops:   datagramDrops,
		Links:           links,
	}
}

func (s *PeerSession) closeResources(mux contract.SessionMuxPlugin, ls *LinkSet, reason error) {
	if mux != nil {
		_ = mux.Close(reason)
	}
	if ls != nil {
		for _, pl := range ls.Snapshot() {
			if pl.Carrier != nil {
				_ = pl.Carrier.Close()
			}
			ls.Remove(pl.ID)
		}
	}
}

func (s *PeerSession) closeTransition(reason error) bool {
	s.mu.Lock()
	if s.State == contract.SessionClosed {
		s.mu.Unlock()
		return false
	}
	s.State = contract.SessionClosed
	if s.graceTimer != nil {
		s.graceTimer.Stop()
		s.graceTimer = nil
	}
	s.orphanGen++
	mux := s.Mux
	ls := s.Links
	s.mu.Unlock()

	s.closeResources(mux, ls, reason)
	return true
}

func (s *PeerSession) expireOrphanTransition(gen uint64, reason error) bool {
	s.mu.Lock()
	if s.State != contract.SessionOrphaned || s.orphanGen != gen {
		s.mu.Unlock()
		return false
	}
	s.State = contract.SessionClosed
	if s.graceTimer != nil {
		s.graceTimer.Stop()
		s.graceTimer = nil
	}
	s.orphanGen++
	mux := s.Mux
	ls := s.Links
	s.mu.Unlock()

	s.closeResources(mux, ls, reason)
	return true
}

// Close closes the session's mux and all physical links.
func (s *PeerSession) Close(reason error) {
	_ = s.closeTransition(reason)
}
