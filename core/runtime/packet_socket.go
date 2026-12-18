package runtime

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

const (
	// DefaultSubscriptionQueueDepth is the bounded per-subscription packet queue depth (05 §0.2).
	DefaultSubscriptionQueueDepth = 1024
	maxDatagramReadBytes          = 65536
	packetSockLogRateInterval     = 10 * time.Second
)

type logRateLimiter struct {
	interval   time.Duration
	lastNano   atomic.Int64
	suppressed atomic.Uint64
}

func newLogRateLimiter(interval time.Duration) *logRateLimiter {
	if interval <= 0 {
		interval = packetSockLogRateInterval
	}
	return &logRateLimiter{interval: interval}
}

func (r *logRateLimiter) allow(now time.Time) (bool, uint64) {
	if r == nil {
		return true, 0
	}
	nowNano := now.UnixNano()
	last := r.lastNano.Load()
	if last != 0 && time.Duration(nowNano-last) < r.interval {
		r.suppressed.Add(1)
		return false, 0
	}
	if r.lastNano.CompareAndSwap(last, nowNano) {
		return true, r.suppressed.Swap(0)
	}
	r.suppressed.Add(1)
	return false, 0
}

type queuedPacket struct {
	data []byte
	from contract.PacketAddr
}

// SharedPacketSocket multiplexes a single underlying contract.PacketSocket across
// multiple prioritized subscribers using stateless PacketClassifier predicates.
type SharedPacketSocket struct {
	id     string
	raw    contract.PacketSocket
	logger *slog.Logger

	mu          sync.RWMutex
	subs        []*packetSubscription
	nextSeq     uint64
	attachments map[string]any

	unmatchedDrops atomic.Uint64
	overflowDrops  atomic.Uint64

	unmatchedLogLimit *logRateLimiter
	overflowLogLimit  *logRateLimiter

	closed    atomic.Bool
	closeOnce sync.Once
	closedCh  chan struct{}
	wg        sync.WaitGroup
}

var _ contract.PacketSocketWriter = (*SharedPacketSocket)(nil)

// NewSharedPacketSocket wraps raw in a SharedPacketSocket and starts its single read loop.
func NewSharedPacketSocket(id string, raw contract.PacketSocket) (*SharedPacketSocket, error) {
	return newSharedPacketSocketWithLogger(id, raw, nil)
}

func newSharedPacketSocketWithLogger(id string, raw contract.PacketSocket, logger *slog.Logger) (*SharedPacketSocket, error) {
	if raw == nil {
		return nil, errors.New("runtime: nil PacketSocket")
	}
	s := &SharedPacketSocket{
		id:                id,
		raw:               raw,
		logger:            logger,
		attachments:       make(map[string]any),
		unmatchedLogLimit: newLogRateLimiter(packetSockLogRateInterval),
		overflowLogLimit:  newLogRateLimiter(packetSockLogRateInterval),
		closedCh:          make(chan struct{}),
	}
	s.wg.Add(1)
	go s.readLoop()
	return s, nil
}

func (s *SharedPacketSocket) ID() string {
	return s.id
}

func (s *SharedPacketSocket) LocalEndpoint() model.EndpointDesc {
	return s.raw.LocalEndpoint()
}

func (s *SharedPacketSocket) ResolveAddr(ep model.EndpointDesc) (contract.PacketAddr, error) {
	return s.raw.ResolveAddr(ep)
}

// WriteTo transmits p directly on the underlying PacketSocket without needing a subscription.
func (s *SharedPacketSocket) WriteTo(p []byte, to contract.PacketAddr) (int, error) {
	if s.closed.Load() {
		return 0, contract.ErrClosed
	}
	return s.raw.WriteTo(p, to)
}

// DroppedUnmatched returns the number of inbound datagrams discarded because no classifier matched.
func (s *SharedPacketSocket) DroppedUnmatched() uint64 {
	return s.unmatchedDrops.Load()
}

// DroppedOverflow returns the total number of oldest queued datagrams evicted due to subscriber queue overflow.
func (s *SharedPacketSocket) DroppedOverflow() uint64 {
	return s.overflowDrops.Load()
}

// Attachment returns per-socket shared state under key, calling create at most once if absent.
func (s *SharedPacketSocket) Attachment(key string, create func() any) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	if val, ok := s.attachments[key]; ok {
		return val
	}
	if create == nil {
		return nil
	}
	val := create()
	s.attachments[key] = val
	return val
}

// Subscribe registers a prioritized datagram consumer on this shared socket.
func (s *SharedPacketSocket) Subscribe(name string, priority int, match contract.PacketClassifier) (contract.PacketSubscription, error) {
	if match == nil {
		return nil, errors.New("runtime: nil PacketClassifier")
	}
	if s.closed.Load() {
		return nil, contract.ErrClosed
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return nil, contract.ErrClosed
	}

	s.nextSeq++
	sub := &packetSubscription{
		parent:   s,
		name:     name,
		priority: priority,
		seq:      s.nextSeq,
		match:    match,
		ch:       make(chan queuedPacket, DefaultSubscriptionQueueDepth),
		closedCh: make(chan struct{}),
	}
	s.subs = append(s.subs, sub)
	slices.SortStableFunc(s.subs, func(a, b *packetSubscription) int {
		if a.priority != b.priority {
			if a.priority > b.priority {
				return -1
			}
			return 1
		}
		if a.seq < b.seq {
			return -1
		}
		if a.seq > b.seq {
			return 1
		}
		return 0
	})
	return sub, nil
}

func (s *SharedPacketSocket) unsubscribe(target *packetSubscription) {
	s.mu.Lock()
	for i, sub := range s.subs {
		if sub == target {
			s.subs = append(s.subs[:i], s.subs[i+1:]...)
			break
		}
	}
	s.mu.Unlock()
}

func (s *SharedPacketSocket) readLoop() {
	defer s.wg.Done()
	buf := make([]byte, maxDatagramReadBytes)
	for {
		n, from, err := s.raw.ReadFrom(buf)
		if err != nil {
			if s.closed.Load() || errors.Is(err, net.ErrClosed) || errors.Is(err, contract.ErrClosed) {
				return
			}
			if s.logger != nil {
				s.logger.Error("shared packet socket read loop terminated unexpectedly", "err", err)
			}
			return
		}
		if n < 0 {
			continue
		}
		pkt := buf[:n]

		s.mu.RLock()
		var matched *packetSubscription
		for _, sub := range s.subs {
			if !sub.closed.Load() && sub.match(pkt, from) {
				matched = sub
				break
			}
		}
		s.mu.RUnlock()

		if matched == nil {
			s.unmatchedDrops.Add(1)
			if s.logger != nil {
				if emit, sup := s.unmatchedLogLimit.allow(time.Now()); emit {
					remoteStr := ""
					if from != nil {
						remoteStr = from.String()
					}
					s.logger.Debug("dropped unmatched datagram on shared packet socket",
						"remote", remoteStr,
						"bytes", n,
						"suppressed", sup)
				}
			}
			continue
		}

		cp := make([]byte, n)
		copy(cp, pkt)
		matched.enqueue(queuedPacket{data: cp, from: from})
	}
}

// Close closes the underlying PacketSocket and all active subscriptions.
func (s *SharedPacketSocket) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.closedCh)
		err = s.raw.Close()

		s.mu.Lock()
		subs := slices.Clone(s.subs)
		s.subs = nil
		s.mu.Unlock()

		for _, sub := range subs {
			sub.closeInternal(false)
		}
	})
	s.wg.Wait()
	return err
}

type packetSubscription struct {
	parent   *SharedPacketSocket
	name     string
	priority int
	seq      uint64
	match    contract.PacketClassifier
	ch       chan queuedPacket

	overflowDrops atomic.Uint64
	closed        atomic.Bool
	closeOnce     sync.Once
	closedCh      chan struct{}
}

func (sub *packetSubscription) enqueue(qp queuedPacket) {
	if sub.closed.Load() {
		return
	}
	select {
	case sub.ch <- qp:
		return
	default:
	}

	// Queue full: drop oldest and push newest (03 §2.2).
	dropped := false
	select {
	case <-sub.ch:
		sub.overflowDrops.Add(1)
		sub.parent.overflowDrops.Add(1)
		dropped = true
	default:
	}
	select {
	case sub.ch <- qp:
	default:
		// Another writer filled the slot concurrently; count drop.
		sub.overflowDrops.Add(1)
		sub.parent.overflowDrops.Add(1)
		dropped = true
	}
	if dropped && sub.parent.logger != nil {
		if emit, sup := sub.parent.overflowLogLimit.allow(time.Now()); emit {
			sub.parent.logger.Warn("shared packet socket subscription queue overflow; dropped oldest datagram",
				"subscriber", sub.name,
				"suppressed", sup)
		}
	}
}

func (sub *packetSubscription) ReadFrom(p []byte) (int, contract.PacketAddr, error) {
	for {
		if sub.closed.Load() {
			return 0, nil, contract.ErrClosed
		}
		select {
		case qp := <-sub.ch:
			if len(p) < len(qp.data) {
				copy(p, qp.data)
				return len(p), qp.from, fmt.Errorf("runtime: packet truncated (%d > %d)", len(qp.data), len(p))
			}
			n := copy(p, qp.data)
			return n, qp.from, nil
		default:
		}

		select {
		case qp := <-sub.ch:
			if len(p) < len(qp.data) {
				copy(p, qp.data)
				return len(p), qp.from, fmt.Errorf("runtime: packet truncated (%d > %d)", len(qp.data), len(p))
			}
			n := copy(p, qp.data)
			return n, qp.from, nil
		case <-sub.closedCh:
			return 0, nil, contract.ErrClosed
		case <-sub.parent.closedCh:
			return 0, nil, contract.ErrClosed
		}
	}
}

func (sub *packetSubscription) WriteTo(p []byte, to contract.PacketAddr) (int, error) {
	if sub.closed.Load() || sub.parent.closed.Load() {
		return 0, contract.ErrClosed
	}
	return sub.parent.raw.WriteTo(p, to)
}

func (sub *packetSubscription) Close() error {
	sub.closeInternal(true)
	return nil
}

func (sub *packetSubscription) closeInternal(removeFromParent bool) {
	sub.closeOnce.Do(func() {
		sub.closed.Store(true)
		close(sub.closedCh)
		if removeFromParent {
			sub.parent.unsubscribe(sub)
		}
	})
}
