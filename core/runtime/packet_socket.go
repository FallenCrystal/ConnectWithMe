package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/events"
	"ConnectWithMe/core/model"
)

const (
	// DefaultSubscriptionQueueDepth is the bounded per-subscription packet queue depth (05 §0.2).
	DefaultSubscriptionQueueDepth = 1024
	maxDatagramReadBytes          = 65536

	maxImmediateTransientReadErrors = 16
	maxConsecutiveFatalReadErrors   = 8
	transientReadSpinBackoff        = 5 * time.Millisecond
	fatalReadRetryBackoff           = 5 * time.Millisecond
)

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

	unmatchedLogLimit *events.RateLimiter
	overflowLogLimit  *events.RateLimiter
	readErrLogLimit   *events.RateLimiter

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
		unmatchedLogLimit: events.NewRateLimiter(events.DefaultRateLimitInterval),
		overflowLogLimit:  events.NewRateLimiter(events.DefaultRateLimitInterval),
		readErrLogLimit:   events.NewRateLimiter(events.DefaultRateLimitInterval),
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

func isClosedPacketReadError(err error) bool {
	return errors.Is(err, net.ErrClosed) ||
		errors.Is(err, contract.ErrClosed) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, context.Canceled)
}

func isTransientPacketReadError(err error) bool {
	if err == nil {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	var tempErr interface{ Temporary() bool }
	if errors.As(err, &tempErr) && tempErr.Temporary() {
		return true
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case syscall.ECONNRESET,
			syscall.ECONNREFUSED,
			syscall.EHOSTUNREACH,
			syscall.ENETUNREACH,
			syscall.EMSGSIZE,
			syscall.EINTR,
			syscall.EAGAIN,
			syscall.ENOBUFS,
			syscall.ENETRESET,
			syscall.ECONNABORTED,
			syscall.EHOSTDOWN,
			syscall.ENETDOWN:
			return true
		}
		if errno == syscall.EWOULDBLOCK {
			return true
		}
		// Windows Winsock transient UDP receive errors (raw syscall.Errno codes do not overlap POSIX errnos).
		switch uintptr(errno) {
		case 1234, // ERROR_PORT_UNREACHABLE
			10004, // WSAEINTR
			10035, // WSAEWOULDBLOCK
			10040, // WSAEMSGSIZE
			10050, // WSAENETDOWN
			10051, // WSAENETUNREACH
			10052, // WSAENETRESET
			10053, // WSAECONNABORTED
			10054, // WSAECONNRESET
			10055, // WSAENOBUFS
			10060, // WSAETIMEDOUT
			10061, // WSAECONNREFUSED
			10064, // WSAEHOSTDOWN
			10065: // WSAEHOSTUNREACH
			return true
		}
	}
	return false
}

func (s *SharedPacketSocket) sleepWhileOpen(d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-s.closedCh:
		return false
	case <-timer.C:
		return !s.closed.Load()
	}
}

func (s *SharedPacketSocket) readLoop() {
	defer s.wg.Done()
	buf := make([]byte, maxDatagramReadBytes)
	consecutiveTransient := 0
	consecutiveFatal := 0
	for {
		n, from, err := s.raw.ReadFrom(buf)
		if err != nil {
			if s.closed.Load() || isClosedPacketReadError(err) {
				return
			}
			if isTransientPacketReadError(err) {
				consecutiveFatal = 0
				consecutiveTransient++
				if s.logger != nil {
					if emit, sup := s.readErrLogLimit.Allow(time.Now()); emit {
						s.logger.Warn("transient read error on shared packet socket; continuing",
							"err", err,
							"suppressed", sup)
					}
				}
				if consecutiveTransient > maxImmediateTransientReadErrors {
					if !s.sleepWhileOpen(transientReadSpinBackoff) {
						return
					}
				}
				continue
			}

			consecutiveTransient = 0
			consecutiveFatal++
			if consecutiveFatal >= maxConsecutiveFatalReadErrors {
				if s.logger != nil {
					s.logger.Error("shared packet socket read loop terminated unexpectedly",
						"err", err,
						"consecutive_errors", consecutiveFatal)
				}
				return
			}
			if s.logger != nil {
				if emit, sup := s.readErrLogLimit.Allow(time.Now()); emit {
					s.logger.Warn("read error on shared packet socket; retrying",
						"err", err,
						"consecutive_errors", consecutiveFatal,
						"suppressed", sup)
				}
			}
			if !s.sleepWhileOpen(fatalReadRetryBackoff) {
				return
			}
			continue
		}
		consecutiveTransient = 0
		consecutiveFatal = 0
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
				if emit, sup := s.unmatchedLogLimit.Allow(time.Now()); emit {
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
		if emit, sup := sub.parent.overflowLogLimit.Allow(time.Now()); emit {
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
