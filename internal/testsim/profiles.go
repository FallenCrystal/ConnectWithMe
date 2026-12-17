package testsim

import (
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
)

// PacketProfile simulates impairment on a datagram link (UDP, proxied UDP).
type PacketProfile struct {
	BaseLatency   time.Duration
	Jitter        time.Duration
	DropRate      float64 // Probability of random packet drop [0,1]
	ReorderRate   float64
	DuplicateRate float64
	MaxDatagram   int   // Packets larger than this are dropped (MTU blackhole); 0 = unlimited
	BandwidthBps  int64 // 0 = unlimited; tail-drop when queue exceeds BDP*2
	Blackhole     bool  // When true, silently drop all packets
	RebindSource  bool  // When true, change source address on the next packet (NAT rebinding)
}

// StreamProfile simulates impairment on an ordered stream link (TCP, WS).
// Stream links never drop frames; they only delay, pace, stall, or blackhole.
type StreamProfile struct {
	BaseLatency  time.Duration
	Jitter       time.Duration
	StallProb    float64       // Probability of triggering a head-of-line stall per write/frame
	StallFor     time.Duration // Duration of each stall
	BandwidthBps int64         // 0 = unlimited
	Blackhole    bool          // When true, stop delivering data without closing the connection
}

// AtomicPacketProfile provides lock-free atomic reads and updates of a PacketProfile mid-test.
type AtomicPacketProfile struct {
	v atomic.Pointer[PacketProfile]
}

// NewAtomicPacketProfile creates an AtomicPacketProfile initialized to p.
func NewAtomicPacketProfile(p PacketProfile) *AtomicPacketProfile {
	ap := &AtomicPacketProfile{}
	ap.Set(p)
	return ap
}

// Get returns a snapshot of the current PacketProfile.
func (a *AtomicPacketProfile) Get() PacketProfile {
	if a == nil {
		return PacketProfile{}
	}
	p := a.v.Load()
	if p == nil {
		return PacketProfile{}
	}
	return *p
}

// Set atomically replaces the PacketProfile.
func (a *AtomicPacketProfile) Set(p PacketProfile) {
	cp := p
	a.v.Store(&cp)
}

// Update atomically updates the PacketProfile using fn.
func (a *AtomicPacketProfile) Update(fn func(*PacketProfile)) {
	for {
		oldPtr := a.v.Load()
		var next PacketProfile
		if oldPtr != nil {
			next = *oldPtr
		}
		fn(&next)
		if a.v.CompareAndSwap(oldPtr, &next) {
			return
		}
	}
}

// ConsumeRebindSource atomically checks and clears RebindSource, returning its previous value.
func (a *AtomicPacketProfile) ConsumeRebindSource() bool {
	if a == nil {
		return false
	}
	for {
		oldPtr := a.v.Load()
		if oldPtr == nil || !oldPtr.RebindSource {
			return false
		}
		next := *oldPtr
		next.RebindSource = false
		if a.v.CompareAndSwap(oldPtr, &next) {
			return true
		}
	}
}

// AtomicStreamProfile provides lock-free atomic reads and updates of a StreamProfile mid-test.
type AtomicStreamProfile struct {
	v      atomic.Pointer[StreamProfile]
	mu     sync.Mutex
	onChg  []chan struct{}
}

// NewAtomicStreamProfile creates an AtomicStreamProfile initialized to p.
func NewAtomicStreamProfile(p StreamProfile) *AtomicStreamProfile {
	as := &AtomicStreamProfile{}
	as.Set(p)
	return as
}

// Get returns a snapshot of the current StreamProfile.
func (a *AtomicStreamProfile) Get() StreamProfile {
	if a == nil {
		return StreamProfile{}
	}
	p := a.v.Load()
	if p == nil {
		return StreamProfile{}
	}
	return *p
}

// Set atomically replaces the StreamProfile.
func (a *AtomicStreamProfile) Set(p StreamProfile) {
	cp := p
	a.v.Store(&cp)
	a.broadcast()
}

// Update atomically updates the StreamProfile using fn.
func (a *AtomicStreamProfile) Update(fn func(*StreamProfile)) {
	for {
		oldPtr := a.v.Load()
		var next StreamProfile
		if oldPtr != nil {
			next = *oldPtr
		}
		fn(&next)
		if a.v.CompareAndSwap(oldPtr, &next) {
			a.broadcast()
			return
		}
	}
}

func (a *AtomicStreamProfile) subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	a.mu.Lock()
	a.onChg = append(a.onChg, ch)
	a.mu.Unlock()
	return ch, func() {
		a.mu.Lock()
		for i, c := range a.onChg {
			if c == ch {
				a.onChg = append(a.onChg[:i], a.onChg[i+1:]...)
				break
			}
		}
		a.mu.Unlock()
	}
}

func (a *AtomicStreamProfile) broadcast() {
	a.mu.Lock()
	for _, ch := range a.onChg {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	a.mu.Unlock()
}

// Stats tracks deterministic simulator traffic and drop counters.
type Stats struct {
	PacketsSent             atomic.Int64
	PacketsDelivered        atomic.Int64
	PacketsDropped          atomic.Int64
	PacketsDroppedMTU       atomic.Int64
	PacketsDroppedRate      atomic.Int64
	PacketsDroppedQueue     atomic.Int64
	PacketsDroppedBlackhole atomic.Int64
	PacketsDuplicated       atomic.Int64
	PacketsReordered        atomic.Int64
	PacketBytesSent         atomic.Int64
	PacketBytesDelivered    atomic.Int64
	PacketBytesDropped      atomic.Int64

	StreamWrites         atomic.Int64
	StreamBytesSent      atomic.Int64
	StreamBytesDelivered atomic.Int64
	StreamStalls         atomic.Int64
}

// StatsSnapshot is a plain-value copy of Stats.
type StatsSnapshot struct {
	PacketsSent             int64
	PacketsDelivered        int64
	PacketsDropped          int64
	PacketsDroppedMTU       int64
	PacketsDroppedRate      int64
	PacketsDroppedQueue     int64
	PacketsDroppedBlackhole int64
	PacketsDuplicated       int64
	PacketsReordered        int64
	PacketBytesSent         int64
	PacketBytesDelivered    int64
	PacketBytesDropped      int64

	StreamWrites         int64
	StreamBytesSent      int64
	StreamBytesDelivered int64
	StreamStalls         int64
}

// Snapshot returns an atomic-loaded snapshot of all counters.
func (s *Stats) Snapshot() StatsSnapshot {
	return StatsSnapshot{
		PacketsSent:             s.PacketsSent.Load(),
		PacketsDelivered:        s.PacketsDelivered.Load(),
		PacketsDropped:          s.PacketsDropped.Load(),
		PacketsDroppedMTU:       s.PacketsDroppedMTU.Load(),
		PacketsDroppedRate:      s.PacketsDroppedRate.Load(),
		PacketsDroppedQueue:     s.PacketsDroppedQueue.Load(),
		PacketsDroppedBlackhole: s.PacketsDroppedBlackhole.Load(),
		PacketsDuplicated:       s.PacketsDuplicated.Load(),
		PacketsReordered:        s.PacketsReordered.Load(),
		PacketBytesSent:         s.PacketBytesSent.Load(),
		PacketBytesDelivered:    s.PacketBytesDelivered.Load(),
		PacketBytesDropped:      s.PacketBytesDropped.Load(),
		StreamWrites:            s.StreamWrites.Load(),
		StreamBytesSent:         s.StreamBytesSent.Load(),
		StreamBytesDelivered:    s.StreamBytesDelivered.Load(),
		StreamStalls:            s.StreamStalls.Load(),
	}
}

type detRand struct {
	mu  sync.Mutex
	rng *rand.Rand
}

func newDetRand(seed uint64) *detRand {
	if seed == 0 {
		seed = 0x43574d53494d0001
	}
	return &detRand{
		rng: rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)),
	}
}

func (r *detRand) float64() float64 {
	r.mu.Lock()
	v := r.rng.Float64()
	r.mu.Unlock()
	return v
}

func (r *detRand) jitterDelay(base, jitter time.Duration) time.Duration {
	if jitter <= 0 {
		if base < 0 {
			return 0
		}
		return base
	}
	r.mu.Lock()
	delta := time.Duration(r.rng.Int64N(int64(jitter)*2+1)) - jitter
	r.mu.Unlock()
	d := base + delta
	if d < 0 {
		return 0
	}
	return d
}
