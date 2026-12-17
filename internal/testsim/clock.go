package testsim

import (
	"container/heap"
	"sync"
	"time"
)

// Clock abstracts time operations so tests can run against either a deterministic
// SimClock or wall-clock time.
type Clock interface {
	Now() time.Time
	After(d time.Duration) <-chan time.Time
	NewTimer(d time.Duration) *SimTimer
	NewTicker(d time.Duration) *SimTicker
}

type realClock struct{}

// RealClock returns a Clock backed by the standard time package.
func RealClock() Clock {
	return realClock{}
}

func (realClock) Now() time.Time {
	return time.Now()
}

func (realClock) After(d time.Duration) <-chan time.Time {
	return time.After(d)
}

func (realClock) NewTimer(d time.Duration) *SimTimer {
	rt := time.NewTimer(d)
	return &SimTimer{
		C:    rt.C,
		real: rt,
	}
}

func (realClock) NewTicker(d time.Duration) *SimTicker {
	rt := time.NewTicker(d)
	return &SimTicker{
		C:    rt.C,
		real: rt,
	}
}

// SimClock is a thread-safe deterministic virtual clock for testing time-sensitive state machines.
type SimClock struct {
	mu      sync.Mutex
	now     time.Time
	nextSeq uint64
	timers  timerHeap
}

// NewSimClock creates a SimClock initialized at start (or Unix epoch + 1000h if zero).
func NewSimClock(start time.Time) *SimClock {
	if start.IsZero() {
		start = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	c := &SimClock{now: start}
	heap.Init(&c.timers)
	return c
}

// Now returns the current virtual time.
func (c *SimClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// After waits for duration d on the virtual clock and sends the current virtual time on the returned channel.
func (c *SimClock) After(d time.Duration) <-chan time.Time {
	return c.NewTimer(d).C
}

// AfterFunc waits for duration d on the virtual clock and calls f in its own goroutine.
func (c *SimClock) AfterFunc(d time.Duration, f func()) *SimTimer {
	t := &SimTimer{
		clock: c,
		fn:    f,
	}
	c.schedule(t, d)
	return t
}

// NewTimer creates a new Timer that will send the virtual time on its channel after at least duration d.
func (c *SimClock) NewTimer(d time.Duration) *SimTimer {
	ch := make(chan time.Time, 1)
	t := &SimTimer{
		C:     ch,
		ch:    ch,
		clock: c,
	}
	c.schedule(t, d)
	return t
}

// NewTicker returns a new Ticker containing a channel that will send the virtual time every d.
// Panics if d <= 0.
func (c *SimClock) NewTicker(d time.Duration) *SimTicker {
	if d <= 0 {
		panic("testsim: non-positive interval for NewTicker")
	}
	ch := make(chan time.Time, 1)
	tk := &SimTicker{
		C:      ch,
		ch:     ch,
		clock:  c,
		period: d,
	}
	tk.timer = &SimTimer{
		clock:  c,
		ticker: tk,
	}
	c.schedule(tk.timer, d)
	return tk
}

func (c *SimClock) schedule(t *SimTimer, d time.Duration) {
	c.mu.Lock()
	if d <= 0 {
		d = 0
	}
	c.nextSeq++
	t.seq = c.nextSeq
	t.deadline = c.now.Add(d)
	t.active = true
	if t.index >= 0 && t.index < len(c.timers) && c.timers[t.index] == t {
		heap.Fix(&c.timers, t.index)
	} else {
		heap.Push(&c.timers, t)
	}
	if d == 0 {
		// Fire immediately while keeping heap ordering consistent.
		c.fireDueLocked(c.now)
	}
	c.mu.Unlock()
}

// Advance moves the virtual clock forward by d and fires all due timers in chronological order.
func (c *SimClock) Advance(d time.Duration) {
	if d < 0 {
		return
	}
	c.mu.Lock()
	target := c.now.Add(d)
	c.fireDueLocked(target)
	if target.After(c.now) {
		c.now = target
	}
	c.mu.Unlock()
}

// Set sets the virtual clock forward to target (no-op if target is not after Now).
func (c *SimClock) Set(target time.Time) {
	c.mu.Lock()
	if target.After(c.now) {
		c.fireDueLocked(target)
		if target.After(c.now) {
			c.now = target
		}
	}
	c.mu.Unlock()
}

func (c *SimClock) fireDueLocked(target time.Time) {
	for len(c.timers) > 0 {
		next := c.timers[0]
		if next.deadline.After(target) {
			break
		}
		heap.Pop(&c.timers)
		next.index = -1
		if !next.active {
			continue
		}
		if next.deadline.After(c.now) {
			c.now = next.deadline
		}
		fireTime := c.now

		if next.ticker != nil {
			tk := next.ticker
			if !tk.stopped {
				select {
				case tk.ch <- fireTime:
				default:
				}
				c.nextSeq++
				next.seq = c.nextSeq
				next.deadline = fireTime.Add(tk.period)
				next.active = true
				heap.Push(&c.timers, next)
			} else {
				next.active = false
			}
			continue
		}

		next.active = false
		if next.fn != nil {
			fn := next.fn
			c.mu.Unlock()
			fn()
			c.mu.Lock()
		} else if next.ch != nil {
			select {
			case next.ch <- fireTime:
			default:
			}
		}
	}
}

// SimTimer represents a single event timer on a SimClock (or real Clock).
type SimTimer struct {
	C <-chan time.Time

	real     *time.Timer
	ch       chan time.Time
	clock    *SimClock
	fn       func()
	ticker   *SimTicker
	deadline time.Time
	seq      uint64
	index    int
	active   bool
}

// Stop prevents the Timer from firing. Returns true if the call stops the timer,
// false if it has already expired or been stopped.
func (t *SimTimer) Stop() bool {
	if t.real != nil {
		return t.real.Stop()
	}
	t.clock.mu.Lock()
	defer t.clock.mu.Unlock()
	wasActive := t.active
	t.active = false
	if t.index >= 0 && t.index < len(t.clock.timers) && t.clock.timers[t.index] == t {
		heap.Remove(&t.clock.timers, t.index)
	}
	t.index = -1
	return wasActive
}

// Reset changes the timer to expire after duration d.
func (t *SimTimer) Reset(d time.Duration) bool {
	if t.real != nil {
		return t.real.Reset(d)
	}
	wasActive := t.Stop()
	t.clock.schedule(t, d)
	return wasActive
}

// SimTicker holds a channel that delivers ticks of a clock at intervals.
type SimTicker struct {
	C <-chan time.Time

	real    *time.Ticker
	ch      chan time.Time
	clock   *SimClock
	period  time.Duration
	timer   *SimTimer
	stopped bool
}

// Stop turns off a ticker.
func (tk *SimTicker) Stop() {
	if tk.real != nil {
		tk.real.Stop()
		return
	}
	tk.clock.mu.Lock()
	tk.stopped = true
	tk.clock.mu.Unlock()
	tk.timer.Stop()
}

// Reset stops a ticker and resets its period to the specified duration.
func (tk *SimTicker) Reset(d time.Duration) {
	if d <= 0 {
		panic("testsim: non-positive interval for Reset")
	}
	if tk.real != nil {
		tk.real.Reset(d)
		return
	}
	tk.clock.mu.Lock()
	tk.period = d
	tk.stopped = false
	tk.clock.mu.Unlock()
	tk.timer.Reset(d)
}

type timerHeap []*SimTimer

func (h timerHeap) Len() int { return len(h) }

func (h timerHeap) Less(i, j int) bool {
	if h[i].deadline.Equal(h[j].deadline) {
		return h[i].seq < h[j].seq
	}
	return h[i].deadline.Before(h[j].deadline)
}

func (h timerHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}

func (h *timerHeap) Push(x any) {
	t := x.(*SimTimer)
	t.index = len(*h)
	*h = append(*h, t)
}

func (h *timerHeap) Pop() any {
	old := *h
	n := len(old)
	t := old[n-1]
	old[n-1] = nil
	t.index = -1
	*h = old[:n-1]
	return t
}
