package events

import (
	"sync"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

const subscriberQueueSize = 256

type subscription struct {
	id     uint64
	netID  model.NetworkID
	types  map[contract.EventType]bool
	ch     chan contract.RuntimeEvent
	closed bool
}

// EventBus is a thread-safe, process-wide publish/subscribe runtime event bus.
type EventBus struct {
	mu     sync.RWMutex
	closed bool
	nextID uint64
	subs   map[uint64]*subscription
}

// NewBus creates a new EventBus.
func NewBus() *EventBus {
	return &EventBus{
		subs: make(map[uint64]*subscription),
	}
}

// Publish delivers ev to all matching subscribers without blocking.
// If a subscriber's bounded queue is full, the oldest queued event is dropped.
func (b *EventBus) Publish(ev contract.RuntimeEvent) {
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}

	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.closed {
		return
	}

	for _, sub := range b.subs {
		if sub.closed {
			continue
		}
		if sub.netID != "" && sub.netID != ev.Network {
			continue
		}
		if len(sub.types) > 0 && !sub.types[ev.Type] {
			continue
		}
		select {
		case sub.ch <- ev:
		default:
			// Drop oldest event to make room for the newest one.
			select {
			case <-sub.ch:
			default:
			}
			select {
			case sub.ch <- ev:
			default:
			}
		}
	}
}

// Subscribe registers a listener filtered by netID (empty = all networks) and
// types (empty = all event types). The returned unsubscribe function is idempotent.
func (b *EventBus) Subscribe(netID model.NetworkID, types ...contract.EventType) (<-chan contract.RuntimeEvent, func()) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		ch := make(chan contract.RuntimeEvent)
		close(ch)
		return ch, func() {}
	}

	b.nextID++
	id := b.nextID
	var typeSet map[contract.EventType]bool
	if len(types) > 0 {
		typeSet = make(map[contract.EventType]bool, len(types))
		for _, t := range types {
			typeSet[t] = true
		}
	}
	sub := &subscription{
		id:    id,
		netID: netID,
		types: typeSet,
		ch:    make(chan contract.RuntimeEvent, subscriberQueueSize),
	}
	b.subs[id] = sub

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			if s, ok := b.subs[id]; ok {
				delete(b.subs, id)
				if !s.closed {
					s.closed = true
					close(s.ch)
				}
			}
		})
	}
	return sub.ch, unsub
}

// Close shuts down the EventBus and closes all active subscriber channels.
func (b *EventBus) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return
	}
	b.closed = true
	for id, sub := range b.subs {
		delete(b.subs, id)
		if !sub.closed {
			sub.closed = true
			close(sub.ch)
		}
	}
}
