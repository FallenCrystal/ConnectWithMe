package events_test

import (
	"bytes"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/events"
	"ConnectWithMe/core/model"
)

func TestEventBus_FilterByNetworkAndType(t *testing.T) {
	bus := events.NewBus()
	defer bus.Close()

	allCh, unsubAll := bus.Subscribe("")
	defer unsubAll()

	net1Ch, unsubNet1 := bus.Subscribe("net1")
	defer unsubNet1()

	net1LinkCh, unsubNet1Link := bus.Subscribe("net1", contract.EventLinkUp, contract.EventLinkDown)
	defer unsubNet1Link()

	allLinkCh, unsubAllLink := bus.Subscribe("", contract.EventLinkUp)
	defer unsubAllLink()

	fixedTime := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

	bus.Publish(contract.RuntimeEvent{
		Type:    contract.EventSessionUp,
		Network: "net1",
		Peer:    "n_a",
	})
	bus.Publish(contract.RuntimeEvent{
		Type:    contract.EventLinkUp,
		Time:    fixedTime,
		Network: "net1",
		LinkID:  7,
	})
	bus.Publish(contract.RuntimeEvent{
		Type:    contract.EventLinkUp,
		Network: "net2",
		LinkID:  9,
	})
	bus.Publish(contract.RuntimeEvent{
		Type:    contract.EventLinkDown,
		Network: "net1",
		LinkID:  7,
	})

	// allCh receives all 4 events; zero Time auto-populated, non-zero preserved.
	for i := 0; i < 4; i++ {
		ev := <-allCh
		if ev.Time.IsZero() {
			t.Fatalf("event %d Time was zero", i)
		}
		if i == 1 && !ev.Time.Equal(fixedTime) {
			t.Fatalf("explicit Time overwritten: got %v, want %v", ev.Time, fixedTime)
		}
	}

	// net1Ch receives 3 events (session.up, link.up, link.down on net1).
	var net1Types []contract.EventType
	for i := 0; i < 3; i++ {
		ev := <-net1Ch
		if ev.Network != "net1" {
			t.Fatalf("net1Ch got event for network %q", ev.Network)
		}
		net1Types = append(net1Types, ev.Type)
	}
	if len(net1Types) != 3 || net1Types[0] != contract.EventSessionUp || net1Types[1] != contract.EventLinkUp || net1Types[2] != contract.EventLinkDown {
		t.Fatalf("net1Ch unexpected events: %v", net1Types)
	}
	select {
	case extra := <-net1Ch:
		t.Fatalf("net1Ch received unexpected extra event: %+v", extra)
	default:
	}

	// net1LinkCh receives 2 events (link.up, link.down on net1).
	ev1 := <-net1LinkCh
	ev2 := <-net1LinkCh
	if ev1.Type != contract.EventLinkUp || ev2.Type != contract.EventLinkDown || ev1.Network != "net1" || ev2.Network != "net1" {
		t.Fatalf("net1LinkCh mismatch: %+v, %+v", ev1, ev2)
	}
	select {
	case extra := <-net1LinkCh:
		t.Fatalf("net1LinkCh unexpected extra event: %+v", extra)
	default:
	}

	// allLinkCh receives 2 link.up events (net1 and net2).
	a1 := <-allLinkCh
	a2 := <-allLinkCh
	if a1.Network != "net1" || a2.Network != "net2" {
		t.Fatalf("allLinkCh mismatch: %+v, %+v", a1, a2)
	}
}

func TestEventBus_NonBlockingDropOldestOnFullSubscriber(t *testing.T) {
	bus := events.NewBus()
	defer bus.Close()

	slowCh, unsubSlow := bus.Subscribe("net1")
	defer unsubSlow()

	const total = 300
	const queueSize = 256

	// Publish 300 events without draining slowCh; Publish must not block.
	pubDone := make(chan struct{})
	go func() {
		defer close(pubDone)
		for i := 0; i < total; i++ {
			bus.Publish(contract.RuntimeEvent{
				Type:    contract.EventLinkState,
				Network: "net1",
				Data:    i,
			})
		}
	}()

	select {
	case <-pubDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Publish blocked on full subscriber")
	}

	// While slowCh is completely full (256 buffered), another subscriber must still
	// receive all subsequent events without being blocked or affected by slowCh.
	otherCh, unsubOther := bus.Subscribe("net1")
	defer unsubOther()

	const extra = 50
	for i := total; i < total+extra; i++ {
		bus.Publish(contract.RuntimeEvent{
			Type:    contract.EventLinkState,
			Network: "net1",
			Data:    i,
		})
	}
	for i := 0; i < extra; i++ {
		select {
		case ev := <-otherCh:
			if ev.Data.(int) != total+i {
				t.Fatalf("otherCh[%d] = %d, want %d", i, ev.Data.(int), total+i)
			}
		case <-time.After(time.Second):
			t.Fatalf("otherCh timed out at %d", i)
		}
	}

	// Drain slowCh: oldest 94 (0..93) dropped, newest 256 (94..349) preserved in order.
	const grandTotal = total + extra
	var slowReceived []int
	for {
		select {
		case ev := <-slowCh:
			slowReceived = append(slowReceived, ev.Data.(int))
		default:
			goto drained
		}
	}
drained:
	if len(slowReceived) != queueSize {
		t.Fatalf("slow subscriber buffered %d events, want %d", len(slowReceived), queueSize)
	}
	for idx, val := range slowReceived {
		want := (grandTotal - queueSize) + idx
		if val != want {
			t.Fatalf("slowCh[%d] = %d, want %d", idx, val, want)
		}
	}
}

func TestEventBus_IdempotentUnsubscribeAndClose(t *testing.T) {
	bus := events.NewBus()

	ch1, unsub1 := bus.Subscribe("net1")
	ch2, unsub2 := bus.Subscribe("")
	defer unsub2()

	// Idempotent unsubscribe closes ch1 and stops further deliveries.
	unsub1()
	unsub1()

	if _, ok := <-ch1; ok {
		t.Fatal("ch1 still open after unsubscribe")
	}

	bus.Publish(contract.RuntimeEvent{Type: contract.EventSessionUp, Network: "net1"})
	ev := <-ch2
	if ev.Type != contract.EventSessionUp {
		t.Fatalf("ch2 got %+v, want EventSessionUp", ev)
	}

	// Idempotent Close closes all remaining subscriber channels.
	bus.Close()
	bus.Close()

	if _, ok := <-ch2; ok {
		t.Fatal("ch2 still open after bus.Close()")
	}

	// Publish after Close is a safe no-op.
	bus.Publish(contract.RuntimeEvent{Type: contract.EventSessionDown, Network: "net1"})

	// Subscribe after Close returns a closed channel and safe no-op unsub.
	ch3, unsub3 := bus.Subscribe("net1")
	if _, ok := <-ch3; ok {
		t.Fatal("Subscribe after Close returned open channel")
	}
	unsub3()
	unsub3()
}

func TestEventBus_ConcurrentPublishSubscribeClose(t *testing.T) {
	bus := events.NewBus()
	var wg sync.WaitGroup

	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			net := model.NetworkID("net1")
			if id%2 == 1 {
				net = "net2"
			}
			ch, unsub := bus.Subscribe(net, contract.EventLinkUp, contract.EventSessionUp)
			defer unsub()
			for j := 0; j < 20; j++ {
				select {
				case _, ok := <-ch:
					if !ok {
						return
					}
				default:
				}
			}
		}(i)
	}

	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				bus.Publish(contract.RuntimeEvent{
					Type:    contract.EventLinkUp,
					Network: "net1",
					Data:    j,
				})
			}
		}(i)
	}

	time.Sleep(5 * time.Millisecond)
	bus.Close()
	wg.Wait()
}

func TestLoggers(t *testing.T) {
	var buf bytes.Buffer
	base := slog.New(slog.NewTextHandler(&buf, nil))

	nl := events.NetworkLogger(base, "net_a")
	nl.Info("net msg")

	pl := events.PluginLogger(base, "net_b", "transport.tcp", "in_0")
	pl.Info("plugin msg")

	out := buf.String()
	for _, want := range []string{
		"network_id=net_a",
		"network_id=net_b",
		"plugin_type=transport.tcp",
		"plugin_id=in_0",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("logger output missing %q:\n%s", want, out)
		}
	}

	// Nil base logger falls back to slog.Default() without panicking.
	if events.NetworkLogger(nil, "net_c") == nil {
		t.Fatal("NetworkLogger(nil) returned nil")
	}
	if events.PluginLogger(nil, "net_c", "auth.noise", "auth_0") == nil {
		t.Fatal("PluginLogger(nil) returned nil")
	}
}
