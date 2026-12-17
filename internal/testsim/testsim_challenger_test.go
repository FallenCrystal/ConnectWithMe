package testsim_test

import (
	"context"
	"io"
	"net/netip"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/model"
	"ConnectWithMe/internal/testsim"
)

// Repro Bug 6: SimClock.Advance must never move virtual time backwards when called
// re-entrantly from AfterFunc or concurrently from multiple goroutines.
func TestChallenger_SimClockAdvanceMonotonicity(t *testing.T) {
	t0 := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	clk := testsim.NewSimClock(t0)

	var insideAfter time.Time
	clk.AfterFunc(10*time.Millisecond, func() {
		clk.Advance(100 * time.Millisecond)
		insideAfter = clk.Now()
	})

	clk.Advance(50 * time.Millisecond)
	afterOuter := clk.Now()

	if afterOuter.Before(insideAfter) {
		t.Fatalf("SimClock.Now() moved backwards: insideAfter=%v afterOuter=%v", insideAfter, afterOuter)
	}
}

// Probe 3C-1: Concurrent SimClock Advance / NewTimer / NewTicker / Stop / Reset under -race.
func TestChallenger_SimClockConcurrentRaceAndMonotonic(t *testing.T) {
	t0 := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	clk := testsim.NewSimClock(t0)

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Goroutines advancing clock and checking monotonicity
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			prev := clk.Now()
			for j := 0; j < 100; j++ {
				clk.Advance(5 * time.Millisecond)
				cur := clk.Now()
				if cur.Before(prev) {
					t.Errorf("clock went backwards: %v < %v", cur, prev)
					return
				}
				prev = cur
			}
		}()
	}

	// Goroutines creating/stopping/resetting timers and tickers
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			tm := clk.NewTimer(10 * time.Millisecond)
			tk := clk.NewTicker(7 * time.Millisecond)
			defer tm.Stop()
			defer tk.Stop()
			for {
				select {
				case <-stop:
					return
				default:
					tm.Reset(time.Duration(id+1) * 3 * time.Millisecond)
					tk.Reset(time.Duration(id+1) * 4 * time.Millisecond)
					clk.AfterFunc(2*time.Millisecond, func() {
						_ = clk.Now()
					})
					select {
					case <-tm.C:
					default:
					}
					select {
					case <-tk.C:
					default:
					}
				}
			}
		}(i)
	}

	time.Sleep(25 * time.Millisecond)
	close(stop)
	wg.Wait()
}

// Probe 3C-2: PacketProfile and StreamProfile mid-flight atomic updates (Blackhole, ReorderRate, DuplicateRate).
func TestChallenger_MidFlightAtomicProfileUpdates(t *testing.T) {
	netw := testsim.NewSimNetwork(testsim.WithSeed(123))
	pktProf := testsim.NewAtomicPacketProfile(testsim.PacketProfile{
		BaseLatency: 2 * time.Millisecond,
	})
	strProf := testsim.NewAtomicStreamProfile(testsim.StreamProfile{
		BaseLatency: 2 * time.Millisecond,
	})

	obA := netw.NewOutbound("a", netip.MustParseAddr("10.0.0.1"))
	obA.SetPacketProfile(pktProf)
	obA.SetStreamProfile(strProf)
	obB := netw.NewOutbound("b", netip.MustParseAddr("10.0.0.2"))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sockA, err := obA.ListenPacket(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	defer sockA.Close()
	sockB, err := obB.ListenPacket(ctx, "10.0.0.2:17002")
	if err != nil {
		t.Fatal(err)
	}
	defer sockB.Close()
	dstB, _ := sockA.ResolveAddr(sockB.LocalEndpoint())

	ln, err := netw.ListenStream(netip.MustParseAddrPort("10.0.0.2:17003"), strProf)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cStream, _, _, err := obA.DialStream(ctx, model.EndpointDesc{Kind: model.EndpointKindIP, Value: ln.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	defer cStream.Close()
	sStream, _, _, err := ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer sStream.Close()

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Packet sender & receiver
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				_, _ = sockA.WriteTo([]byte("pkt"), dstB)
				time.Sleep(time.Millisecond)
			}
		}
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 64)
		for {
			_ = sockB.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			if _, _, err := sockB.ReadFrom(buf); err != nil {
				select {
				case <-stop:
					return
				default:
				}
			}
		}
	}()

	// Stream sender & receiver
	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_, _ = cStream.Write([]byte("abc"))
				time.Sleep(time.Millisecond)
			}
		}
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 64)
		for {
			_ = sStream.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			if _, err := sStream.Read(buf); err != nil {
				select {
				case <-stop:
					return
				default:
				}
			}
		}
	}()

	// Mid-flight atomic profile mutator
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 30; i++ {
			pktProf.Update(func(p *testsim.PacketProfile) {
				p.Blackhole = (i%3 == 0)
				p.ReorderRate = 0.5
				p.DuplicateRate = 0.5
			})
			strProf.Update(func(p *testsim.StreamProfile) {
				p.Blackhole = (i%4 == 0)
				p.StallProb = 0.2
				p.StallFor = 2 * time.Millisecond
			})
			time.Sleep(2 * time.Millisecond)
		}
		pktProf.Set(testsim.PacketProfile{})
		strProf.Set(testsim.StreamProfile{})
	}()

	time.Sleep(70 * time.Millisecond)
	close(stop)
	_ = sockA.Close()
	_ = sockB.Close()
	_ = cStream.Close()
	_ = sStream.Close()
	wg.Wait()

	st := netw.Stats().Snapshot()
	if st.PacketsDuplicated == 0 || st.PacketsReordered == 0 || st.PacketsDroppedBlackhole == 0 {
		t.Fatalf("expected non-zero duplicate/reorder/blackhole stats, got %+v", st)
	}
}

var _ = io.EOF
