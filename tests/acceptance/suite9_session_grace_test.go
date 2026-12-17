package acceptance_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/runtime"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/internal/testsim"
	"ConnectWithMe/plugins/mux/multipath"
	"ConnectWithMe/plugins/path/hysteresis"
)

func newGraceMuxConfig(suspect, dead time.Duration) *multipath.Config {
	cfg := multipath.NewConfig()
	cfg.ProbeWarmupInterval = schema.Duration(50 * time.Millisecond)
	cfg.ProbeWarmupCount = 3
	cfg.ProbeInterval = schema.Duration(200 * time.Millisecond)
	cfg.LinkSuspectTimeout = schema.Duration(suspect)
	cfg.LinkDeadTimeout = schema.Duration(dead)
	return cfg
}

func waitForSessionEvent(t *testing.T, ctx context.Context, ch <-chan contract.RuntimeEvent, want contract.EventType) contract.RuntimeEvent {
	t.Helper()
	for {
		select {
		case ev := <-ch:
			if ev.Type == want {
				return ev
			}
		case <-ctx.Done():
			t.Fatalf("timed out waiting for event %s", want)
			return contract.RuntimeEvent{}
		}
	}
}

func TestSuite9_SessionGraceRecoveryWithinGrace(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Verify default 60s SessionIdleGrace wiring in both NetworkRuntime and config defaults.
	defaultRT := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{ID: "default-grace-check"})
	if defaultRT.SessionIdleGrace != 60*time.Second {
		t.Fatalf("default NetworkRuntime.SessionIdleGrace = %v, want 60s", defaultRT.SessionIdleGrace)
	}
	if defConn := config.DefaultConnectionConfig(); defConn.SessionIdleGrace.AsDuration() != 60*time.Second {
		t.Fatalf("DefaultConnectionConfig().SessionIdleGrace = %v, want 60s", defConn.SessionIdleGrace.AsDuration())
	}

	const grace = 1500 * time.Millisecond
	muxCfg := newGraceMuxConfig(150*time.Millisecond, 400*time.Millisecond)
	pathCfg := hysteresis.NewConfig()
	pathCfg.MinProbeSamples = 2

	hostRT, cliRT, hostID, _, cleanup := newMultipathPair(t, muxCfg, pathCfg, grace)
	defer cleanup()

	cliEvCh, unsubCli := cliRT.Host.SubscribeEvents(
		contract.EventSessionUp,
		contract.EventSessionOrphaned,
		contract.EventSessionDown,
	)
	defer unsubCli()
	hostEvCh, unsubHost := hostRT.Host.SubscribeEvents(
		contract.EventSessionUp,
		contract.EventSessionOrphaned,
		contract.EventSessionDown,
	)
	defer unsubHost()

	part1 := make([]byte, 256*1024)
	part2 := make([]byte, 256*1024)
	_, _ = rand.Read(part1)
	_, _ = rand.Read(part2)
	fullPayload := append(append([]byte(nil), part1...), part2...)
	wantSHA := sha256.Sum256(fullPayload)

	part1Received := make(chan struct{})
	type rxRes struct {
		n    int
		hash [32]byte
		err  error
	}
	hostRxDone := make(chan rxRes, 1)

	if _, err := hostRT.Host.PublishService(model.ServiceDescriptor{
		ServiceID: "svc.suite9.grace",
		Kind:      "test.stream",
		Delivery:  model.DeliveryReliableOrdered,
	}, nil, func(_ context.Context, ch contract.Channel) {
		st, err := ch.AsStream()
		if err != nil {
			hostRxDone <- rxRes{err: err}
			return
		}
		var received []byte
		buf := make([]byte, 32*1024)
		var once sync.Once
		for {
			n, rErr := st.Read(buf)
			if n > 0 {
				received = append(received, buf[:n]...)
				if len(received) >= len(part1) {
					once.Do(func() { close(part1Received) })
				}
			}
			if rErr == io.EOF {
				hostRxDone <- rxRes{n: len(received), hash: sha256.Sum256(received)}
				_ = st.Close()
				return
			}
			if rErr != nil {
				hostRxDone <- rxRes{n: len(received), err: rErr}
				return
			}
		}
	}); err != nil {
		t.Fatalf("PublishService: %v", err)
	}

	// Link 1 (SimStream)
	stats1 := &testsim.Stats{}
	prof1 := testsim.NewAtomicStreamProfile(testsim.StreamProfile{BaseLatency: 5 * time.Millisecond})
	l1Out, l1In := testsim.NewSimStreamRawLinkPair(testsim.SimStreamLinkConfig{
		Clock:       testsim.RealClock(),
		Seed:        901,
		Stats:       stats1,
		SourceID:    "sim.stream.1",
		ClientToSrv: prof1,
		SrvToClient: prof1,
	})

	accept1Ch := make(chan acceptResult, 1)
	go func() {
		pl, sess, err := hostRT.AcceptInbound(ctx, l1In, nil, nil)
		accept1Ch <- acceptResult{pl: pl, sess: sess, err: err}
	}()

	_, cliSess, err := cliRT.EstablishOutbound(ctx, hostID.NodeID, "grace-l1", l1Out, nil, "")
	if err != nil {
		t.Fatalf("EstablishOutbound Link 1: %v", err)
	}
	res1 := <-accept1Ch
	if res1.err != nil {
		t.Fatalf("AcceptInbound Link 1: %v", res1.err)
	}
	hostSess := res1.sess
	waitForSessionEvent(t, ctx, cliEvCh, contract.EventSessionUp)
	waitForSessionEvent(t, ctx, hostEvCh, contract.EventSessionUp)

	ch, err := cliSess.Mux.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   hostID.NodeID,
		ServiceID:    "svc.suite9.grace",
		Delivery:     model.DeliveryReliableOrdered,
		PayloadProto: model.ProtoRawBytes,
	})
	if err != nil {
		t.Fatalf("OpenChannel: %v", err)
	}
	st, err := ch.AsStream()
	if err != nil {
		t.Fatalf("AsStream: %v", err)
	}

	// Send Part 1 and confirm Host received it.
	if _, err := st.Write(part1); err != nil {
		t.Fatalf("Write part1: %v", err)
	}
	select {
	case <-part1Received:
	case <-ctx.Done():
		t.Fatal("timed out waiting for Host to receive Part 1")
	}

	// Blackhole ALL links so both sides enter SessionOrphaned.
	prof1.Set(testsim.StreamProfile{Blackhole: true})
	waitForSessionEvent(t, ctx, cliEvCh, contract.EventSessionOrphaned)
	waitForSessionEvent(t, ctx, hostEvCh, contract.EventSessionOrphaned)
	orphanedAt := time.Now()

	// Stay orphaned for 400ms (< SessionIdleGrace 1500ms) and verify Orphaned state & open channel.
	time.Sleep(400 * time.Millisecond)

	if got := cliSess.SnapshotInfo().State; got != contract.SessionOrphaned {
		t.Fatalf("cli session state = %v, want SessionOrphaned", got)
	}
	if got := hostSess.SnapshotInfo().State; got != contract.SessionOrphaned {
		t.Fatalf("host session state = %v, want SessionOrphaned", got)
	}

	// Attach a new link via bind_session before grace expires.
	stats2 := &testsim.Stats{}
	prof2 := testsim.NewAtomicStreamProfile(testsim.StreamProfile{BaseLatency: 5 * time.Millisecond})
	l2Out, l2In := testsim.NewSimStreamRawLinkPair(testsim.SimStreamLinkConfig{
		Clock:       testsim.RealClock(),
		Seed:        902,
		Stats:       stats2,
		SourceID:    "sim.stream.2",
		ClientToSrv: prof2,
		SrvToClient: prof2,
	})

	accept2Ch := make(chan acceptResult, 1)
	go func() {
		pl, sess, err := hostRT.AcceptInbound(ctx, l2In, nil, nil)
		accept2Ch <- acceptResult{pl: pl, sess: sess, err: err}
	}()

	_, cliSess2, err := cliRT.EstablishOutbound(ctx, hostID.NodeID, "grace-l2", l2Out, nil, "")
	if err != nil {
		t.Fatalf("EstablishOutbound recovery Link 2: %v", err)
	}
	res2 := <-accept2Ch
	if res2.err != nil {
		t.Fatalf("AcceptInbound recovery Link 2: %v", res2.err)
	}
	if cliSess2.SessionID != cliSess.SessionID || res2.sess.SessionID != hostSess.SessionID {
		t.Fatalf("recovery did not preserve SessionID via bind_session: cli(%s vs %s) host(%s vs %s)",
			cliSess2.SessionID, cliSess.SessionID, res2.sess.SessionID, hostSess.SessionID)
	}

	waitForSessionEvent(t, ctx, cliEvCh, contract.EventSessionUp)
	waitForSessionEvent(t, ctx, hostEvCh, contract.EventSessionUp)

	if got := cliSess.SnapshotInfo().State; got != contract.SessionActive {
		t.Fatalf("cli session state after recovery = %v, want SessionActive", got)
	}
	if got := hostSess.SnapshotInfo().State; got != contract.SessionActive {
		t.Fatalf("host session state after recovery = %v, want SessionActive", got)
	}

	// Send Part 2 and close write; verify full payload + SHA-256 intact across Orphaned->Active transition.
	if _, err := st.Write(part2); err != nil {
		t.Fatalf("Write part2 after recovery: %v", err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}

	rx := <-hostRxDone
	if rx.err != nil {
		t.Fatalf("host ReadAll: %v", rx.err)
	}
	if rx.n != len(fullPayload) || rx.hash != wantSHA {
		t.Fatalf("recovered payload mismatch: n=%d want=%d", rx.n, len(fullPayload))
	}

	// Wait past the original orphan grace deadline (orphanedAt + 1500ms) and ensure session stays active.
	if rem := time.Until(orphanedAt.Add(grace + 200*time.Millisecond)); rem > 0 {
		time.Sleep(rem)
	}
	if cliRT.GetSession(hostID.NodeID) == nil || hostRT.GetSession(cliRT.Auth.LocalIdentity().NodeID) == nil {
		t.Fatal("recovered session expired unexpectedly past original grace deadline")
	}
	select {
	case ev := <-cliEvCh:
		if ev.Type == contract.EventSessionDown {
			t.Fatalf("unexpected EventSessionDown after recovery: %+v", ev)
		}
	default:
	}
}

func TestSuite9_SessionGraceExpiryAndReestablish(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	const grace = 600 * time.Millisecond
	muxCfg := newGraceMuxConfig(120*time.Millisecond, 350*time.Millisecond)
	pathCfg := hysteresis.NewConfig()
	pathCfg.MinProbeSamples = 2

	hostRT, cliRT, hostID, cliID, cleanup := newMultipathPair(t, muxCfg, pathCfg, grace)
	defer cleanup()

	cliEvCh, unsubCli := cliRT.Host.SubscribeEvents(
		contract.EventSessionUp,
		contract.EventSessionOrphaned,
		contract.EventSessionDown,
	)
	defer unsubCli()
	hostEvCh, unsubHost := hostRT.Host.SubscribeEvents(
		contract.EventSessionUp,
		contract.EventSessionOrphaned,
		contract.EventSessionDown,
	)
	defer unsubHost()

	hostChanErrCh := make(chan error, 2)
	hostMsgCh := make(chan string, 4)

	if _, err := hostRT.Host.PublishService(model.ServiceDescriptor{
		ServiceID: "svc.suite9.expiry",
		Kind:      "test.stream",
		Delivery:  model.DeliveryReliableOrdered,
	}, nil, func(_ context.Context, ch contract.Channel) {
		st, err := ch.AsStream()
		if err != nil {
			hostChanErrCh <- err
			return
		}
		buf := make([]byte, 1024)
		for {
			n, rErr := st.Read(buf)
			if n > 0 {
				hostMsgCh <- string(buf[:n])
			}
			if rErr != nil {
				hostChanErrCh <- rErr
				return
			}
		}
	}); err != nil {
		t.Fatalf("PublishService: %v", err)
	}

	stats1 := &testsim.Stats{}
	prof1 := testsim.NewAtomicStreamProfile(testsim.StreamProfile{BaseLatency: 5 * time.Millisecond})
	l1Out, l1In := testsim.NewSimStreamRawLinkPair(testsim.SimStreamLinkConfig{
		Clock:       testsim.RealClock(),
		Seed:        903,
		Stats:       stats1,
		SourceID:    "sim.stream.exp1",
		ClientToSrv: prof1,
		SrvToClient: prof1,
	})

	accept1Ch := make(chan acceptResult, 1)
	go func() {
		pl, sess, err := hostRT.AcceptInbound(ctx, l1In, nil, nil)
		accept1Ch <- acceptResult{pl: pl, sess: sess, err: err}
	}()

	_, oldCliSess, err := cliRT.EstablishOutbound(ctx, hostID.NodeID, "exp-l1", l1Out, nil, "")
	if err != nil {
		t.Fatalf("EstablishOutbound #1: %v", err)
	}
	res1 := <-accept1Ch
	if res1.err != nil {
		t.Fatalf("AcceptInbound #1: %v", res1.err)
	}
	oldSID := oldCliSess.SessionID
	waitForSessionEvent(t, ctx, cliEvCh, contract.EventSessionUp)
	waitForSessionEvent(t, ctx, hostEvCh, contract.EventSessionUp)

	chOld, err := oldCliSess.Mux.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   hostID.NodeID,
		ServiceID:    "svc.suite9.expiry",
		Delivery:     model.DeliveryReliableOrdered,
		PayloadProto: model.ProtoRawBytes,
	})
	if err != nil {
		t.Fatalf("OpenChannel old: %v", err)
	}
	stOld, err := chOld.AsStream()
	if err != nil {
		t.Fatalf("AsStream old: %v", err)
	}

	if _, err := stOld.Write([]byte("before-expiry")); err != nil {
		t.Fatalf("Write before-expiry: %v", err)
	}
	select {
	case msg := <-hostMsgCh:
		if msg != "before-expiry" {
			t.Fatalf("host got %q, want before-expiry", msg)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for initial message")
	}

	// Blackhole ALL links -> SessionOrphaned, then wait > SessionIdleGrace -> SessionClosed.
	prof1.Set(testsim.StreamProfile{Blackhole: true})
	waitForSessionEvent(t, ctx, cliEvCh, contract.EventSessionOrphaned)
	waitForSessionEvent(t, ctx, hostEvCh, contract.EventSessionOrphaned)

	waitForSessionEvent(t, ctx, cliEvCh, contract.EventSessionDown)
	waitForSessionEvent(t, ctx, hostEvCh, contract.EventSessionDown)

	if cliRT.GetSession(hostID.NodeID) != nil || len(cliRT.Sessions()) != 0 {
		t.Fatal("expected client session to be closed and evicted after SessionIdleGrace expiry")
	}
	if hostRT.GetSession(cliID.NodeID) != nil || len(hostRT.Sessions()) != 0 {
		t.Fatal("expected host session to be closed and evicted after SessionIdleGrace expiry")
	}

	// Open channels on both sides must return reset/closed error after session_closed (code 6).
	var readBuf [64]byte
	if _, err := stOld.Read(readBuf[:]); err == nil {
		t.Fatal("expected client stOld.Read to fail after SessionClosed")
	}
	if _, err := stOld.Write([]byte("after-expiry")); err == nil {
		t.Fatal("expected client stOld.Write to fail after SessionClosed")
	}
	select {
	case hErr := <-hostChanErrCh:
		if hErr == nil {
			t.Fatal("expected non-nil error on host channel after SessionClosed")
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for host channel reset after SessionClosed")
	}

	// Fresh new_session re-establishment must succeed cleanly with a brand new SessionID.
	stats2 := &testsim.Stats{}
	prof2 := testsim.NewAtomicStreamProfile(testsim.StreamProfile{BaseLatency: 5 * time.Millisecond})
	l2Out, l2In := testsim.NewSimStreamRawLinkPair(testsim.SimStreamLinkConfig{
		Clock:       testsim.RealClock(),
		Seed:        904,
		Stats:       stats2,
		SourceID:    "sim.stream.exp2",
		ClientToSrv: prof2,
		SrvToClient: prof2,
	})

	accept2Ch := make(chan acceptResult, 1)
	go func() {
		pl, sess, err := hostRT.AcceptInbound(ctx, l2In, nil, nil)
		accept2Ch <- acceptResult{pl: pl, sess: sess, err: err}
	}()

	_, newCliSess, err := cliRT.EstablishOutbound(ctx, hostID.NodeID, "exp-l2", l2Out, nil, "")
	if err != nil {
		t.Fatalf("EstablishOutbound new_session after expiry: %v", err)
	}
	res2 := <-accept2Ch
	if res2.err != nil {
		t.Fatalf("AcceptInbound new_session after expiry: %v", res2.err)
	}
	if newCliSess.SessionID == oldSID {
		t.Fatalf("expected new SessionID after grace expiry, got same %s", newCliSess.SessionID)
	}

	chNew, err := newCliSess.Mux.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   hostID.NodeID,
		ServiceID:    "svc.suite9.expiry",
		Delivery:     model.DeliveryReliableOrdered,
		PayloadProto: model.ProtoRawBytes,
	})
	if err != nil {
		t.Fatalf("OpenChannel on re-established session: %v", err)
	}
	stNew, err := chNew.AsStream()
	if err != nil {
		t.Fatalf("AsStream new: %v", err)
	}
	if _, err := stNew.Write([]byte("fresh-session-ok")); err != nil {
		t.Fatalf("Write on re-established session: %v", err)
	}
	_ = stNew.CloseWrite()

	select {
	case msg := <-hostMsgCh:
		if msg != "fresh-session-ok" {
			t.Fatalf("host got %q, want fresh-session-ok", msg)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for message on re-established session")
	}
}
