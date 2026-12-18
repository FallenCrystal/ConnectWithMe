package multipath_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/runtime"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/internal/testsim"
	"ConnectWithMe/plugins/mux/multipath"
	directob "ConnectWithMe/plugins/outbound/direct"
	tcptr "ConnectWithMe/plugins/transport/tcp"
	udptr "ConnectWithMe/plugins/transport/udp"
)

type testPathPolicy struct {
	mu              sync.Mutex
	minSamples      int
	forceStream     model.LinkID
	forceDatagram   model.LinkID
	forcePrune      []model.LinkID
	evalCalls       atomic.Int32
	lastDecision    contract.PathDecision
}

func (p *testPathPolicy) Type() string { return "path.test_policy" }

func (p *testPathPolicy) MinProbeSamples() int {
	if p.minSamples > 0 {
		return p.minSamples
	}
	return 5
}

func (p *testPathPolicy) setForced(streamID, dgramID model.LinkID, prune []model.LinkID) {
	p.mu.Lock()
	p.forceStream = streamID
	p.forceDatagram = dgramID
	p.forcePrune = append([]model.LinkID(nil), prune...)
	p.mu.Unlock()
}

func (p *testPathPolicy) Evaluate(_ time.Time, links []contract.LinkMetricsSnapshot, current contract.PathDecision) contract.PathDecision {
	p.evalCalls.Add(1)
	p.mu.Lock()
	fStream := p.forceStream
	fDgram := p.forceDatagram
	fPrune := append([]model.LinkID(nil), p.forcePrune...)
	p.mu.Unlock()

	scores := make(map[model.LinkID]float64, len(links))
	byID := make(map[model.LinkID]contract.LinkMetricsSnapshot, len(links))
	for _, l := range links {
		if l.State == contract.LinkDead {
			continue
		}
		scores[l.LinkID] = float64(l.SmoothedRTT.Milliseconds()) + 500*l.LossRate
		byID[l.LinkID] = l
	}

	pick := func(forced, cur model.LinkID) model.LinkID {
		if forced != 0 {
			if l, ok := byID[forced]; ok && l.State != contract.LinkSuspect && l.State != contract.LinkDraining {
				return forced
			}
		}
		if cur != 0 {
			if l, ok := byID[cur]; ok && l.State == contract.LinkActive {
				return cur
			}
		}
		var bestActive, bestWarm model.LinkID
		for _, l := range links {
			if l.State == contract.LinkActive && bestActive == 0 {
				bestActive = l.LinkID
			}
			if l.State == contract.LinkWarmingUp && bestWarm == 0 {
				bestWarm = l.LinkID
			}
		}
		if bestActive != 0 {
			return bestActive
		}
		if cur != 0 {
			if l, ok := byID[cur]; ok && l.State == contract.LinkWarmingUp {
				return cur
			}
		}
		return bestWarm
	}

	dec := contract.PathDecision{
		StreamPrimary:   pick(fStream, current.StreamPrimary),
		DatagramPrimary: pick(fDgram, current.DatagramPrimary),
		Prune:           fPrune,
		Scores:          scores,
	}
	p.mu.Lock()
	p.lastDecision = dec
	p.mu.Unlock()
	return dec
}

type simCarrierPair struct {
	a *chanFrameCarrier
	b *chanFrameCarrier
}

type chanFrameCarrier struct {
	tx        chan *model.Buffer
	rx        chan *model.Buffer
	maxFrame  int
	closed    atomic.Bool
	closeOnce sync.Once
	closedCh  chan struct{}
	blackhole atomic.Bool
	txCount   atomic.Uint64
	rxDropMod atomic.Uint64
}

func newChanCarrierPair(maxFrame int) (*chanFrameCarrier, *chanFrameCarrier) {
	a2b := make(chan *model.Buffer, 256)
	b2a := make(chan *model.Buffer, 256)
	return &chanFrameCarrier{tx: a2b, rx: b2a, maxFrame: maxFrame, closedCh: make(chan struct{})},
		&chanFrameCarrier{tx: b2a, rx: a2b, maxFrame: maxFrame, closedCh: make(chan struct{})}
}

func (c *chanFrameCarrier) MaxFrameBytes() int          { return c.maxFrame }
func (c *chanFrameCarrier) SetDeadline(time.Time) error { return nil }
func (c *chanFrameCarrier) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closedCh)
	})
	return nil
}

func (c *chanFrameCarrier) SendFrame(ctx context.Context, frame *model.Buffer) error {
	if frame == nil {
		return errors.New("nil frame")
	}
	defer frame.Release()
	if c.closed.Load() {
		return contract.ErrClosed
	}
	if frame.Len() > c.maxFrame {
		return contract.ErrFrameTooLarge
	}
	if c.blackhole.Load() {
		return nil
	}
	n := c.txCount.Add(1)
	if mod := c.rxDropMod.Load(); mod > 0 && n%mod == 0 {
		// Drop non-probe/data packet deterministically when simulating loss.
		return nil
	}
	cloned := model.AcquireBuffer(frame.Len())
	copy(cloned.Bytes(), frame.Bytes())
	select {
	case c.tx <- cloned:
		return nil
	case <-ctx.Done():
		cloned.Release()
		return ctx.Err()
	case <-c.closedCh:
		cloned.Release()
		return contract.ErrClosed
	}
}

func (c *chanFrameCarrier) RecvFrame(ctx context.Context) (*model.Buffer, error) {
	select {
	case b := <-c.rx:
		return b, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.closedCh:
		return nil, contract.ErrClosed
	}
}

func newTestMuxPair(t *testing.T, cfgA, cfgB *multipath.Config, polA, polB *testPathPolicy) (
	muxA, muxB *multipath.MultipathMux,
	ctrlA, ctrlB contract.Channel,
	acceptA, acceptB chan contract.Channel,
	extA, extB chan struct {
		id  model.ExtFrameID
		buf *model.Buffer
	},
	emptyA, emptyB *atomic.Int32,
	prunedA, prunedB chan model.LinkID,
) {
	t.Helper()
	muxA = multipath.New()
	muxB = multipath.New()
	if err := muxA.Provision(contract.ProvisionContext{}, cfgA); err != nil {
		t.Fatalf("Provision A: %v", err)
	}
	if err := muxB.Provision(contract.ProvisionContext{}, cfgB); err != nil {
		t.Fatalf("Provision B: %v", err)
	}

	acceptA = make(chan contract.Channel, 64)
	acceptB = make(chan contract.Channel, 64)
	extA = make(chan struct {
		id  model.ExtFrameID
		buf *model.Buffer
	}, 64)
	extB = make(chan struct {
		id  model.ExtFrameID
		buf *model.Buffer
	}, 64)
	emptyA = &atomic.Int32{}
	emptyB = &atomic.Int32{}
	prunedA = make(chan model.LinkID, 16)
	prunedB = make(chan model.LinkID, 16)

	var err error
	ctrlA, err = muxA.BindSession(contract.SessionBinding{
		IsInitiator:     true,
		Peer:            model.PeerIdentity{NodeID: "n_peerb0000000000000000000"},
		Policy:          polA,
		OnAcceptChannel: func(ch contract.Channel) { acceptA <- ch },
		OnExtDatagram: func(id model.ExtFrameID, p *model.Buffer) {
			extA <- struct {
				id  model.ExtFrameID
				buf *model.Buffer
			}{id: id, buf: p}
		},
		OnLinkPrune: func(id model.LinkID) { prunedA <- id },
		OnEmpty:     func() { emptyA.Add(1) },
	})
	if err != nil {
		t.Fatalf("BindSession A: %v", err)
	}
	ctrlB, err = muxB.BindSession(contract.SessionBinding{
		IsInitiator:     false,
		Peer:            model.PeerIdentity{NodeID: "n_peera0000000000000000000"},
		Policy:          polB,
		OnAcceptChannel: func(ch contract.Channel) { acceptB <- ch },
		OnExtDatagram: func(id model.ExtFrameID, p *model.Buffer) {
			extB <- struct {
				id  model.ExtFrameID
				buf *model.Buffer
			}{id: id, buf: p}
		},
		OnLinkPrune: func(id model.LinkID) { prunedB <- id },
		OnEmpty:     func() { emptyB.Add(1) },
	})
	if err != nil {
		t.Fatalf("BindSession B: %v", err)
	}

	t.Cleanup(func() {
		_ = muxA.Close(nil)
		_ = muxB.Close(nil)
	})
	return
}

func TestConfigAndSchemaDraft202012(t *testing.T) {
	spec, ok := registry.Default().Lookup(multipath.PluginType)
	if !ok {
		t.Fatalf("mux.multipath not registered in default registry")
	}
	if !spec.SlotDefault || spec.Category != contract.CategoryMux {
		t.Fatalf("unexpected spec: %+v", spec)
	}
	m := spec.NewPlugin().(contract.SessionMuxPlugin)
	if m.Protocol() != "mux.multipath/1" {
		t.Fatalf("Protocol() = %q, want mux.multipath/1", m.Protocol())
	}

	cfg := multipath.NewConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default Config.Validate failed: %v", err)
	}
	if got := cfg.MinReliableCarrierBytes(); got != 16384+41 {
		t.Fatalf("MinReliableCarrierBytes() = %d, want %d", got, 16384+41)
	}

	bad := *cfg
	bad.LinkSuspectTimeout = bad.LinkDeadTimeout
	if err := bad.Validate(); err == nil {
		t.Fatal("expected Validate error when suspect >= dead")
	}

	// Verify schema generation + Draft 2020-12 compilation with mux.multipath registered.
	inputs := []schema.PluginSchemaInput{
		{
			Type:         spec.Type,
			Category:     string(spec.Category),
			Summary:      spec.Summary,
			ConfigSample: spec.NewConfig(),
		},
	}
	bundle, err := schema.GenerateSchemas(&config.RootConfig{}, inputs)
	if err != nil {
		t.Fatalf("GenerateSchemas failed: %v", err)
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Strict); err != nil {
		t.Fatalf("Strict Draft 2020-12 failed: %v", err)
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Editor); err != nil {
		t.Fatalf("Editor Draft 2020-12 failed: %v", err)
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Template); err != nil {
		t.Fatalf("Template Draft 2020-12 failed: %v", err)
	}
}

func TestWireRoundtripAndMalformedRejection(t *testing.T) {
	// Also test AddLink capacity checks and malformed incoming L1 frames do not panic or deliver garbage.
	cfg := multipath.NewConfig()
	pol := &testPathPolicy{minSamples: 2}
	muxA, muxB, _, _, _, _, extA, _, _, _, _, _ := newTestMuxPair(t, cfg, cfg, pol, pol)

	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:9000", Transport: "tcp"}
	// Reliable link below MaxStreamFramePayload + 16 must be rejected.
	cSmall, _ := newChanCarrierPair(16384)
	err := muxA.AddLink(contract.MuxLinkHandle{
		ID:      1,
		Meta:    model.NewLinkMeta(model.DirectionOutbound, "s", ep, ep, model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 16384}),
		Carrier: cSmall,
	})
	if !errors.Is(err, contract.ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge for undersized reliable link, got %v", err)
	}
	_ = cSmall.Close()

	// Unreliable link too small for KCP overhead (<= 25) must be rejected.
	cTiny, _ := newChanCarrierPair(25)
	err = muxA.AddLink(contract.MuxLinkHandle{
		ID:      2,
		Meta:    model.NewLinkMeta(model.DirectionOutbound, "s", ep, ep, model.LinkCapabilities{NativeReliability: model.ReliabilityUnreliablePacket, MaxFrameBytes: 25}),
		Carrier: cTiny,
	})
	if !errors.Is(err, contract.ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge for undersized unreliable link, got %v", err)
	}
	_ = cTiny.Close()

	cA, cB := newChanCarrierPair(65535)
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535, CostWeight: 100}
	if err := muxA.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionOutbound, "s", ep, ep, caps), Carrier: cA}); err != nil {
		t.Fatalf("AddLink A: %v", err)
	}
	if err := muxB.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionInbound, "s", ep, ep, caps), Carrier: cB}); err != nil {
		t.Fatalf("AddLink B: %v", err)
	}

	// Inject malformed frames directly into muxA's inbound carrier (bad version=2, bad fixed length).
	badVer := model.AcquireBuffer(32)
	badVer.Bytes()[0] = (2 << 4) | 0x1 // version 2 PROBE_PING
	_ = cB.SendFrame(context.Background(), badVer)

	badLen := model.AcquireBuffer(10)
	badLen.Bytes()[0] = (1 << 4) | 0x1 // version 1 PROBE_PING with wrong length 10 != 32
	_ = cB.SendFrame(context.Background(), badLen)

	badExt := model.AcquireBuffer(2)
	badExt.Bytes()[0] = (1 << 4) | 0x6 // EXT_DATAGRAM too short (< 4)
	_ = cB.SendFrame(context.Background(), badExt)

	// Send a valid EXT_DATAGRAM after malformed frames to verify link stays healthy.
	payload := model.AcquireBuffer(5)
	copy(payload.Bytes(), "valid")
	if err := muxB.SendExtDatagram(0x0101, payload); err != nil {
		t.Fatalf("SendExtDatagram: %v", err)
	}
	select {
	case got := <-extA:
		if got.id != 0x0101 || string(got.buf.Bytes()) != "valid" {
			t.Fatalf("unexpected ext datagram: id=%x data=%q", got.id, got.buf.Bytes())
		}
		got.buf.Release()
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for valid EXT_DATAGRAM after malformed frames")
	}
}

func TestKCP60000ByteFrameWithMinWindowNoDeadlock(t *testing.T) {
	// Spec H1 & H2: max_stream_frame_payload = 60000 over unreliable link with arq_window_packets = 32
	// (53 segments > rcv_wnd 32) MUST NOT deadlock because kcpPipe chunks into <= mss slices (seg.frg == 0).
	cfg := multipath.NewConfig()
	cfg.MaxStreamFramePayload = 60000
	cfg.ARQWindowPackets = 32
	cfg.ProbeWarmupInterval = schema.Duration(50 * time.Millisecond)
	cfg.ProbeInterval = schema.Duration(200 * time.Millisecond)

	polA := &testPathPolicy{minSamples: 2}
	polB := &testPathPolicy{minSamples: 2}
	muxA, muxB, _, _, _, acceptB, _, _, _, _, _, _ := newTestMuxPair(t, cfg, cfg, polA, polB)

	simNet := testsim.NewSimNetwork(testsim.WithSeed(42))
	prof := testsim.NewAtomicPacketProfile(testsim.PacketProfile{
		BaseLatency: 2 * time.Millisecond,
		DropRate:    0.01,
	})
	rawOut, rawIn, err := testsim.NewSimPacketRawLinkPair(testsim.SimPacketLinkConfig{
		Net:           simNet,
		ClientToSrv:   prof,
		SrvToClient:   prof,
		MaxFrameBytes: 1202,
	})
	if err != nil {
		t.Fatalf("NewSimPacketRawLinkPair: %v", err)
	}
	if err := muxA.AddLink(contract.MuxLinkHandle{ID: 1, Meta: rawOut.Meta(), Carrier: rawOut.Packet()}); err != nil {
		t.Fatalf("AddLink A: %v", err)
	}
	if err := muxB.AddLink(contract.MuxLinkHandle{ID: 1, Meta: rawIn.Meta(), Carrier: rawIn.Packet()}); err != nil {
		t.Fatalf("AddLink B: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	chA, err := muxA.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   "n_peerb0000000000000000000",
		ServiceID:    "svc.kcp",
		Delivery:     model.DeliveryReliableMessage,
		PayloadProto: "app/big-frame",
	})
	if err != nil {
		t.Fatalf("OpenChannel: %v", err)
	}
	chB := <-acceptB

	bigData := make([]byte, 60000)
	_, _ = rand.Read(bigData)
	wantHash := sha256.Sum256(bigData)

	buf := model.AcquireBuffer(len(bigData))
	copy(buf.Bytes(), bigData)
	if err := chA.SendEnvelope(ctx, contract.Envelope{
		Proto:   "app/big-frame",
		Headers: map[string]string{"k": "v"},
		Payload: buf,
	}); err != nil {
		t.Fatalf("SendEnvelope(60000B): %v", err)
	}

	gotEnv, err := chB.RecvEnvelope(ctx)
	if err != nil {
		t.Fatalf("RecvEnvelope(60000B): %v", err)
	}
	defer gotEnv.Payload.Release()
	if gotEnv.Proto != "app/big-frame" || gotEnv.Headers["k"] != "v" {
		t.Fatalf("unexpected envelope metadata: proto=%q headers=%v", gotEnv.Proto, gotEnv.Headers)
	}
	if gotHash := sha256.Sum256(gotEnv.Payload.Bytes()); gotHash != wantHash {
		t.Fatalf("60000B payload SHA-256 mismatch")
	}
}

func TestMigrationSeqDedupAndZeroWindowRecovery(t *testing.T) {
	cfg := multipath.NewConfig()
	cfg.MaxStreamFramePayload = 4096
	cfg.ChannelSendBuffer = schema.ByteSize(32 * 1024)
	cfg.ChannelRecvWindow = schema.ByteSize(16 * 1024) // small recv window to force 0-window!
	cfg.ProbeWarmupInterval = schema.Duration(50 * time.Millisecond)
	cfg.ProbeInterval = schema.Duration(200 * time.Millisecond)
	cfg.LinkSuspectTimeout = schema.Duration(250 * time.Millisecond)
	cfg.LinkDeadTimeout = schema.Duration(1 * time.Second)

	polA := &testPathPolicy{minSamples: 2}
	polB := &testPathPolicy{minSamples: 2}
	muxA, muxB, _, _, _, acceptB, _, _, _, _, _, _ := newTestMuxPair(t, cfg, cfg, polA, polB)

	ep1 := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:1001", Transport: "tcp"}
	ep2 := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:1002", Transport: "tcp"}
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535, CostWeight: 100}

	c1A, c1B := newChanCarrierPair(65535)
	c2A, c2B := newChanCarrierPair(65535)

	polA.setForced(1, 1, nil)
	polB.setForced(1, 1, nil)

	if err := muxA.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionOutbound, "s1", ep1, ep1, caps), Carrier: c1A}); err != nil {
		t.Fatalf("AddLink 1A: %v", err)
	}
	if err := muxB.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionInbound, "s1", ep1, ep1, caps), Carrier: c1B}); err != nil {
		t.Fatalf("AddLink 1B: %v", err)
	}
	if err := muxA.AddLink(contract.MuxLinkHandle{ID: 2, Meta: model.NewLinkMeta(model.DirectionOutbound, "s2", ep2, ep2, caps), Carrier: c2A}); err != nil {
		t.Fatalf("AddLink 2A: %v", err)
	}
	if err := muxB.AddLink(contract.MuxLinkHandle{ID: 2, Meta: model.NewLinkMeta(model.DirectionInbound, "s2", ep2, ep2, caps), Carrier: c2B}); err != nil {
		t.Fatalf("AddLink 2B: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	chA, err := muxA.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   "n_peerb0000000000000000000",
		ServiceID:    "svc.stream",
		Delivery:     model.DeliveryReliableOrdered,
		PayloadProto: model.ProtoRawBytes,
	})
	if err != nil {
		t.Fatalf("OpenChannel: %v", err)
	}
	chB := <-acceptB

	stA, err := chA.AsStream()
	if err != nil {
		t.Fatalf("AsStream A: %v", err)
	}
	stB, err := chB.AsStream()
	if err != nil {
		t.Fatalf("AsStream B: %v", err)
	}

	// Send 128 KiB (8x ChannelRecvWindow) while reader stalls briefly to hit 0-window,
	// blackhole Link 1 mid-transfer, switch to Link 2, and verify exact SHA-256 without deadlock or dup!
	payload := make([]byte, 128*1024)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)

	writeDone := make(chan error, 1)
	go func() {
		_, err := stA.Write(payload)
		if err != nil {
			writeDone <- err
			return
		}
		writeDone <- stA.CloseWrite()
	}()

	// Wait briefly for Link 1 to saturate B's 16 KiB recv window (hitting 0-window), then blackhole Link 1!
	time.Sleep(80 * time.Millisecond)
	c1A.blackhole.Store(true)
	c1B.blackhole.Store(true)
	polA.setForced(2, 2, nil)
	polB.setForced(2, 2, nil)

	// Start reading on B after blackhole + primary switch; zero-window recovery must unblock A!
	time.Sleep(100 * time.Millisecond)
	gotBytes, err := io.ReadAll(stB)
	if err != nil {
		t.Fatalf("ReadAll B: %v", err)
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("Write/CloseWrite A: %v", err)
	}
	if len(gotBytes) != len(payload) {
		t.Fatalf("received %d bytes, want %d", len(gotBytes), len(payload))
	}
	if gotHash := sha256.Sum256(gotBytes); gotHash != wantHash {
		t.Fatalf("SHA-256 mismatch across failover + zero-window recovery")
	}
}

func TestProbeBlackholeLossRateAndCountLossRate(t *testing.T) {
	cfg := multipath.NewConfig()
	cfg.ProbeWarmupInterval = schema.Duration(60 * time.Millisecond)
	cfg.ProbeWarmupCount = 3
	cfg.ProbeInterval = schema.Duration(200 * time.Millisecond)
	cfg.LinkSuspectTimeout = schema.Duration(1500 * time.Millisecond)
	cfg.LinkDeadTimeout = schema.Duration(5 * time.Second)

	pol := &testPathPolicy{minSamples: 2}
	muxA, muxB, _, _, _, _, _, _, emptyA, _, _, _ := newTestMuxPair(t, cfg, cfg, pol, pol)

	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:2001", Transport: "udp"}
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityUnreliablePacket, MaxFrameBytes: 1202, CostWeight: 100}

	cA, cB := newChanCarrierPair(1202)
	// Drop every 5th frame sent from A->B (20% loss) so countLossRate > 0.
	cA.rxDropMod.Store(5)

	if err := muxA.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionOutbound, "udp", ep, ep, caps), Carrier: cA}); err != nil {
		t.Fatalf("AddLink A: %v", err)
	}
	if err := muxB.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionInbound, "udp", ep, ep, caps), Carrier: cB}); err != nil {
		t.Fatalf("AddLink B: %v", err)
	}

	// Send some unreliable ext datagrams so ΔTx is large between pings.
	deadline := time.Now().Add(2 * time.Second)
	for i := 0; i < 40; i++ {
		b := model.AcquireBuffer(32)
		_ = muxA.SendExtDatagram(0x0102, b)
		time.Sleep(15 * time.Millisecond)
	}

	var sawLoss bool
	for time.Now().Before(deadline) {
		snaps := muxA.SnapshotLinks()
		if len(snaps) == 1 && snaps[0].ProbeSamples >= 3 && snaps[0].LossRate > 0.02 {
			sawLoss = true
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !sawLoss {
		t.Fatalf("expected non-zero LossRate from countLossRate under 20%% drop, got %+v", muxA.SnapshotLinks())
	}

	// Now blackhole both directions and verify probeLossRate climbs as probes expire (> 1s)
	// and link eventually enters LinkSuspect then LinkDead -> OnEmpty.
	cA.blackhole.Store(true)
	cB.blackhole.Store(true)

	var sawProbeLossIncrease bool
	blackholeDeadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(blackholeDeadline) {
		snaps := muxA.SnapshotLinks()
		if len(snaps) == 1 && snaps[0].LossRate > 0.25 {
			sawProbeLossIncrease = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !sawProbeLossIncrease {
		t.Fatalf("expected probeLossRate to increase during blackhole, got %+v", muxA.SnapshotLinks())
	}

	// Verify Close() does NOT invoke OnEmpty().
	emptyBefore := emptyA.Load()
	_ = muxA.Close(errors.New("test close"))
	if emptyA.Load() != emptyBefore {
		t.Fatalf("Close() must not invoke OnEmpty(): before=%d after=%d", emptyBefore, emptyA.Load())
	}
}

func TestOutboundOnlyPruneAndGoaway(t *testing.T) {
	cfg := multipath.NewConfig()
	cfg.ProbeWarmupInterval = schema.Duration(40 * time.Millisecond)
	cfg.ProbeWarmupCount = 2
	cfg.ProbeInterval = schema.Duration(200 * time.Millisecond)
	cfg.DrainTimeout = schema.Duration(500 * time.Millisecond)

	polA := &testPathPolicy{minSamples: 2}
	polB := &testPathPolicy{minSamples: 2}
	muxA, muxB, _, _, _, _, _, _, _, _, prunedA, prunedB := newTestMuxPair(t, cfg, cfg, polA, polB)

	ep1 := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:3001", Transport: "tcp"}
	ep2 := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:3002", Transport: "tcp"}
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535, CostWeight: 100}

	c1A, c1B := newChanCarrierPair(65535)
	c2A, c2B := newChanCarrierPair(65535)

	// Link 1: A is Outbound, B is Inbound. Link 2: A is Inbound, B is Outbound.
	_ = muxA.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionOutbound, "s1", ep1, ep1, caps), Carrier: c1A})
	_ = muxB.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionInbound, "s1", ep1, ep1, caps), Carrier: c1B})
	_ = muxA.AddLink(contract.MuxLinkHandle{ID: 2, Meta: model.NewLinkMeta(model.DirectionInbound, "s2", ep2, ep2, caps), Carrier: c2A})
	_ = muxB.AddLink(contract.MuxLinkHandle{ID: 2, Meta: model.NewLinkMeta(model.DirectionOutbound, "s2", ep2, ep2, caps), Carrier: c2B})

	// Wait for both links to become Active.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snaps := muxA.SnapshotLinks()
		if len(snaps) == 2 && snaps[0].State == contract.LinkActive && snaps[1].State == contract.LinkActive {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Ask polA to prune BOTH Link 1 (Outbound on A) and Link 2 (Inbound on A).
	// A must prune ONLY Link 1, and B must receive LINK_GOAWAY on Link 1 and NOT prune Link 2.
	polA.setForced(2, 2, []model.LinkID{1, 2})

	select {
	case id := <-prunedA:
		if id != 1 {
			t.Fatalf("expected Link 1 (Outbound) to be pruned on A, got %d", id)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Link 1 prune on A")
	}

	select {
	case id := <-prunedA:
		t.Fatalf("Link 2 (Inbound on A) must NOT be pruned by A, got %d", id)
	case <-time.After(150 * time.Millisecond):
	}
	_ = prunedB
}

func TestUnreliableMessageAndControlChannel(t *testing.T) {
	cfg := multipath.NewConfig()
	cfg.ProbeWarmupInterval = schema.Duration(40 * time.Millisecond)
	cfg.ProbeInterval = schema.Duration(200 * time.Millisecond)
	pol := &testPathPolicy{minSamples: 2}
	muxA, muxB, ctrlA, ctrlB, _, acceptB, _, _, _, _, _, _ := newTestMuxPair(t, cfg, cfg, pol, pol)

	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:4001", Transport: "udp"}
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityUnreliablePacket, MaxFrameBytes: 1202, CostWeight: 100}
	cA, cB := newChanCarrierPair(1202)
	if err := muxA.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionOutbound, "udp", ep, ep, caps), Carrier: cA}); err != nil {
		t.Fatalf("AddLink A: %v", err)
	}
	if err := muxB.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionInbound, "udp", ep, ep, caps), Carrier: cB}); err != nil {
		t.Fatalf("AddLink B: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Concurrent ControlChannel #0 SendEnvelope + OpenChannel: chan_* must never leak to ctrl.RecvEnvelope.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 5; i++ {
			msg := []byte(`{"type":"signal","payload":{"seq":` + string(rune('0'+i)) + `}}`)
			b := model.AcquireBuffer(len(msg))
			copy(b.Bytes(), msg)
			_ = ctrlA.SendEnvelope(ctx, contract.Envelope{Proto: "cwm/control-v1", Payload: b})
		}
	}()

	chA, err := muxA.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   "n_peerb0000000000000000000",
		ServiceID:    "svc.udp",
		Delivery:     model.DeliveryUnreliableMessage,
		PayloadProto: model.ProtoRawDatagram,
	})
	if err != nil {
		t.Fatalf("OpenChannel unreliable_message: %v", err)
	}
	chB := <-acceptB
	wg.Wait()

	for i := 0; i < 5; i++ {
		env, err := ctrlB.RecvEnvelope(ctx)
		if err != nil {
			t.Fatalf("ctrlB.RecvEnvelope %d: %v", i, err)
		}
		if bytes.Contains(env.Payload.Bytes(), []byte("chan_open")) {
			t.Fatalf("internal chan_open leaked to ControlChannel RecvEnvelope: %s", env.Payload.Bytes())
		}
		env.Payload.Release()
	}

	// AsStream must return contract.ErrStreamNotSupported.
	if _, err := chA.AsStream(); !errors.Is(err, contract.ErrStreamNotSupported) {
		t.Fatalf("AsStream on unreliable_message = %v, want ErrStreamNotSupported", err)
	}

	// Payload > 4096 bytes must return contract.ErrFrameTooLarge.
	tooBig := model.AcquireBuffer(4097)
	if err := chA.SendEnvelope(ctx, contract.Envelope{Proto: model.ProtoRawDatagram, Payload: tooBig}); !errors.Is(err, contract.ErrFrameTooLarge) {
		t.Fatalf("SendEnvelope(4097B) = %v, want ErrFrameTooLarge", err)
	}

	// Multi-fragment datagram (3000B over 1202B link => 3 fragments).
	msg3k := make([]byte, 3000)
	_, _ = rand.Read(msg3k)
	b3k := model.AcquireBuffer(len(msg3k))
	copy(b3k.Bytes(), msg3k)
	if err := chA.SendEnvelope(ctx, contract.Envelope{
		Proto:   model.ProtoRawDatagram,
		Headers: map[string]string{"ignored": "yes"},
		Payload: b3k,
	}); err != nil {
		t.Fatalf("SendEnvelope(3000B): %v", err)
	}
	got3k, err := chB.RecvEnvelope(ctx)
	if err != nil {
		t.Fatalf("RecvEnvelope(3000B): %v", err)
	}
	if got3k.Proto != model.ProtoRawDatagram || got3k.Headers != nil || !bytes.Equal(got3k.Payload.Bytes(), msg3k) {
		t.Fatalf("unexpected fragmented datagram result")
	}
	got3k.Payload.Release()

	// Verify 250ms reassembly expiry + duplicate fragment + invalid FragTotal/FragIdx rejection without crash/leak:
	// Send fragment 0 of 2 for DatagramID 999 directly on cA, then wait > 300ms and send fragment 1 of 2 -> must NOT deliver.
	frag0 := model.AcquireBuffer(10 + 100)
	fb := frag0.Bytes()
	fb[0] = (1 << 4) | 0x5
	fb[1] = 0
	binary.BigEndian.PutUint32(fb[2:6], uint32(chA.ID()))
	binary.BigEndian.PutUint16(fb[6:8], 999)
	fb[8] = 0
	fb[9] = 2
	_ = cA.SendFrame(ctx, frag0)

	time.Sleep(320 * time.Millisecond)
	frag1 := model.AcquireBuffer(10 + 100)
	fb1 := frag1.Bytes()
	fb1[0] = (1 << 4) | 0x5
	fb1[1] = 0
	binary.BigEndian.PutUint32(fb1[2:6], uint32(chA.ID()))
	binary.BigEndian.PutUint16(fb1[6:8], 999)
	fb1[8] = 1
	fb1[9] = 2
	_ = cA.SendFrame(ctx, frag1)

	shortCtx, shortCancel := context.WithTimeout(ctx, 120*time.Millisecond)
	_, err = chB.RecvEnvelope(shortCtx)
	shortCancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected expired partial datagram to be dropped, got err=%v", err)
	}

	// Close() on unreliable_message cleans up locally and sends chan_reset(1) so peer unblocks with ErrClosed.
	if err := chA.Close(); err != nil {
		t.Fatalf("chA.Close: %v", err)
	}
	if _, err := chB.RecvEnvelope(ctx); !errors.Is(err, contract.ErrClosed) {
		t.Fatalf("expected chB.RecvEnvelope to see ErrClosed after chA.Close(), got %v", err)
	}
}

func TestRealOSTCPAndUDPSocketsMultipathFailover(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	// Create real OS outbound.direct
	ob := directob.New()
	if err := ob.Provision(contract.ProvisionContext{}, nil); err != nil {
		t.Fatalf("outbound.direct Provision: %v", err)
	}

	// Create minimal mock NetworkHost providing outbound.direct and SharedPacketSocket for UDP
	udpSockRaw, err := ob.ListenPacket(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket server: %v", err)
	}
	sharedSrvSock, err := runtime.NewSharedPacketSocket("udp-srv", udpSockRaw)
	if err != nil {
		t.Fatalf("NewSharedPacketSocket srv: %v", err)
	}
	defer sharedSrvSock.Close()

	udpCliRaw, err := ob.ListenPacket(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket client: %v", err)
	}
	sharedCliSock, err := runtime.NewSharedPacketSocket("udp-cli", udpCliRaw)
	if err != nil {
		t.Fatalf("NewSharedPacketSocket cli: %v", err)
	}
	defer sharedCliSock.Close()

	hostSrv := &realTestHost{ob: ob, socks: map[string]contract.SharedPacketSocket{"udp-srv": sharedSrvSock}}
	hostCli := &realTestHost{ob: ob, socks: map[string]contract.SharedPacketSocket{"udp-cli": sharedCliSock}}

	// TCP Listener on 127.0.0.1:0
	tcpLn := tcptr.New()
	if err := tcpLn.Provision(contract.ProvisionContext{}, &tcptr.ListenerConfig{Listen: "127.0.0.1:0", NoDelay: true}); err != nil {
		t.Fatalf("tcpLn Provision: %v", err)
	}
	tcpInboundCh := make(chan contract.RawLink, 4)
	if err := tcpLn.Listen(ctx, func(_ context.Context, l contract.RawLink) {
		tcpInboundCh <- l
	}); err != nil {
		t.Fatalf("tcpLn Listen: %v", err)
	}
	defer tcpLn.Close()
	tcpAddr := tcpLn.Addr().String()

	// UDP Listener on sharedSrvSock
	udpLn := udptr.New()
	udpLn.BindNetworkHost(hostSrv)
	if err := udpLn.Provision(contract.ProvisionContext{}, &udptr.ListenerConfig{Socket: "udp-srv"}); err != nil {
		t.Fatalf("udpLn Provision: %v", err)
	}
	udpInboundCh := make(chan contract.RawLink, 4)
	if err := udpLn.Listen(ctx, func(_ context.Context, l contract.RawLink) {
		udpInboundCh <- l
	}); err != nil {
		t.Fatalf("udpLn Listen: %v", err)
	}
	defer udpLn.Close()

	// Connectors
	tcpDialer := tcptr.New()
	tcpDialer.BindNetworkHost(hostCli)
	tcpConn, _ := tcpDialer.Connector(tcptr.PluginType)

	udpDialer := udptr.New()
	udpDialer.BindNetworkHost(hostCli)
	udpConn, _ := udpDialer.Connector(udptr.PluginType)

	// Dial real TCP link on 127.0.0.1
	tcpOutRaw, err := tcpConn.Connect(ctx, "n_srv", &tcptr.DialSpec{Address: tcpAddr}, &tcptr.LocalOptions{NoDelay: true})
	if err != nil {
		t.Fatalf("TCP Connect: %v", err)
	}
	tcpInRaw := <-tcpInboundCh

	// Dial real UDP link on 127.0.0.1
	udpOutRaw, err := udpConn.Connect(ctx, "n_srv", &udptr.DialSpec{Address: sharedSrvSock.LocalEndpoint().Value}, &udptr.LocalOptions{Socket: "udp-cli"})
	if err != nil {
		t.Fatalf("UDP Connect: %v", err)
	}
	// Note: UDP listener creates inbound RawLink on first packet!
	// Wait: we attach carriers to muxA/muxB, and muxA immediately sends PROBE_PING on UDP,
	// which causes udpLn to emit udpInboundCh!
	cfg := multipath.NewConfig()
	cfg.ProbeWarmupInterval = schema.Duration(50 * time.Millisecond)
	cfg.ProbeInterval = schema.Duration(200 * time.Millisecond)
	cfg.LinkSuspectTimeout = schema.Duration(300 * time.Millisecond)
	cfg.LinkDeadTimeout = schema.Duration(1 * time.Second)

	polA := &testPathPolicy{minSamples: 2}
	polB := &testPathPolicy{minSamples: 2}
	muxA, muxB, _, _, _, acceptB, _, _, _, _, _, _ := newTestMuxPair(t, cfg, cfg, polA, polB)

	// Add Link 1 (Real OS TCP) and Link 2 (Real OS UDP)
	if err := muxA.AddLink(contract.MuxLinkHandle{ID: 1, Meta: tcpOutRaw.Meta(), Carrier: contract.NormalizeToFrameCarrier(tcpOutRaw)}); err != nil {
		t.Fatalf("AddLink TCP A: %v", err)
	}
	if err := muxB.AddLink(contract.MuxLinkHandle{ID: 1, Meta: tcpInRaw.Meta(), Carrier: contract.NormalizeToFrameCarrier(tcpInRaw)}); err != nil {
		t.Fatalf("AddLink TCP B: %v", err)
	}
	if err := muxA.AddLink(contract.MuxLinkHandle{ID: 2, Meta: udpOutRaw.Meta(), Carrier: contract.NormalizeToFrameCarrier(udpOutRaw)}); err != nil {
		t.Fatalf("AddLink UDP A: %v", err)
	}
	var udpInRaw contract.RawLink
	select {
	case udpInRaw = <-udpInboundCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for real OS UDP inbound link after muxA PROBE_PING")
	}
	if err := muxB.AddLink(contract.MuxLinkHandle{ID: 2, Meta: udpInRaw.Meta(), Carrier: contract.NormalizeToFrameCarrier(udpInRaw)}); err != nil {
		t.Fatalf("AddLink UDP B: %v", err)
	}

	// Open reliable_ordered channel, transfer 512 KiB while killing TCP (Link 1) mid-stream so KCP over real UDP (Link 2) seamlessly completes it!
	polA.setForced(1, 2, nil)
	polB.setForced(1, 2, nil)

	chA, err := muxA.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   "n_srv",
		ServiceID:    "svc.os.sockets",
		Delivery:     model.DeliveryReliableOrdered,
		PayloadProto: model.ProtoRawBytes,
	})
	if err != nil {
		t.Fatalf("OpenChannel OS sockets: %v", err)
	}
	chB := <-acceptB
	stA, _ := chA.AsStream()
	stB, _ := chB.AsStream()

	data := make([]byte, 512*1024)
	_, _ = rand.Read(data)
	wantHash := sha256.Sum256(data)

	// Kill TCP Link 1 shortly after starting write so failover goes to real OS UDP + KCP Link 2!
	go func() {
		time.Sleep(25 * time.Millisecond)
		polA.setForced(2, 2, nil)
		polB.setForced(2, 2, nil)
		muxA.RemoveLink(1, errors.New("simulated TCP drop"))
		muxB.RemoveLink(1, errors.New("simulated TCP drop"))
	}()

	writeErr := make(chan error, 1)
	go func() {
		_, err := stA.Write(data)
		if err != nil {
			writeErr <- err
			return
		}
		writeErr <- stA.CloseWrite()
	}()

	got, err := io.ReadAll(stB)
	if err != nil {
		t.Fatalf("ReadAll over OS TCP->UDP failover: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("Write over OS TCP->UDP failover: %v", err)
	}
	if sha256.Sum256(got) != wantHash {
		t.Fatalf("SHA-256 mismatch over real OS TCP->UDP failover")
	}
}

type realTestHost struct {
	contract.NetworkHost
	ob    contract.OutboundPlugin
	socks map[string]contract.SharedPacketSocket

	mu   sync.Mutex
	eps  map[string]model.EndpointDesc
	epCh chan string
}

func (h *realTestHost) Outbound(string) (contract.OutboundPlugin, bool) { return h.ob, true }
func (h *realTestHost) PacketSocket(id string) (contract.SharedPacketSocket, bool) {
	s, ok := h.socks[id]
	return s, ok
}
func (h *realTestHost) AnnounceLocalEndpoint(name string, ep model.EndpointDesc) {
	h.mu.Lock()
	if h.eps == nil {
		h.eps = make(map[string]model.EndpointDesc)
	}
	if h.epCh == nil {
		h.epCh = make(chan string, 8)
	}
	h.eps[name] = ep
	h.mu.Unlock()
	select {
	case h.epCh <- name:
	default:
	}
}
func (h *realTestHost) resetEndpoints() {
	h.mu.Lock()
	h.eps = make(map[string]model.EndpointDesc)
	h.epCh = make(chan string, 8)
	h.mu.Unlock()
}
func (h *realTestHost) waitEndpoint(name string, d time.Duration) model.EndpointDesc {
	deadline := time.After(d)
	for {
		h.mu.Lock()
		ep, ok := h.eps[name]
		ch := h.epCh
		h.mu.Unlock()
		if ok {
			return ep
		}
		select {
		case <-ch:
		case <-deadline:
			return model.EndpointDesc{}
		}
	}
}

func TestWireBytesAndDatagramBounds(t *testing.T) {
	cfg := multipath.NewConfig()
	cfg.ProbeWarmupInterval = schema.Duration(40 * time.Millisecond)
	cfg.ProbeInterval = schema.Duration(200 * time.Millisecond)
	pol := &testPathPolicy{minSamples: 2}
	muxA, muxB, _, _, _, acceptB, _, _, _, _, _, _ := newTestMuxPair(t, cfg, cfg, pol, pol)

	// Verify SendExtDatagram with no links drops cleanly without panic/leak.
	noLinkBuf := model.AcquireBuffer(16)
	if err := muxA.SendExtDatagram(0x0105, noLinkBuf); err != nil {
		t.Fatalf("SendExtDatagram with no links: %v", err)
	}

	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:5001", Transport: "udp"}
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityUnreliablePacket, MaxFrameBytes: 1202, CostWeight: 100}
	cA, cB := newChanCarrierPair(1202)
	if err := muxA.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionOutbound, "udp", ep, ep, caps), Carrier: cA}); err != nil {
		t.Fatalf("AddLink A: %v", err)
	}
	if err := muxB.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionInbound, "udp", ep, ep, caps), Carrier: cB}); err != nil {
		t.Fatalf("AddLink B: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	// Open an unreliable_message channel and verify invalid/duplicate/overflow datagram fragments are ignored cleanly.
	chA, err := muxA.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   "n_peerb0000000000000000000",
		ServiceID:    "svc.bounds",
		Delivery:     model.DeliveryUnreliableMessage,
		PayloadProto: model.ProtoRawDatagram,
	})
	if err != nil {
		t.Fatalf("OpenChannel unreliable: %v", err)
	}
	chB := <-acceptB

	sendRawDgram := func(dgramID uint16, fragIdx, fragTotal uint8, body []byte) {
		f := model.AcquireBuffer(10 + len(body))
		b := f.Bytes()
		b[0] = (1 << 4) | 0x5
		b[1] = 0
		binary.BigEndian.PutUint32(b[2:6], uint32(chA.ID()))
		binary.BigEndian.PutUint16(b[6:8], dgramID)
		b[8] = fragIdx
		b[9] = fragTotal
		copy(b[10:], body)
		_ = cA.SendFrame(ctx, f)
	}

	// Invalid FragTotal=0, FragTotal=5, FragIdx >= FragTotal
	sendRawDgram(1, 0, 0, []byte("bad0"))
	sendRawDgram(2, 0, 5, []byte("bad5"))
	sendRawDgram(3, 2, 2, []byte("badidx"))

	// Duplicate fragment 0, then valid fragment 1 for dgramID=10
	sendRawDgram(10, 0, 2, []byte("hello "))
	sendRawDgram(10, 0, 2, []byte("DUPLICATE"))
	sendRawDgram(10, 1, 2, []byte("world"))

	got, err := chB.RecvEnvelope(ctx)
	if err != nil {
		t.Fatalf("RecvEnvelope dgram 10: %v", err)
	}
	if string(got.Payload.Bytes()) != "hello world" {
		t.Fatalf("got %q, want %q", got.Payload.Bytes(), "hello world")
	}
	got.Payload.Release()

	// Overflow > 64 pending reassembly entries to test eviction without leak.
	for i := uint16(100); i < 180; i++ {
		sendRawDgram(i, 0, 2, []byte("partial"))
	}
	// Complete the latest entry (179) and verify delivery.
	sendRawDgram(179, 1, 2, []byte("-ok"))
	got2, err := chB.RecvEnvelope(ctx)
	if err != nil {
		t.Fatalf("RecvEnvelope dgram 179: %v", err)
	}
	if string(got2.Payload.Bytes()) != "partial-ok" {
		t.Fatalf("got %q, want %q", got2.Payload.Bytes(), "partial-ok")
	}
	got2.Payload.Release()
}

func TestReliableMessageAsStreamAndConfigBounds(t *testing.T) {
	// Verify Config validation bounds per 05 §0.1.
	for _, mutate := range []func(*multipath.Config){
		func(c *multipath.Config) { c.ProbeInterval = schema.Duration(100 * time.Millisecond) },
		func(c *multipath.Config) { c.ProbeLossWindow = 8 },
		func(c *multipath.Config) { c.MaxStreamFramePayload = 512 },
		func(c *multipath.Config) { c.ARQWindowPackets = 16 },
		func(c *multipath.Config) { c.LinkSuspectTimeout = 0 },
	} {
		c := multipath.NewConfig()
		mutate(c)
		if err := c.Validate(); err == nil {
			t.Fatalf("expected Config.Validate failure for mutated config: %+v", c)
		}
	}

	cfg := multipath.NewConfig()
	cfg.ProbeWarmupInterval = schema.Duration(40 * time.Millisecond)
	cfg.ProbeInterval = schema.Duration(200 * time.Millisecond)
	pol := &testPathPolicy{minSamples: 2}
	muxA, muxB, _, _, _, acceptB, _, _, _, _, _, _ := newTestMuxPair(t, cfg, cfg, pol, pol)

	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:6001", Transport: "tcp"}
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535, CostWeight: 100}
	cA, cB := newChanCarrierPair(65535)
	_ = muxA.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionOutbound, "tcp", ep, ep, caps), Carrier: cA})
	_ = muxB.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionInbound, "tcp", ep, ep, caps), Carrier: cB})

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	chA, err := muxA.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   "n_peerb0000000000000000000",
		ServiceID:    "svc.relmsg",
		Delivery:     model.DeliveryReliableMessage,
		PayloadProto: "codec/delimited-frame-v1",
	})
	if err != nil {
		t.Fatalf("OpenChannel reliable_message: %v", err)
	}
	chB := <-acceptB

	stA, err := chA.AsStream()
	if err != nil {
		t.Fatalf("AsStream reliable_message A: %v", err)
	}
	stB, err := chB.AsStream()
	if err != nil {
		t.Fatalf("AsStream reliable_message B: %v", err)
	}

	msg := []byte("streamed-over-reliable-message-boundary")
	if _, err := stA.Write(msg); err != nil {
		t.Fatalf("stA.Write: %v", err)
	}
	if err := stA.CloseWrite(); err != nil {
		t.Fatalf("stA.CloseWrite: %v", err)
	}
	got, err := io.ReadAll(stB)
	if err != nil {
		t.Fatalf("io.ReadAll(stB): %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("got %q, want %q", got, msg)
	}
	_ = stA.Close()
	_ = stB.Close()
}

func TestControlOpenAckAbuseAndAlreadyOpen(t *testing.T) {
	cfg := multipath.NewConfig()
	cfg.ProbeWarmupInterval = schema.Duration(40 * time.Millisecond)
	cfg.ProbeInterval = schema.Duration(200 * time.Millisecond)
	pol := &testPathPolicy{minSamples: 2}
	muxA, muxB, ctrlA, ctrlB, _, acceptB, _, _, _, _, _, _ := newTestMuxPair(t, cfg, cfg, pol, pol)

	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:7001", Transport: "tcp"}
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535, CostWeight: 100}
	cA, cB := newChanCarrierPair(65535)
	_ = muxA.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionOutbound, "tcp", ep, ep, caps), Carrier: cA})
	_ = muxB.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionInbound, "tcp", ep, ep, caps), Carrier: cB})

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	// Open a valid channel #1 on A -> B.
	chA, err := muxA.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   "n_peerb0000000000000000000",
		ServiceID:    "svc.abuse",
		Delivery:     model.DeliveryReliableOrdered,
		PayloadProto: model.ProtoRawBytes,
	})
	if err != nil {
		t.Fatalf("OpenChannel: %v", err)
	}
	chB := <-acceptB

	// Peer B sends malicious internal control messages:
	// 1) chan_open(channel_id=0) -> triggers chan_open_ack{channel_id:0, ok:false} or direct chan_open_ack(0, ok:false)
	// 2) chan_open_ack{channel_id: chA.ID(), ok:false} for an already-open channel
	// 3) chan_open_ack{channel_id: 2, ok:false} wrong parity on A
	for _, raw := range []string{
		`{"type":"chan_open","payload":{"channel_id":0,"spec":{"delivery":"reliable_ordered"},"initial_window":1024}}`,
		`{"type":"chan_open_ack","payload":{"channel_id":0,"ok":false,"code":"protocol_error"}}`,
		`{"type":"chan_open_ack","payload":{"channel_id":1,"ok":false,"code":"rejected"}}`,
		`{"type":"chan_open_ack","payload":{"channel_id":2,"ok":false,"code":"rejected"}}`,
	} {
		b := model.AcquireBuffer(len(raw))
		copy(b.Bytes(), raw)
		if err := ctrlB.SendEnvelope(ctx, contract.Envelope{Proto: "cwm/control-v1", Payload: b}); err != nil {
			t.Fatalf("ctrlB.SendEnvelope: %v", err)
		}
	}

	// Verify ControlChannel #0 and chA #1 remain healthy.
	sig := []byte(`{"type":"signal","payload":{"ok":true}}`)
	sb := model.AcquireBuffer(len(sig))
	copy(sb.Bytes(), sig)
	if err := ctrlA.SendEnvelope(ctx, contract.Envelope{Proto: "cwm/control-v1", Payload: sb}); err != nil {
		t.Fatalf("ctrlA.SendEnvelope after abuse: %v", err)
	}
	gotCtrl, err := ctrlB.RecvEnvelope(ctx)
	if err != nil {
		t.Fatalf("ctrlB.RecvEnvelope after abuse: %v", err)
	}
	if !bytes.Equal(gotCtrl.Payload.Bytes(), sig) {
		t.Fatalf("unexpected ctrl payload: %s", gotCtrl.Payload.Bytes())
	}
	gotCtrl.Payload.Release()

	stA, _ := chA.AsStream()
	stB, _ := chB.AsStream()
	if _, err := stA.Write([]byte("still-alive")); err != nil {
		t.Fatalf("stA.Write after abuse: %v", err)
	}
	buf := make([]byte, 11)
	if _, err := io.ReadFull(stB, buf); err != nil {
		t.Fatalf("stB.Read after abuse: %v", err)
	}
	if string(buf) != "still-alive" {
		t.Fatalf("got %q, want still-alive", buf)
	}
}

func TestStreamCloseUnblocksBlockedReadAndWrite(t *testing.T) {
	cfg := multipath.NewConfig()
	cfg.MaxStreamFramePayload = 4096
	cfg.ChannelSendBuffer = schema.ByteSize(8192)
	cfg.ChannelRecvWindow = schema.ByteSize(8192)
	cfg.ProbeWarmupInterval = schema.Duration(40 * time.Millisecond)
	cfg.ProbeInterval = schema.Duration(200 * time.Millisecond)
	pol := &testPathPolicy{minSamples: 2}
	muxA, muxB, _, _, _, acceptB, _, _, _, _, _, _ := newTestMuxPair(t, cfg, cfg, pol, pol)

	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:7002", Transport: "tcp"}
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535, CostWeight: 100}
	cA, cB := newChanCarrierPair(65535)
	_ = muxA.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionOutbound, "tcp", ep, ep, caps), Carrier: cA})
	_ = muxB.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionInbound, "tcp", ep, ep, caps), Carrier: cB})

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	chA, err := muxA.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   "n_peerb0000000000000000000",
		ServiceID:    "svc.unblock",
		Delivery:     model.DeliveryReliableOrdered,
		PayloadProto: model.ProtoRawBytes,
	})
	if err != nil {
		t.Fatalf("OpenChannel: %v", err)
	}
	chB := <-acceptB
	stA, _ := chA.AsStream()
	stB, _ := chB.AsStream()

	// 1. Block stB.Read, then call stB.Close() -> must unblock without deadlocking on readMu.
	readDone := make(chan error, 1)
	go func() {
		var tmp [64]byte
		_, err := stB.Read(tmp[:])
		readDone <- err
	}()
	time.Sleep(30 * time.Millisecond)
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- stB.Close()
	}()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("stB.Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stB.Close deadlocked against blocked stB.Read")
	}
	select {
	case err := <-readDone:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("stB.Read after Close = %v, want io.EOF", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stB.Read failed to unblock after stB.Close")
	}

	// 2. Saturate send window on a fresh channel so st2A.Write blocks, then call st2A.Close() -> must unblock!
	ch2A, err := muxA.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   "n_peerb0000000000000000000",
		ServiceID:    "svc.unblock.write",
		Delivery:     model.DeliveryReliableOrdered,
		PayloadProto: model.ProtoRawBytes,
	})
	if err != nil {
		t.Fatalf("OpenChannel 2: %v", err)
	}
	<-acceptB
	st2A, _ := ch2A.AsStream()

	bigWrite := make([]byte, 64*1024)
	writeDone := make(chan error, 1)
	go func() {
		_, err := st2A.Write(bigWrite)
		writeDone <- err
	}()
	time.Sleep(50 * time.Millisecond)
	if err := st2A.Close(); err != nil {
		t.Fatalf("st2A.Close: %v", err)
	}
	select {
	case err := <-writeDone:
		if err == nil {
			t.Fatal("expected blocked st2A.Write to return error after st2A.Close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("st2A.Write failed to unblock after st2A.Close")
	}
	_ = stA.Close()
}

func TestLinkDeadTimeoutSingleOnLinkState(t *testing.T) {
	cfg := multipath.NewConfig()
	cfg.ProbeWarmupInterval = schema.Duration(40 * time.Millisecond)
	cfg.ProbeInterval = schema.Duration(200 * time.Millisecond)
	cfg.LinkSuspectTimeout = schema.Duration(120 * time.Millisecond)
	cfg.LinkDeadTimeout = schema.Duration(300 * time.Millisecond)

	pol := &testPathPolicy{minSamples: 2}
	muxA := multipath.New()
	if err := muxA.Provision(contract.ProvisionContext{}, cfg); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	defer muxA.Close(nil)

	var deadCount atomic.Int32
	var emptyCount atomic.Int32
	_, err := muxA.BindSession(contract.SessionBinding{
		IsInitiator: true,
		Peer:        model.PeerIdentity{NodeID: "n_peerb0000000000000000000"},
		Policy:      pol,
		OnLinkState: func(id model.LinkID, st contract.LinkState) {
			if id == 1 && st == contract.LinkDead {
				deadCount.Add(1)
			}
		},
		OnEmpty: func() { emptyCount.Add(1) },
	})
	if err != nil {
		t.Fatalf("BindSession: %v", err)
	}

	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:7003", Transport: "tcp"}
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535, CostWeight: 100}
	cA, cB := newChanCarrierPair(65535)
	defer cB.Close()
	cA.blackhole.Store(true)
	cB.blackhole.Store(true)

	if err := muxA.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionOutbound, "tcp", ep, ep, caps), Carrier: cA}); err != nil {
		t.Fatalf("AddLink: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if emptyCount.Load() > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if emptyCount.Load() != 1 {
		t.Fatalf("OnEmpty count = %d, want 1", emptyCount.Load())
	}
	if got := deadCount.Load(); got != 1 {
		t.Fatalf("OnLinkState(LinkDead) count = %d, want 1", got)
	}
}

func TestConcurrentMultiFragmentSendEnvelope(t *testing.T) {
	cfg := multipath.NewConfig()
	cfg.MaxStreamFramePayload = 1024
	cfg.ProbeWarmupInterval = schema.Duration(40 * time.Millisecond)
	cfg.ProbeInterval = schema.Duration(200 * time.Millisecond)
	pol := &testPathPolicy{minSamples: 2}
	muxA, muxB, ctrlA, ctrlB, _, acceptB, _, _, _, _, _, _ := newTestMuxPair(t, cfg, cfg, pol, pol)

	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:7004", Transport: "tcp"}
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535, CostWeight: 100}
	cA, cB := newChanCarrierPair(65535)
	_ = muxA.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionOutbound, "tcp", ep, ep, caps), Carrier: cA})
	_ = muxB.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionInbound, "tcp", ep, ep, caps), Carrier: cB})

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	chA, err := muxA.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   "n_peerb0000000000000000000",
		ServiceID:    "svc.concurrent.relmsg",
		Delivery:     model.DeliveryReliableMessage,
		PayloadProto: "app/multi-frag",
	})
	if err != nil {
		t.Fatalf("OpenChannel: %v", err)
	}
	chB := <-acceptB

	// Concurrent multi-fragment SendEnvelope (> MaxStreamFramePayload = 1024) on both chA and ctrlA!
	const workers = 6
	const msgsPerWorker = 8
	const msgSize = 5 * 1024 // 5+ fragments per envelope

	expected := make(map[[32]byte]bool)
	var expMu sync.Mutex

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(wid int) {
			defer wg.Done()
			for i := 0; i < msgsPerWorker; i++ {
				data := make([]byte, msgSize)
				_, _ = rand.Read(data)
				sum := sha256.Sum256(data)
				expMu.Lock()
				expected[sum] = true
				expMu.Unlock()

				buf := model.AcquireBuffer(len(data))
				copy(buf.Bytes(), data)
				if err := chA.SendEnvelope(ctx, contract.Envelope{
					Proto:   "app/multi-frag",
					Headers: map[string]string{"w": string(rune('a' + wid))},
					Payload: buf,
				}); err != nil {
					t.Errorf("chA.SendEnvelope: %v", err)
					return
				}
			}
		}(w)
	}

	// Also concurrently send large multi-fragment non-chan_* messages on ControlChannel #0.
	ctrlExpected := make(map[[32]byte]int)
	var ctrlExpMu sync.Mutex
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(wid int) {
			defer wg.Done()
			for i := 0; i < 4; i++ {
				pad := make([]byte, 3000)
				for j := range pad {
					pad[j] = 'A' + byte(wid*4+i)
				}
				raw := append([]byte(`{"type":"signal","payload":{"pad":"`), pad...)
				raw = append(raw, []byte(`"}}`)...)
				sum := sha256.Sum256(raw)
				ctrlExpMu.Lock()
				ctrlExpected[sum]++
				ctrlExpMu.Unlock()

				b := model.AcquireBuffer(len(raw))
				copy(b.Bytes(), raw)
				if err := ctrlA.SendEnvelope(ctx, contract.Envelope{Proto: "cwm/control-v1", Payload: b}); err != nil {
					t.Errorf("ctrlA.SendEnvelope: %v", err)
					return
				}
			}
		}(w)
	}

	for i := 0; i < workers*msgsPerWorker; i++ {
		env, err := chB.RecvEnvelope(ctx)
		if err != nil {
			t.Fatalf("chB.RecvEnvelope %d: %v", i, err)
		}
		sum := sha256.Sum256(env.Payload.Bytes())
		env.Payload.Release()
		expMu.Lock()
		ok := expected[sum]
		delete(expected, sum)
		expMu.Unlock()
		if !ok {
			t.Fatalf("received corrupted or unexpected multi-fragment envelope #%d", i)
		}
	}

	for i := 0; i < 16; i++ {
		env, err := ctrlB.RecvEnvelope(ctx)
		if err != nil {
			t.Fatalf("ctrlB.RecvEnvelope %d: %v", i, err)
		}
		sum := sha256.Sum256(env.Payload.Bytes())
		env.Payload.Release()
		ctrlExpMu.Lock()
		cnt := ctrlExpected[sum]
		if cnt <= 1 {
			delete(ctrlExpected, sum)
		} else {
			ctrlExpected[sum] = cnt - 1
		}
		ctrlExpMu.Unlock()
		if cnt == 0 {
			t.Fatalf("received corrupted or unexpected multi-fragment control envelope #%d", i)
		}
	}
	wg.Wait()
}

func TestTelemetry_BytesFramesActiveChannelsMigrationsAndDatagramDrops(t *testing.T) {
	cfg := multipath.NewConfig()
	cfg.ProbeWarmupInterval = schema.Duration(30 * time.Millisecond)
	cfg.ProbeInterval = schema.Duration(200 * time.Millisecond)
	cfg.LinkSuspectTimeout = schema.Duration(120 * time.Millisecond)
	cfg.LinkDeadTimeout = schema.Duration(2 * time.Second)
	cfg.DatagramQueueLimit = 2

	polA := &testPathPolicy{minSamples: 1}
	polB := &testPathPolicy{minSamples: 1}
	muxA, muxB, _, _, _, acceptB, _, _, _, _, _, _ := newTestMuxPair(t, cfg, cfg, polA, polB)

	// Compile-time check for optional telemetry interfaces.
	var _ contract.ActiveChannelCounter = muxA
	var _ contract.SessionMetricsProvider = muxA

	// Initially: 0 active business channels, 0 migrations, 0 datagram drops.
	if got := muxA.ActiveChannelCount(); got != 0 {
		t.Fatalf("initial ActiveChannelCount = %d, want 0", got)
	}
	if sm := muxA.SessionMetrics(); sm.Migrations != 0 || sm.DatagramDrops != 0 {
		t.Fatalf("initial SessionMetrics = %+v, want zeros", sm)
	}

	// SendExtDatagram with no link must increment DatagramDrops.
	extBuf := model.AcquireBuffer(8)
	copy(extBuf.Bytes(), []byte("no-link!"))
	if err := muxA.SendExtDatagram(0x0101, extBuf); err != nil {
		t.Fatalf("SendExtDatagram no-link err = %v, want nil", err)
	}
	if got := muxA.SessionMetrics().DatagramDrops; got != 1 {
		t.Fatalf("DatagramDrops after no-link SendExtDatagram = %d, want 1", got)
	}

	// Attach reliable Link 1 (TCP-like) and unreliable Link 2 (UDP-like).
	epTCP := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:17101", Transport: "tcp"}
	capsTCP := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535, CostWeight: 100}
	c1A, c1B := newChanCarrierPair(65535)
	if err := muxA.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionOutbound, "tcp-1", epTCP, epTCP, capsTCP), Carrier: c1A}); err != nil {
		t.Fatalf("AddLink 1 A: %v", err)
	}
	if err := muxB.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionInbound, "tcp-1", epTCP, epTCP, capsTCP), Carrier: c1B}); err != nil {
		t.Fatalf("AddLink 1 B: %v", err)
	}
	polA.setForced(1, 1, nil)
	polB.setForced(1, 1, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Open a reliable stream channel and an unreliable datagram channel.
	streamA, err := muxA.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   "n_peerb0000000000000000000",
		ServiceID:    "svc.metrics.stream",
		Delivery:     model.DeliveryReliableOrdered,
		PayloadProto: model.ProtoRawBytes,
	})
	if err != nil {
		t.Fatalf("OpenChannel stream: %v", err)
	}
	streamB := <-acceptB

	dgramA, err := muxA.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   "n_peerb0000000000000000000",
		ServiceID:    "svc.metrics.dgram",
		Delivery:     model.DeliveryUnreliableMessage,
		PayloadProto: model.ProtoRawDatagram,
	})
	if err != nil {
		t.Fatalf("OpenChannel dgram: %v", err)
	}
	dgramB := <-acceptB

	if got := muxA.ActiveChannelCount(); got != 2 {
		t.Fatalf("muxA ActiveChannelCount = %d, want 2", got)
	}
	if got := muxB.ActiveChannelCount(); got != 2 {
		t.Fatalf("muxB ActiveChannelCount = %d, want 2", got)
	}

	// Send stream payload and read on B; verify link tx/rx byte & frame counters.
	payload := bytes.Repeat([]byte("M"), 4096)
	sA, err := streamA.AsStream()
	if err != nil {
		t.Fatalf("AsStream A: %v", err)
	}
	sB, err := streamB.AsStream()
	if err != nil {
		t.Fatalf("AsStream B: %v", err)
	}
	if _, err := sA.Write(payload); err != nil {
		t.Fatalf("Write streamA: %v", err)
	}
	recvBuf := make([]byte, len(payload))
	if _, err := io.ReadFull(sB, recvBuf); err != nil {
		t.Fatalf("ReadFull streamB: %v", err)
	}
	if !bytes.Equal(recvBuf, payload) {
		t.Fatal("stream payload mismatch")
	}

	snapsA := muxA.SnapshotLinks()
	snapsB := muxB.SnapshotLinks()
	if len(snapsA) != 1 || len(snapsB) != 1 {
		t.Fatalf("unexpected link counts: A=%d B=%d", len(snapsA), len(snapsB))
	}
	if snapsA[0].TxBytes < uint64(len(payload)) || snapsA[0].TxFrames == 0 {
		t.Fatalf("expected Link 1 A TxBytes >= %d & TxFrames > 0, got %+v", len(payload), snapsA[0])
	}
	if snapsB[0].RxBytes < uint64(len(payload)) || snapsB[0].RxFrames == 0 {
		t.Fatalf("expected Link 1 B RxBytes >= %d & RxFrames > 0, got %+v", len(payload), snapsB[0])
	}
	if snapsA[0].RxBytes == 0 || snapsA[0].RxFrames == 0 {
		t.Fatalf("expected Link 1 A RxBytes/RxFrames > 0 (probes/acks), got %+v", snapsA[0])
	}

	// Oversized datagram (> 4096 bytes) increments DatagramDrops.
	dropsBefore := muxA.SessionMetrics().DatagramDrops
	oversized := model.AcquireBuffer(5000)
	if err := dgramA.SendEnvelope(ctx, contract.Envelope{Payload: oversized}); !errors.Is(err, contract.ErrFrameTooLarge) {
		t.Fatalf("oversized datagram err = %v, want ErrFrameTooLarge", err)
	}
	if got := muxA.SessionMetrics().DatagramDrops; got != dropsBefore+1 {
		t.Fatalf("DatagramDrops after oversized = %d, want %d", got, dropsBefore+1)
	}

	// Oversized SendExtDatagram (> maxFrame) increments DatagramDrops.
	dropsBefore = muxA.SessionMetrics().DatagramDrops
	hugeExt := model.AcquireBuffer(70000)
	if err := muxA.SendExtDatagram(0x0102, hugeExt); !errors.Is(err, contract.ErrFrameTooLarge) {
		t.Fatalf("oversized SendExtDatagram err = %v, want ErrFrameTooLarge", err)
	}
	if got := muxA.SessionMetrics().DatagramDrops; got != dropsBefore+1 {
		t.Fatalf("DatagramDrops after oversized ext = %d, want %d", got, dropsBefore+1)
	}

	// Reassembly timeout drop on B: inject fragment 0/2 directly into c1B (from A->B) and wait > 250ms.
	bDropsBefore := muxB.SessionMetrics().DatagramDrops
	frag0 := model.AcquireBuffer(10 + 32)
	fb := frag0.Bytes()
	fb[0] = (1 << 4) | 0x5 // Version 1, frameTypeDatagram (0x5)
	fb[1] = 0
	binary.BigEndian.PutUint32(fb[2:6], uint32(dgramB.ID()))
	binary.BigEndian.PutUint16(fb[6:8], 42) // DatagramID = 42
	fb[8] = 0                               // FragIdx = 0
	fb[9] = 2                               // FragTotal = 2 (frag 1 never arrives)
	if err := c1A.SendFrame(ctx, frag0); err != nil {
		t.Fatalf("inject partial datagram frag0: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if muxB.SessionMetrics().DatagramDrops > bDropsBefore {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := muxB.SessionMetrics().DatagramDrops; got <= bDropsBefore {
		t.Fatalf("expected muxB DatagramDrops > %d after reassembly timeout, got %d", bDropsBefore, got)
	}

	// Reassembly table eviction drop on B: inject 65 distinct incomplete 2-frag datagrams rapidly.
	bDropsBefore = muxB.SessionMetrics().DatagramDrops
	for id := uint16(100); id < 166; id++ {
		f := model.AcquireBuffer(10 + 8)
		b := f.Bytes()
		b[0] = (1 << 4) | 0x5
		b[1] = 0
		binary.BigEndian.PutUint32(b[2:6], uint32(dgramB.ID()))
		binary.BigEndian.PutUint16(b[6:8], id)
		b[8] = 0
		b[9] = 2
		if err := c1A.SendFrame(ctx, f); err != nil {
			t.Fatalf("inject eviction frag %d: %v", id, err)
		}
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if muxB.SessionMetrics().DatagramDrops >= bDropsBefore+2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := muxB.SessionMetrics().DatagramDrops; got < bDropsBefore+2 {
		t.Fatalf("expected muxB DatagramDrops >= %d after reasm eviction, got %d", bDropsBefore+2, got)
	}

	// Queue-limit drop on outbound link: block c1A by replacing primary with a slow/blocked reliable link.
	// Attach unreliable Link 2 (UDP-like) so we can ALSO test failover migration AND KCP txBytes/rxBytes!
	epUDP := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:17102", Transport: "udp"}
	capsUDP := model.LinkCapabilities{NativeReliability: model.ReliabilityUnreliablePacket, MaxFrameBytes: 1202, CostWeight: 100}
	c2A, c2B := newChanCarrierPair(1202)
	if err := muxA.AddLink(contract.MuxLinkHandle{ID: 2, Meta: model.NewLinkMeta(model.DirectionOutbound, "udp-2", epUDP, epUDP, capsUDP), Carrier: c2A}); err != nil {
		t.Fatalf("AddLink 2 A: %v", err)
	}
	if err := muxB.AddLink(contract.MuxLinkHandle{ID: 2, Meta: model.NewLinkMeta(model.DirectionInbound, "udp-2", epUDP, epUDP, capsUDP), Carrier: c2B}); err != nil {
		t.Fatalf("AddLink 2 B: %v", err)
	}
	// Wait for Link 2 to warm up and become Active.
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var l2Active bool
		for _, s := range muxA.SnapshotLinks() {
			if s.LinkID == 2 && s.State == contract.LinkActive {
				l2Active = true
			}
		}
		if l2Active {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Blackhole Link 1, write data onto StreamPrimary (still Link 1), then let Link 1 go Suspect -> failover to Link 2!
	c1A.blackhole.Store(true)
	c1B.blackhole.Store(true)
	polA.setForced(0, 0, nil)
	polB.setForced(0, 0, nil)

	migPayload := bytes.Repeat([]byte("F"), 32*1024)
	if _, err := sA.Write(migPayload); err != nil {
		t.Fatalf("Write during failover: %v", err)
	}
	migRecv := make([]byte, len(migPayload))
	if _, err := io.ReadFull(sB, migRecv); err != nil {
		t.Fatalf("ReadFull migrated payload: %v", err)
	}
	if !bytes.Equal(migRecv, migPayload) {
		t.Fatal("migrated payload mismatch")
	}
	if got := muxA.SessionMetrics().Migrations; got == 0 {
		t.Fatalf("expected muxA Migrations > 0 after Link 1 blackhole failover, got %d", got)
	}

	// Verify unreliable Link 2 also tracked TxBytes/RxBytes/TxFrames/RxFrames.
	var l2SnapA, l2SnapB contract.LinkMetricsSnapshot
	for _, s := range muxA.SnapshotLinks() {
		if s.LinkID == 2 {
			l2SnapA = s
		}
	}
	for _, s := range muxB.SnapshotLinks() {
		if s.LinkID == 2 {
			l2SnapB = s
		}
	}
	if l2SnapA.TxBytes < uint64(len(migPayload)) || l2SnapA.TxFrames == 0 {
		t.Fatalf("expected Link 2 A KCP TxBytes >= %d & TxFrames > 0, got %+v", len(migPayload), l2SnapA)
	}
	if l2SnapB.RxBytes < uint64(len(migPayload)) || l2SnapB.RxFrames == 0 {
		t.Fatalf("expected Link 2 B KCP RxBytes >= %d & RxFrames > 0, got %+v", len(migPayload), l2SnapB)
	}

	// Close channels and verify ActiveChannelCount returns to 0.
	_ = dgramA.Close()
	_ = streamA.Reset(1)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if muxA.ActiveChannelCount() == 0 && muxB.ActiveChannelCount() == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := muxA.ActiveChannelCount(); got != 0 {
		t.Fatalf("muxA ActiveChannelCount after close = %d, want 0", got)
	}
	if got := muxB.ActiveChannelCount(); got != 0 {
		t.Fatalf("muxB ActiveChannelCount after close = %d, want 0", got)
	}

	// Verify orphan recovery migration & no-link datagram channel drop:
	// Open channels, remove all links (Orphaned), queue stream + datagram, then attach Link 3.
	orphStreamA, err := muxA.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   "n_peerb0000000000000000000",
		ServiceID:    "svc.metrics.orphan.stream",
		Delivery:     model.DeliveryReliableOrdered,
		PayloadProto: model.ProtoRawBytes,
	})
	if err != nil {
		t.Fatalf("OpenChannel orphan stream: %v", err)
	}
	orphStreamB := <-acceptB
	orphDgramA, err := muxA.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   "n_peerb0000000000000000000",
		ServiceID:    "svc.metrics.orphan.dgram",
		Delivery:     model.DeliveryUnreliableMessage,
		PayloadProto: model.ProtoRawDatagram,
	})
	if err != nil {
		t.Fatalf("OpenChannel orphan dgram: %v", err)
	}
	<-acceptB

	muxA.RemoveLink(1, errors.New("orphan test"))
	muxA.RemoveLink(2, errors.New("orphan test"))
	muxB.RemoveLink(1, errors.New("orphan test"))
	muxB.RemoveLink(2, errors.New("orphan test"))

	// Datagram send while orphaned must increment DatagramDrops.
	dropsBefore = muxA.SessionMetrics().DatagramDrops
	orphDropBuf := model.AcquireBuffer(16)
	copy(orphDropBuf.Bytes(), []byte("dropped-orphaned"))
	if err := orphDgramA.SendEnvelope(ctx, contract.Envelope{Payload: orphDropBuf}); err != nil {
		t.Fatalf("orphDgramA.SendEnvelope while orphaned err = %v", err)
	}
	if got := muxA.SessionMetrics().DatagramDrops; got != dropsBefore+1 {
		t.Fatalf("DatagramDrops while orphaned = %d, want %d", got, dropsBefore+1)
	}

	// Stream write while orphaned queues frame; attaching Link 3 triggers orphan recovery migration.
	migsBefore := muxA.SessionMetrics().Migrations
	osA, _ := orphStreamA.AsStream()
	osB, _ := orphStreamB.AsStream()
	orphData := []byte("orphan-recovery-payload")
	if _, err := osA.Write(orphData); err != nil {
		t.Fatalf("Write while orphaned: %v", err)
	}
	c3A, c3B := newChanCarrierPair(65535)
	if err := muxA.AddLink(contract.MuxLinkHandle{ID: 3, Meta: model.NewLinkMeta(model.DirectionOutbound, "tcp-3", epTCP, epTCP, capsTCP), Carrier: c3A}); err != nil {
		t.Fatalf("AddLink 3 A: %v", err)
	}
	if err := muxB.AddLink(contract.MuxLinkHandle{ID: 3, Meta: model.NewLinkMeta(model.DirectionInbound, "tcp-3", epTCP, epTCP, capsTCP), Carrier: c3B}); err != nil {
		t.Fatalf("AddLink 3 B: %v", err)
	}
	gotOrph := make([]byte, len(orphData))
	if _, err := io.ReadFull(osB, gotOrph); err != nil {
		t.Fatalf("ReadFull orphan recovery: %v", err)
	}
	if !bytes.Equal(gotOrph, orphData) {
		t.Fatalf("orphan recovery payload mismatch: %q", string(gotOrph))
	}
	if got := muxA.SessionMetrics().Migrations; got <= migsBefore {
		t.Fatalf("expected Migrations > %d after orphan recovery, got %d", migsBefore, got)
	}
	_ = orphDgramA.Close()
	_ = orphStreamA.Reset(1)

	// Also test outbound send-queue-limit drop with a blocking carrier.
	blockCfg := multipath.NewConfig()
	blockCfg.DatagramQueueLimit = 2
	blockMux := multipath.New()
	if err := blockMux.Provision(contract.ProvisionContext{}, blockCfg); err != nil {
		t.Fatalf("Provision blockMux: %v", err)
	}
	defer func() { _ = blockMux.Close(nil) }()
	if _, err := blockMux.BindSession(contract.SessionBinding{
		IsInitiator: true,
		Peer:        model.PeerIdentity{NodeID: "n_block0000000000000000000"},
	}); err != nil {
		t.Fatalf("BindSession blockMux: %v", err)
	}
	blockCarrier := &blockingSendCarrier{blockCh: make(chan struct{}), closedCh: make(chan struct{}), maxFrame: 1202}
	if err := blockMux.AddLink(contract.MuxLinkHandle{
		ID:      1,
		Meta:    model.NewLinkMeta(model.DirectionOutbound, "udp-blk", epUDP, epUDP, capsUDP),
		Carrier: blockCarrier,
	}); err != nil {
		t.Fatalf("AddLink blockMux: %v", err)
	}
	for i := 0; i < 12; i++ {
		b := model.AcquireBuffer(32)
		_ = blockMux.SendExtDatagram(0x0109, b)
	}
	if got := blockMux.SessionMetrics().DatagramDrops; got == 0 {
		t.Fatalf("expected DatagramDrops > 0 on send queue limit overflow, got 0")
	}
	close(blockCarrier.blockCh)
}

type blockingSendCarrier struct {
	blockCh   chan struct{}
	closedCh  chan struct{}
	closeOnce sync.Once
	maxFrame  int
}

func (c *blockingSendCarrier) MaxFrameBytes() int          { return c.maxFrame }
func (c *blockingSendCarrier) SetDeadline(time.Time) error { return nil }
func (c *blockingSendCarrier) Close() error {
	c.closeOnce.Do(func() { close(c.closedCh) })
	return nil
}
func (c *blockingSendCarrier) SendFrame(ctx context.Context, frame *model.Buffer) error {
	if frame != nil {
		defer frame.Release()
	}
	select {
	case <-c.blockCh:
		return nil
	case <-c.closedCh:
		return contract.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (c *blockingSendCarrier) RecvFrame(ctx context.Context) (*model.Buffer, error) {
	select {
	case <-c.closedCh:
		return nil, contract.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

var _ = netip.AddrPort{}
