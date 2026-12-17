package acceptance_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/runtime"
	"ConnectWithMe/internal/testsim"
	noiseauth "ConnectWithMe/plugins/auth/noise"
	"ConnectWithMe/plugins/mux/multipath"
	"ConnectWithMe/plugins/outbound/direct"
	"ConnectWithMe/plugins/path/hysteresis"
	"ConnectWithMe/plugins/transport/tcp"
	"ConnectWithMe/plugins/transport/udp"
)

func lookupPhase3Specs(t *testing.T) (contract.PluginSpec, contract.PluginSpec) {
	t.Helper()
	muxSpec, ok := registry.Default().Lookup(multipath.PluginType)
	if !ok {
		t.Fatalf("%s not registered in default registry", multipath.PluginType)
	}
	pathSpec, ok := registry.Default().Lookup(hysteresis.PluginType)
	if !ok {
		t.Fatalf("%s not registered in default registry", hysteresis.PluginType)
	}
	return muxSpec, pathSpec
}

func newMultipathPair(
	t *testing.T,
	muxCfg *multipath.Config,
	pathCfg *hysteresis.Config,
	sessionIdleGrace time.Duration,
) (hostRT *runtime.NetworkRuntime, cliRT *runtime.NetworkRuntime, hostID noiseNodeIdentity, cliID noiseNodeIdentity, cleanup func()) {
	t.Helper()
	muxSpec, pathSpec := lookupPhase3Specs(t)
	if muxCfg == nil {
		muxCfg = multipath.NewConfig()
	}
	if pathCfg == nil {
		pathCfg = hysteresis.NewConfig()
	}

	hostID = newNoiseNodeIdentity(t, "mp-host", true)
	cliID = newNoiseNodeIdentity(t, "mp-cli", false)

	hostAuth := newNoiseAuth(t, "host", hostID.KeyPath, nil, []noiseauth.PeerEntry{cliID.Entry}, 3*time.Second)
	cliAuth := newNoiseAuth(t, "cli", cliID.KeyPath, []noiseauth.PeerEntry{hostID.Entry}, nil, 3*time.Second)

	hostRT = runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
		ID:               "host",
		Auth:             hostAuth,
		MuxSpec:          muxSpec,
		MuxCfg:           muxCfg,
		PathSpec:         pathSpec,
		PathCfg:          pathCfg,
		ConfirmTimeout:   3 * time.Second,
		SessionIdleGrace: sessionIdleGrace,
	})
	cliRT = runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
		ID:               "cli",
		Auth:             cliAuth,
		MuxSpec:          muxSpec,
		MuxCfg:           muxCfg,
		PathSpec:         pathSpec,
		PathCfg:          pathCfg,
		ConfirmTimeout:   3 * time.Second,
		SessionIdleGrace: sessionIdleGrace,
	})
	return hostRT, cliRT, hostID, cliID, func() {
		_ = hostRT.Stop(context.Background())
		_ = cliRT.Stop(context.Background())
	}
}

func TestSuite3_MultipathHeterogeneousFailover(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	muxCfg := multipath.NewConfig()
	pathCfg := hysteresis.NewConfig()
	hostRT, cliRT, hostID, _, cleanup := newMultipathPair(t, muxCfg, pathCfg, 0)
	defer cleanup()

	cliEvCh, unsubCli := cliRT.Host.SubscribeEvents(contract.EventLinkState)
	defer unsubCli()

	// Register a full-duplex echo/streaming service on Host so Client's mux.OpenChannel
	// is accepted via NetworkRuntime.handleInboundChannel.
	const totalBytes = 16 * 1024 * 1024
	clientTxData := make([]byte, totalBytes)
	if _, err := rand.Read(clientTxData); err != nil {
		t.Fatalf("rand.Read clientTxData: %v", err)
	}
	hostTxData := make([]byte, totalBytes)
	if _, err := rand.Read(hostTxData); err != nil {
		t.Fatalf("rand.Read hostTxData: %v", err)
	}
	wantClientToHostSHA := sha256.Sum256(clientTxData)
	wantHostToClientSHA := sha256.Sum256(hostTxData)

	type streamResult struct {
		n    int64
		hash [32]byte
		err  error
	}
	hostRxDone := make(chan streamResult, 1)
	hostTxDone := make(chan error, 1)
	hostChanAccepted := make(chan contract.Channel, 1)

	if _, err := hostRT.Host.PublishService(model.ServiceDescriptor{
		ServiceID: "svc.suite3.duplex",
		Kind:      "test.duplex",
		Delivery:  model.DeliveryReliableOrdered,
	}, nil, func(_ context.Context, ch contract.Channel) {
		select {
		case hostChanAccepted <- ch:
		default:
		}
		st, err := ch.AsStream()
		if err != nil {
			hostRxDone <- streamResult{err: err}
			hostTxDone <- err
			return
		}
		go func() {
			h := sha256.New()
			n, rErr := io.Copy(h, st)
			var sum [32]byte
			copy(sum[:], h.Sum(nil))
			hostRxDone <- streamResult{n: n, hash: sum, err: rErr}
		}()
		go func() {
			const chunk = 16 * 1024
			for off := 0; off < len(hostTxData); {
				end := min(off+chunk, len(hostTxData))
				if _, wErr := st.Write(hostTxData[off:end]); wErr != nil {
					hostTxDone <- wErr
					return
				}
				off = end
			}
			hostTxDone <- st.CloseWrite()
		}()
	}); err != nil {
		t.Fatalf("PublishService: %v", err)
	}

	// Link A: StreamProfile (BaseLatency 75ms -> ~150ms RTT, StallProb 0.02, StallFor 300ms).
	statsA := &testsim.Stats{}
	profAC2S := testsim.NewAtomicStreamProfile(testsim.StreamProfile{
		BaseLatency: 75 * time.Millisecond,
		StallProb:   0.02,
		StallFor:    300 * time.Millisecond,
	})
	profAS2C := testsim.NewAtomicStreamProfile(testsim.StreamProfile{
		BaseLatency: 75 * time.Millisecond,
		StallProb:   0.02,
		StallFor:    300 * time.Millisecond,
	})
	aOut, aIn := testsim.NewSimStreamRawLinkPair(testsim.SimStreamLinkConfig{
		Clock:       testsim.RealClock(),
		Seed:        301,
		Stats:       statsA,
		SourceID:    "sim.stream.linkA",
		ClientToSrv: profAC2S,
		SrvToClient: profAS2C,
	})

	acceptACh := make(chan acceptResult, 1)
	go func() {
		pl, sess, err := hostRT.AcceptInbound(ctx, aIn, nil, nil)
		acceptACh <- acceptResult{pl: pl, sess: sess, err: err}
	}()

	plAOut, cliSess, err := cliRT.EstablishOutbound(ctx, hostID.NodeID, "cand-link-a", aOut, nil, "")
	if err != nil {
		t.Fatalf("EstablishOutbound Link A: %v", err)
	}
	resA := <-acceptACh
	if resA.err != nil {
		t.Fatalf("AcceptInbound Link A: %v", resA.err)
	}
	hostSess := resA.sess

	// Wait for Link A to warm up so its RTT/Score baseline is established before opening stream.
	deadlineWarmA := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadlineWarmA) {
		snaps := cliSess.SnapshotInfo().Links
		if len(snaps) == 1 && snaps[0].State == contract.LinkActive && snaps[0].ProbeSamples >= uint32(pathCfg.MinProbeSamples) {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}

	chCli, err := cliSess.Mux.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   hostID.NodeID,
		ServiceID:    "svc.suite3.duplex",
		Delivery:     model.DeliveryReliableOrdered,
		PayloadProto: model.ProtoRawBytes,
	})
	if err != nil {
		t.Fatalf("OpenChannel: %v", err)
	}
	select {
	case <-hostChanAccepted:
	case <-ctx.Done():
		t.Fatal("timed out waiting for host channel accept")
	}

	stCli, err := chCli.AsStream()
	if err != nil {
		t.Fatalf("AsStream: %v", err)
	}

	var clientSent atomic.Int64
	var clientRecv atomic.Int64
	cliRxDone := make(chan streamResult, 1)
	cliTxDone := make(chan error, 1)

	go func() {
		h := sha256.New()
		buf := make([]byte, 32*1024)
		var total int64
		for {
			n, rErr := stCli.Read(buf)
			if n > 0 {
				_, _ = h.Write(buf[:n])
				total += int64(n)
				clientRecv.Add(int64(n))
			}
			if rErr == io.EOF {
				var sum [32]byte
				copy(sum[:], h.Sum(nil))
				cliRxDone <- streamResult{n: total, hash: sum, err: nil}
				return
			}
			if rErr != nil {
				cliRxDone <- streamResult{n: total, err: rErr}
				return
			}
		}
	}()

	go func() {
		const chunk = 16 * 1024
		for off := 0; off < len(clientTxData); {
			end := min(off+chunk, len(clientTxData))
			n, wErr := stCli.Write(clientTxData[off:end])
			if n > 0 {
				clientSent.Add(int64(n))
			}
			if wErr != nil {
				cliTxDone <- wErr
				return
			}
			off = end
		}
		cliTxDone <- stCli.CloseWrite()
	}()

	// Wait until ~2 MiB has been written/streamed on Link A, then inject Link B.
	for clientSent.Load() < 2*1024*1024 {
		select {
		case <-ctx.Done():
			t.Fatal("timed out waiting for 2 MiB on Link A")
		default:
			time.Sleep(15 * time.Millisecond)
		}
	}

	simNetB := testsim.NewSimNetwork(testsim.WithSeed(302))
	profBC2S := testsim.NewAtomicPacketProfile(testsim.PacketProfile{
		BaseLatency:  7500 * time.Microsecond, // 7.5ms
		DropRate:     0.01,
		BandwidthBps: 50_000_000,
	})
	profBS2C := testsim.NewAtomicPacketProfile(testsim.PacketProfile{
		BaseLatency:  7500 * time.Microsecond, // 7.5ms
		DropRate:     0.01,
		BandwidthBps: 50_000_000,
	})
	bOut, bIn, err := testsim.NewSimPacketRawLinkPair(testsim.SimPacketLinkConfig{
		Net:         simNetB,
		SourceID:    "sim.udp.linkB",
		ClientToSrv: profBC2S,
		SrvToClient: profBS2C,
	})
	if err != nil {
		t.Fatalf("NewSimPacketRawLinkPair Link B: %v", err)
	}

	acceptBCh := make(chan acceptResult, 1)
	go func() {
		pl, sess, err := hostRT.AcceptInbound(ctx, bIn, nil, nil)
		acceptBCh <- acceptResult{pl: pl, sess: sess, err: err}
	}()

	plBOut, cliSessB, err := cliRT.EstablishOutbound(ctx, hostID.NodeID, "cand-link-b", bOut, nil, "")
	if err != nil {
		t.Fatalf("EstablishOutbound Link B: %v", err)
	}
	resB := <-acceptBCh
	if resB.err != nil {
		t.Fatalf("AcceptInbound Link B: %v", resB.err)
	}
	if cliSessB.SessionID != cliSess.SessionID || resB.sess.SessionID != hostSess.SessionID {
		t.Fatalf("Link B did not bind to existing session: cli(%s vs %s) host(%s vs %s)",
			cliSessB.SessionID, cliSess.SessionID, resB.sess.SessionID, hostSess.SessionID)
	}

	// Wait for Link B to pass min_probe_samples and enter LinkActive.
	var linkBActiveAt time.Time
	warmDeadlineB := time.Now().Add(5 * time.Second)
	for time.Now().Before(warmDeadlineB) {
		snaps := cliSess.SnapshotInfo().Links
		var bSnap *contract.LinkMetricsSnapshot
		for i := range snaps {
			if snaps[i].LinkID == plBOut.ID {
				bSnap = &snaps[i]
				break
			}
		}
		if bSnap != nil && bSnap.State == contract.LinkActive && bSnap.ProbeSamples >= uint32(pathCfg.MinProbeSamples) {
			linkBActiveAt = time.Now()
			break
		}
		if ctx.Err() != nil {
			t.Fatal("timed out waiting for Link B LinkActive")
		}
		time.Sleep(25 * time.Millisecond)
	}
	if linkBActiveAt.IsZero() {
		t.Fatal("Link B failed to reach LinkActive within 5s")
	}

	// Verify Link B becomes StreamPrimary (data frames flow over Link B) within <= 3s after warm-up.
	bBaselineBytes := simNetB.Stats().PacketBytesDelivered.Load()
	switchDeadline := linkBActiveAt.Add(3 * time.Second)
	var switchedToB bool
	for time.Now().Before(switchDeadline) {
		if simNetB.Stats().PacketBytesDelivered.Load()-bBaselineBytes > 256*1024 {
			switchedToB = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !switchedToB {
		t.Fatalf("StreamPrimary did not switch to Link B within 3s after warm-up; snaps=%+v", cliSess.SnapshotInfo().Links)
	}

	// Verify Link B score is strictly better (lower) than Link A score.
	var scoreA, scoreB float64
	for _, s := range cliSess.SnapshotInfo().Links {
		switch s.LinkID {
		case plAOut.ID:
			scoreA = s.Score
		case plBOut.ID:
			scoreB = s.Score
		}
	}
	if !(scoreB < scoreA) {
		t.Fatalf("expected Link B score (%v) < Link A score (%v)", scoreB, scoreA)
	}
	t.Logf("Link B became StreamPrimary in %v after warm-up (scoreA=%.2f scoreB=%.2f)", time.Since(linkBActiveAt), scoreA, scoreB)

	// Wait until ~10 MiB has been sent/received, then blackhole Link B.
	for clientSent.Load() < 10*1024*1024 && clientRecv.Load() < 10*1024*1024 {
		select {
		case <-ctx.Done():
			t.Fatalf("timed out waiting for 10 MiB threshold (sent=%d recv=%d)", clientSent.Load(), clientRecv.Load())
		default:
			time.Sleep(20 * time.Millisecond)
		}
	}

	// Drain stale EventLinkState events before blackholing Link B.
drainLoop:
	for {
		select {
		case <-cliEvCh:
		default:
			break drainLoop
		}
	}

	aBytesAtBlackhole := statsA.StreamBytesDelivered.Load()
	blackholeAt := time.Now()
	profBC2S.Update(func(p *testsim.PacketProfile) { p.Blackhole = true })
	profBS2C.Update(func(p *testsim.PacketProfile) { p.Blackhole = true })

	// Observe LinkSuspect event for Link B and verify data flow resumes on Link A within < 3s from Suspect.
	var suspectAt time.Time
	var resumedOnA bool
	var resumedAt time.Time
	failoverDeadline := blackholeAt.Add(8 * time.Second)
	for time.Now().Before(failoverDeadline) {
		select {
		case ev := <-cliEvCh:
			if ev.LinkID == plBOut.ID {
				if st, ok := ev.Data.(contract.LinkState); ok && st == contract.LinkSuspect && suspectAt.IsZero() {
					suspectAt = ev.Time
				}
			}
		default:
		}
		if !suspectAt.IsZero() && statsA.StreamBytesDelivered.Load()-aBytesAtBlackhole > 128*1024 {
			resumedOnA = true
			resumedAt = time.Now()
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if suspectAt.IsZero() {
		t.Fatal("Link B did not emit LinkSuspect after Blackhole=true")
	}
	if !resumedOnA {
		t.Fatal("data flow did not resume on Link A after Link B blackhole")
	}
	failoverLatency := resumedAt.Sub(suspectAt)
	if failoverLatency >= 3*time.Second {
		t.Fatalf("failover back to Link A took %v after LinkSuspect, want < 3s", failoverLatency)
	}
	t.Logf("Link B blackhole -> Suspect in %v, data resumed on Link A in %v after Suspect (total %v)",
		suspectAt.Sub(blackholeAt), failoverLatency, resumedAt.Sub(blackholeAt))

	// Wait for full 16 MiB bidirectional completion and verify SHA-256 on both ends.
	if err := <-cliTxDone; err != nil {
		t.Fatalf("client Write/CloseWrite: %v", err)
	}
	if err := <-hostTxDone; err != nil {
		t.Fatalf("host Write/CloseWrite: %v", err)
	}
	cliRx := <-cliRxDone
	if cliRx.err != nil {
		t.Fatalf("client ReadAll: %v", cliRx.err)
	}
	hostRx := <-hostRxDone
	if hostRx.err != nil {
		t.Fatalf("host ReadAll: %v", hostRx.err)
	}

	if hostRx.n != totalBytes {
		t.Fatalf("host received %d bytes, want %d", hostRx.n, totalBytes)
	}
	if cliRx.n != totalBytes {
		t.Fatalf("client received %d bytes, want %d", cliRx.n, totalBytes)
	}
	if hostRx.hash != wantClientToHostSHA {
		t.Fatalf("client->host 16 MiB SHA-256 mismatch")
	}
	if cliRx.hash != wantHostToClientSHA {
		t.Fatalf("host->client 16 MiB SHA-256 mismatch")
	}
	_ = stCli.Close()
}

func TestSuite3_LinkBKCPCongestionEmpirical(t *testing.T) {
	cases := []struct {
		name         string
		dropRate     float64
		bandwidthBps int64
		bytesToSend  int
		minMbps      float64
	}{
		{
			name:         "DropRate_0.01_Bandwidth_50Mbps",
			dropRate:     0.01,
			bandwidthBps: 50_000_000,
			bytesToSend:  4 * 1024 * 1024,
			minMbps:      0,
		},
		{
			name:         "DropRate_0_Bandwidth_50Mbps",
			dropRate:     0,
			bandwidthBps: 50_000_000,
			bytesToSend:  8 * 1024 * 1024,
			minMbps:      0,
		},
		{
			name:         "DropRate_0_Bandwidth_10Mbps_Calibrated50Pct",
			dropRate:     0,
			bandwidthBps: 10_000_000,
			bytesToSend:  4 * 1024 * 1024,
			minMbps:      5.0, // >= 50% of 10 Mbps per 06 §5 v2.1 AIMD calibration
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()

			hostRT, cliRT, hostID, _, cleanup := newMultipathPair(t, multipath.NewConfig(), hysteresis.NewConfig(), 0)
			defer cleanup()

			payload := make([]byte, tc.bytesToSend)
			if _, err := rand.Read(payload); err != nil {
				t.Fatalf("rand.Read: %v", err)
			}
			wantSHA := sha256.Sum256(payload)

			type rxRes struct {
				n    int64
				hash [32]byte
				err  error
			}
			rxCh := make(chan rxRes, 1)
			if _, err := hostRT.Host.PublishService(model.ServiceDescriptor{
				ServiceID: "svc.linkb.bench",
				Kind:      "test.bench",
				Delivery:  model.DeliveryReliableOrdered,
			}, nil, func(_ context.Context, ch contract.Channel) {
				st, err := ch.AsStream()
				if err != nil {
					rxCh <- rxRes{err: err}
					return
				}
				h := sha256.New()
				n, rErr := io.Copy(h, st)
				var sum [32]byte
				copy(sum[:], h.Sum(nil))
				rxCh <- rxRes{n: n, hash: sum, err: rErr}
				_ = st.Close()
			}); err != nil {
				t.Fatalf("PublishService: %v", err)
			}

			simNet := testsim.NewSimNetwork(testsim.WithSeed(303))
			prof := testsim.NewAtomicPacketProfile(testsim.PacketProfile{
				BaseLatency:  7500 * time.Microsecond, // 7.5ms (15ms RTT)
				DropRate:     tc.dropRate,
				BandwidthBps: tc.bandwidthBps,
			})
			bOut, bIn, err := testsim.NewSimPacketRawLinkPair(testsim.SimPacketLinkConfig{
				Net:         simNet,
				SourceID:    "sim.udp.bench",
				ClientToSrv: prof,
				SrvToClient: prof,
			})
			if err != nil {
				t.Fatalf("NewSimPacketRawLinkPair: %v", err)
			}

			acceptCh := make(chan acceptResult, 1)
			go func() {
				pl, sess, err := hostRT.AcceptInbound(ctx, bIn, nil, nil)
				acceptCh <- acceptResult{pl: pl, sess: sess, err: err}
			}()

			_, cliSess, err := cliRT.EstablishOutbound(ctx, hostID.NodeID, "bench-b", bOut, nil, "")
			if err != nil {
				t.Fatalf("EstablishOutbound: %v", err)
			}
			res := <-acceptCh
			if res.err != nil {
				t.Fatalf("AcceptInbound: %v", res.err)
			}

			// Wait for Link B to complete warmup before starting timed transfer.
			for {
				snaps := cliSess.SnapshotInfo().Links
				if len(snaps) == 1 && snaps[0].State == contract.LinkActive {
					break
				}
				if ctx.Err() != nil {
					t.Fatal("timed out waiting for Link B LinkActive")
				}
				time.Sleep(20 * time.Millisecond)
			}

			ch, err := cliSess.Mux.OpenChannel(ctx, contract.ChannelOpenSpec{
				TargetNode:   hostID.NodeID,
				ServiceID:    "svc.linkb.bench",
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

			snapBefore := simNet.Stats().Snapshot()
			start := time.Now()
			const chunk = 16 * 1024
			for off := 0; off < len(payload); {
				end := min(off+chunk, len(payload))
				if _, err := st.Write(payload[off:end]); err != nil {
					t.Fatalf("st.Write: %v", err)
				}
				off = end
			}
			if err := st.CloseWrite(); err != nil {
				t.Fatalf("st.CloseWrite: %v", err)
			}
			rx := <-rxCh
			elapsed := time.Since(start)
			snapAfter := simNet.Stats().Snapshot()

			if rx.err != nil {
				t.Fatalf("host Read: %v", rx.err)
			}
			if rx.n != int64(tc.bytesToSend) || rx.hash != wantSHA {
				t.Fatalf("payload mismatch: n=%d want=%d", rx.n, tc.bytesToSend)
			}

			sentPkts := snapAfter.PacketsSent - snapBefore.PacketsSent
			droppedQueue := snapAfter.PacketsDroppedQueue - snapBefore.PacketsDroppedQueue
			droppedRate := snapAfter.PacketsDroppedRate - snapBefore.PacketsDroppedRate
			queueDropFrac := float64(droppedQueue) / float64(sentPkts)
			mbps := float64(tc.bytesToSend*8) / elapsed.Seconds() / 1e6

			t.Logf("EMPIRICAL %s: transferred=%dB elapsed=%v throughput=%.2f Mbps PacketsSent=%d PacketsDroppedQueue=%d (%.4f%%) PacketsDroppedRate=%d",
				tc.name, tc.bytesToSend, elapsed, mbps, sentPkts, droppedQueue, queueDropFrac*100, droppedRate)

			if queueDropFrac > 0.10 {
				t.Fatalf("queue overflow drop rate %.4f%% exceeds 10%%", queueDropFrac*100)
			}
			if mbps <= 0 {
				t.Fatalf("expected positive throughput, got %.2f Mbps", mbps)
			}
			if tc.minMbps > 0 && mbps < tc.minMbps {
				t.Fatalf("measured throughput %.2f Mbps < required %.2f Mbps", mbps, tc.minMbps)
			}
		})
	}
}

func TestSuite3_RealOSSocketsTCPAndUDP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	hostRT, cliRT, hostID, _, cleanup := newMultipathPair(t, multipath.NewConfig(), hysteresis.NewConfig(), 0)
	defer cleanup()

	hostOB := newDirectOutbound(t, "host")
	cliOB := newDirectOutbound(t, "cli")
	hostRT.AddOutbound("direct", hostOB)
	cliRT.AddOutbound("direct", cliOB)

	// Host TCP listener on 127.0.0.1:0
	tcpLn := tcp.New()
	if err := tcpLn.Provision(contract.ProvisionContext{InstanceID: "os-tcp-in"}, &tcp.ListenerConfig{
		Listen:  "127.0.0.1:0",
		NoDelay: true,
	}); err != nil {
		t.Fatalf("tcp Provision: %v", err)
	}
	tcpLn.BindNetworkHost(hostRT.Host)
	if err := tcpLn.Listen(ctx, func(lCtx context.Context, link contract.RawLink) {
		_, _, _ = hostRT.AcceptInbound(lCtx, link, nil, nil)
	}); err != nil {
		t.Fatalf("tcp Listen: %v", err)
	}
	defer tcpLn.Close()

	// Host UDP listener on 127.0.0.1:0 via SharedPacketSocket
	srvRawSock, err := hostOB.ListenPacket(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("host ListenPacket: %v", err)
	}
	srvSharedSock, err := hostRT.AddPacketSocket("os-udp-srv", srvRawSock)
	if err != nil {
		t.Fatalf("host AddPacketSocket: %v", err)
	}
	defer srvSharedSock.Close()

	udpLn := udp.New()
	if err := udpLn.Provision(contract.ProvisionContext{InstanceID: "os-udp-in"}, &udp.ListenerConfig{
		Socket: "os-udp-srv",
	}); err != nil {
		t.Fatalf("udp Provision: %v", err)
	}
	udpLn.BindNetworkHost(hostRT.Host)
	if err := udpLn.Listen(ctx, func(lCtx context.Context, link contract.RawLink) {
		_, _, _ = hostRT.AcceptInbound(lCtx, link, nil, nil)
	}); err != nil {
		t.Fatalf("udp Listen: %v", err)
	}
	defer udpLn.Close()

	// Client UDP SharedPacketSocket + TCP/UDP connectors
	cliRawSock, err := cliOB.ListenPacket(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("cli ListenPacket: %v", err)
	}
	cliSharedSock, err := cliRT.AddPacketSocket("os-udp-cli", cliRawSock)
	if err != nil {
		t.Fatalf("cli AddPacketSocket: %v", err)
	}
	defer cliSharedSock.Close()

	tcpDialer := tcp.New()
	tcpDialer.BindNetworkHost(cliRT.Host)
	tcpConn, ok := tcpDialer.Connector(tcp.PluginType)
	if !ok {
		t.Fatal("missing transport.tcp connector")
	}
	udpDialer := udp.New()
	udpDialer.BindNetworkHost(cliRT.Host)
	udpConn, ok := udpDialer.Connector(udp.PluginType)
	if !ok {
		t.Fatal("missing transport.udp connector")
	}

	const payloadSize = 2 * 1024 * 1024
	payload := make([]byte, payloadSize)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	wantSHA := sha256.Sum256(payload)

	type rxRes struct {
		n    int64
		hash [32]byte
		err  error
	}
	rxDone := make(chan rxRes, 1)
	if _, err := hostRT.Host.PublishService(model.ServiceDescriptor{
		ServiceID: "svc.os.failover",
		Kind:      "test.stream",
		Delivery:  model.DeliveryReliableOrdered,
	}, nil, func(_ context.Context, ch contract.Channel) {
		st, err := ch.AsStream()
		if err != nil {
			rxDone <- rxRes{err: err}
			return
		}
		h := sha256.New()
		n, rErr := io.Copy(h, st)
		var sum [32]byte
		copy(sum[:], h.Sum(nil))
		rxDone <- rxRes{n: n, hash: sum, err: rErr}
		_ = st.Close()
	}); err != nil {
		t.Fatalf("PublishService: %v", err)
	}

	// Dial UDP first so UDP becomes initial StreamPrimary, then bind TCP onto the same session.
	udpRaw, err := udpConn.Connect(ctx, hostID.NodeID, &udp.DialSpec{Address: srvSharedSock.LocalEndpoint().Value}, &udp.LocalOptions{Socket: "os-udp-cli"})
	if err != nil {
		t.Fatalf("UDP Connect: %v", err)
	}
	plUDP, sess1, err := cliRT.EstablishOutbound(ctx, hostID.NodeID, "os-udp", udpRaw, nil, "")
	if err != nil {
		t.Fatalf("EstablishOutbound OS UDP: %v", err)
	}

	tcpRaw, err := tcpConn.Connect(ctx, hostID.NodeID, &tcp.DialSpec{Address: tcpLn.Addr().String()}, &tcp.LocalOptions{NoDelay: true})
	if err != nil {
		t.Fatalf("TCP Connect: %v", err)
	}
	plTCP, sess2, err := cliRT.EstablishOutbound(ctx, hostID.NodeID, "os-tcp", tcpRaw, nil, "")
	if err != nil {
		t.Fatalf("EstablishOutbound OS TCP: %v", err)
	}
	if sess2.SessionID != sess1.SessionID {
		t.Fatalf("TCP link did not bind to UDP session: %s != %s", sess2.SessionID, sess1.SessionID)
	}
	if gotLinks := len(sess1.SnapshotInfo().Links); gotLinks != 2 {
		t.Fatalf("expected 2 bound OS links, got %d", gotLinks)
	}

	// Wait for both OS links to reach LinkActive.
	for {
		snaps := sess1.SnapshotInfo().Links
		active := 0
		for _, s := range snaps {
			if s.State == contract.LinkActive {
				active++
			}
		}
		if active == 2 {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("timed out waiting for both OS links LinkActive: %+v", snaps)
		}
		time.Sleep(20 * time.Millisecond)
	}

	evCh, unsub := cliRT.Host.SubscribeEvents(contract.EventLinkDown)
	defer unsub()

	ch, err := sess1.Mux.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   hostID.NodeID,
		ServiceID:    "svc.os.failover",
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

	// Write first half over UDP, close OS UDP socket mid-stream, then finish over TCP.
	half := payloadSize / 2
	const chunk = 16 * 1024
	for off := 0; off < half; {
		end := min(off+chunk, half)
		if _, err := st.Write(payload[off:end]); err != nil {
			t.Fatalf("Write part1: %v", err)
		}
		off = end
	}

	// Close the client's OS UDP socket to simulate sudden UDP loss.
	if err := cliSharedSock.Close(); err != nil {
		t.Fatalf("cliSharedSock.Close: %v", err)
	}

	// Wait for EventLinkDown on the UDP link.
	sawUDPDown := false
	for !sawUDPDown {
		select {
		case ev := <-evCh:
			if ev.LinkID == plUDP.ID {
				sawUDPDown = true
			}
		case <-ctx.Done():
			t.Fatal("timed out waiting for EventLinkDown on closed OS UDP socket")
		}
	}

	for off := half; off < payloadSize; {
		end := min(off+chunk, payloadSize)
		if _, err := st.Write(payload[off:end]); err != nil {
			t.Fatalf("Write part2 after UDP socket close: %v", err)
		}
		off = end
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}

	rx := <-rxDone
	if rx.err != nil {
		t.Fatalf("host ReadAll: %v", rx.err)
	}
	if rx.n != payloadSize || rx.hash != wantSHA {
		t.Fatalf("OS socket failover payload mismatch: n=%d want=%d", rx.n, payloadSize)
	}

	// TCP link must still be alive in session.
	snaps := sess1.SnapshotInfo().Links
	if len(snaps) != 1 || snaps[0].LinkID != plTCP.ID {
		t.Fatalf("expected only OS TCP link %d remaining, got %+v", plTCP.ID, snaps)
	}
}

var _ = direct.PluginType
