package acceptance_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/internal/testsim"
	noiseauth "ConnectWithMe/plugins/auth/noise"
)

type simConnectorFunc func(ctx context.Context, target model.NodeID, spec any, local any) (contract.RawLink, error)

func (f simConnectorFunc) Connect(ctx context.Context, target model.NodeID, spec any, local any) (contract.RawLink, error) {
	return f(ctx, target, spec, local)
}

func TestSuite3_E2E_ServiceAndConnMgr(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	dir := t.TempDir()
	hostID := newNoiseNodeIdentity(t, "s3e2e-host", true)
	cliID := newNoiseNodeIdentity(t, "s3e2e-cli", false)

	hostJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [{
    "id": "s3_host",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, hostID.KeyPath) + `,
        "authorized_peers": [` + mustJSON(t, cliID.Entry) + `]
      }
    },
    "services": [{
      "id": "exp",
      "service": {
        "type": "service.tcp_export",
        "config": {
          "service_id": "e2e-duplex",
          "target": ` + mustJSON(t, echoAddr) + `
        }
      }
    }]
  }]
}`

	cliJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [{
    "id": "s3_cli",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, cliID.KeyPath) + `,
        "trusted_hosts": [` + mustJSON(t, hostID.Entry) + `]
      }
    },
    "upstreams": [{
      "id": "host",
      "target_node": ` + mustJSON(t, string(hostID.NodeID)) + `,
      "reconnect_backoff_min": "100ms",
      "reconnect_backoff_max": "500ms",
      "bootstrap_candidates": [{
        "id": "link-a",
        "handler_type": "transport.tcp",
        "priority": 50,
        "spec": {"address": "198.51.100.1:17001"}
      }]
    }],
    "connection": {
      "dial_stagger": "50ms",
      "candidate_policy": {
        "deny_remote_cidrs": []
      }
    },
    "services": [{
      "id": "imp",
      "service": {
        "type": "service.tcp_import",
        "config": {
          "service_id": "e2e-duplex",
          "listen": "127.0.0.1:0",
          "wait_for_catalog": true
        }
      }
    }]
  }]
}`

	hostEng, _ := loadEngineFromJSONC(t, dir, "host.jsonc", hostJSONC)
	cliEng, _ := loadEngineFromJSONC(t, dir, "cli.jsonc", cliJSONC)
	hostRT := hostEng.Networks["s3_host"]
	cliRT := cliEng.Networks["s3_cli"]

	// Wire deterministic testsim Link A (stream 75ms + stalls) & Link B (packet 7.5ms, 1% loss, 50 Mbps).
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

	simNetB := testsim.NewSimNetwork(testsim.WithSeed(4302))
	profBC2S := testsim.NewAtomicPacketProfile(testsim.PacketProfile{
		BaseLatency:  7500 * time.Microsecond,
		DropRate:     0.01,
		BandwidthBps: 50_000_000,
	})
	profBS2C := testsim.NewAtomicPacketProfile(testsim.PacketProfile{
		BaseLatency:  7500 * time.Microsecond,
		DropRate:     0.01,
		BandwidthBps: 50_000_000,
	})

	cliRT.RegisterConnector("transport.tcp", simConnectorFunc(func(_ context.Context, _ model.NodeID, _ any, _ any) (contract.RawLink, error) {
		aOut, aIn := testsim.NewSimStreamRawLinkPair(testsim.SimStreamLinkConfig{
			Clock:       testsim.RealClock(),
			Seed:        4301,
			Stats:       statsA,
			SourceID:    "sim.stream.linkA",
			ClientToSrv: profAC2S,
			SrvToClient: profAS2C,
		})
		go func() {
			_, _, _ = hostRT.AcceptInbound(context.Background(), aIn, nil, nil)
		}()
		return aOut, nil
	}))
	cliRT.RegisterConnector("transport.udp", simConnectorFunc(func(_ context.Context, _ model.NodeID, _ any, _ any) (contract.RawLink, error) {
		bOut, bIn, err := testsim.NewSimPacketRawLinkPair(testsim.SimPacketLinkConfig{
			Net:         simNetB,
			SourceID:    "sim.udp.linkB",
			ClientToSrv: profBC2S,
			SrvToClient: profBS2C,
		})
		if err != nil {
			return nil, err
		}
		go func() {
			_, _, _ = hostRT.AcceptInbound(context.Background(), bIn, nil, nil)
		}()
		return bOut, nil
	}))

	startEngine(t, ctx, hostEng)
	startEngine(t, ctx, cliEng)

	// Wait for session up, Link A warm-up, and tcp_import listen address.
	waitSessionActive(t, ctx, cliRT, hostID.NodeID)
	for {
		sess := cliRT.GetSession(hostID.NodeID)
		if sess != nil {
			snaps := sess.SnapshotInfo().Links
			if len(snaps) == 1 && snaps[0].State == contract.LinkActive {
				break
			}
		}
		if ctx.Err() != nil {
			t.Fatal("timed out waiting for Link A LinkActive")
		}
		time.Sleep(25 * time.Millisecond)
	}
	importAddr := waitLocalEndpoint(t, ctx, cliRT, "listen")

	cliEvCh, unsubCli := cliRT.Host.SubscribeEvents(contract.EventLinkState)
	defer unsubCli()

	// Dial real TCP connection into service.tcp_import -> service.tcp_export -> TCP echo server.
	conn, err := net.Dial("tcp", importAddr)
	if err != nil {
		t.Fatalf("net.Dial tcp_import: %v", err)
	}
	defer conn.Close()

	const totalBytes = 16 * 1024 * 1024
	txData := make([]byte, totalBytes)
	if _, err := rand.Read(txData); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	wantSHA := sha256.Sum256(txData)

	type rxRes struct {
		n    int64
		hash [32]byte
		err  error
	}
	rxDone := make(chan rxRes, 1)
	txDone := make(chan error, 1)
	var clientSent atomic.Int64
	var clientRecv atomic.Int64

	go func() {
		h := sha256.New()
		buf := make([]byte, 32*1024)
		var total int64
		for {
			n, rErr := conn.Read(buf)
			if n > 0 {
				_, _ = h.Write(buf[:n])
				total += int64(n)
				clientRecv.Add(int64(n))
			}
			if rErr == io.EOF {
				var sum [32]byte
				copy(sum[:], h.Sum(nil))
				rxDone <- rxRes{n: total, hash: sum}
				return
			}
			if rErr != nil {
				rxDone <- rxRes{n: total, err: rErr}
				return
			}
		}
	}()

	go func() {
		const chunk = 16 * 1024
		for off := 0; off < len(txData); {
			end := min(off+chunk, len(txData))
			n, wErr := conn.Write(txData[off:end])
			if n > 0 {
				clientSent.Add(int64(n))
			}
			if wErr != nil {
				txDone <- wErr
				return
			}
			off = end
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			txDone <- tc.CloseWrite()
			return
		}
		txDone <- nil
	}()

	// At ~2 MiB sent, publish remote Link B candidate on Host; control plane + ConnectionManager bind it.
	for clientSent.Load() < 2*1024*1024 {
		select {
		case <-ctx.Done():
			t.Fatal("timed out waiting for 2 MiB on Link A")
		default:
			time.Sleep(15 * time.Millisecond)
		}
	}

	hostRT.Host.PublishCandidate(model.Candidate{
		ID:          "link-b",
		TargetNode:  hostID.NodeID,
		HandlerType: "transport.udp",
		Priority:    200,
		CostWeight:  100,
		Scope:       model.ScopeNetwork,
		Spec:        json.RawMessage(`{"address":"198.51.100.2:17002"}`),
	})

	// Wait for Link B to reach LinkActive and become StreamPrimary (<= 3s after warm-up).
	var linkBID model.LinkID
	var linkBActiveAt time.Time
	for {
		sess := cliRT.GetSession(hostID.NodeID)
		if sess != nil {
			for _, l := range sess.SnapshotInfo().Links {
				if l.Meta != nil && l.Meta.CandidateID() == "link-b" && l.State == contract.LinkActive && l.ProbeSamples >= 5 {
					linkBID = l.LinkID
					linkBActiveAt = time.Now()
					break
				}
			}
		}
		if linkBID != 0 {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("timed out waiting for Link B bind + LinkActive")
		}
		time.Sleep(25 * time.Millisecond)
	}

	bBaseline := simNetB.Stats().PacketBytesDelivered.Load()
	switchDeadline := linkBActiveAt.Add(3 * time.Second)
	switched := false
	for time.Now().Before(switchDeadline) {
		if simNetB.Stats().PacketBytesDelivered.Load()-bBaseline > 256*1024 {
			switched = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !switched {
		t.Fatal("StreamPrimary did not switch to Link B within 3s after warm-up")
	}

	// At ~10 MiB, set Link B Blackhole=true and verify failover back to Link A in < 3s after LinkSuspect.
	for clientSent.Load() < 10*1024*1024 && clientRecv.Load() < 10*1024*1024 {
		select {
		case <-ctx.Done():
			t.Fatal("timed out waiting for 10 MiB threshold")
		default:
			time.Sleep(20 * time.Millisecond)
		}
	}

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

	var suspectAt time.Time
	var resumedAt time.Time
	for time.Now().Before(blackholeAt.Add(8 * time.Second)) {
		select {
		case ev := <-cliEvCh:
			if ev.LinkID == linkBID {
				if st, ok := ev.Data.(contract.LinkState); ok && st == contract.LinkSuspect && suspectAt.IsZero() {
					suspectAt = ev.Time
				}
			}
		default:
		}
		if !suspectAt.IsZero() && statsA.StreamBytesDelivered.Load()-aBytesAtBlackhole > 128*1024 {
			resumedAt = time.Now()
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if suspectAt.IsZero() || resumedAt.IsZero() {
		t.Fatalf("failover back to Link A did not complete cleanly (suspectAt=%v resumedAt=%v)", suspectAt, resumedAt)
	}
	if d := resumedAt.Sub(suspectAt); d >= 3*time.Second {
		t.Fatalf("failover back to Link A took %v after LinkSuspect, want < 3s", d)
	}
	t.Logf("E2E Suite 3: Link B Suspect at %v, resumed on Link A in %v after Suspect", suspectAt.Sub(blackholeAt), resumedAt.Sub(suspectAt))

	if err := <-txDone; err != nil {
		t.Fatalf("TCP write/CloseWrite: %v", err)
	}
	rx := <-rxDone
	if rx.err != nil {
		t.Fatalf("TCP read: %v", rx.err)
	}
	if rx.n != totalBytes || rx.hash != wantSHA {
		t.Fatalf("16 MiB E2E SHA-256 or length mismatch: n=%d want=%d", rx.n, totalBytes)
	}
	_ = noiseauth.PluginType
}
