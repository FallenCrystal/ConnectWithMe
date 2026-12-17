package acceptance_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/runtime"
	"ConnectWithMe/internal/testsim"
)

func TestSuite9_E2E_SessionGrace(t *testing.T) {
	t.Run("RecoveryWithinGrace_TCPConnectionSurvives", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()

		echoAddr, stopEcho := startTCPEchoServer(t)
		defer stopEcho()

		dir := t.TempDir()
		hostID := newNoiseNodeIdentity(t, "s9e2e-host", true)
		cliID := newNoiseNodeIdentity(t, "s9e2e-cli", false)

		const grace = 1500 * time.Millisecond
		hostJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [{
    "id": "s9_host",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, hostID.KeyPath) + `,
        "authorized_peers": [` + mustJSON(t, cliID.Entry) + `]
      }
    },
    "mux": {
      "type": "mux.multipath",
      "config": {
        "probe_warmup_interval": "50ms",
        "probe_warmup_count": 3,
        "probe_interval": "200ms",
        "link_suspect_timeout": "150ms",
        "link_dead_timeout": "400ms"
      }
    },
    "path_policy": {
      "type": "path.quality_hysteresis",
      "config": {"min_probe_samples": 2}
    },
    "connection": {"session_idle_grace": "1500ms"},
    "services": [{
      "id": "exp",
      "service": {
        "type": "service.tcp_export",
        "config": {"service_id": "s9-svc", "target": ` + mustJSON(t, echoAddr) + `}
      }
    }]
  }]
}`

		cliJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [{
    "id": "s9_cli",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, cliID.KeyPath) + `,
        "trusted_hosts": [` + mustJSON(t, hostID.Entry) + `]
      }
    },
    "mux": {
      "type": "mux.multipath",
      "config": {
        "probe_warmup_interval": "50ms",
        "probe_warmup_count": 3,
        "probe_interval": "200ms",
        "link_suspect_timeout": "150ms",
        "link_dead_timeout": "400ms"
      }
    },
    "path_policy": {
      "type": "path.quality_hysteresis",
      "config": {"min_probe_samples": 2}
    },
    "upstreams": [{
      "id": "host",
      "target_node": ` + mustJSON(t, string(hostID.NodeID)) + `,
      "reconnect_backoff_min": "80ms",
      "reconnect_backoff_max": "200ms",
      "bootstrap_candidates": [{
        "id": "sim-1",
        "handler_type": "transport.tcp",
        "priority": 100,
        "spec": {"address": "198.51.100.10:17001"}
      }]
    }],
    "connection": {"session_idle_grace": "1500ms"},
    "services": [{
      "id": "imp",
      "service": {
        "type": "service.tcp_import",
        "config": {"service_id": "s9-svc", "listen": "127.0.0.1:0", "wait_for_catalog": true}
      }
    }]
  }]
}`

		hostEng, _ := loadEngineFromJSONC(t, dir, "host.jsonc", hostJSONC)
		cliEng, _ := loadEngineFromJSONC(t, dir, "cli.jsonc", cliJSONC)
		hostRT := hostEng.Networks["s9_host"]
		cliRT := cliEng.Networks["s9_cli"]

		var blockDial atomic.Bool
		var curProf atomic.Pointer[testsim.AtomicStreamProfile]
		cliRT.RegisterConnector("transport.tcp", simConnectorFunc(func(_ context.Context, _ model.NodeID, _ any, _ any) (contract.RawLink, error) {
			if blockDial.Load() {
				return nil, errors.New("simulated outage")
			}
			prof := testsim.NewAtomicStreamProfile(testsim.StreamProfile{BaseLatency: 5 * time.Millisecond})
			curProf.Store(prof)
			out, in := testsim.NewSimStreamRawLinkPair(testsim.SimStreamLinkConfig{
				Clock:       testsim.RealClock(),
				Seed:        9101,
				Stats:       &testsim.Stats{},
				SourceID:    "sim.s9",
				ClientToSrv: prof,
				SrvToClient: prof,
			})
			go func() {
				_, _, _ = hostRT.AcceptInbound(context.Background(), in, nil, nil)
			}()
			return out, nil
		}))

		cliEvCh, unsubCli := cliRT.Host.SubscribeEvents(contract.EventSessionUp, contract.EventSessionOrphaned, contract.EventSessionDown)
		defer unsubCli()
		hostEvCh, unsubHost := hostRT.Host.SubscribeEvents(contract.EventSessionUp, contract.EventSessionOrphaned, contract.EventSessionDown)
		defer unsubHost()

		startEngine(t, ctx, hostEng)
		startEngine(t, ctx, cliEng)

		waitForSessionEvent(t, ctx, cliEvCh, contract.EventSessionUp)
		waitForSessionEvent(t, ctx, hostEvCh, contract.EventSessionUp)
		oldSID := cliRT.GetSession(hostID.NodeID).SessionID

		importAddr := waitLocalEndpoint(t, ctx, cliRT, "listen")
		conn, err := net.Dial("tcp", importAddr)
		if err != nil {
			t.Fatalf("net.Dial tcp_import: %v", err)
		}
		defer conn.Close()

		part1 := make([]byte, 128*1024)
		part2 := make([]byte, 128*1024)
		_, _ = rand.Read(part1)
		_, _ = rand.Read(part2)
		full := append(append([]byte(nil), part1...), part2...)
		wantSHA := sha256.Sum256(full)

		if _, err := conn.Write(part1); err != nil {
			t.Fatalf("Write part1: %v", err)
		}
		got1 := make([]byte, len(part1))
		if _, err := io.ReadFull(conn, got1); err != nil {
			t.Fatalf("ReadFull part1: %v", err)
		}

		// Blackhole active link and temporarily block redials so both sides stay Orphaned for 400ms (< 1500ms).
		blockDial.Store(true)
		curProf.Load().Set(testsim.StreamProfile{Blackhole: true})

		waitForSessionEvent(t, ctx, cliEvCh, contract.EventSessionOrphaned)
		waitForSessionEvent(t, ctx, hostEvCh, contract.EventSessionOrphaned)

		time.Sleep(400 * time.Millisecond)
		if st := cliRT.GetSession(hostID.NodeID).SnapshotInfo().State; st != contract.SessionOrphaned {
			t.Fatalf("expected SessionOrphaned, got %v", st)
		}

		// Unblock redial; ConnectionManager automatically recovers via bind_session within grace.
		blockDial.Store(false)
		cliRT.Conn.NotifyWakeup()

		waitForSessionEvent(t, ctx, cliEvCh, contract.EventSessionUp)
		waitForSessionEvent(t, ctx, hostEvCh, contract.EventSessionUp)
		if gotSID := cliRT.GetSession(hostID.NodeID).SessionID; gotSID != oldSID {
			t.Fatalf("expected bind_session recovery to preserve SessionID %s, got %s", oldSID, gotSID)
		}

		// Same TCP connection must survive and carry Part 2 intact!
		if _, err := conn.Write(part2); err != nil {
			t.Fatalf("Write part2 after recovery: %v", err)
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		got2, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("ReadAll part2: %v", err)
		}
		gotFull := append(got1, got2...)
		if len(gotFull) != len(full) || sha256.Sum256(gotFull) != wantSHA {
			t.Fatalf("E2E Suite 9 recovered payload mismatch: len=%d want=%d", len(gotFull), len(full))
		}
		_ = grace
	})

	t.Run("ExpiryPastGrace_ResetsTCPAndReestablishesNewSession", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()

		echoAddr, stopEcho := startTCPEchoServer(t)
		defer stopEcho()

		dir := t.TempDir()
		hostID := newNoiseNodeIdentity(t, "s9exp-host", true)
		cliID := newNoiseNodeIdentity(t, "s9exp-cli", false)

		hostJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [{
    "id": "s9e_host",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, hostID.KeyPath) + `,
        "authorized_peers": [` + mustJSON(t, cliID.Entry) + `]
      }
    },
    "mux": {
      "type": "mux.multipath",
      "config": {
        "probe_warmup_interval": "50ms",
        "probe_warmup_count": 3,
        "probe_interval": "200ms",
        "link_suspect_timeout": "120ms",
        "link_dead_timeout": "350ms"
      }
    },
    "path_policy": {
      "type": "path.quality_hysteresis",
      "config": {"min_probe_samples": 2}
    },
    "connection": {"session_idle_grace": "600ms"},
    "services": [{
      "id": "exp",
      "service": {
        "type": "service.tcp_export",
        "config": {"service_id": "s9-exp-svc", "target": ` + mustJSON(t, echoAddr) + `}
      }
    }]
  }]
}`

		cliJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [{
    "id": "s9e_cli",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, cliID.KeyPath) + `,
        "trusted_hosts": [` + mustJSON(t, hostID.Entry) + `]
      }
    },
    "mux": {
      "type": "mux.multipath",
      "config": {
        "probe_warmup_interval": "50ms",
        "probe_warmup_count": 3,
        "probe_interval": "200ms",
        "link_suspect_timeout": "120ms",
        "link_dead_timeout": "350ms"
      }
    },
    "path_policy": {
      "type": "path.quality_hysteresis",
      "config": {"min_probe_samples": 2}
    },
    "upstreams": [{
      "id": "host",
      "target_node": ` + mustJSON(t, string(hostID.NodeID)) + `,
      "reconnect_backoff_min": "80ms",
      "reconnect_backoff_max": "200ms",
      "bootstrap_candidates": [{
        "id": "sim-1",
        "handler_type": "transport.tcp",
        "priority": 100,
        "spec": {"address": "198.51.100.11:17001"}
      }]
    }],
    "connection": {"session_idle_grace": "600ms"},
    "services": [{
      "id": "imp",
      "service": {
        "type": "service.tcp_import",
        "config": {"service_id": "s9-exp-svc", "listen": "127.0.0.1:0", "wait_for_catalog": true}
      }
    }]
  }]
}`

		hostEng, _ := loadEngineFromJSONC(t, dir, "host.jsonc", hostJSONC)
		cliEng, _ := loadEngineFromJSONC(t, dir, "cli.jsonc", cliJSONC)
		hostRT := hostEng.Networks["s9e_host"]
		cliRT := cliEng.Networks["s9e_cli"]

		var blockDial atomic.Bool
		var curProf atomic.Pointer[testsim.AtomicStreamProfile]
		cliRT.RegisterConnector("transport.tcp", simConnectorFunc(func(_ context.Context, _ model.NodeID, _ any, _ any) (contract.RawLink, error) {
			if blockDial.Load() {
				return nil, errors.New("simulated outage")
			}
			prof := testsim.NewAtomicStreamProfile(testsim.StreamProfile{BaseLatency: 5 * time.Millisecond})
			curProf.Store(prof)
			out, in := testsim.NewSimStreamRawLinkPair(testsim.SimStreamLinkConfig{
				Clock:       testsim.RealClock(),
				Seed:        9102,
				Stats:       &testsim.Stats{},
				SourceID:    "sim.s9exp",
				ClientToSrv: prof,
				SrvToClient: prof,
			})
			go func() {
				_, _, _ = hostRT.AcceptInbound(context.Background(), in, nil, nil)
			}()
			return out, nil
		}))

		cliEvCh, unsubCli := cliRT.Host.SubscribeEvents(contract.EventSessionUp, contract.EventSessionOrphaned, contract.EventSessionDown)
		defer unsubCli()
		hostEvCh, unsubHost := hostRT.Host.SubscribeEvents(contract.EventSessionUp, contract.EventSessionOrphaned, contract.EventSessionDown)
		defer unsubHost()

		startEngine(t, ctx, hostEng)
		startEngine(t, ctx, cliEng)

		waitForSessionEvent(t, ctx, cliEvCh, contract.EventSessionUp)
		waitForSessionEvent(t, ctx, hostEvCh, contract.EventSessionUp)
		oldSID := cliRT.GetSession(hostID.NodeID).SessionID

		importAddr := waitLocalEndpoint(t, ctx, cliRT, "listen")
		conn, err := net.Dial("tcp", importAddr)
		if err != nil {
			t.Fatalf("net.Dial: %v", err)
		}
		defer conn.Close()

		_, _ = conn.Write([]byte("hello"))
		buf := make([]byte, 5)
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatalf("ReadFull hello: %v", err)
		}

		// Outage past SessionIdleGrace (600ms) -> SessionOrphaned -> SessionClosed -> EventSessionDown.
		blockDial.Store(true)
		curProf.Load().Set(testsim.StreamProfile{Blackhole: true})

		waitForSessionEvent(t, ctx, cliEvCh, contract.EventSessionOrphaned)
		waitForSessionEvent(t, ctx, hostEvCh, contract.EventSessionOrphaned)
		waitForSessionEvent(t, ctx, cliEvCh, contract.EventSessionDown)
		waitForSessionEvent(t, ctx, hostEvCh, contract.EventSessionDown)

		// Active TCP connection must be closed/reset after SessionClosed.
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if n, rErr := conn.Read(buf); rErr == nil {
			t.Fatalf("expected TCP conn reset/EOF after SessionClosed, got %d bytes", n)
		}

		// Unblock redial; ConnectionManager re-establishes a brand new session via new_session!
		blockDial.Store(false)
		cliRT.Conn.NotifyWakeup()

		waitForSessionEvent(t, ctx, cliEvCh, contract.EventSessionUp)
		waitForSessionEvent(t, ctx, hostEvCh, contract.EventSessionUp)
		waitCatalogService(t, ctx, cliRT, "s9-exp-svc", hostID.NodeID)
		newSID := cliRT.GetSession(hostID.NodeID).SessionID
		if newSID == oldSID {
			t.Fatalf("expected fresh SessionID after grace expiry, got same %s", newSID)
		}

		conn2, err := net.Dial("tcp", importAddr)
		if err != nil {
			t.Fatalf("net.Dial #2: %v", err)
		}
		defer conn2.Close()
		_, _ = conn2.Write([]byte("reconnected"))
		_ = conn2.(*net.TCPConn).CloseWrite()
		got, err := io.ReadAll(conn2)
		if err != nil || string(got) != "reconnected" {
			t.Fatalf("reconnected echo = (%q, %v), want reconnected", string(got), err)
		}
	})
}

var _ = runtime.HandshakeVersion
