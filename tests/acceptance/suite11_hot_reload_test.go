package acceptance_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"ConnectWithMe/cmd/cwm/adminipc"
	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/events"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/runtime"
	tcptr "ConnectWithMe/plugins/transport/tcp"
	"ConnectWithMe/templates"
)

type funcReloadProvider struct {
	fn func(ctx context.Context, reason string) (contract.ConfigReloadedEvent, error)
}

func (p funcReloadProvider) Reload(ctx context.Context, reason string) (contract.ConfigReloadedEvent, error) {
	return p.fn(ctx, reason)
}

func TestSuite11_InvalidConfig422ZeroDisruption(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("HOME", cfgHome)

	dir := t.TempDir()
	hostID := newNoiseNodeIdentity(t, "s11-host-422", true)
	clientID := newNoiseNodeIdentity(t, "s11-client-422", false)

	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	hostTCPAddr := allocFreeTCPAddr(t)
	hostProfile := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": { "admin_ipc": { "enabled": false } },
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": %q,
          "authorized_peers": [
            { "name": "client", "public_key": %q }
          ]
        }
      },
      "inbounds": [
        {
          "id": "tcp_in",
          "transport": { "type": "transport.tcp", "config": { "listen": %q } }
        }
      ],
      "services": [
        {
          "id": "echo_exp",
          "service": {
            "type": "service.tcp_export",
            "config": { "service_id": "echo-422", "target": %q }
          }
        }
      ]
    }
  ]
}`, hostID.KeyPath, clientID.Entry.PublicKey, hostTCPAddr, echoAddr)

	clientProfile := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": { "admin_ipc": { "enabled": false } },
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": %q,
          "trusted_hosts": [
            { "name": "host", "public_key": %q }
          ]
        }
      },
      "upstreams": [
        {
          "id": "up_host",
          "bootstrap_candidates": [
            {
              "id": "bc_tcp",
              "handler_type": "transport.tcp",
              "priority": 100,
              "spec": { "address": %q }
            }
          ]
        }
      ],
      "services": [
        {
          "id": "echo_imp",
          "service": {
            "type": "service.tcp_import",
            "config": { "service_id": "echo-422", "listen": "127.0.0.1:0", "wait_for_catalog": true }
          }
        }
      ]
    }
  ]
}`, clientID.KeyPath, hostID.Entry.PublicKey, hostTCPAddr)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	hostEng, hostPath := loadEngineFromJSONC(t, dir, "host.jsonc", hostProfile)
	clientEng, _ := loadEngineFromJSONC(t, dir, "client.jsonc", clientProfile)
	startEngine(t, ctx, hostEng)
	startEngine(t, ctx, clientEng)

	hostRT := hostEng.Networks["main"]
	clientRT := clientEng.Networks["main"]

	origHostSess := waitSessionActive(t, ctx, hostRT, clientID.NodeID)
	waitSessionActive(t, ctx, clientRT, hostID.NodeID)
	importAddr := waitLocalEndpoint(t, ctx, clientRT, "listen")

	// Start Admin IPC with ReloadProvider bound to hostEng.Reload.
	ipcSrv, err := adminipc.StartWithOptions(
		hostEng,
		hostPath,
		adminipc.WithReloadProvider(funcReloadProvider{
			fn: func(rctx context.Context, reason string) (contract.ConfigReloadedEvent, error) {
				lr, err := config.Load(config.LoadOptions{
					ProfilePath: hostPath,
					EnvLookup:   os.LookupEnv,
					BuiltinFS:   templates.FS,
					Registry:    registry.Default(),
				})
				if err != nil {
					return contract.ConfigReloadedEvent{}, err
				}
				return hostEng.Reload(rctx, lr, reason)
			},
		}),
	)
	if err != nil {
		t.Fatalf("adminipc.StartWithOptions: %v", err)
	}
	t.Cleanup(func() {
		sctx, scancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer scancel()
		_ = ipcSrv.Close(sctx)
	})

	// Open a live TCP connection through the tunnel before triggering invalid reloads.
	conn, err := net.DialTimeout("tcp", importAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial tcp_import: %v", err)
	}
	defer conn.Close()

	sendEcho := func(msg string) {
		t.Helper()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Write([]byte(msg)); err != nil {
			t.Fatalf("write %q: %v", msg, err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatalf("readFull %q: %v", msg, err)
		}
		if string(buf) != msg {
			t.Fatalf("echo = %q, want %q", string(buf), msg)
		}
	}
	sendEcho("before-invalid-reloads-1")

	badCases := []struct {
		name      string
		content   string
		wantStage string
	}{
		{
			name:      "InvalidJSONC",
			content:   "{\n  \"schema_version\": \"cwm.config/v1\",\n  \"kind\": \"profile\",\n  \"networks\": [ BROKEN\n",
			wantStage: config.StageJSONCParse,
		},
		{
			name: "UnknownField",
			content: fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": %q,
          "unknown_field_xyz": true
        }
      }
    }
  ]
}`, hostID.KeyPath),
			wantStage: config.StageJSONSchema,
		},
		{
			name: "DanglingSocketRef",
			content: fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": { "key_file": %q }
      },
      "inbounds": [
        {
          "id": "udp_bad",
          "transport": { "type": "transport.udp", "config": { "socket": "nonexistent_sock" } }
        }
      ]
    }
  ]
}`, hostID.KeyPath),
			wantStage: config.StageSemantic,
		},
	}

	insts, err := adminipc.DiscoverInstances()
	if err != nil || len(insts) != 1 {
		t.Fatalf("DiscoverInstances: err=%v insts=%+v", err, insts)
	}
	instRec := insts[0]

	for _, bc := range badCases {
		if err := os.WriteFile(hostPath, []byte(bc.content), 0o600); err != nil {
			t.Fatalf("write %s: %v", bc.name, err)
		}
		// Verify POST /v1/reload returns HTTP 422 with precise diagnostics.
		_, _, err := adminipc.TriggerReload(ctx, instRec)
		var httpErr *adminipc.ReloadHTTPError
		if !errors.As(err, &httpErr) {
			t.Fatalf("%s: expected *adminipc.ReloadHTTPError, got %v", bc.name, err)
		}
		if httpErr.StatusCode != 422 {
			t.Fatalf("%s: status=%d, want 422 (body=%s)", bc.name, httpErr.StatusCode, httpErr.Error())
		}
		if len(httpErr.Diagnostics) == 0 {
			t.Fatalf("%s: expected non-empty diagnostics in 422 response", bc.name)
		}
		d := httpErr.Diagnostics[0]
		if d.Stage != bc.wantStage {
			t.Fatalf("%s: diag stage=%q, want %q (diag=%+v)", bc.name, d.Stage, bc.wantStage, d)
		}
		if d.Line <= 0 || d.Column <= 0 || d.File == "" {
			t.Fatalf("%s: expected precise file/line/column diagnostic, got %+v", bc.name, d)
		}

		// Verify existing session and open TCP connection remain completely undisrupted.
		sendEcho("still-alive-after-" + bc.name)
	}

	// Verify generation stayed 0 and session ID never changed.
	if gen := hostEng.ReloadGeneration(); gen != 0 {
		t.Fatalf("ReloadGeneration = %d, want 0 after rejected reloads", gen)
	}
	curSess := waitSessionActive(t, ctx, hostRT, clientID.NodeID)
	if curSess.SessionID != origHostSess.SessionID {
		t.Fatalf("session ID changed from %s to %s during failed reloads", origHostSess.SessionID, curSess.SessionID)
	}
}

func TestSuite11_AuthorizedPeersRevocation_ImmediateKick_ZeroByteLoss(t *testing.T) {
	dir := t.TempDir()
	hostID := newNoiseNodeIdentity(t, "s11-host-rev", true)
	revokedID := newNoiseNodeIdentity(t, "s11-client-revoked", false)
	keptID := newNoiseNodeIdentity(t, "s11-client-kept", false)

	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	peersPath := filepath.Join(dir, "peers.jsonc")
	writePeers := func(revokeFirst bool) {
		t.Helper()
		content := fmt.Sprintf(`[
  { "name": "client_revoked", "public_key": %q, "disabled": %t },
  { "name": "client_kept", "public_key": %q, "disabled": false }
]`, revokedID.Entry.PublicKey, revokeFirst, keptID.Entry.PublicKey)
		if err := os.WriteFile(peersPath, []byte(content), 0o600); err != nil {
			t.Fatalf("write peers.jsonc: %v", err)
		}
	}
	writePeers(false)

	hostTCPAddr := allocFreeTCPAddr(t)
	hostProfile := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": { "admin_ipc": { "enabled": false } },
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": %q,
          "authorized_peers_file": "./peers.jsonc"
        }
      },
      "inbounds": [
        {
          "id": "tcp_in",
          "transport": { "type": "transport.tcp", "config": { "listen": %q } }
        }
      ],
      "services": [
        {
          "id": "echo_exp",
          "service": {
            "type": "service.tcp_export",
            "config": { "service_id": "echo-rev", "target": %q }
          }
        }
      ]
    }
  ]
}`, hostID.KeyPath, hostTCPAddr, echoAddr)

	mkClientProfile := func(keyPath string) string {
		return fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": { "admin_ipc": { "enabled": false } },
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": %q,
          "trusted_hosts": [
            { "name": "host", "public_key": %q }
          ]
        }
      },
      "upstreams": [
        {
          "id": "up_host",
          "bootstrap_candidates": [
            {
              "id": "bc_tcp",
              "handler_type": "transport.tcp",
              "priority": 100,
              "spec": { "address": %q }
            }
          ]
        }
      ],
      "services": [
        {
          "id": "echo_imp",
          "service": {
            "type": "service.tcp_import",
            "config": { "service_id": "echo-rev", "listen": "127.0.0.1:0", "wait_for_catalog": true }
          }
        }
      ]
    }
  ]
}`, keyPath, hostID.Entry.PublicKey, hostTCPAddr)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	hostEng, hostPath := loadEngineFromJSONC(t, dir, "host.jsonc", hostProfile)
	revokedEng, _ := loadEngineFromJSONC(t, dir, "client_revoked.jsonc", mkClientProfile(revokedID.KeyPath))
	keptEng, _ := loadEngineFromJSONC(t, dir, "client_kept.jsonc", mkClientProfile(keptID.KeyPath))
	startEngine(t, ctx, hostEng)
	startEngine(t, ctx, revokedEng)
	startEngine(t, ctx, keptEng)

	hostRT := hostEng.Networks["main"]
	revokedRT := revokedEng.Networks["main"]
	keptRT := keptEng.Networks["main"]

	waitSessionActive(t, ctx, hostRT, revokedID.NodeID)
	keptHostSessBefore := waitSessionActive(t, ctx, hostRT, keptID.NodeID)
	waitSessionActive(t, ctx, revokedRT, hostID.NodeID)
	waitSessionActive(t, ctx, keptRT, hostID.NodeID)

	revokedImpAddr := waitLocalEndpoint(t, ctx, revokedRT, "listen")
	keptImpAddr := waitLocalEndpoint(t, ctx, keptRT, "listen")

	// Open active TCP streams for BOTH clients.
	revConn, err := net.DialTimeout("tcp", revokedImpAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial revoked tcp_import: %v", err)
	}
	defer revConn.Close()

	keptConn, err := net.DialTimeout("tcp", keptImpAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial kept tcp_import: %v", err)
	}
	defer keptConn.Close()

	// Verify revoked client can echo prior to revocation.
	_ = revConn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := revConn.Write([]byte("ping-before-revoke")); err != nil {
		t.Fatalf("revConn write: %v", err)
	}
	preBuf := make([]byte, len("ping-before-revoke"))
	if _, err := io.ReadFull(revConn, preBuf); err != nil {
		t.Fatalf("revConn read: %v", err)
	}

	// Edit ONLY peers.jsonc and run side-effect-free config.Load before starting the active 1 MiB stream,
	// so hostEng.Reload executes right in the middle of keptConn's active transfer and kickStart measures
	// actual revocation latency without 33-plugin JSON Schema compilation overhead under -race.
	writePeers(true)
	newLoad, err := config.Load(config.LoadOptions{
		ProfilePath: hostPath,
		Registry:    registry.Default(),
	})
	if err != nil {
		t.Fatalf("config.Load after peer revocation: %v", err)
	}

	// Start continuous full-duplex 1 MiB transfer on the unrevoked client's TCP connection.
	const totalBytes = 1024 * 1024
	payload := make([]byte, totalBytes)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	wantHash := sha256.Sum256(payload)

	startedFlow := make(chan struct{})
	keptTransferErr := make(chan error, 1)
	go func() {
		var wg sync.WaitGroup
		var writeErr, readErr error
		got := make([]byte, totalBytes)

		wg.Add(1)
		go func() {
			defer wg.Done()
			const chunk = 8192
			for off := 0; off < totalBytes; off += chunk {
				end := min(off+chunk, totalBytes)
				if _, err := keptConn.Write(payload[off:end]); err != nil {
					writeErr = fmt.Errorf("kept write at %d: %w", off, err)
					return
				}
				if off == 64*1024 {
					close(startedFlow)
				}
				time.Sleep(1 * time.Millisecond)
			}
			if tc, ok := keptConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()

		if _, err := io.ReadFull(keptConn, got); err != nil {
			readErr = fmt.Errorf("kept readFull: %w", err)
		}
		wg.Wait()
		if writeErr != nil {
			keptTransferErr <- writeErr
			return
		}
		if readErr != nil {
			keptTransferErr <- readErr
			return
		}
		gotHash := sha256.Sum256(got)
		if gotHash != wantHash {
			keptTransferErr <- fmt.Errorf("kept sha256 mismatch: got %x want %x", gotHash, wantHash)
			return
		}
		keptTransferErr <- nil
	}()

	// Wait until data is actively flowing on keptConn, then trigger Host reload immediately!
	<-startedFlow

	kickStart := time.Now()
	summary, err := hostEng.Reload(ctx, newLoad, "api")
	if err != nil {
		t.Fatalf("hostEng.Reload after peer revocation: %v", err)
	}
	kickElapsed := time.Since(kickStart)
	if kickElapsed >= time.Second {
		t.Fatalf("revocation reload took %v, want < 1s", kickElapsed)
	}
	if !slices.Contains(summary.RevokedPeers, string(revokedID.NodeID)) {
		t.Fatalf("summary.RevokedPeers = %v, want to contain %s", summary.RevokedPeers, revokedID.NodeID)
	}
	if hostRT.GetSession(revokedID.NodeID) != nil {
		t.Fatalf("expected revoked peer session %s to be immediately removed from host", revokedID.NodeID)
	}

	// Revoked client's open TCP connection MUST terminate within 1 second.
	_ = revConn.SetReadDeadline(time.Now().Add(1 * time.Second))
	drain := make([]byte, 64)
	if n, err := revConn.Read(drain); err == nil {
		t.Fatalf("expected revoked client TCP stream to close immediately, but read %d bytes", n)
	}

	// Verify fresh handshake attempt from revoked client is rejected with "unauthorized".
	rejCh, unsubRej := hostEng.Events.Subscribe("main", contract.EventAuthRejected)
	defer unsubRej()
	connSpec, ok := revokedRT.Host.Connector(tcptr.PluginType)
	if !ok {
		t.Fatalf("missing transport.tcp connector")
	}
	rawLink, err := connSpec.Connect(ctx, hostID.NodeID, &tcptr.DialSpec{Address: hostTCPAddr}, &tcptr.LocalOptions{})
	if err != nil {
		t.Fatalf("dial host tcp for post-revoke handshake check: %v", err)
	}
	_, _, estErr := revokedRT.EstablishOutbound(ctx, hostID.NodeID, "post-revoke-check", rawLink, nil, "")
	if estErr == nil {
		t.Fatal("expected revoked peer fresh handshake to fail, got nil error")
	}
	var authCoded interface{ AuthCode() string }
	gotCode := ""
	if errors.As(estErr, &authCoded) {
		gotCode = authCoded.AuthCode()
	}
	if gotCode != "unauthorized" {
		// Also accept EventAuthRejected with unauthorized in case transport closed concurrently.
		select {
		case ev := <-rejCh:
			if are, ok := ev.Data.(contract.AuthRejectedEvent); !ok || are.Code != "unauthorized" {
				t.Fatalf("expected unauthorized auth rejection, got estErr=%v ev=%+v", estErr, ev)
			}
		case <-time.After(1 * time.Second):
			t.Fatalf("expected unauthorized error code, got code=%q err=%v", gotCode, estErr)
		}
	}

	// Wait for unrevoked client's concurrent 1 MiB transfer to complete with ZERO byte loss!
	select {
	case err := <-keptTransferErr:
		if err != nil {
			t.Fatalf("unrevoked peer concurrent TCP transfer failed: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for unrevoked peer 1 MiB transfer")
	}

	keptHostSessAfter := waitSessionActive(t, ctx, hostRT, keptID.NodeID)
	if keptHostSessAfter.SessionID != keptHostSessBefore.SessionID {
		t.Fatalf("unrevoked peer session ID changed from %s to %s during reload", keptHostSessBefore.SessionID, keptHostSessAfter.SessionID)
	}
}

func TestSuite11_LiveReload_IPACL_LogLevel_Services_DiscoveryStatic(t *testing.T) {
	dir := t.TempDir()
	hostID := newNoiseNodeIdentity(t, "s11-host-live", true)
	clientAID := newNoiseNodeIdentity(t, "s11-client-a", false)
	clientBID := newNoiseNodeIdentity(t, "s11-client-b", false)

	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()
	hostTCPAddr := allocFreeTCPAddr(t)

	renderHost := func(aclRuleJSON, consoleLevel, svcID, candID, candAddr string) string {
		return fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": {
    "console": { "level": %q, "format": "json" },
    "admin_ipc": { "enabled": false }
  },
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": %q,
          "authorized_peers": [
            { "name": "clientA", "public_key": %q },
            { "name": "clientB", "public_key": %q }
          ]
        }
      },
      "inbounds": [
        {
          "id": "tcp_in",
          "transport": { "type": "transport.tcp", "config": { "listen": %q } },
          "decorators": [
            { "id": "acl0", "type": "decorator.ip_acl", "config": %s }
          ]
        }
      ],
      "discovery": [
        {
          "id": "static0",
          "type": "discovery.static",
          "config": {
            "candidates": [
              {
                "id": %q,
                "handler_type": "transport.tcp",
                "priority": 100,
                "spec": { "address": %q }
              }
            ]
          }
        }
      ],
      "services": [
        {
          "id": %q,
          "service": {
            "type": "service.tcp_export",
            "config": { "service_id": %q, "target": %q }
          }
        }
      ]
    }
  ]
}`, consoleLevel, hostID.KeyPath, clientAID.Entry.PublicKey, clientBID.Entry.PublicKey, hostTCPAddr, aclRuleJSON, candID, candAddr, "mount_"+svcID, svcID, echoAddr)
	}

	mkClient := func(keyPath string) string {
		return fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": { "admin_ipc": { "enabled": false } },
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": %q,
          "trusted_hosts": [
            { "name": "host", "public_key": %q }
          ]
        }
      },
      "upstreams": [
        {
          "id": "up_host",
          "bootstrap_candidates": [
            {
              "id": "bc_tcp",
              "handler_type": "transport.tcp",
              "priority": 100,
              "spec": { "address": %q }
            }
          ]
        }
      ]
    }
  ]
}`, keyPath, hostID.Entry.PublicKey, hostTCPAddr)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	dynLevel := events.NewDynamicLevel(slog.LevelInfo)
	hostEng, hostPath := loadEngineFromJSONC(t, dir, "host.jsonc",
		renderHost(`{"allow_cidrs":["127.0.0.0/8"]}`, "info", "svc-v1", "cand-1", "198.51.100.1:17001"),
		runtime.WithLogLevelUpdater(func(consoleLvl, _ string) bool {
			next := events.ParseLevelOrDefault(consoleLvl, slog.LevelInfo)
			if dynLevel.Level() != next {
				dynLevel.Set(next)
				return true
			}
			return false
		}),
	)
	clientAEng, _ := loadEngineFromJSONC(t, dir, "client_a.jsonc", mkClient(clientAID.KeyPath))
	startEngine(t, ctx, hostEng)
	startEngine(t, ctx, clientAEng)

	hostRT := hostEng.Networks["main"]
	clientART := clientAEng.Networks["main"]

	origSess := waitSessionActive(t, ctx, clientART, hostID.NodeID)
	waitCatalogService(t, ctx, clientART, "svc-v1", hostID.NodeID)

	// Wait for cand-1 to sync to ClientA.
	waitCandidate := func(wantID, absentID string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			cands := clientART.Candidates.RemoteCandidates(hostID.NodeID)
			hasWant := wantID == ""
			hasAbsent := false
			for _, c := range cands {
				if c.ID == wantID {
					hasWant = true
				}
				if absentID != "" && c.ID == absentID {
					hasAbsent = true
				}
			}
			if hasWant && !hasAbsent {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for candidate want=%q absent=%q; got=%+v", wantID, absentID, clientART.Candidates.RemoteCandidates(hostID.NodeID))
	}
	waitCandidate("cand-1", "")

	// Reload Host: flip IP ACL to deny 127.0.0.0/8, console level -> debug, service svc-v1 -> svc-v2, static cand-1 -> cand-2.
	updated := renderHost(`{"deny_cidrs":["127.0.0.0/8"]}`, "debug", "svc-v2", "cand-2", "198.51.100.2:17002")
	if err := os.WriteFile(hostPath, []byte(updated), 0o600); err != nil {
		t.Fatalf("write updated host.jsonc: %v", err)
	}
	newLoad, err := config.Load(config.LoadOptions{
		ProfilePath: hostPath,
		Registry:    registry.Default(),
	})
	if err != nil {
		t.Fatalf("config.Load updated: %v", err)
	}
	summary, err := hostEng.Reload(ctx, newLoad, "api")
	if err != nil {
		t.Fatalf("hostEng.Reload: %v", err)
	}
	if !summary.LogLevelChanged || dynLevel.Level() != slog.LevelDebug {
		t.Fatalf("expected DynamicLevel updated to debug (changed=%v, level=%v)", summary.LogLevelChanged, dynLevel.Level())
	}

	// Verify existing ClientA session stayed active with ZERO disruption, while services & static candidates synced live.
	waitCatalogService(t, ctx, clientART, "svc-v2", hostID.NodeID)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, exists := clientART.Catalog.Lookup(hostID.NodeID, "svc-v1"); !exists {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, exists := clientART.Catalog.Lookup(hostID.NodeID, "svc-v1"); exists {
		t.Fatal("expected svc-v1 to be withdrawn from client catalog after reload")
	}
	waitCandidate("cand-2", "cand-1")

	afterSess := waitSessionActive(t, ctx, clientART, hostID.NodeID)
	if afterSess.SessionID != origSess.SessionID {
		t.Fatalf("ClientA session disconnected during live reload (%s != %s)", afterSess.SessionID, origSess.SessionID)
	}

	// Verify ClientA can immediately open a channel to newly reloaded svc-v2 over the uninterrupted session!
	ch, err := clientART.Host.OpenServiceChannel(ctx, contract.OpenServiceRequest{
		ServiceID:      "svc-v2",
		PreferredOwner: hostID.NodeID,
	})
	if err != nil {
		t.Fatalf("OpenServiceChannel(svc-v2): %v", err)
	}
	st, err := ch.AsStream()
	if err != nil {
		t.Fatalf("AsStream: %v", err)
	}
	if _, err := st.Write([]byte("hello-svc-v2")); err != nil {
		t.Fatalf("write svc-v2: %v", err)
	}
	resp := make([]byte, len("hello-svc-v2"))
	if _, err := io.ReadFull(st, resp); err != nil {
		t.Fatalf("read svc-v2: %v", err)
	}
	if string(resp) != "hello-svc-v2" {
		t.Fatalf("svc-v2 echo = %q, want hello-svc-v2", string(resp))
	}
	_ = ch.Close()

	// Verify newly reloaded decorator.ip_acl immediately blocks new inbound TCP connections from 127.0.0.1!
	clientBEng, _ := loadEngineFromJSONC(t, dir, "client_b.jsonc", mkClient(clientBID.KeyPath))
	startEngine(t, ctx, clientBEng)
	clientBRT := clientBEng.Networks["main"]

	connSpec, ok := clientBRT.Host.Connector(tcptr.PluginType)
	if !ok {
		t.Fatal("missing transport.tcp connector")
	}
	dialCtx, dialCancel := context.WithTimeout(ctx, 2*time.Second)
	defer dialCancel()
	rawLink, err := connSpec.Connect(dialCtx, hostID.NodeID, &tcptr.DialSpec{Address: hostTCPAddr}, &tcptr.LocalOptions{})
	if err == nil {
		_, _, estErr := clientBRT.EstablishOutbound(dialCtx, hostID.NodeID, "acl-blocked", rawLink, nil, "")
		if estErr == nil {
			t.Fatal("expected new inbound link from 127.0.0.1 to be rejected by reloaded ip_acl, but handshake succeeded")
		}
	}
	if hostRT.GetSession(clientBID.NodeID) != nil {
		t.Fatal("expected ClientB NOT to have an active session after ip_acl deny reload")
	}
}

func TestSuite11_FileWatchAutoReload_And_CLIReloadEndToEnd(t *testing.T) {
	binPath := buildCWMOnce(t)
	env := newIsolatedCLIEnv(t, binPath)
	workDir := t.TempDir()

	// Generate key via real CLI.
	keyPath := filepath.Join(workDir, "host.cwmkey")
	if _, stderr, code := env.run(t, workDir, "tool", "auth.noise", "keygen", "--name", "WatchHost", "--out", keyPath); code != 0 {
		t.Fatalf("keygen failed (code=%d): %s", code, stderr)
	}

	tmplPath := filepath.Join(workDir, "base.template.jsonc")
	writeTemplate := func(shutdownTimeout string) {
		t.Helper()
		content := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "template",
  "runtime": {
    "shutdown_timeout": %q
  }
}`, shutdownTimeout)
		if err := os.WriteFile(tmplPath, []byte(content), 0o600); err != nil {
			t.Fatalf("write template: %v", err)
		}
	}
	writeTemplate("5s")

	peersPath := filepath.Join(workDir, "peers.jsonc")
	writePeers := func(comment string) {
		t.Helper()
		if err := os.WriteFile(peersPath, []byte(fmt.Sprintf("// %s\n[]\n", comment)), 0o600); err != nil {
			t.Fatalf("write peers: %v", err)
		}
	}
	writePeers("v1")

	profilePath := filepath.Join(workDir, "host.jsonc")
	writeProfile := func(consoleLevel string) {
		t.Helper()
		content := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "extends": ["./base.template.jsonc"],
  "profile_meta": { "name": "Suite11 Watch Host" },
  "runtime": {
    "console": { "level": %q, "format": "json" },
    "admin_ipc": { "enabled": true },
    "reload": {
      "watch": true,
      "watch_interval": "200ms",
      "debounce": "50ms"
    }
  },
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": "./host.cwmkey",
          "authorized_peers_file": "./peers.jsonc"
        }
      },
      "inbounds": [
        {
          "id": "tcp_in",
          "transport": { "type": "transport.tcp", "config": { "listen": "127.0.0.1:0" } }
        }
      ]
    }
  ]
}`, consoleLevel)
		if err := os.WriteFile(profilePath, []byte(content), 0o600); err != nil {
			t.Fatalf("write profile: %v", err)
		}
	}
	writeProfile("info")

	// Start `cwm --format json up --profile host.jsonc` as a real OS subprocess.
	childCtx, cancelChild := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelChild()

	cmd := exec.CommandContext(childCtx, binPath, "--format", "json", "up", "--profile", profilePath)
	cmd.Dir = workDir
	cmd.Env = env.environ()
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	var stderrBuf bytes.Buffer
	var stderrMu sync.Mutex
	cmd.Stderr = &lockedWriter{mu: &stderrMu, w: &stderrBuf}

	if err := cmd.Start(); err != nil {
		t.Fatalf("start cwm up: %v", err)
	}
	childPID := cmd.Process.Pid
	pidStr := strconv.Itoa(childPID)

	linesCh := make(chan string, 128)
	go func() {
		sc := bufio.NewScanner(stdoutPipe)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			linesCh <- sc.Text()
		}
		close(linesCh)
	}()

	waitLine := func(timeout time.Duration, pred func(string) bool) string {
		t.Helper()
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		for {
			select {
			case line, ok := <-linesCh:
				if !ok {
					stderrMu.Lock()
					se := stderrBuf.String()
					stderrMu.Unlock()
					t.Fatalf("cwm up stdout closed unexpectedly; stderr=%s", se)
				}
				if pred(line) {
					return line
				}
			case <-timer.C:
				stderrMu.Lock()
				se := stderrBuf.String()
				stderrMu.Unlock()
				t.Fatalf("timed out waiting for JSONL event; stderr=%s", se)
			}
		}
	}

	waitLine(8*time.Second, func(s string) bool { return strings.Contains(s, `"engine.started"`) })

	// 1. Modify external authorized_peers_file -> ConfigWatcher auto-reloads with reason=watch.
	writePeers("v2-updated-external-peers")
	waitLine(5*time.Second, func(s string) bool {
		return strings.Contains(s, `"config.reloaded"`) && strings.Contains(s, `"reason":"watch"`)
	})

	// 2. Modify extends template -> ConfigWatcher auto-reloads again with reason=watch!
	writeTemplate("6s")
	waitLine(5*time.Second, func(s string) bool {
		return strings.Contains(s, `"config.reloaded"`) && strings.Contains(s, `"reason":"watch"`)
	})

	// 3. Update profile console.level and run `cwm reload --pid <pid> --format json` -> exit 0 + ReloadResponse.
	writeProfile("debug")
	reloadOut, reloadErr, code := env.run(t, workDir, "reload", "--pid", pidStr, "--format", "json")
	if code != 0 {
		t.Fatalf("cwm reload --pid --format json exit=%d, stderr=%s, stdout=%s", code, reloadErr, reloadOut)
	}
	var resp adminipc.ReloadResponse
	if err := json.Unmarshal([]byte(reloadOut), &resp); err != nil {
		t.Fatalf("unmarshal ReloadResponse: %v\n%s", err, reloadOut)
	}
	if resp.ReloadedAt.IsZero() || resp.Summary.Reason != "ipc" || resp.Summary.Generation < 1 || !resp.Summary.LogLevelChanged {
		t.Fatalf("unexpected ReloadResponse: %+v", resp)
	}

	// 4. Write invalid JSONC and run `cwm reload --pid <pid> --format json` -> exit 2 with diagnostics; status still OK.
	if err := os.WriteFile(profilePath, []byte(`{"schema_version":"cwm.config/v1","kind":"profile","networks":[INVALID`), 0o600); err != nil {
		t.Fatalf("write invalid profile: %v", err)
	}
	badOut, badErr, code := env.run(t, workDir, "reload", "--pid", pidStr, "--format", "json")
	if code != 2 {
		t.Fatalf("cwm reload invalid JSONC exit=%d, want 2; stdout=%s stderr=%s", code, badOut, badErr)
	}
	if !strings.Contains(badOut, `"diagnostics"`) || !strings.Contains(badOut, "host.jsonc") {
		t.Fatalf("expected diagnostics with file info in reload error JSON, got: %s", badOut)
	}
	statusOut, statusErr, code := env.run(t, workDir, "status", "--pid", pidStr, "--format", "json")
	if code != 0 || !strings.Contains(statusOut, "WatchHost") {
		t.Fatalf("expected live instance healthy after 422 reload: code=%d err=%s out=%s", code, statusErr, statusOut)
	}

	// Graceful shutdown.
	_ = cmd.Process.Signal(syscall.SIGTERM)
	if err := cmd.Wait(); err != nil {
		stderrMu.Lock()
		se := stderrBuf.String()
		stderrMu.Unlock()
		t.Fatalf("cwm up exit error: %v; stderr=%s", err, se)
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
