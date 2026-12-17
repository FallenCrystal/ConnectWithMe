package acceptance_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/runtime"
	noiseauth "ConnectWithMe/plugins/auth/noise"
)

type mpReadyInfo struct {
	PID            int                        `json:"pid"`
	LocalEndpoints []runtime.LocalEndpointInfo `json:"local_endpoints"`
}

type mpLinkStatus struct {
	LinkID  model.LinkID       `json:"link_id"`
	State   contract.LinkState `json:"state"`
	IsRelay bool               `json:"is_relay"`
	Score   float64            `json:"score"`
}

type mpSessStatus struct {
	PeerNodeID model.NodeID       `json:"peer_node_id"`
	SessionID  model.SessionID    `json:"session_id"`
	State      contract.SessionState `json:"state"`
	Links      []mpLinkStatus     `json:"links"`
}

type mpCmdResp struct {
	OK       bool           `json:"ok"`
	Error    string         `json:"error,omitempty"`
	Sessions []mpSessStatus `json:"sessions,omitempty"`
}

func TestMultiProcess_HelperProcess(t *testing.T) {
	if os.Getenv("CWM_WANT_HELPER_PROCESS") != "1" {
		return
	}

	profilePath := os.Getenv("CWM_MP_PROFILE")
	readyPath := os.Getenv("CWM_MP_READY_FILE")
	netID := model.NetworkID(os.Getenv("CWM_MP_NET"))
	waitListenNet := model.NetworkID(os.Getenv("CWM_MP_WAIT_LISTEN_NET"))

	loadRes, err := config.Load(config.LoadOptions{
		ProfilePath: profilePath,
		Registry:    registry.Default(),
	})
	if err != nil {
		t.Fatalf("child config.Load: %v", err)
	}
	eng, err := runtime.NewEngine(loadRes, registry.Default())
	if err != nil {
		t.Fatalf("child NewEngine: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("child eng.Start: %v", err)
	}
	defer func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = eng.Stop(stopCtx)
	}()

	var endpoints []runtime.LocalEndpointInfo
	if waitListenNet != "" {
		rt := eng.Networks[waitListenNet]
		if rt == nil {
			t.Fatalf("child missing network %q", waitListenNet)
		}
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			snap := rt.Snapshot()
			if len(snap.LocalEndpoints) > 0 {
				endpoints = snap.LocalEndpoints
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if len(endpoints) == 0 {
			t.Fatalf("child timed out waiting for LocalEndpoints on %q", waitListenNet)
		}
	}

	readyBytes, _ := json.Marshal(mpReadyInfo{
		PID:            os.Getpid(),
		LocalEndpoints: endpoints,
	})
	if err := os.WriteFile(readyPath, readyBytes, 0o600); err != nil {
		t.Fatalf("child write ready file: %v", err)
	}

	rt := eng.Networks[netID]
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if line == "quit" {
			break
		}
		var resp mpCmdResp
		switch {
		case line == "status":
			if rt == nil {
				resp.Error = "unknown network"
			} else {
				resp.OK = true
				rawSess := rt.Sessions()
				out := make([]mpSessStatus, 0, len(rawSess))
				for _, s := range rawSess {
					links := make([]mpLinkStatus, 0, len(s.Links))
					for _, l := range s.Links {
						isRelay := l.Meta != nil && l.Meta.Capabilities().IsRelay
						links = append(links, mpLinkStatus{
							LinkID:  l.LinkID,
							State:   l.State,
							IsRelay: isRelay,
							Score:   l.Score,
						})
					}
					out = append(out, mpSessStatus{
						PeerNodeID: s.Peer.NodeID,
						SessionID:  s.SessionID,
						State:      s.State,
						Links:      links,
					})
				}
				resp.Sessions = out
			}
		case strings.HasPrefix(line, "close_udp "):
			sockID := strings.TrimSpace(strings.TrimPrefix(line, "close_udp "))
			if rt == nil {
				resp.Error = "unknown network"
			} else if sock, ok := rt.Sockets[sockID]; !ok {
				resp.Error = "socket not found: " + sockID
			} else if err := sock.Close(); err != nil {
				resp.Error = err.Error()
			} else {
				resp.OK = true
			}
		case strings.HasPrefix(line, "publish_direct "):
			rawCand := strings.TrimPrefix(line, "publish_direct ")
			var cand model.Candidate
			if err := json.Unmarshal([]byte(rawCand), &cand); err != nil {
				resp.Error = err.Error()
			} else if rt == nil {
				resp.Error = "unknown network"
			} else {
				rt.Host.PublishCandidate(cand)
				resp.OK = true
			}
		default:
			resp.Error = "unknown command"
		}
		b, _ := json.Marshal(resp)
		_, _ = os.Stdout.WriteString("MP_RESP:" + string(b) + "\n")
	}
}

type mpChild struct {
	name    string
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	respCh  chan mpCmdResp
	ready   mpReadyInfo
	waitCh  chan error
	outTail strings.Builder
	mu      sync.Mutex
}

func startMPChild(t *testing.T, ctx context.Context, name, profilePath, netID, waitListenNet string) *mpChild {
	t.Helper()
	readyPath := filepath.Join(filepath.Dir(profilePath), name+".ready.json")
	_ = os.Remove(readyPath)

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable(%s): %v", name, err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestMultiProcess_HelperProcess$")
	cmd.Env = append(os.Environ(),
		"CWM_WANT_HELPER_PROCESS=1",
		"CWM_MP_PROFILE="+profilePath,
		"CWM_MP_READY_FILE="+readyPath,
		"CWM_MP_NET="+netID,
		"CWM_MP_WAIT_LISTEN_NET="+waitListenNet,
	)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe(%s): %v", name, err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe(%s): %v", name, err)
	}
	cmd.Stderr = cmd.Stdout

	if err := cmd.Start(); err != nil {
		t.Fatalf("Start child(%s): %v", name, err)
	}

	c := &mpChild{
		name:   name,
		cmd:    cmd,
		stdin:  stdin,
		respCh: make(chan mpCmdResp, 16),
		waitCh: make(chan error, 1),
	}

	go func() {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "MP_RESP:") {
				var r mpCmdResp
				if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "MP_RESP:")), &r); err == nil {
					c.respCh <- r
				}
			} else {
				c.mu.Lock()
				c.outTail.WriteString(line)
				c.outTail.WriteByte('\n')
				c.mu.Unlock()
			}
		}
		c.waitCh <- cmd.Wait()
	}()

	t.Cleanup(func() {
		_, _ = io.WriteString(c.stdin, "quit\n")
		_ = c.stdin.Close()
		select {
		case <-c.waitCh:
		case <-time.After(3 * time.Second):
			_ = c.cmd.Process.Kill()
			<-c.waitCh
		}
	})

	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(readyPath); err == nil && len(raw) > 0 {
			if err := json.Unmarshal(raw, &c.ready); err == nil && c.ready.PID > 0 {
				return c
			}
		}
		select {
		case wErr := <-c.waitCh:
			c.mu.Lock()
			logs := c.outTail.String()
			c.mu.Unlock()
			t.Fatalf("child(%s) exited prematurely: %v\nlogs:\n%s", name, wErr, logs)
		case <-ctx.Done():
			t.Fatalf("timed out waiting for child(%s) ready", name)
		case <-time.After(20 * time.Millisecond):
		}
	}
	t.Fatalf("timed out waiting for ready file of child(%s)", name)
	return nil
}

func (c *mpChild) command(t *testing.T, ctx context.Context, line string) mpCmdResp {
	t.Helper()
	if _, err := io.WriteString(c.stdin, line+"\n"); err != nil {
		t.Fatalf("write command %q to %s: %v", line, c.name, err)
	}
	select {
	case r := <-c.respCh:
		if !r.OK {
			t.Fatalf("child %s command %q failed: %s", c.name, line, r.Error)
		}
		return r
	case <-ctx.Done():
		t.Fatalf("timed out waiting for response to %q from %s", line, c.name)
		return mpCmdResp{}
	}
}

func TestMultiProcess_RealOSSockets_DirectFailoverAndRelayUpgrade(t *testing.T) {
	t.Run("Direct_TCP_UDP_Codec_And_UDPTeardownFailover", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
		defer cancel()

		var srvMu sync.Mutex
		var gotFrames []string
		targetAddr, stopTarget := startTCPCustomServer(t, func(conn net.Conn) {
			for {
				var hdr [4]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				n := binary.BigEndian.Uint32(hdr[:])
				body := make([]byte, n)
				if _, err := io.ReadFull(conn, body); err != nil {
					return
				}
				srvMu.Lock()
				gotFrames = append(gotFrames, string(body))
				srvMu.Unlock()

				reply := append([]byte("MP-OK:"), body...)
				var outHdr [4]byte
				binary.BigEndian.PutUint32(outHdr[:], uint32(len(reply)))
				_, _ = conn.Write(outHdr[:])
				_, _ = conn.Write(reply)
			}
		})
		defer stopTarget()

		dir := t.TempDir()
		hostID := newNoiseNodeIdentity(t, "mp1-host", true)
		cliID := newNoiseNodeIdentity(t, "mp1-cli", false)

		hostTCPAddr := allocFreeTCPAddr(t)
		hostUDPAddr := allocFreeUDPAddr(t)

		hostProfilePath := filepath.Join(dir, "host.jsonc")
		hostJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": {"console": {"level": "error"}},
  "networks": [{
    "id": "mp_host",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, hostID.KeyPath) + `,
        "authorized_peers": [` + mustJSON(t, cliID.Entry) + `]
      }
    },
    "mux": {
      "type": "mux.multipath",
      "config": {"probe_warmup_interval": "50ms", "probe_warmup_count": 3, "probe_interval": "200ms"}
    },
    "path_policy": {
      "type": "path.quality_hysteresis",
      "config": {"min_probe_samples": 2}
    },
    "packet_sockets": [{"id": "host_udp", "bind": ` + mustJSON(t, hostUDPAddr) + `}],
    "inbounds": [
      {"id": "tcp_in", "transport": {"type": "transport.tcp", "config": {"listen": ` + mustJSON(t, hostTCPAddr) + `, "no_delay": true}}},
      {"id": "udp_in", "transport": {"type": "transport.udp", "config": {"socket": "host_udp"}}}
    ],
    "services": [{
      "id": "exp",
      "codecs": [{"type": "codec.frame_delimiter", "config": {"external_framing": "u32be_len"}}],
      "service": {"type": "service.tcp_export", "config": {"service_id": "mp-framed", "target": ` + mustJSON(t, targetAddr) + `}}
    }]
  }]
}`
		if err := os.WriteFile(hostProfilePath, []byte(hostJSONC), 0o600); err != nil {
			t.Fatal(err)
		}

		cliProfilePath := filepath.Join(dir, "cli.jsonc")
		cliJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": {"console": {"level": "error"}},
  "networks": [{
    "id": "mp_cli",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, cliID.KeyPath) + `,
        "trusted_hosts": [` + mustJSON(t, hostID.Entry) + `]
      }
    },
    "mux": {
      "type": "mux.multipath",
      "config": {"probe_warmup_interval": "50ms", "probe_warmup_count": 3, "probe_interval": "200ms"}
    },
    "path_policy": {
      "type": "path.quality_hysteresis",
      "config": {"min_probe_samples": 2}
    },
    "packet_sockets": [{"id": "cli_udp", "bind": "127.0.0.1:0"}],
    "upstreams": [{
      "id": "host",
      "target_node": ` + mustJSON(t, string(hostID.NodeID)) + `,
      "bootstrap_candidates": [
        {"id": "udp1", "handler_type": "transport.udp", "priority": 200, "spec": {"address": ` + mustJSON(t, hostUDPAddr) + `}, "local_options": {"socket": "cli_udp"}},
        {"id": "tcp1", "handler_type": "transport.tcp", "priority": 100, "spec": {"address": ` + mustJSON(t, hostTCPAddr) + `}, "local_options": {"no_delay": true}}
      ]
    }],
    "connection": {"dial_stagger": "40ms"},
    "services": [{
      "id": "imp",
      "codecs": [{"type": "codec.frame_delimiter", "config": {"external_framing": "line_lf"}}],
      "service": {"type": "service.tcp_import", "config": {"service_id": "mp-framed", "listen": "127.0.0.1:0", "wait_for_catalog": true}}
    }]
  }]
}`
		if err := os.WriteFile(cliProfilePath, []byte(cliJSONC), 0o600); err != nil {
			t.Fatal(err)
		}

		hostChild := startMPChild(t, ctx, "host", hostProfilePath, "mp_host", "")
		cliChild := startMPChild(t, ctx, "cli", cliProfilePath, "mp_cli", "mp_cli")
		if hostChild.ready.PID == os.Getpid() || cliChild.ready.PID == os.Getpid() || hostChild.ready.PID == cliChild.ready.PID {
			t.Fatalf("expected distinct OS PIDs: parent=%d host=%d cli=%d", os.Getpid(), hostChild.ready.PID, cliChild.ready.PID)
		}

		importAddr := cliChild.ready.LocalEndpoints[0].Endpoint.Value

		// Wait for both UDP and TCP OS links to bind and reach LinkActive in Client child process.
		for {
			resp := cliChild.command(t, ctx, "status")
			if len(resp.Sessions) == 1 && len(resp.Sessions[0].Links) == 2 {
				active := 0
				for _, l := range resp.Sessions[0].Links {
					if l.State == contract.LinkActive {
						active++
					}
				}
				if active == 2 {
					break
				}
			}
			time.Sleep(30 * time.Millisecond)
		}

		conn, err := net.Dial("tcp", importAddr)
		if err != nil {
			t.Fatalf("Dial tcp_import: %v", err)
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)

		sendAndCheck := func(msg string) {
			if _, err := conn.Write([]byte(msg + "\n")); err != nil {
				t.Fatalf("Write(%q): %v", msg, err)
			}
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatalf("ReadString(%q): %v", msg, err)
			}
			if line != "MP-OK:"+msg+"\n" {
				t.Fatalf("got %q, want %q", line, "MP-OK:"+msg+"\n")
			}
		}

		sendAndCheck("msg-1-udp")
		sendAndCheck("msg-2-udp")

		// Tear down Client child's OS UDP socket live while the TCP connection stays open!
		cliChild.command(t, ctx, "close_udp cli_udp")
		for {
			resp := cliChild.command(t, ctx, "status")
			if len(resp.Sessions) == 1 && len(resp.Sessions[0].Links) == 1 {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}

		sendAndCheck("msg-3-failover-tcp")
		sendAndCheck("msg-4-failover-tcp")
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}

		srvMu.Lock()
		defer srvMu.Unlock()
		want := []string{"msg-1-udp", "msg-2-udp", "msg-3-failover-tcp", "msg-4-failover-tcp"}
		if len(gotFrames) != len(want) {
			t.Fatalf("gotFrames=%v, want %v", gotFrames, want)
		}
		for i := range want {
			if gotFrames[i] != want[i] {
				t.Fatalf("frame[%d]=%q, want %q", i, gotFrames[i], want[i])
			}
		}
	})

	t.Run("ThreeProcesses_A_H_B_HostRelayUpgradeToDirect", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()

		echoAddr, stopEcho := startTCPEchoServer(t)
		defer stopEcho()

		dir := t.TempDir()
		hID := newNoiseNodeIdentity(t, "mp2-H", true)
		aID := newNoiseNodeIdentity(t, "mp2-A", false)
		bID := newNoiseNodeIdentity(t, "mp2-B", false)

		allowRelay := true
		aEntry := noiseauth.PeerEntry{Name: "A", PublicKey: noiseauth.EncodeKey(aID.Pub), PublishServices: []string{"*"}, AllowRelay: &allowRelay}
		bEntry := noiseauth.PeerEntry{Name: "B", PublicKey: noiseauth.EncodeKey(bID.Pub), AllowRelay: &allowRelay}

		hTCPAddr := allocFreeTCPAddr(t)
		hUDPAddr := allocFreeUDPAddr(t)
		aDirectUDPAddr := allocFreeUDPAddr(t)

		hPath := filepath.Join(dir, "h.jsonc")
		hJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": {"console": {"level": "error"}},
  "networks": [{
    "id": "mp_h",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, hID.KeyPath) + `,
        "authorized_peers": [` + mustJSON(t, aEntry) + `, ` + mustJSON(t, bEntry) + `],
        "share_roster": true
      }
    },
    "packet_sockets": [{"id": "h_udp", "bind": ` + mustJSON(t, hUDPAddr) + `}],
    "inbounds": [
      {"id": "h_tcp", "transport": {"type": "transport.tcp", "config": {"listen": ` + mustJSON(t, hTCPAddr) + `, "no_delay": true}}},
      {"id": "h_udp", "transport": {"type": "transport.udp", "config": {"socket": "h_udp"}}}
    ],
    "discovery": [{"type": "discovery.host_relay", "config": {"enable_relay_server": true, "enable_relay_client": false}}]
  }]
}`
		if err := os.WriteFile(hPath, []byte(hJSONC), 0o600); err != nil {
			t.Fatal(err)
		}

		aPath := filepath.Join(dir, "a.jsonc")
		aJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": {"console": {"level": "error"}},
  "networks": [{
    "id": "mp_a",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, aID.KeyPath) + `,
        "trusted_hosts": [` + mustJSON(t, hID.Entry) + `],
        "accept_roster": true
      }
    },
    "packet_sockets": [{"id": "a_udp", "bind": ` + mustJSON(t, aDirectUDPAddr) + `}],
    "inbounds": [{"id": "a_udp_in", "transport": {"type": "transport.udp", "config": {"socket": "a_udp"}}}],
    "upstreams": [{
      "id": "anchor",
      "target_node": ` + mustJSON(t, string(hID.NodeID)) + `,
      "reconnect_backoff_min": "50ms",
      "reconnect_backoff_max": "250ms",
      "bootstrap_candidates": [{"id": "ah-tcp", "handler_type": "transport.tcp", "priority": 100, "spec": {"address": ` + mustJSON(t, hTCPAddr) + `}}]
    }],
    "connection": {"candidate_policy": {"deny_remote_cidrs": []}},
    "discovery": [{"type": "discovery.host_relay", "config": {"enable_relay_server": false, "enable_relay_client": true}}],
    "services": [{"id": "exp", "service": {"type": "service.tcp_export", "config": {"service_id": "mp-relay-svc", "target": ` + mustJSON(t, echoAddr) + `}}}]
  }]
}`
		if err := os.WriteFile(aPath, []byte(aJSONC), 0o600); err != nil {
			t.Fatal(err)
		}

		bPath := filepath.Join(dir, "b.jsonc")
		bJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": {"console": {"level": "error"}},
  "networks": [{
    "id": "mp_b",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, bID.KeyPath) + `,
        "trusted_hosts": [` + mustJSON(t, hID.Entry) + `],
        "accept_roster": true
      }
    },
    "mux": {
      "type": "mux.multipath",
      "config": {"probe_warmup_interval": "50ms", "probe_warmup_count": 3, "probe_interval": "200ms", "drain_timeout": "400ms"}
    },
    "path_policy": {
      "type": "path.quality_hysteresis",
      "config": {"min_probe_samples": 2, "keep_standby_links": 0}
    },
    "upstreams": [{
      "id": "anchor",
      "target_node": ` + mustJSON(t, string(hID.NodeID)) + `,
      "reconnect_backoff_min": "50ms",
      "reconnect_backoff_max": "250ms",
      "bootstrap_candidates": [{"id": "bh-udp", "handler_type": "transport.udp", "priority": 100, "spec": {"address": ` + mustJSON(t, hUDPAddr) + `}}]
    }],
    "connection": {"dial_stagger": "50ms", "candidate_policy": {"deny_remote_cidrs": []}},
    "discovery": [{"type": "discovery.host_relay", "config": {"enable_relay_server": false, "enable_relay_client": true}}],
    "services": [{"id": "imp", "service": {"type": "service.tcp_import", "config": {"service_id": "mp-relay-svc", "listen": "127.0.0.1:0", "wait_for_catalog": true}}}]
  }]
}`
		if err := os.WriteFile(bPath, []byte(bJSONC), 0o600); err != nil {
			t.Fatal(err)
		}

		hChild := startMPChild(t, ctx, "H", hPath, "mp_h", "")
		aChild := startMPChild(t, ctx, "A", aPath, "mp_a", "")
		bChild := startMPChild(t, ctx, "B", bPath, "mp_b", "mp_b")

		if hChild.ready.PID == aChild.ready.PID || aChild.ready.PID == bChild.ready.PID || hChild.ready.PID == bChild.ready.PID {
			t.Fatalf("expected 3 distinct OS PIDs: H=%d A=%d B=%d", hChild.ready.PID, aChild.ready.PID, bChild.ready.PID)
		}

		importAddr := bChild.ready.LocalEndpoints[0].Endpoint.Value
		conn, err := net.Dial("tcp", importAddr)
		if err != nil {
			t.Fatalf("Dial B tcp_import: %v", err)
		}
		defer conn.Close()

		part1 := make([]byte, 128*1024)
		part2 := make([]byte, 256*1024)
		_, _ = rand.Read(part1)
		_, _ = rand.Read(part2)
		full := append(append([]byte(nil), part1...), part2...)
		wantSHA := sha256.Sum256(full)

		if _, err := conn.Write(part1); err != nil {
			t.Fatalf("Write part1 over relay: %v", err)
		}
		got1 := make([]byte, len(part1))
		if _, err := io.ReadFull(conn, got1); err != nil {
			t.Fatalf("ReadFull part1 over relay: %v", err)
		}

		// Confirm B <-> A is currently on a RelayLink.
		var relaySID model.SessionID
		resp := bChild.command(t, ctx, "status")
		for _, s := range resp.Sessions {
			if s.PeerNodeID == aID.NodeID {
				relaySID = s.SessionID
				if len(s.Links) != 1 || !s.Links[0].IsRelay {
					t.Fatalf("expected 1 active RelayLink on B<->A before direct upgrade, got %+v", s.Links)
				}
			}
		}
		if relaySID.IsZero() {
			t.Fatalf("B<->A session not found in status: %+v", resp.Sessions)
		}

		// Trigger A process to publish direct UDP candidate -> B upgrades via bind_session and prunes RelayLink.
		directCand := model.Candidate{
			ID:          "a-direct-udp",
			TargetNode:  aID.NodeID,
			HandlerType: "transport.udp",
			Priority:    200,
			CostWeight:  100,
			Scope:       model.ScopeNetwork,
			Spec:        json.RawMessage(`{"address":` + mustJSON(t, aDirectUDPAddr) + `}`),
		}
		aChild.command(t, ctx, "publish_direct "+mustJSON(t, directCand))

		for {
			st := bChild.command(t, ctx, "status")
			done := false
			for _, s := range st.Sessions {
				if s.PeerNodeID == aID.NodeID && len(s.Links) == 1 && s.Links[0].State == contract.LinkActive && !s.Links[0].IsRelay {
					if s.SessionID != relaySID {
						t.Fatalf("SessionID changed during direct upgrade: got %s, want %s", s.SessionID, relaySID)
					}
					done = true
					break
				}
			}
			if done {
				break
			}
			time.Sleep(35 * time.Millisecond)
		}

		if _, err := conn.Write(part2); err != nil {
			t.Fatalf("Write part2 after direct upgrade: %v", err)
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
			t.Fatalf("multiprocess relay->direct payload mismatch: len=%d want=%d", len(gotFull), len(full))
		}
	})
}
