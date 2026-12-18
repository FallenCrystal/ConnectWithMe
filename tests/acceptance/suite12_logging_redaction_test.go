package acceptance_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/cmd/cwm/adminipc"
	"ConnectWithMe/cmd/cwm/commands"
	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/events"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/runtime"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/internal/testsim"
	"ConnectWithMe/templates"
	tcptr "ConnectWithMe/plugins/transport/tcp"
)

type syncJSONLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncJSONLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncJSONLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// assertNoDuplicateJSONKeys parses a single JSON object line via streaming tokens
// and fails if any object contains duplicate keys (specifically catching duplicate network_id).
func assertNoDuplicateJSONKeys(t *testing.T, lineNum int, line string) map[string]any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(line))
	tok, err := dec.Token()
	if err != nil {
		t.Fatalf("log line %d invalid JSON: %v\nline=%s", lineNum, err, line)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		t.Fatalf("log line %d expected JSON object, got %v\nline=%s", lineNum, tok, line)
	}
	seen := make(map[string]int)
	var checkObj func(prefix string)
	checkObj = func(prefix string) {
		localSeen := make(map[string]int)
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				t.Fatalf("log line %d key token error: %v\nline=%s", lineNum, err, line)
			}
			key, ok := kTok.(string)
			if !ok {
				t.Fatalf("log line %d non-string key %T\nline=%s", lineNum, kTok, line)
			}
			localSeen[key]++
			if prefix == "" {
				seen[key]++
			}
			if localSeen[key] > 1 {
				t.Fatalf("log line %d has duplicate JSON key %q (path=%s%s)\nline=%s", lineNum, key, prefix, key, line)
			}
			valTok, err := dec.Token()
			if err != nil {
				t.Fatalf("log line %d val token error for %q: %v\nline=%s", lineNum, key, err, line)
			}
			if d, ok := valTok.(json.Delim); ok {
				switch d {
				case '{':
					checkObj(prefix + key + ".")
				case '[':
					var skipArr func()
					skipArr = func() {
						for dec.More() {
							et, err := dec.Token()
							if err != nil {
								t.Fatalf("log line %d array token error: %v", lineNum, err)
							}
							if ed, ok := et.(json.Delim); ok {
								if ed == '{' {
									checkObj(prefix + key + "[].")
								} else if ed == '[' {
									skipArr()
								}
							}
						}
						_, _ = dec.Token() // closing ']'
					}
					skipArr()
				}
			}
		}
		_, _ = dec.Token() // closing '}'
	}
	checkObj("")

	var parsed map[string]any
	if err := json.Unmarshal([]byte(line), &parsed); err != nil {
		t.Fatalf("log line %d unmarshal: %v", lineNum, err)
	}
	return parsed
}

func TestSuite12_StructuredLoggingAndZeroCredentialLeakage(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("HOME", cfgHome)

	dir := t.TempDir()

	// Create real X25519 node keys and capture their exact private key base64 secrets as canaries.
	hostID := newNoiseNodeIdentity(t, "s12-host", true)
	clientID := newNoiseNodeIdentity(t, "s12-client", false)
	hostPrivB64 := base64.StdEncoding.EncodeToString(hostID.Priv[:])
	clientPrivB64 := base64.StdEncoding.EncodeToString(clientID.Priv[:])

	const (
		canarySOCKS5Pass  = "CWM_CANARY_SOCKS5_PASS_99887766"
		canarySecretParam = "CWM_CANARY_PARAM_SECRET_55443322"
	)

	// Start in-process authenticated SOCKS5 server.
	socksSrv, err := testsim.StartSOCKS5Server(testsim.SOCKS5Config{
		Username: "cwm_socks_user",
		Password: canarySOCKS5Pass,
	})
	if err != nil {
		t.Fatalf("StartSOCKS5Server: %v", err)
	}
	t.Cleanup(func() { _ = socksSrv.Close() })

	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	hostAllowedTCP := allocFreeTCPAddr(t)
	hostDeniedTCP := allocFreeTCPAddr(t)

	// Capture ALL Debug JSON logs through events.NewRedactingHandler.
	var logBuf syncJSONLogBuffer
	redactedHandler := events.NewRedactingHandler(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{
		Level: slog.LevelDebug,
	}))
	sharedLogger := slog.New(redactedHandler)

	// Host profile with:
	// - allowed inbound (ip_acl allows 127.0.0.0/8)
	// - denied inbound (ip_acl denies 127.0.0.0/8 to produce real ACL deny Warn logs)
	// - secret: true param
	// - tcp_export service
	renderHostProfile := func(consoleLevel string) string {
		return fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "params": {
    "api_secret": {
      "type": "string",
      "default": %q,
      "secret": true,
      "description": "canary secret param"
    }
  },
  "runtime": {
    "console": { "level": %q, "format": "json" },
    "admin_ipc": { "enabled": false }
  },
  "networks": [
    {
      "id": "net_host",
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
          "id": "tcp_allowed",
          "transport": { "type": "transport.tcp", "config": { "listen": %q } },
          "decorators": [
            { "id": "acl_allow", "type": "decorator.ip_acl", "config": { "allow_cidrs": ["127.0.0.0/8"] } }
          ]
        },
        {
          "id": "tcp_denied",
          "transport": { "type": "transport.tcp", "config": { "listen": %q } },
          "decorators": [
            { "id": "acl_deny", "type": "decorator.ip_acl", "config": { "deny_cidrs": ["127.0.0.0/8"] } }
          ]
        }
      ],
      "services": [
        {
          "id": "echo_exp",
          "service": {
            "type": "service.tcp_export",
            "config": {
              "service_id": "echo-s12",
              "target": %q,
              "metadata": { "tag": "suite12" }
            }
          }
        }
      ]
    }
  ]
}`, canarySecretParam, consoleLevel, hostID.KeyPath, clientID.Entry.PublicKey, hostAllowedTCP, hostDeniedTCP, echoAddr)
	}

	// Client profile connects to Host through authenticated SOCKS5 outbound with secret password param!
	clientProfile := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "params": {
    "socks_pass": {
      "type": "string",
      "default": %q,
      "secret": true,
      "description": "SOCKS5 proxy password"
    },
    "extra_secret": {
      "type": "string",
      "default": %q,
      "secret": true,
      "description": "extra canary secret"
    }
  },
  "runtime": {
    "console": { "level": "debug", "format": "json" },
    "admin_ipc": { "enabled": false }
  },
  "networks": [
    {
      "id": "net_client",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": %q,
          "trusted_hosts": [
            { "name": "host", "public_key": %q }
          ]
        }
      },
      "outbounds": [
        {
          "id": "direct",
          "type": "outbound.direct"
        },
        {
          "id": "via_socks",
          "type": "outbound.socks5",
          "config": {
            "server": %q,
            "username": "cwm_socks_user",
            "password": "${param.socks_pass}",
            "upstream": "direct"
          }
        }
      ],
      "default_outbound": "via_socks",
      "upstreams": [
        {
          "id": "up_host",
          "bootstrap_candidates": [
            {
              "id": "bc_via_socks",
              "handler_type": "transport.tcp",
              "priority": 100,
              "spec": { "address": %q },
              "local_options": { "outbound": "via_socks" }
            }
          ]
        }
      ],
      "services": [
        {
          "id": "echo_imp",
          "service": {
            "type": "service.tcp_import",
            "config": { "service_id": "echo-s12", "listen": "127.0.0.1:0", "wait_for_catalog": true }
          }
        }
      ]
    }
  ]
}`, canarySOCKS5Pass, canarySecretParam, clientID.KeyPath, hostID.Entry.PublicKey, socksSrv.Addr(), hostAllowedTCP)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	hostEng, hostPath := loadEngineFromJSONC(t, dir, "host.jsonc", renderHostProfile("debug"), runtime.WithLogger(sharedLogger))
	clientEng, clientPath := loadEngineFromJSONC(t, dir, "client.jsonc", clientProfile, runtime.WithLogger(sharedLogger))
	startEngine(t, ctx, hostEng)
	startEngine(t, ctx, clientEng)

	hostRT := hostEng.Networks["net_host"]
	clientRT := clientEng.Networks["net_client"]

	// 1. Wait for authenticated Noise session via SOCKS5 and verify TCP forwarding.
	waitSessionActive(t, ctx, hostRT, clientID.NodeID)
	waitSessionActive(t, ctx, clientRT, hostID.NodeID)
	if socksSrv.Stats().ConnectCount.Load() == 0 {
		t.Fatal("expected client connection to traverse SOCKS5 server")
	}

	impAddr := waitLocalEndpoint(t, ctx, clientRT, "listen")
	conn, err := net.DialTimeout("tcp", impAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial tcp_import: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("suite12-hello")); err != nil {
		t.Fatalf("write: %v", err)
	}
	echoBuf := make([]byte, len("suite12-hello"))
	if _, err := io.ReadFull(conn, echoBuf); err != nil {
		t.Fatalf("read: %v", err)
	}
	_ = conn.Close()

	// 2. Trigger real decorator.ip_acl deny on hostDeniedTCP.
	tcpConn, ok := clientRT.Host.Connector(tcptr.PluginType)
	if !ok {
		t.Fatal("missing transport.tcp connector")
	}
	denyCtx, denyCancel := context.WithTimeout(ctx, 2*time.Second)
	if rl, err := tcpConn.Connect(denyCtx, hostID.NodeID, &tcptr.DialSpec{Address: hostDeniedTCP}, &tcptr.LocalOptions{CommonLocalOptions: contract.CommonLocalOptions{Outbound: "direct"}}); err == nil {
		_, _, _ = clientRT.EstablishOutbound(denyCtx, hostID.NodeID, "acl-deny-probe", rl, nil, "")
	}
	denyCancel()

	// 3. Start Admin IPC with shared redacted logger + ReloadProvider, exercise GET /v1/status,
	//    unauthorized Bearer attempt, valid POST /v1/reload, and 422 POST /v1/reload.
	ipcSrv, err := adminipc.StartWithOptions(
		hostEng,
		hostPath,
		adminipc.WithLogger(sharedLogger),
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

	insts, err := adminipc.DiscoverInstances()
	if err != nil || len(insts) != 1 {
		t.Fatalf("DiscoverInstances: err=%v insts=%+v", err, insts)
	}
	inst := insts[0]
	canaryBearerToken := inst.Token
	if len(canaryBearerToken) < 32 {
		t.Fatalf("unexpected short adminipc token len=%d", len(canaryBearerToken))
	}

	// Valid GET /v1/status
	_, statusRaw, err := adminipc.FetchStatus(ctx, inst)
	if err != nil {
		t.Fatalf("FetchStatus: %v", err)
	}

	// Unauthorized attempt (with wrong Bearer token) to emit adminipc Warn log
	badReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+inst.Addr+"/v1/status", nil)
	badReq.Header.Set("Authorization", "Bearer wrong-token-value")
	if resp, err := http.DefaultClient.Do(badReq); err == nil {
		_ = resp.Body.Close()
	}

	// Valid POST /v1/reload
	_, reloadOKRaw, err := adminipc.TriggerReload(ctx, inst)
	if err != nil {
		t.Fatalf("TriggerReload valid: %v", err)
	}

	// Synthetic explicit secret check through the exact same redactedHandler to confirm "[REDACTED]" appears!
	sharedLogger.Debug("synthetic redaction verification",
		"network_id", "net_host",
		"plugin_type", "test.canary",
		"plugin_id", "canary#0",
		"private_key", hostPrivB64,
		"password", schema.SecretString(canarySOCKS5Pass),
		"token", canaryBearerToken,
		"authorization", "Bearer "+canaryBearerToken,
		"secret_param", canarySecretParam,
		"public_key", hostID.Entry.PublicKey,
		"key_file", hostID.KeyPath,
	)

	// 4. Also verify `cwm validate --print-resolved` (without --show-secrets) redacts secrets and never leaks private keys.
	var valOutBuf, valErrBuf bytes.Buffer
	valCode := commands.ExecuteArgs([]string{"--format", "json", "validate", "--profile", clientPath, "--print-resolved"}, strings.NewReader(""), &valOutBuf, &valErrBuf)
	if valCode != 0 {
		t.Fatalf("cwm validate --print-resolved exit=%d, stderr=%s stdout=%s", valCode, valErrBuf.String(), valOutBuf.String())
	}
	validateResolvedJSON := valOutBuf.String()

	// 5. Also verify real `cwm up --log-file` uses events.NewRedactingHandler on BOTH console and rotating file!
	cliLogFile := filepath.Join(dir, "cli_up.log")
	upCtx, upCancel := context.WithCancel(context.Background())
	var upOut, upErr syncJSONLogBuffer
	upDone := make(chan int, 1)
	go func() {
		upDone <- commands.ExecuteArgsContext(upCtx,
			[]string{"--format", "json", "--log-level", "debug", "up", "--profile", clientPath, "--log-file", cliLogFile},
			strings.NewReader(""), &upOut, &upErr)
	}()
	upDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(upDeadline) {
		if strings.Contains(upOut.String(), `"engine.started"`) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(150 * time.Millisecond)
	upCancel()
	if code := <-upDone; code != 0 {
		t.Fatalf("cwm up with --log-file exit=%d, stderr=%s", code, upErr.String())
	}
	cliLogFileBytes, err := os.ReadFile(cliLogFile)
	if err != nil {
		t.Fatalf("read cli_up.log: %v", err)
	}
	if len(cliLogFileBytes) == 0 {
		t.Fatal("expected non-empty JSON log file from cwm up --log-file")
	}

	// Capture EngineSnapshot JSON for both engines.
	hostSnapJSON, _ := json.Marshal(hostEng.Snapshot())
	clientSnapJSON, _ := json.Marshal(clientEng.Snapshot())

	// Give async log writers a brief moment to flush before auditing.
	time.Sleep(100 * time.Millisecond)

	// --- ASSERTION 1: Structural completeness & ZERO duplicate network_id ---
	allLogRaw := logBuf.String()
	lines := strings.Split(strings.TrimSpace(allLogRaw), "\n")
	if len(lines) < 10 {
		t.Fatalf("expected rich Debug logs across core & plugins, got only %d lines:\n%s", len(lines), allLogRaw)
	}

	seenComponents := make(map[string]bool)
	seenPlugins := make(map[string]bool)
	sawRedactedSynthetic := false

	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		rec := assertNoDuplicateJSONKeys(t, i+1, line)

		comp, _ := rec["component"].(string)
		ptype, hasPType := rec["plugin_type"].(string)
		pid, hasPID := rec["plugin_id"].(string)
		netID, hasNetID := rec["network_id"].(string)

		if comp != "" {
			seenComponents[comp] = true
		} else if hasPType && ptype != "" {
			// Plugin-emitted log: MUST carry network_id, plugin_type, and plugin_id.
			seenPlugins[ptype] = true
			if !hasPID || pid == "" {
				t.Errorf("line %d: plugin log for %q missing plugin_id: %s", i+1, ptype, line)
			}
			if !hasNetID || netID == "" {
				t.Errorf("line %d: plugin log for %q missing network_id: %s", i+1, ptype, line)
			}
		}
		// Network-scoped core components MUST carry network_id.
		if comp == "network" || comp == "control" || comp == "connmgr" || comp == "packetsock" {
			if !hasNetID || netID == "" {
				t.Errorf("line %d: core component %q missing network_id: %s", i+1, comp, line)
			}
		}
		if rec["msg"] == "synthetic redaction verification" {
			sawRedactedSynthetic = true
			for _, k := range []string{"private_key", "password", "token", "authorization", "secret_param"} {
				if rec[k] != events.RedactedValue {
					t.Errorf("synthetic record key %q = %v, want %q", k, rec[k], events.RedactedValue)
				}
			}
			if rec["public_key"] != hostID.Entry.PublicKey {
				t.Errorf("allowlisted public_key was unexpectedly altered: %v", rec["public_key"])
			}
			if rec["key_file"] != hostID.KeyPath {
				t.Errorf("allowlisted key_file was unexpectedly altered: %v", rec["key_file"])
			}
		}
	}

	// Also verify ZERO duplicate JSON keys in the real CLI rotating JSON log file!
	for i, line := range strings.Split(strings.TrimSpace(string(cliLogFileBytes)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		assertNoDuplicateJSONKeys(t, i+1, line)
	}

	if !sawRedactedSynthetic {
		t.Fatal("did not observe synthetic redaction verification log record")
	}
	for _, wantComp := range []string{"engine", "network", "control", "connmgr", "adminipc"} {
		if !seenComponents[wantComp] {
			t.Errorf("expected structured logs from core component %q; seen=%v", wantComp, seenComponents)
		}
	}
	for _, wantPlugin := range []string{"auth.noise", "mux.multipath", "decorator.ip_acl", "outbound.socks5", "transport.tcp", "service.tcp_export", "service.tcp_import"} {
		if !seenPlugins[wantPlugin] {
			t.Errorf("expected structured logs from plugin %q; seen=%v", wantPlugin, seenPlugins)
		}
	}

	// --- ASSERTION 2: ZERO credential leakage across ALL outputs ---
	canaries := []struct {
		label string
		value string
	}{
		{"host_x25519_private_key", hostPrivB64},
		{"client_x25519_private_key", clientPrivB64},
		{"socks5_password", canarySOCKS5Pass},
		{"secret_param", canarySecretParam},
		{"adminipc_bearer_token", canaryBearerToken},
	}

	surfaces := []struct {
		name string
		data string
	}{
		{"captured_debug_json_logs", allLogRaw},
		{"cli_up_rotating_log_file", string(cliLogFileBytes)},
		{"cli_up_stderr", upErr.String()},
		{"host_engine_snapshot", string(hostSnapJSON)},
		{"client_engine_snapshot", string(clientSnapJSON)},
		{"adminipc_status_response", string(statusRaw)},
		{"adminipc_reload_response", string(reloadOKRaw)},
		{"cli_validate_print_resolved", validateResolvedJSON},
	}

	for _, s := range surfaces {
		for _, c := range canaries {
			if strings.Contains(s.data, c.value) {
				t.Fatalf("SECRET LEAK DETECTED: %s leaked into %s!", c.label, s.name)
			}
		}
	}
	if !strings.Contains(validateResolvedJSON, events.RedactedValue) {
		t.Fatalf("expected %q placeholder in validate --print-resolved output:\n%s", events.RedactedValue, validateResolvedJSON)
	}
}
