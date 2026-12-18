package commands

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/cmd/cwm/adminipc"
	"ConnectWithMe/core/config"
	"ConnectWithMe/core/registry"
	"github.com/tailscale/hujson"

	_ "ConnectWithMe/plugins/auth/noise"
	_ "ConnectWithMe/plugins/codec/framedelimiter"
	_ "ConnectWithMe/plugins/codec/passthrough"
	_ "ConnectWithMe/plugins/decorator/httpforwarded"
	_ "ConnectWithMe/plugins/decorator/ipacl"
	_ "ConnectWithMe/plugins/decorator/proxyproto"
	_ "ConnectWithMe/plugins/decorator/tls"
	_ "ConnectWithMe/plugins/discovery/hostrelay"
	_ "ConnectWithMe/plugins/discovery/reflexive"
	_ "ConnectWithMe/plugins/discovery/static"
	_ "ConnectWithMe/plugins/mux/multipath"
	_ "ConnectWithMe/plugins/outbound/direct"
	_ "ConnectWithMe/plugins/outbound/socks5"
	_ "ConnectWithMe/plugins/path/hysteresis"
	_ "ConnectWithMe/plugins/service/tcpforward"
	_ "ConnectWithMe/plugins/service/udpforward"
	_ "ConnectWithMe/plugins/transport/loopback"
	_ "ConnectWithMe/plugins/transport/tcp"
	_ "ConnectWithMe/plugins/transport/udp"
	_ "ConnectWithMe/plugins/transport/ws"
)

func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	code = ExecuteArgs(args, strings.NewReader(""), &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

func TestRoot_NoArgsAndFlagErrors(t *testing.T) {
	code, _, stderr := runCLI(t)
	if code != 2 {
		t.Fatalf("cwm (no args) exit=%d, want 2; stderr=%s", code, stderr)
	}
	if !strings.Contains(stderr, "up") || !strings.Contains(stderr, "validate") || !strings.Contains(stderr, "bundle") {
		t.Fatalf("expected usage listing core subcommands, got:\n%s", stderr)
	}

	if code, _, _ := runCLI(t, "--help"); code != 0 {
		t.Fatalf("cwm --help exit=%d, want 0", code)
	}
	if code, _, _ := runCLI(t, "--unknown-flag"); code != 2 {
		t.Fatalf("cwm --unknown-flag exit=%d, want 2", code)
	}
	if code, _, _ := runCLI(t, "unknown-subcmd"); code != 2 {
		t.Fatalf("cwm unknown-subcmd exit=%d, want 2", code)
	}
	if code, _, _ := runCLI(t, "--format", "xml", "version"); code != 2 {
		t.Fatalf("cwm --format xml version exit=%d, want 2", code)
	}
	if code, _, _ := runCLI(t, "--log-level", "trace", "version"); code != 2 {
		t.Fatalf("cwm --log-level trace version exit=%d, want 2", code)
	}
	for _, parent := range []string{"schema", "plugins", "template"} {
		if code, _, _ := runCLI(t, parent); code != 2 {
			t.Fatalf("cwm %s (no subcommand) exit=%d, want 2", parent, code)
		}
	}
}

func TestVersionAndPluginsList(t *testing.T) {
	code, stdout, stderr := runCLI(t, "--format", "json", "version")
	if code != 0 {
		t.Fatalf("version json exit=%d, stderr=%s", code, stderr)
	}
	var ver struct {
		Version     string `json:"version"`
		GoVersion   string `json:"go_version"`
		OS          string `json:"os"`
		Arch        string `json:"arch"`
		PluginCount int    `json:"plugin_count"`
	}
	if err := json.Unmarshal([]byte(stdout), &ver); err != nil {
		t.Fatalf("decode version json: %v\n%s", err, stdout)
	}
	if ver.Version != Version || ver.PluginCount != len(registry.Default().All()) || ver.PluginCount != 22 {
		t.Fatalf("unexpected version payload: %+v", ver)
	}

	code, stdout, stderr = runCLI(t, "--format", "json", "plugins", "list")
	if code != 0 {
		t.Fatalf("plugins list exit=%d, stderr=%s", code, stderr)
	}
	var plist struct {
		Plugins []pluginListItem `json:"plugins"`
	}
	if err := json.Unmarshal([]byte(stdout), &plist); err != nil {
		t.Fatalf("decode plugins list: %v\n%s", err, stdout)
	}
	if len(plist.Plugins) != 22 {
		t.Fatalf("len(plugins) = %d, want 22", len(plist.Plugins))
	}

	code, stdout, _ = runCLI(t, "--format", "json", "plugins", "list", "--category", "auth")
	if code != 0 {
		t.Fatalf("plugins list --category auth exit=%d", code)
	}
	if err := json.Unmarshal([]byte(stdout), &plist); err != nil {
		t.Fatalf("decode filtered plugins list: %v", err)
	}
	if len(plist.Plugins) != 1 || plist.Plugins[0].Type != "auth.noise" {
		t.Fatalf("unexpected auth plugins: %+v", plist.Plugins)
	}

	code, stdout, _ = runCLI(t, "--format", "json", "plugins", "list", "--category", "bogus")
	if code != 2 {
		t.Fatalf("plugins list --category bogus exit=%d, want 2", code)
	}
	var errPayload map[string]string
	if err := json.Unmarshal([]byte(stdout), &errPayload); err != nil || errPayload["error"] == "" {
		t.Fatalf("expected JSON error payload, got: %s", stdout)
	}
}

func TestSchemaDump(t *testing.T) {
	dir := t.TempDir()
	code, stdout, stderr := runCLI(t, "--format", "json", "schema", "dump", "-o", dir)
	if code != 0 {
		t.Fatalf("schema dump -o exit=%d, stderr=%s", code, stderr)
	}
	var out struct {
		Files []string `json:"files"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("decode schema dump json: %v\n%s", err, stdout)
	}
	if len(out.Files) != 2 {
		t.Fatalf("expected 2 files written, got %v", out.Files)
	}
	for _, f := range out.Files {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("missing dumped schema file %s: %v", f, err)
		}
	}

	code, stdout, stderr = runCLI(t, "--format", "json", "schema", "dump", "--plugin", "auth.noise", "-o", dir)
	if code != 0 {
		t.Fatalf("schema dump --plugin -o exit=%d, stderr=%s", code, stderr)
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil || len(out.Files) != 1 {
		t.Fatalf("expected 1 plugin schema file in json output, got %s", stdout)
	}

	code, stdout, _ = runCLI(t, "--format", "json", "schema", "dump", "--plugin", "auth.nonexistent")
	if code != 2 {
		t.Fatalf("schema dump unknown plugin exit=%d, want 2", code)
	}
	var errObj map[string]string
	if err := json.Unmarshal([]byte(stdout), &errObj); err != nil || errObj["error"] == "" {
		t.Fatalf("expected json error, got %s", stdout)
	}
}

func TestTemplateCommands_AndSecretRedaction(t *testing.T) {
	code, stdout, stderr := runCLI(t, "--format", "json", "template", "list")
	if code != 0 {
		t.Fatalf("template list exit=%d, stderr=%s", code, stderr)
	}
	var listOut struct {
		Templates []templateListItem `json:"templates"`
	}
	if err := json.Unmarshal([]byte(stdout), &listOut); err != nil || len(listOut.Templates) != 4 {
		t.Fatalf("unexpected template list: err=%v out=%s", err, stdout)
	}

	// Secret param redaction in template inspect
	dir := t.TempDir()
	secretTmpl := filepath.Join(dir, "secret.template.jsonc")
	if err := os.WriteFile(secretTmpl, []byte(`{
		"schema_version": "cwm.config/v1",
		"kind": "template",
		"params": {
			"api_token": {
				"type": "string",
				"default": "super-secret-default",
				"secret": true,
				"description": "secret token"
			}
		}
	}`), 0o644); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr = runCLI(t, "--format", "json", "template", "inspect", secretTmpl)
	if code != 0 {
		t.Fatalf("template inspect exit=%d, stderr=%s", code, stderr)
	}
	if strings.Contains(stdout, "super-secret-default") {
		t.Fatalf("secret param default leaked in JSON inspect output: %s", stdout)
	}
	if !strings.Contains(stdout, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in JSON inspect output: %s", stdout)
	}

	code, textOut, _ := runCLI(t, "template", "inspect", secretTmpl)
	if code != 0 || strings.Contains(textOut, "super-secret-default") || !strings.Contains(textOut, "[REDACTED]") {
		t.Fatalf("unexpected text inspect output (code=%d): %s", code, textOut)
	}

	// template init + schema generation + overwrite guard
	initDir := filepath.Join(dir, "initproj")
	outProfile := filepath.Join(initDir, "client.jsonc")
	code, stdout, stderr = runCLI(t, "--format", "json", "template", "init", outProfile, "--from", "builtin:client-basic")
	if code != 0 {
		t.Fatalf("template init exit=%d, stderr=%s", code, stderr)
	}
	var initOut struct {
		Profile        string   `json:"profile"`
		From           string   `json:"from"`
		SchemasWritten []string `json:"schemas_written"`
	}
	if err := json.Unmarshal([]byte(stdout), &initOut); err != nil {
		t.Fatalf("decode template init json: %v\n%s", err, stdout)
	}
	if len(initOut.SchemasWritten) != 2 {
		t.Fatalf("expected 2 schemas written, got %v", initOut.SchemasWritten)
	}
	if _, err := os.Stat(outProfile); err != nil {
		t.Fatalf("starter profile missing: %v", err)
	}

	// Refuses overwrite without --force
	if code, _, _ := runCLI(t, "template", "init", outProfile); code != 2 {
		t.Fatalf("template init overwrite without --force exit=%d, want 2", code)
	}
	// Allows overwrite with --force and does not rewrite existing schemas
	code, stdout, stderr = runCLI(t, "--format", "json", "template", "init", outProfile, "--force")
	if code != 0 {
		t.Fatalf("template init --force exit=%d, stderr=%s", code, stderr)
	}
	if err := json.Unmarshal([]byte(stdout), &initOut); err != nil || len(initOut.SchemasWritten) != 0 {
		t.Fatalf("expected 0 schemas rewritten on second init, got %s", stdout)
	}
}

func TestTool_KeygenAuthorizeRevokeAndFormatErrors(t *testing.T) {
	if code, _, _ := runCLI(t, "tool"); code != 2 {
		t.Fatalf("cwm tool (no args) exit=%d, want 2", code)
	}
	if code, stdout, _ := runCLI(t, "tool", "--help"); code != 0 || !strings.Contains(stdout, "cwm tool") {
		t.Fatalf("cwm tool --help exit=%d, stdout=%s", code, stdout)
	}
	if code, _, _ := runCLI(t, "tool", "--format", "yaml", "auth.noise"); code != 2 {
		t.Fatalf("cwm tool --format yaml exit=%d, want 2", code)
	}
	if code, _, _ := runCLI(t, "tool", "--format"); code != 2 {
		t.Fatalf("cwm tool --format (missing value) exit=%d, want 2", code)
	}
	if code, _, _ := runCLI(t, "tool", "unknown.plugin"); code != 2 {
		t.Fatalf("cwm tool unknown.plugin exit=%d, want 2", code)
	}

	code, stdout, stderr := runCLI(t, "tool", "--format", "json", "auth.noise")
	if code != 0 {
		t.Fatalf("cwm tool auth.noise exit=%d, stderr=%s", code, stderr)
	}
	var toolList struct {
		Plugin string         `json:"plugin"`
		Tools  []toolListItem `json:"tools"`
	}
	if err := json.Unmarshal([]byte(stdout), &toolList); err != nil || len(toolList.Tools) != 4 {
		t.Fatalf("unexpected tool list: err=%v out=%s", err, stdout)
	}

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "player.cwmkey")
	code, stdout, stderr = runCLI(t, "tool", "auth.noise", "keygen", "--name", "PlayerB", "--out", keyPath, "--format", "json")
	if code != 0 {
		t.Fatalf("keygen exit=%d, stderr=%s", code, stderr)
	}
	var keyOut struct {
		NodeID    string `json:"node_id"`
		PublicKey string `json:"public_key"`
	}
	if err := json.Unmarshal([]byte(stdout), &keyOut); err != nil || !strings.HasPrefix(keyOut.PublicKey, "base64:") {
		t.Fatalf("unexpected keygen output: %s", stdout)
	}

	hostProfile := filepath.Join(dir, "host.jsonc")
	if err := os.WriteFile(hostProfile, []byte(`{
  // Important host comment
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [
    {
      "id": "default",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": "./host.cwmkey"
        }
      }
    }
  ]
}
`), 0o644); err != nil {
		t.Fatal(err)
	}

	code, _, stderr = runCLI(t, "tool", "auth.noise", "authorize", "--profile", hostProfile, "--name", "PlayerB", "--key", keyPath)
	if code != 0 {
		t.Fatalf("authorize exit=%d, stderr=%s", code, stderr)
	}
	updated, _ := os.ReadFile(hostProfile)
	if !strings.Contains(string(updated), "// Important host comment") || !strings.Contains(string(updated), keyOut.PublicKey) {
		t.Fatalf("expected comment preserved and key authorized, got:\n%s", string(updated))
	}

	code, _, stderr = runCLI(t, "tool", "auth.noise", "revoke", "--profile", hostProfile, "--name", "PlayerB")
	if code != 0 {
		t.Fatalf("revoke exit=%d, stderr=%s", code, stderr)
	}
	revoked, _ := os.ReadFile(hostProfile)
	revStd, err := hujson.Standardize(revoked)
	if err != nil {
		t.Fatalf("hujson.Standardize revoked profile: %v\n%s", err, string(revoked))
	}
	var revDoc struct {
		Networks []struct {
			Auth struct {
				Config struct {
					AuthorizedPeers []struct {
						Name     string `json:"name"`
						Disabled bool   `json:"disabled"`
					} `json:"authorized_peers"`
				} `json:"config"`
			} `json:"auth"`
		} `json:"networks"`
	}
	if err := json.Unmarshal(revStd, &revDoc); err != nil {
		t.Fatalf("decode revoked profile: %v", err)
	}
	if len(revDoc.Networks) != 1 || len(revDoc.Networks[0].Auth.Config.AuthorizedPeers) != 1 || !revDoc.Networks[0].Auth.Config.AuthorizedPeers[0].Disabled {
		t.Fatalf("expected disabled=true after revoke, got:\n%s", string(revoked))
	}
}

func TestValidate_JSONDiagnosticsAndDryRun(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "node.cwmkey")
	code, _, stderr := runCLI(t, "tool", "auth.noise", "keygen", "--name", "NodeA", "--out", keyPath)
	if code != 0 {
		t.Fatalf("keygen failed: %s", stderr)
	}

	profilePath := filepath.Join(dir, "valid.jsonc")
	if err := os.WriteFile(profilePath, []byte(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "params": {
    "secret_pw": { "type": "string", "default": "pw-secret-123", "secret": true }
  },
  "networks": [
    {
      "id": "default",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": "./node.cwmkey"
        }
      },
      "outbounds": [
        { "id": "proxy", "type": "outbound.socks5", "config": { "server": "127.0.0.1:1080", "password": "${param.secret_pw}" } }
      ]
    }
  ]
}
`), 0o644); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := runCLI(t, "--format", "json", "validate", "--profile", profilePath, "--print-resolved")
	if code != 0 {
		t.Fatalf("validate exit=%d, stderr=%s, stdout=%s", code, stderr, stdout)
	}
	if strings.Contains(stdout, "pw-secret-123") {
		t.Fatalf("secret leaked without --show-secrets: %s", stdout)
	}
	var valOut validateJSONOutput
	if err := json.Unmarshal([]byte(stdout), &valOut); err != nil {
		t.Fatalf("decode validate json: %v\n%s", err, stdout)
	}
	if !valOut.Valid || valOut.Errors == nil || valOut.Warnings == nil || len(valOut.Resolved) == 0 {
		t.Fatalf("unexpected validate output: %+v", valOut)
	}

	// With --show-secrets
	code, stdout, _ = runCLI(t, "--format", "json", "validate", "-c", profilePath, "--print-resolved", "--show-secrets")
	if code != 0 || !strings.Contains(stdout, "pw-secret-123") {
		t.Fatalf("expected plaintext secret with --show-secrets (code=%d): %s", code, stdout)
	}

	// Invalid profile -> exit 2 with non-null errors and warnings
	invalidPath := filepath.Join(dir, "invalid.jsonc")
	_ = os.WriteFile(invalidPath, []byte(`{"schema_version":"cwm.config/v1","kind":"profile","networks":[{"id":"default","auth":{"type":"auth.noise","config":{"key_file":"./node.cwmkey","bogus":1}}}]}`), 0o644)
	code, stdout, _ = runCLI(t, "--format", "json", "validate", invalidPath)
	if code != 2 {
		t.Fatalf("invalid validate exit=%d, want 2", code)
	}
	if err := json.Unmarshal([]byte(stdout), &valOut); err != nil || valOut.Valid || len(valOut.Errors) == 0 || valOut.Warnings == nil {
		t.Fatalf("unexpected invalid validate json: err=%v out=%s", err, stdout)
	}

	// up --dry-run
	code, stdout, stderr = runCLI(t, "--format", "json", "up", "--profile", profilePath, "--dry-run")
	if code != 0 {
		t.Fatalf("up --dry-run exit=%d, stderr=%s, stdout=%s", code, stderr, stdout)
	}
	var stopped engineLifecycleEvent
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &stopped); err != nil {
		t.Fatalf("decode dry-run jsonl: %v\n%s", err, stdout)
	}
	if stopped.Type != "engine.stopped" || stopped.ExitCode == nil || *stopped.ExitCode != 0 {
		t.Fatalf("unexpected dry-run event: %+v", stopped)
	}

	// up --dry-run with missing key file -> Provision fails -> exit 2
	missingKeyProfile := filepath.Join(dir, "missing_key.jsonc")
	_ = os.WriteFile(missingKeyProfile, []byte(`{"schema_version":"cwm.config/v1","kind":"profile","networks":[{"id":"default","auth":{"type":"auth.noise","config":{"key_file":"./does-not-exist.cwmkey"}}}]}`), 0o644)
	code, stdout, _ = runCLI(t, "--format", "json", "up", "-c", missingKeyProfile, "--dry-run")
	if code != 2 {
		t.Fatalf("up --dry-run missing key exit=%d, want 2; stdout=%s", code, stdout)
	}

	// Fallback diagnostic synthesis (e.g. ErrPrivilegeRequired)
	fallback := diagnosticsOrFallback(config.ErrPrivilegeRequired, profilePath)
	if len(fallback) != 1 || fallback[0].Stage != config.StageSemantic || !strings.Contains(fallback[0].Message, "privileged") {
		t.Fatalf("unexpected fallback diagnostics: %+v", fallback)
	}
	_ = errors.New("")
}

func TestStatus_NoInstancesAndMissingPID(t *testing.T) {
	// Use isolated user config dir so host running instances don't affect unit test.
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("HOME", cfgHome)

	code, stdout, stderr := runCLI(t, "--format", "json", "status")
	if code != 0 {
		t.Fatalf("status exit=%d, stderr=%s", code, stderr)
	}
	var out struct {
		Instances []any `json:"instances"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil || out.Instances == nil || len(out.Instances) != 0 {
		t.Fatalf("unexpected empty status json: err=%v out=%s", err, stdout)
	}

	code, stdout, _ = runCLI(t, "--format", "json", "status", "--pid", "999999")
	if code != 2 {
		t.Fatalf("status --pid 999999 exit=%d, want 2", code)
	}
	if !strings.Contains(stdout, "not found") {
		t.Fatalf("expected not found message, got %s", stdout)
	}
}

func TestBundle_GenerationAndSameFileGuard(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "player.cwmkey")
	code, _, stderr := runCLI(t, "tool", "auth.noise", "keygen", "--name", "PlayerB", "--out", keyPath)
	if code != 0 {
		t.Fatalf("keygen failed: %s", stderr)
	}
	extraFile := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(extraFile, []byte("hello bundle\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Test copyFileWithGuard when src == dst (must not truncate).
	if err := copyFileWithGuard(extraFile, extraFile, 0o644); err != nil {
		t.Fatalf("copyFileWithGuard same file: %v", err)
	}
	if b, err := os.ReadFile(extraFile); err != nil || string(b) != "hello bundle\n" {
		t.Fatalf("same-file copy truncated file: err=%v content=%q", err, string(b))
	}

	// Prepare fake binary dir with host binary + windows + darwin binaries.
	binDir := filepath.Join(dir, "bins")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"cwm-linux-amd64",
		"cwm-windows-amd64.exe",
		"cwm-darwin-arm64",
	} {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("stub-binary-"+name), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	profilePath := filepath.Join(dir, "client.jsonc")
	if err := os.WriteFile(profilePath, []byte(`{
  "$schema": "./cwm.schema.json",
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "extends": ["builtin:client-basic"],
  "profile_meta": { "name": "Orig", "version": "1.0.0" },
  "networks": [
    {
      "id": "default",
      "auth": {
        "type": "auth.noise",
        "config": { "key_file": "${param.key_file}" }
      }
    }
  ]
}
`), 0o644); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(dir, "dist")
	code, stdout, stderr := runCLI(t, "--format", "json", "bundle",
		"--profile", profilePath,
		"-p", "key_file="+keyPath,
		"-p", "host_public_key=base64:"+strings.Repeat("A", 43)+"=",
		"-p", "host_address=198.51.100.10:17001",
		"--include", extraFile,
		"--name", "玩家B",
		"--out", outDir,
		"--platforms", "linux/amd64,windows/amd64,darwin/arm64",
		"--binary-dir", binDir,
	)
	if code != 0 {
		t.Fatalf("bundle exit=%d, stderr=%s, stdout=%s", code, stderr, stdout)
	}

	var bOut bundleJSONOutput
	if err := json.Unmarshal([]byte(stdout), &bOut); err != nil {
		t.Fatalf("decode bundle json: %v\n%s", err, stdout)
	}
	if len(bOut.Binaries) != 3 || len(bOut.Assets) != 2 || len(bOut.Scripts) != 3 {
		t.Fatalf("unexpected bundle output: %+v", bOut)
	}

	// Verify profile.jsonc has $schema, no extends/params, and rewritten ./player.cwmkey
	bundledProf, err := os.ReadFile(filepath.Join(outDir, "profile.jsonc"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(bundledProf, &doc); err != nil {
		t.Fatalf("bundled profile.jsonc invalid JSON: %v", err)
	}
	if doc["$schema"] != "./cwm.schema.json" {
		t.Fatalf("expected $schema preserved, got %v", doc["$schema"])
	}
	if _, ok := doc["extends"]; ok {
		t.Fatal("extends should be stripped")
	}
	if _, ok := doc["params"]; ok {
		t.Fatal("params should be stripped")
	}

	// Verify permissions and script line endings on Unix.
	if goruntime.GOOS != "windows" {
		for _, execFile := range []string{"start-linux.sh", "start-macos.command", "cwm-linux-amd64"} {
			info, err := os.Stat(filepath.Join(outDir, execFile))
			if err != nil {
				t.Fatalf("stat %s: %v", execFile, err)
			}
			if info.Mode().Perm()&0o111 == 0 {
				t.Fatalf("%s missing executable bit: %o", execFile, info.Mode().Perm())
			}
		}
		keyInfo, err := os.Stat(filepath.Join(outDir, "player.cwmkey"))
		if err != nil {
			t.Fatal(err)
		}
		if keyInfo.Mode().Perm() != 0o600 {
			t.Fatalf("player.cwmkey perm = %o, want 0600", keyInfo.Mode().Perm())
		}
	}

	batBytes, _ := os.ReadFile(filepath.Join(outDir, "start-windows.bat"))
	if !strings.Contains(string(batBytes), "\r\n") {
		t.Fatal("start-windows.bat must use CRLF line endings")
	}
	shBytes, _ := os.ReadFile(filepath.Join(outDir, "start-linux.sh"))
	if strings.Contains(string(shBytes), "\r\n") {
		t.Fatal("start-linux.sh must use LF line endings")
	}
	readmeBytes, _ := os.ReadFile(filepath.Join(outDir, "README.txt"))
	readme := string(readmeBytes)
	for _, needle := range []string{"xattr -dr com.apple.quarantine", "SmartScreen", "logs/cwm.log", "吊销"} {
		if !strings.Contains(readme, needle) {
			t.Fatalf("README.txt missing required notice %q", needle)
		}
	}

	// Foreign platform without --binary-dir -> exit 2
	foreign := "windows/amd64"
	if goruntime.GOOS == "windows" {
		foreign = "linux/amd64"
	}
	code, _, _ = runCLI(t, "--format", "json", "bundle",
		"--profile", profilePath,
		"-p", "key_file="+keyPath,
		"-p", "host_public_key=base64:"+strings.Repeat("A", 43)+"=",
		"-p", "host_address=198.51.100.10:17001",
		"--out", filepath.Join(dir, "dist2"),
		"--platforms", foreign,
	)
	if code != 2 {
		t.Fatalf("foreign platform without --binary-dir exit=%d, want 2", code)
	}
}

func TestRotatingFileWriter(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "logs", "cwm.log")
	w, err := newRotatingFileWriter(logPath, 50, 3)
	if err != nil {
		t.Fatalf("newRotatingFileWriter: %v", err)
	}
	defer w.Close()

	line := strings.Repeat("A", 30) + "\n"
	for i := 0; i < 6; i++ {
		if _, err := w.Write([]byte(line)); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}

	if _, err := os.Stat(logPath); err != nil {
		t.Fatalf("active log missing: %v", err)
	}
	if _, err := os.Stat(logPath + ".1"); err != nil {
		t.Fatalf("rotated .1 missing: %v", err)
	}
	if _, err := os.Stat(logPath + ".2"); err != nil {
		t.Fatalf("rotated .2 missing: %v", err)
	}
	if _, err := os.Stat(logPath + ".3"); !os.IsNotExist(err) {
		t.Fatalf("rotated .3 should not exist when maxFiles=3, err=%v", err)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestUp_LiveJSONLAndStatus(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("HOME", cfgHome)

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "host.cwmkey")
	code, _, stderr := runCLI(t, "tool", "auth.noise", "keygen", "--name", "HostMain", "--out", keyPath)
	if code != 0 {
		t.Fatalf("keygen failed: %s", stderr)
	}

	profilePath := filepath.Join(dir, "host.jsonc")
	if err := os.WriteFile(profilePath, []byte(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "profile_meta": { "name": "Live Smoke Host" },
  "runtime": {
    "admin_ipc": { "enabled": true }
  },
  "networks": [
    {
      "id": "default",
      "auth": {
        "type": "auth.noise",
        "config": { "key_file": "./host.cwmkey" }
      },
      "inbounds": [
        {
          "id": "tcp_in",
          "transport": { "type": "transport.tcp", "config": { "listen": "127.0.0.1:0" } }
        }
      ]
    }
  ]
}
`), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var outBuf, errBuf syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- ExecuteArgsContext(ctx, []string{"--format", "json", "up", "--profile", profilePath}, strings.NewReader(""), &outBuf, &errBuf)
	}()

	// Wait for engine.started JSONL line.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(outBuf.String(), `"engine.started"`) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(outBuf.String(), `"engine.started"`) {
		cancel()
		<-done
		t.Fatalf("timed out waiting for engine.started; stdout=%s stderr=%s", outBuf.String(), errBuf.String())
	}

	// Query cwm status against live adminipc.
	code, statusOut, statusErr := runCLI(t, "--format", "json", "status")
	if code != 0 {
		cancel()
		<-done
		t.Fatalf("cwm status exit=%d, stderr=%s, stdout=%s", code, statusErr, statusOut)
	}
	if !strings.Contains(statusOut, "HostMain") {
		cancel()
		<-done
		t.Fatalf("expected HostMain in status output: %s", statusOut)
	}

	cancel()
	exitCode := <-done
	if exitCode != 0 {
		t.Fatalf("cwm up graceful shutdown exit=%d, stderr=%s", exitCode, errBuf.String())
	}

	lines := strings.Split(strings.TrimSpace(outBuf.String()), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected at least engine.started and engine.stopped JSONL lines, got:\n%s", outBuf.String())
	}
	for i, line := range lines {
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			t.Fatalf("line %d is not valid JSON: %v\n%s", i, err, line)
		}
	}
	if !strings.Contains(lines[len(lines)-1], `"engine.stopped"`) {
		t.Fatalf("last line should be engine.stopped, got: %s", lines[len(lines)-1])
	}
}

func TestStatus_RedactsTokenInErrorJSON(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("HOME", cfgHome)

	runDir, err := adminipc.RunDir()
	if err != nil {
		t.Fatalf("RunDir: %v", err)
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	writeFakeInstance := func(pid int, token string, profile string) {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/health" && r.Header.Get("Authorization") == "Bearer "+token {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"status":"ok"}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		}))
		t.Cleanup(srv.Close)

		addr := strings.TrimPrefix(srv.URL, "http://")
		rec := adminipc.InstanceRecord{
			PID:       pid,
			Addr:      addr,
			Token:     token,
			Profile:   profile,
			StartedAt: time.Now().UTC().Truncate(time.Second),
		}
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatalf("marshal record: %v", err)
		}
		if err := os.WriteFile(filepath.Join(runDir, fmt.Sprintf("instance-%d.json", pid)), raw, 0o600); err != nil {
			t.Fatalf("write instance file: %v", err)
		}
	}

	pid1 := os.Getpid()
	pid2 := os.Getppid()
	if pid2 <= 0 || pid2 == pid1 {
		t.Skip("distinct parent PID unavailable in this test environment")
	}

	tok1 := strings.Repeat("a", 64)
	tok2 := strings.Repeat("b", 64)
	writeFakeInstance(pid1, tok1, "/abs/one.jsonc")
	writeFakeInstance(pid2, tok2, "/abs/two.jsonc")

	assertNoToken := func(stdout string, wantCount int) {
		t.Helper()
		if strings.Contains(stdout, `"token"`) || strings.Contains(stdout, tok1) || strings.Contains(stdout, tok2) {
			t.Fatalf("status JSON leaked bearer token:\n%s", stdout)
		}
		var payload struct {
			Error     string            `json:"error"`
			Instances []json.RawMessage `json:"instances"`
		}
		if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
			t.Fatalf("unmarshal status json: %v\n%s", err, stdout)
		}
		if payload.Error == "" {
			t.Fatalf("expected non-empty error in payload: %s", stdout)
		}
		if len(payload.Instances) != wantCount {
			t.Fatalf("len(instances) = %d, want %d; stdout=%s", len(payload.Instances), wantCount, stdout)
		}
		for i, item := range payload.Instances {
			var obj map[string]any
			if err := json.Unmarshal(item, &obj); err != nil {
				t.Fatalf("decode instance[%d]: %v", i, err)
			}
			if _, hasToken := obj["token"]; hasToken {
				t.Fatalf("instance[%d] must not contain token field: %s", i, string(item))
			}
			for _, reqField := range []string{"pid", "addr", "profile", "started_at"} {
				if _, ok := obj[reqField]; !ok {
					t.Fatalf("instance[%d] missing expected metadata field %q: %s", i, reqField, string(item))
				}
			}
		}
	}

	// 1. Multiple running instances without --pid
	code, stdout, stderr := runCLI(t, "--format", "json", "status")
	if code != 2 {
		t.Fatalf("status multi-instance exit=%d, want 2; stderr=%s", code, stderr)
	}
	assertNoToken(stdout, 2)

	// 2. --pid not found when live instances exist
	code, stdout, stderr = runCLI(t, "--format", "json", "status", "--pid", "999999")
	if code != 2 {
		t.Fatalf("status --pid not found exit=%d, want 2; stderr=%s", code, stderr)
	}
	assertNoToken(stdout, 2)
}
