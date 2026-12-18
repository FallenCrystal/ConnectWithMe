package commands

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"time"
)

func assertValidJSONObject(t *testing.T, label, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("%s: expected valid JSON object, got err=%v\noutput:\n%s", label, err, s)
	}
	return m
}

func assertValidJSONL(t *testing.T, label, s string) []map[string]any {
	t.Helper()
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		t.Fatalf("%s: expected non-empty JSONL output", label)
	}
	lines := strings.Split(trimmed, "\n")
	out := make([]map[string]any, 0, len(lines))
	for i, line := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("%s: line %d invalid JSON: %v\nline=%q\nfull:\n%s", label, i, err, line, s)
		}
		out = append(out, m)
	}
	return out
}

func TestChallenger_Bundle_CollisionsSameFileDisabledEntriesAndExit2(t *testing.T) {
	dir := t.TempDir()
	outDir := filepath.Join(dir, "bundle_out")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Place key file and an included file ALREADY inside outDir to test os.SameFile guard,
	// plus two cert files with identical basename in dirA and dirB,
	// plus an --include file colliding with cert.pem AND reserved filenames!
	inOutKey := filepath.Join(outDir, "node.cwmkey")
	code, _, stderr := runCLI(t, "tool", "auth.noise", "keygen", "--name", "BundleChallenger", "--out", inOutKey)
	if code != 0 {
		t.Fatalf("keygen failed: %s", stderr)
	}
	origKeyBytes, err := os.ReadFile(inOutKey)
	if err != nil {
		t.Fatal(err)
	}

	inOutExtra := filepath.Join(outDir, "extra.txt")
	if err := os.WriteFile(inOutExtra, []byte("keep-extra-samefile\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Reserved name collision file inside outDir and external dir.
	existingProfileInOut := filepath.Join(outDir, "profile.jsonc")
	if err := os.WriteFile(existingProfileInOut, []byte("old-profile-included"), 0o644); err != nil {
		t.Fatal(err)
	}
	incDir := filepath.Join(dir, "inc")
	if err := os.MkdirAll(incDir, 0o755); err != nil {
		t.Fatal(err)
	}
	hostScriptName := func(osName string) string {
		switch osName {
		case "windows":
			return "start-windows.bat"
		case "darwin":
			return "start-macos.command"
		default:
			return "start-linux.sh"
		}
	}(goruntime.GOOS)

	incReadme := filepath.Join(incDir, "README.txt")
	incScript := filepath.Join(incDir, hostScriptName)
	incCert := filepath.Join(incDir, "cert.pem")
	_ = os.WriteFile(incReadme, []byte("custom-readme"), 0o644)
	_ = os.WriteFile(incScript, []byte("custom-script"), 0o644)
	_ = os.WriteFile(incCert, []byte("inc-cert"), 0o644)

	dirA := filepath.Join(dir, "dirA")
	dirB := filepath.Join(dir, "dirB")
	_ = os.MkdirAll(dirA, 0o755)
	_ = os.MkdirAll(dirB, 0o755)
	certA := filepath.Join(dirA, "cert.pem")
	keyA := filepath.Join(dirA, "tls.key")
	certB := filepath.Join(dirB, "cert.pem")
	keyB := filepath.Join(dirB, "tls.key")
	_ = os.WriteFile(certA, []byte("cert-A"), 0o644)
	_ = os.WriteFile(keyA, []byte("key-A"), 0o600)
	_ = os.WriteFile(certB, []byte("cert-B"), 0o644)
	_ = os.WriteFile(keyB, []byte("key-B"), 0o600)

	// Host binary placed directly inside outDir AND passed via --binary-dir outDir to exercise os.SameFile on binary copy.
	hostPlatform := goruntime.GOOS + "/" + goruntime.GOARCH
	hostBinName := targetPlatform{OS: goruntime.GOOS, Arch: goruntime.GOARCH}.binaryName()
	exePath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exeBytes, err := os.ReadFile(exePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, hostBinName), exeBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	// Profile has disabled earlier inbound & decorator with NON-EXISTENT cert_file before enabled ones!
	profilePath := filepath.Join(dir, "client.jsonc")
	profileJSONC := `{
  "$schema": "./cwm.schema.json",
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [{
    "id": "default",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSONStr(inOutKey) + `
      }
    },
    "inbounds": [
      {
        "id": "disabled_inb",
        "enabled": false,
        "transport": { "type": "transport.tcp", "config": { "listen": "127.0.0.1:0" } },
        "decorators": [
          { "type": "decorator.tls", "config": { "mode": "server", "cert_file": "./missing_disabled.pem", "key_file": "./missing_disabled.key" } }
        ]
      },
      {
        "id": "inb1",
        "transport": { "type": "transport.tcp", "config": { "listen": "127.0.0.1:0" } },
        "decorators": [
          { "id": "d_dis", "enabled": false, "type": "decorator.tls", "config": { "mode": "server", "cert_file": "./missing_dec.pem", "key_file": "./missing_dec.key" } },
          { "id": "d_a", "type": "decorator.tls", "config": { "mode": "server", "cert_file": ` + mustJSONStr(certA) + `, "key_file": ` + mustJSONStr(keyA) + ` } }
        ]
      },
      {
        "id": "inb2",
        "transport": { "type": "transport.tcp", "config": { "listen": "127.0.0.1:0" } },
        "decorators": [
          { "id": "d_b", "type": "decorator.tls", "config": { "mode": "server", "cert_file": ` + mustJSONStr(certB) + `, "key_file": ` + mustJSONStr(keyB) + ` } }
        ]
      }
    ]
  }]
}`
	if err := os.WriteFile(profilePath, []byte(profileJSONC), 0o644); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := runCLI(t, "--format", "json", "bundle",
		"--profile", profilePath,
		"--out", outDir,
		"--platforms", hostPlatform,
		"--binary-dir", outDir,
		"--include", inOutExtra,
		"--include", existingProfileInOut,
		"--include", incReadme,
		"--include", incScript,
		"--include", incCert,
	)
	if code != 0 {
		t.Fatalf("bundle collision/samefile failed: code=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	bOut := assertValidJSONObject(t, "bundle success", stdout)
	if scriptsRaw, ok := bOut["scripts"].([]any); !ok || len(scriptsRaw) != 1 || scriptsRaw[0] != hostScriptName {
		t.Fatalf("expected scripts=[%q] for single host platform %s, got %#v", hostScriptName, hostPlatform, bOut["scripts"])
	}
	for _, sName := range []string{"start-windows.bat", "start-macos.command", "start-linux.sh"} {
		if sName == hostScriptName {
			continue
		}
		if _, err := os.Stat(filepath.Join(outDir, sName)); !os.IsNotExist(err) {
			t.Fatalf("unexpected non-host startup script %s created for platform %s", sName, hostPlatform)
		}
	}

	// SameFile assets must not be truncated.
	gotKeyBytes, _ := os.ReadFile(inOutKey)
	if !bytes.Equal(gotKeyBytes, origKeyBytes) {
		t.Fatalf("in-out node.cwmkey was modified/truncated!")
	}
	gotExtraBytes, _ := os.ReadFile(inOutExtra)
	if string(gotExtraBytes) != "keep-extra-samefile\n" {
		t.Fatalf("in-out extra.txt was modified/truncated: %q", string(gotExtraBytes))
	}
	gotBinBytes, _ := os.ReadFile(filepath.Join(outDir, hostBinName))
	if len(gotBinBytes) != len(exeBytes) {
		t.Fatalf("in-out binary truncated: got %d want %d", len(gotBinBytes), len(exeBytes))
	}

	// Colliding reserved files must be renamed 1_<reserved> without clobbering reserved outputs.
	if b, err := os.ReadFile(filepath.Join(outDir, "1_profile.jsonc")); err != nil || string(b) != "old-profile-included" {
		t.Fatalf("expected 1_profile.jsonc preserved, got err=%v data=%q", err, string(b))
	}
	if b, err := os.ReadFile(filepath.Join(outDir, "1_README.txt")); err != nil || string(b) != "custom-readme" {
		t.Fatalf("expected 1_README.txt, got err=%v", err)
	}
	if b, err := os.ReadFile(filepath.Join(outDir, "1_"+hostScriptName)); err != nil || string(b) != "custom-script" {
		t.Fatalf("expected 1_%s, got err=%v", hostScriptName, err)
	}

	// Verify the three cert.pem files became cert.pem, 1_cert.pem, 2_cert.pem and profile.jsonc rewrote inb1 vs inb2 accurately.
	bundledProfRaw, err := os.ReadFile(filepath.Join(outDir, "profile.jsonc"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(bundledProfRaw, &doc); err != nil {
		t.Fatal(err)
	}
	nets := doc["networks"].([]any)
	inbs := nets[0].(map[string]any)["inbounds"].([]any)
	inb1Cert := inbs[1].(map[string]any)["decorators"].([]any)[1].(map[string]any)["config"].(map[string]any)["cert_file"]
	inb2Cert := inbs[2].(map[string]any)["decorators"].([]any)[0].(map[string]any)["config"].(map[string]any)["cert_file"]
	if inb1Cert != "./cert.pem" || inb2Cert != "./1_cert.pem" {
		t.Fatalf("unexpected rewritten certs: inb1=%v inb2=%v", inb1Cert, inb2Cert)
	}
	if b, err := os.ReadFile(filepath.Join(outDir, "2_cert.pem")); err != nil || string(b) != "inc-cert" {
		t.Fatalf("expected 2_cert.pem from --include, got err=%v data=%q", err, string(b))
	}

	// Error exit 2 checks in --format json:
	// 1. Missing cwm-file-path asset on disk
	missingAssetProf := filepath.Join(dir, "missing_asset.jsonc")
	_ = os.WriteFile(missingAssetProf, []byte(`{"schema_version":"cwm.config/v1","kind":"profile","networks":[{"id":"d","auth":{"type":"auth.noise","config":{"key_file":"./no_such.cwmkey"}}}]}`), 0o644)
	code, stdout, _ = runCLI(t, "--format", "json", "bundle", "-c", missingAssetProf, "--out", filepath.Join(dir, "out_err1"))
	if code != 2 {
		t.Fatalf("missing asset bundle exit=%d, want 2", code)
	}
	assertValidJSONObject(t, "bundle missing asset error", stdout)

	// 2. Directory passed as --include
	code, stdout, _ = runCLI(t, "--format", "json", "bundle", "-c", profilePath, "--out", filepath.Join(dir, "out_err2"), "--include", dirA)
	if code != 2 {
		t.Fatalf("directory --include bundle exit=%d, want 2", code)
	}
	assertValidJSONObject(t, "bundle directory include error", stdout)

	// 3. Missing --include file
	code, stdout, _ = runCLI(t, "--format", "json", "bundle", "-c", profilePath, "--out", filepath.Join(dir, "out_err3"), "--include", filepath.Join(dir, "nope.txt"))
	if code != 2 {
		t.Fatalf("missing --include bundle exit=%d, want 2", code)
	}
	assertValidJSONObject(t, "bundle missing include error", stdout)

	// 4. Missing binary in --binary-dir
	emptyBinDir := filepath.Join(dir, "empty_bins")
	_ = os.MkdirAll(emptyBinDir, 0o755)
	code, stdout, _ = runCLI(t, "--format", "json", "bundle", "-c", profilePath, "--out", filepath.Join(dir, "out_err4"), "--binary-dir", emptyBinDir)
	if code != 2 {
		t.Fatalf("missing binary in --binary-dir exit=%d, want 2", code)
	}
	assertValidJSONObject(t, "bundle missing binary error", stdout)
}

func TestChallenger_CLI_JSONStdoutPurityOnAllErrors(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("HOME", cfgHome)

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "k.cwmkey")
	code, _, stderr := runCLI(t, "tool", "auth.noise", "keygen", "--name", "PurityNode", "--out", keyPath)
	if code != 0 {
		t.Fatalf("keygen failed: %s", stderr)
	}

	// Base template + profile producing a Load warning (relative key_file in template).
	tmplPath := filepath.Join(dir, "base.template.jsonc")
	_ = os.WriteFile(tmplPath, []byte(`{
		"schema_version": "cwm.config/v1",
		"kind": "template",
		"networks": [{
			"id": "default",
			"auth": { "type": "auth.noise", "config": { "key_file": "./k.cwmkey" } }
		}]
	}`), 0o644)
	warnProfile := filepath.Join(dir, "warn.jsonc")
	_ = os.WriteFile(warnProfile, []byte(`{
		"schema_version": "cwm.config/v1",
		"kind": "profile",
		"extends": ["./base.template.jsonc"],
		"networks": [{ "id": "default" }]
	}`), 0o644)

	// validate with warning -> valid:true, errors:[], non-empty warnings.
	code, stdout, _ := runCLI(t, "--format", "json", "validate", "-c", warnProfile)
	if code != 0 {
		t.Fatalf("validate warnProfile exit=%d", code)
	}
	valDoc := assertValidJSONObject(t, "validate warning json", stdout)
	if valDoc["valid"] != true {
		t.Fatalf("expected valid=true, got %v", valDoc["valid"])
	}
	if errs, ok := valDoc["errors"].([]any); !ok || len(errs) != 0 {
		t.Fatalf("expected empty errors array, got %#v", valDoc["errors"])
	}
	if warns, ok := valDoc["warnings"].([]any); !ok || len(warns) == 0 {
		t.Fatalf("expected non-empty warnings array, got %#v", valDoc["warnings"])
	}

	// validate missing --profile -> exit 2, valid JSON
	code, stdout, _ = runCLI(t, "--format", "json", "validate")
	if code != 2 {
		t.Fatalf("validate no profile exit=%d, want 2", code)
	}
	assertValidJSONObject(t, "validate no profile json", stdout)

	// up error paths in --format json -> valid JSONL engine.stopped
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"up_missing_profile", []string{"--format", "json", "up"}},
		{"up_bad_param", []string{"--format", "json", "up", "-c", warnProfile, "-p", "no_equals"}},
		{"up_load_error", []string{"--format", "json", "up", "-c", filepath.Join(dir, "nope.jsonc")}},
	} {
		code, stdout, _ := runCLI(t, tc.args...)
		if code != 2 {
			t.Fatalf("%s exit=%d, want 2", tc.name, code)
		}
		lines := assertValidJSONL(t, tc.name, stdout)
		if lines[len(lines)-1]["type"] != "engine.stopped" {
			t.Fatalf("%s expected engine.stopped, got %+v", tc.name, lines)
		}
	}

	// schema dump error paths
	regularFile := filepath.Join(dir, "not_a_dir")
	_ = os.WriteFile(regularFile, []byte("x"), 0o644)
	code, stdout, _ = runCLI(t, "--format", "json", "schema", "dump", "-o", regularFile)
	if code != 1 {
		t.Fatalf("schema dump -o <file> exit=%d, want 1", code)
	}
	assertValidJSONObject(t, "schema dump -o file error", stdout)

	// template inspect / init error paths
	code, stdout, _ = runCLI(t, "--format", "json", "template", "inspect", "builtin:does-not-exist")
	if code != 2 {
		t.Fatalf("template inspect missing exit=%d, want 2", code)
	}
	assertValidJSONObject(t, "template inspect error", stdout)

	code, stdout, _ = runCLI(t, "--format", "json", "template", "init", filepath.Join(dir, "out.jsonc"), "--from", "builtin:nope")
	if code != 2 {
		t.Fatalf("template init bad from exit=%d, want 2", code)
	}
	assertValidJSONObject(t, "template init error", stdout)

	// bundle missing flags
	code, stdout, _ = runCLI(t, "--format", "json", "bundle")
	if code != 2 {
		t.Fatalf("bundle missing profile exit=%d, want 2", code)
	}
	assertValidJSONObject(t, "bundle missing profile", stdout)

	code, stdout, _ = runCLI(t, "--format", "json", "bundle", "-c", warnProfile)
	if code != 2 {
		t.Fatalf("bundle missing out exit=%d, want 2", code)
	}
	assertValidJSONObject(t, "bundle missing out", stdout)

	code, stdout, _ = runCLI(t, "--format", "json", "bundle", "-c", warnProfile, "--out", filepath.Join(dir, "b"), "--platforms", "badplat")
	if code != 2 {
		t.Fatalf("bundle bad platforms exit=%d, want 2", code)
	}
	assertValidJSONObject(t, "bundle bad platforms", stdout)

	// tool error paths
	code, stdout, _ = runCLI(t, "--format", "json", "tool")
	if code != 2 || stdout != "" {
		t.Fatalf("tool 0 args: code=%d stdout=%q, want code=2 empty stdout", code, stdout)
	}
	code, stdout, _ = runCLI(t, "tool", "--format", "bogus", "auth.noise")
	if code != 2 || stdout != "" {
		t.Fatalf("tool invalid format: code=%d stdout=%q, want code=2 empty stdout", code, stdout)
	}
	code, stdout, _ = runCLI(t, "tool", "--format", "json", "unknown.plugin")
	if code != 2 {
		t.Fatalf("tool unknown plugin exit=%d, want 2", code)
	}
	assertValidJSONObject(t, "tool unknown plugin", stdout)

	code, stdout, _ = runCLI(t, "--format", "json", "tool", "auth.noise", "unknown_sub")
	if code != 2 {
		t.Fatalf("tool unknown subcommand exit=%d, want 2", code)
	}
	assertValidJSONObject(t, "tool unknown subcommand", stdout)

	// Live `up` with debug JSON slog MUST NOT leak slog lines into stdout.
	// Set keyPath to 0644 on Unix so auth.noise deterministically emits a slog WARN record during Provision.
	if goruntime.GOOS != "windows" {
		_ = os.Chmod(keyPath, 0o644)
	}
	debugProf := filepath.Join(dir, "debug.jsonc")
	_ = os.WriteFile(debugProf, []byte(`{
		"schema_version": "cwm.config/v1",
		"kind": "profile",
		"runtime": {
			"console": { "level": "debug", "format": "json" },
			"admin_ipc": { "enabled": false }
		},
		"networks": [{
			"id": "default",
			"auth": { "type": "auth.noise", "config": { "key_file": `+mustJSONStr(keyPath)+` } },
			"inbounds": [{ "id": "t", "transport": { "type": "transport.tcp", "config": { "listen": "127.0.0.1:0" } } }]
		}]
	}`), 0o644)

	ctx, cancel := context.WithCancel(context.Background())
	var outBuf, errBuf syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- ExecuteArgsContext(ctx, []string{"--format", "json", "up", "-c", debugProf}, strings.NewReader(""), &outBuf, &errBuf)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(outBuf.String(), `"engine.started"`) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("debug up exit=%d, stderr=%s", code, errBuf.String())
	}
	lines := assertValidJSONL(t, "up debug jsonl stdout", outBuf.String())
	for _, ev := range lines {
		if _, hasLevel := ev["level"]; hasLevel {
			t.Fatalf("slog record leaked into stdout: %+v", ev)
		}
	}
	if goruntime.GOOS != "windows" && !strings.Contains(errBuf.String(), `"level":"WARN"`) {
		t.Fatalf("expected slog JSON WARN log on stderr, got: %s", errBuf.String())
	}
}

func TestChallenger_Up_PortBindConflictAndExit4IPCAndJSONL(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("HOME", cfgHome)
	runDir := filepath.Join(cfgHome, "cwm", "run")

	dir := t.TempDir()
	hostKey := filepath.Join(dir, "host.cwmkey")
	unauthKey := filepath.Join(dir, "unauth.cwmkey")
	if code, _, errStr := runCLI(t, "tool", "auth.noise", "keygen", "--name", "Host", "--out", hostKey); code != 0 {
		t.Fatalf("keygen host: %s", errStr)
	}
	if code, unauthOut, errStr := runCLI(t, "--format", "json", "tool", "auth.noise", "keygen", "--name", "Unauth", "--out", unauthKey); code != 0 {
		t.Fatalf("keygen unauth: %s", errStr)
	} else {
		unauthDoc := assertValidJSONObject(t, "unauth keygen", unauthOut)
		unauthPub := unauthDoc["public_key"].(string)

		// 1. Port bind conflict on eng.Start() -> exit 1 + valid JSONL engine.stopped + no adminipc file.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		occupiedAddr := ln.Addr().String()
		defer ln.Close()

		conflictProfile := filepath.Join(dir, "conflict.jsonc")
		_ = os.WriteFile(conflictProfile, []byte(`{
			"schema_version": "cwm.config/v1",
			"kind": "profile",
			"runtime": { "admin_ipc": { "enabled": true } },
			"networks": [{
				"id": "default",
				"auth": { "type": "auth.noise", "config": { "key_file": `+mustJSONStr(hostKey)+` } },
				"inbounds": [{ "id": "in1", "transport": { "type": "transport.tcp", "config": { "listen": `+mustJSONStr(occupiedAddr)+` } } }]
			}]
		}`), 0o644)

		code, stdout, _ := runCLI(t, "--format", "json", "up", "-c", conflictProfile)
		if code != 1 {
			t.Fatalf("port conflict up json exit=%d, want 1; stdout=%s", code, stdout)
		}
		lines := assertValidJSONL(t, "port conflict jsonl", stdout)
		last := lines[len(lines)-1]
		if last["type"] != "engine.stopped" || int(last["exit_code"].(float64)) != 1 {
			t.Fatalf("expected engine.stopped exit_code=1, got %+v", last)
		}
		if entries, err := os.ReadDir(runDir); err == nil && len(entries) != 0 {
			t.Fatalf("expected no adminipc discovery files on Start failure, got %v", entries)
		}

		// Also verify text mode exit 1 on port bind conflict.
		code, _, stderr := runCLI(t, "up", "-c", conflictProfile)
		if code != 1 || !strings.Contains(stderr, "建议:") {
			t.Fatalf("port conflict text exit=%d stderr=%s", code, stderr)
		}
		_ = ln.Close()

		// 2. Fatal auth rejection (exit 4) with admin_ipc enabled -> cleans up discovery file and prints public key!
		code, hostPubOut, _ := runCLI(t, "--format", "json", "tool", "auth.noise", "pubkey", hostKey)
		if code != 0 {
			t.Fatal("pubkey failed")
		}
		hostPub := assertValidJSONObject(t, "host pubkey", hostPubOut)["public_key"].(string)

		// Find free TCP port for host.
		tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		hostAddr := tmpLn.Addr().String()
		_ = tmpLn.Close()

		hostProfile := filepath.Join(dir, "host_live.jsonc")
		_ = os.WriteFile(hostProfile, []byte(`{
			"schema_version": "cwm.config/v1",
			"kind": "profile",
			"runtime": { "console": { "level": "error" }, "admin_ipc": { "enabled": false } },
			"networks": [{
				"id": "default",
				"auth": { "type": "auth.noise", "config": { "key_file": `+mustJSONStr(hostKey)+` } },
				"inbounds": [{ "id": "in1", "transport": { "type": "transport.tcp", "config": { "listen": `+mustJSONStr(hostAddr)+` } } }]
			}]
		}`), 0o644)

		hostCtx, cancelHost := context.WithCancel(context.Background())
		var hostOut, hostErr syncBuffer
		hostDone := make(chan int, 1)
		go func() {
			hostDone <- ExecuteArgsContext(hostCtx, []string{"--format", "json", "up", "-c", hostProfile}, strings.NewReader(""), &hostOut, &hostErr)
		}()
		defer func() {
			cancelHost()
			<-hostDone
		}()

		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if strings.Contains(hostOut.String(), `"engine.started"`) {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if !strings.Contains(hostOut.String(), `"engine.started"`) {
			t.Fatalf("host failed to start: stdout=%s stderr=%s", hostOut.String(), hostErr.String())
		}

		unauthProfile := filepath.Join(dir, "unauth_live.jsonc")
		_ = os.WriteFile(unauthProfile, []byte(`{
			"schema_version": "cwm.config/v1",
			"kind": "profile",
			"runtime": { "console": { "level": "error" }, "admin_ipc": { "enabled": true } },
			"networks": [{
				"id": "default",
				"auth": {
					"type": "auth.noise",
					"config": {
						"key_file": `+mustJSONStr(unauthKey)+`,
						"trusted_hosts": [{ "name": "Host", "public_key": `+mustJSONStr(hostPub)+` }]
					}
				},
				"upstreams": [{
					"id": "u1",
					"reconnect_backoff_min": "20ms",
					"reconnect_backoff_max": "40ms",
					"bootstrap_candidates": [{
						"id": "c1",
						"handler_type": "transport.tcp",
						"spec": { "address": `+mustJSONStr(hostAddr)+` }
					}]
				}]
			}]
		}`), 0o644)

		// Run in --format json with admin_ipc enabled.
		code, stdout, stderr = runCLI(t, "--format", "json", "up", "-c", unauthProfile)
		if code != 4 {
			t.Fatalf("unauth json exit=%d, want 4; stdout=%s stderr=%s", code, stdout, stderr)
		}
		evLines := assertValidJSONL(t, "unauth exit 4 jsonl", stdout)
		lastEv := evLines[len(evLines)-1]
		if lastEv["type"] != "engine.stopped" || int(lastEv["exit_code"].(float64)) != 4 {
			t.Fatalf("expected engine.stopped exit_code=4, got %+v", lastEv)
		}
		dataMap := lastEv["data"].(map[string]any)
		if dataMap["public_key"] != unauthPub {
			t.Fatalf("expected public_key=%q in exit 4 data, got %+v", unauthPub, dataMap)
		}
		if entries, err := os.ReadDir(runDir); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("ReadDir(%s): %v", runDir, err)
		} else if len(entries) != 0 {
			t.Fatalf("adminipc discovery file was NOT cleaned up on exit 4: %v", entries)
		}

		// Run in --format text with admin_ipc enabled.
		code, stdout, stderr = runCLI(t, "up", "-c", unauthProfile)
		if code != 4 {
			t.Fatalf("unauth text exit=%d, want 4; stdout=%s stderr=%s", code, stdout, stderr)
		}
		if !strings.Contains(stderr, unauthPub) {
			t.Fatalf("exit 4 text stderr missing base64 public key %q:\n%s", unauthPub, stderr)
		}
		if entries, err := os.ReadDir(runDir); err == nil && len(entries) != 0 {
			t.Fatalf("adminipc discovery file was NOT cleaned up on text exit 4: %v", entries)
		}
	}
}

func mustJSONStr(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		panic(fmt.Sprintf("json.Marshal(%q): %v", s, err))
	}
	return string(b)
}
