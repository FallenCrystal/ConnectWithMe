package acceptance_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	jv6 "github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/tailscale/hujson"
)

type cliTestEnv struct {
	binPath string
	homeDir string
	xdgDir  string
}

func buildCWMOnce(t *testing.T) string {
	t.Helper()
	repoRoot := findRepoRoot(t)
	binName := "cwm"
	if goruntime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)

	cmd := exec.Command("go", "build", "-o", binPath, "./cmd/cwm")
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/cwm failed: %v\n%s", err, string(out))
	}
	return binPath
}

func newIsolatedCLIEnv(t *testing.T, binPath string) cliTestEnv {
	t.Helper()
	base := t.TempDir()
	homeDir := filepath.Join(base, "home")
	xdgDir := filepath.Join(base, "xdg")
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(xdgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return cliTestEnv{
		binPath: binPath,
		homeDir: homeDir,
		xdgDir:  xdgDir,
	}
}

func (e cliTestEnv) environ() []string {
	base := os.Environ()
	filtered := make([]string, 0, len(base)+2)
	for _, kv := range base {
		if strings.HasPrefix(kv, "HOME=") || strings.HasPrefix(kv, "XDG_CONFIG_HOME=") {
			continue
		}
		filtered = append(filtered, kv)
	}
	filtered = append(filtered,
		"HOME="+e.homeDir,
		"XDG_CONFIG_HOME="+e.xdgDir,
	)
	return filtered
}

func (e cliTestEnv) run(t *testing.T, workDir string, args ...string) (string, string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, e.binPath, args...)
	if workDir != "" {
		cmd.Dir = workDir
	}
	cmd.Env = e.environ()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else {
			t.Fatalf("exec %v failed unexpectedly: %v", args, err)
		}
	}
	return stdout.String(), stderr.String(), code
}

func TestPhase5_CLIAndBundleAcceptance(t *testing.T) {
	binPath := buildCWMOnce(t)

	t.Run("NoSubcommand_NoConfigAutoDiscovery", func(t *testing.T) {
		env := newIsolatedCLIEnv(t, binPath)
		workDir := t.TempDir()

		// Plant candidate default config files in cwd; cwm MUST NOT auto-discover or parse them.
		for _, fname := range []string{"cwm.jsonc", "profile.jsonc", "config.jsonc"} {
			if err := os.WriteFile(filepath.Join(workDir, fname), []byte("{invalid jsonc!!!"), 0o600); err != nil {
				t.Fatal(err)
			}
		}

		stdout, stderr, code := env.run(t, workDir)
		if code != 2 {
			t.Fatalf("cwm (no args) exit=%d, want 2; stdout=%q stderr=%q", code, stdout, stderr)
		}
		if stdout != "" {
			t.Fatalf("cwm (no args) expected empty stdout, got %q", stdout)
		}
		for _, want := range []string{"up", "validate", "bundle", "status", "tool"} {
			if !strings.Contains(stderr, want) {
				t.Fatalf("cwm (no args) usage stderr missing %q:\n%s", want, stderr)
			}
		}
		if strings.Contains(stderr, "invalid jsonc") || strings.Contains(stderr, "cwm.jsonc") || strings.Contains(stderr, "profile.jsonc") {
			t.Fatalf("cwm auto-discovered default config file unexpectedly:\n%s", stderr)
		}

		// Explicit profile is also required for `up` and `validate` (no cwd auto-discovery).
		for _, sub := range []string{"up", "validate"} {
			_, subErr, subCode := env.run(t, workDir, sub)
			if subCode != 2 {
				t.Fatalf("cwm %s (no profile) exit=%d, want 2; stderr=%q", sub, subCode, subErr)
			}
		}
	})

	t.Run("Version_PluginsList_SchemaDump_Templates", func(t *testing.T) {
		env := newIsolatedCLIEnv(t, binPath)
		workDir := t.TempDir()

		// 1. cwm version (text & json)
		outText, errText, code := env.run(t, workDir, "version")
		if code != 0 || !strings.Contains(outText, "plugins=33") {
			t.Fatalf("cwm version text: code=%d out=%q err=%q", code, outText, errText)
		}
		outJSON, errJSON, code := env.run(t, workDir, "--format", "json", "version")
		if code != 0 {
			t.Fatalf("cwm --format json version failed: code=%d err=%q", code, errJSON)
		}
		var verDoc struct {
			Version     string `json:"version"`
			GoVersion   string `json:"go_version"`
			OS          string `json:"os"`
			Arch        string `json:"arch"`
			PluginCount int    `json:"plugin_count"`
		}
		if err := json.Unmarshal([]byte(outJSON), &verDoc); err != nil {
			t.Fatalf("unmarshal version json: %v\n%s", err, outJSON)
		}
		if verDoc.Version == "" || verDoc.OS != goruntime.GOOS || verDoc.Arch != goruntime.GOARCH || verDoc.PluginCount != 33 {
			t.Fatalf("unexpected version json: %+v", verDoc)
		}

		// 2. cwm plugins list (33 plugins, --category, invalid --category -> exit 2)
		plugOut, plugErr, code := env.run(t, workDir, "--format", "json", "plugins", "list")
		if code != 0 {
			t.Fatalf("plugins list failed: code=%d err=%q", code, plugErr)
		}
		var plugDoc struct {
			Plugins []struct {
				Type       string   `json:"type"`
				Category   string   `json:"category"`
				Connectors []string `json:"connectors"`
				Tools      []string `json:"tools"`
			} `json:"plugins"`
		}
		if err := json.Unmarshal([]byte(plugOut), &plugDoc); err != nil {
			t.Fatalf("unmarshal plugins list: %v", err)
		}
		if len(plugDoc.Plugins) != 33 {
			t.Fatalf("plugins list count=%d, want 33", len(plugDoc.Plugins))
		}

		authPlugOut, _, code := env.run(t, workDir, "--format", "json", "plugins", "list", "--category", "auth")
		if code != 0 || !strings.Contains(authPlugOut, `"auth.noise"`) {
			t.Fatalf("plugins list --category auth failed: code=%d out=%q", code, authPlugOut)
		}
		badCatOut, _, code := env.run(t, workDir, "--format", "json", "plugins", "list", "--category", "invalid_cat")
		if code != 2 || !strings.Contains(badCatOut, `"error"`) {
			t.Fatalf("plugins list invalid category: code=%d out=%q", code, badCatOut)
		}

		// 3. cwm schema dump (stdout, -o <dir>, --plugin auth.noise)
		schemaStdout, schemaErr, code := env.run(t, workDir, "schema", "dump")
		if code != 0 {
			t.Fatalf("schema dump stdout failed: code=%d err=%q", code, schemaErr)
		}
		var schemaMap map[string]any
		if err := json.Unmarshal([]byte(schemaStdout), &schemaMap); err != nil || schemaMap["$schema"] == nil {
			t.Fatalf("schema dump stdout invalid JSON Schema: err=%v", err)
		}

		schemaDir := filepath.Join(workDir, "schemas")
		dumpOut, dumpErr, code := env.run(t, workDir, "--format", "json", "schema", "dump", "-o", schemaDir)
		if code != 0 {
			t.Fatalf("schema dump -o failed: code=%d err=%q", code, dumpErr)
		}
		var dumpFiles struct {
			Files []string `json:"files"`
		}
		if err := json.Unmarshal([]byte(dumpOut), &dumpFiles); err != nil || len(dumpFiles.Files) != 2 {
			t.Fatalf("schema dump -o json unexpected: err=%v out=%s", err, dumpOut)
		}
		for _, fn := range []string{"cwm.schema.json", "cwm.template.schema.json"} {
			raw, err := os.ReadFile(filepath.Join(schemaDir, fn))
			if err != nil {
				t.Fatalf("read dumped schema %s: %v", fn, err)
			}
			if _, err := compileDraft202012FromBytes(t, raw); err != nil {
				t.Fatalf("dumped %s failed Draft 2020-12 meta validation: %v", fn, err)
			}
		}

		plugSchemaOut, plugSchemaErr, code := env.run(t, workDir, "schema", "dump", "--plugin", "auth.noise")
		if code != 0 || !strings.Contains(plugSchemaOut, "authorized_peers") {
			t.Fatalf("schema dump --plugin auth.noise failed: code=%d err=%q out=%q", code, plugSchemaErr, plugSchemaOut)
		}
		if _, _, code := env.run(t, workDir, "schema", "dump", "--plugin", "nonexistent.plugin"); code != 2 {
			t.Fatalf("schema dump unknown plugin code=%d, want 2", code)
		}

		// 4. cwm template list | inspect | init
		tmplListOut, tmplListErr, code := env.run(t, workDir, "--format", "json", "template", "list")
		if code != 0 {
			t.Fatalf("template list failed: code=%d err=%q", code, tmplListErr)
		}
		var tmplList struct {
			Templates []struct {
				Name string `json:"name"`
			} `json:"templates"`
		}
		if err := json.Unmarshal([]byte(tmplListOut), &tmplList); err != nil || len(tmplList.Templates) != 4 {
			t.Fatalf("template list unexpected: err=%v out=%s", err, tmplListOut)
		}

		inspectOut, inspectErr, code := env.run(t, workDir, "--format", "json", "template", "inspect", "builtin:client-basic")
		if code != 0 || !strings.Contains(inspectOut, `"host_public_key"`) {
			t.Fatalf("template inspect builtin:client-basic failed: code=%d err=%q out=%q", code, inspectErr, inspectOut)
		}

		// Secret param default MUST be redacted in template inspect.
		secretTmplPath := filepath.Join(workDir, "secret.template.jsonc")
		secretTmplJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "template",
  "params": {
    "api_token": {
      "type": "string",
      "secret": true,
      "default": "do-not-leak-secret",
      "description": "secret token"
    }
  }
}`
		if err := os.WriteFile(secretTmplPath, []byte(secretTmplJSONC), 0o600); err != nil {
			t.Fatal(err)
		}
		secInspectJSON, _, code := env.run(t, workDir, "--format", "json", "template", "inspect", secretTmplPath)
		if code != 0 || strings.Contains(secInspectJSON, "do-not-leak-secret") || !strings.Contains(secInspectJSON, "[REDACTED]") {
			t.Fatalf("template inspect json secret redaction failed: code=%d out=%s", code, secInspectJSON)
		}
		secInspectText, _, code := env.run(t, workDir, "template", "inspect", secretTmplPath)
		if code != 0 || strings.Contains(secInspectText, "do-not-leak-secret") || !strings.Contains(secInspectText, "[REDACTED]") {
			t.Fatalf("template inspect text secret redaction failed: code=%d out=%s", code, secInspectText)
		}

		// template init writes starter + schemas, refuses overwrite without --force, and validates cleanly.
		initDir := filepath.Join(workDir, "starter")
		initProfile := filepath.Join(initDir, "my-client.jsonc")
		initOut, initErr, code := env.run(t, workDir, "--format", "json", "template", "init", initProfile, "--from", "builtin:client-basic")
		if code != 0 {
			t.Fatalf("template init failed: code=%d err=%q", code, initErr)
		}
		var initDoc struct {
			Profile        string   `json:"profile"`
			From           string   `json:"from"`
			SchemasWritten []string `json:"schemas_written"`
		}
		if err := json.Unmarshal([]byte(initOut), &initDoc); err != nil || len(initDoc.SchemasWritten) != 2 {
			t.Fatalf("template init json unexpected: err=%v out=%s", err, initOut)
		}
		if _, _, code := env.run(t, workDir, "template", "init", initProfile); code != 2 {
			t.Fatalf("template init overwrite without --force exit=%d, want 2", code)
		}
		if _, _, code := env.run(t, workDir, "template", "init", initProfile, "--force"); code != 0 {
			t.Fatalf("template init with --force exit=%d, want 0", code)
		}

		// Validate initialized starter profile against generated cwm.schema.json.
		starterBytes, err := os.ReadFile(initProfile)
		if err != nil {
			t.Fatal(err)
		}
		editorSchemaBytes, err := os.ReadFile(filepath.Join(initDir, "cwm.schema.json"))
		if err != nil {
			t.Fatal(err)
		}
		compiledEditor, err := compileDraft202012FromBytes(t, editorSchemaBytes)
		if err != nil {
			t.Fatalf("compile starter cwm.schema.json: %v", err)
		}
		stdStarter, err := hujson.Standardize(starterBytes)
		if err != nil {
			t.Fatalf("standardize starter: %v", err)
		}
		starterInst, err := jv6.UnmarshalJSON(bytes.NewReader(stdStarter))
		if err != nil {
			t.Fatalf("unmarshal starter: %v", err)
		}
		if err := compiledEditor.Validate(starterInst); err != nil {
			t.Fatalf("starter profile failed generated cwm.schema.json validation: %v", err)
		}

		// Also run `cwm validate` on the initialized starter profile (providing keygen + required params).
		_, _, code = env.run(t, initDir, "tool", "auth.noise", "keygen", "--name", "StarterClient", "--out", filepath.Join(initDir, "client.cwmkey"))
		if code != 0 {
			t.Fatalf("keygen for starter failed: code=%d", code)
		}
		sampleHost := newNoiseNodeIdentity(t, "starter-host", true)
		valOut, valErr, code := env.run(t, initDir, "--format", "json", "validate", "-c", initProfile,
			"-p", "host_public_key="+sampleHost.Entry.PublicKey,
			"-p", "host_address=127.0.0.1:17001")
		if code != 0 {
			t.Fatalf("cwm validate on initialized starter failed: code=%d out=%s err=%s", code, valOut, valErr)
		}
	})

	t.Run("Validate_Diagnostics_And_SecretRedaction", func(t *testing.T) {
		env := newIsolatedCLIEnv(t, binPath)
		dir := t.TempDir()

		hostID := newNoiseNodeIdentity(t, "val-host", true)
		cliID := newNoiseNodeIdentity(t, "val-cli", false)
		keyBytes, err := os.ReadFile(cliID.KeyPath)
		if err != nil {
			t.Fatal(err)
		}

		profilePath := filepath.Join(dir, "valid.jsonc")
		validJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "params": {
    "proxy_secret_param": {
      "type": "string",
      "secret": true,
      "default": "param-secret-xyz"
    }
  },
  "networks": [{
    "id": "default",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, cliID.KeyPath) + `,
        "trusted_hosts": [` + mustJSON(t, hostID.Entry) + `]
      }
    },
    "outbounds": [{
      "id": "socks_out",
      "type": "outbound.socks5",
      "config": {
        "server": "127.0.0.1:1080",
        "username": "alice",
        "password": "socks-secret-password"
      }
    }]
  }]
}`
		if err := os.WriteFile(profilePath, []byte(validJSONC), 0o600); err != nil {
			t.Fatal(err)
		}

		// Valid --format json: errors & warnings MUST be non-null arrays.
		out, errOut, code := env.run(t, dir, "--format", "json", "validate", "-c", profilePath)
		if code != 0 {
			t.Fatalf("validate valid failed: code=%d out=%s err=%s", code, out, errOut)
		}
		if strings.Contains(out, `"errors": null`) || strings.Contains(out, `"warnings": null`) {
			t.Fatalf("validate JSON must never emit null errors/warnings:\n%s", out)
		}

		// --print-resolved redacts SecretString & secret params, and NEVER includes .cwmkey content.
		redactedOut, _, code := env.run(t, dir, "--format", "json", "validate", "-c", profilePath, "--print-resolved")
		if code != 0 {
			t.Fatalf("validate --print-resolved failed: code=%d", code)
		}
		if strings.Contains(redactedOut, "socks-secret-password") || strings.Contains(redactedOut, "param-secret-xyz") {
			t.Fatalf("validate --print-resolved leaked secrets:\n%s", redactedOut)
		}
		if !strings.Contains(redactedOut, "[REDACTED]") {
			t.Fatalf("validate --print-resolved expected [REDACTED] marker:\n%s", redactedOut)
		}
		if strings.Contains(redactedOut, strings.TrimSpace(string(keyBytes))) {
			t.Fatalf("validate --print-resolved leaked .cwmkey private key content!")
		}

		// --print-resolved --show-secrets shows SecretString & secret param plaintext, NEVER .cwmkey content.
		shownOut, _, code := env.run(t, dir, "--format", "json", "validate", "-c", profilePath, "--print-resolved", "--show-secrets")
		if code != 0 {
			t.Fatalf("validate --print-resolved --show-secrets failed: code=%d", code)
		}
		if !strings.Contains(shownOut, "socks-secret-password") || !strings.Contains(shownOut, "param-secret-xyz") {
			t.Fatalf("validate --show-secrets did not reveal configured secrets:\n%s", shownOut)
		}
		if strings.Contains(shownOut, strings.TrimSpace(string(keyBytes))) {
			t.Fatalf("validate --show-secrets leaked .cwmkey private key content!")
		}

		// Invalid profile -> exit 2 with Diagnostic line, column, json_pointer, non-null errors/warnings.
		badPath := filepath.Join(dir, "invalid.jsonc")
		badJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [{
    "id": "default",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, cliID.KeyPath) + `
      }
    },
    "inbounds": [{
      "id": "tcp1",
      "decorators": [{
        "type": "decorator.ip_acl",
        "config": {
          "trust_cidrs": ["127.0.0.1/32"]
        }
      }],
      "transport": {"type": "transport.tcp", "config": {"listen": "127.0.0.1:0"}}
    }]
  }]
}`
		if err := os.WriteFile(badPath, []byte(badJSONC), 0o600); err != nil {
			t.Fatal(err)
		}
		badOut, _, code := env.run(t, dir, "--format", "json", "validate", "-c", badPath)
		if code != 2 {
			t.Fatalf("validate invalid exit=%d, want 2; out=%s", code, badOut)
		}
		if strings.Contains(badOut, `"errors": null`) || strings.Contains(badOut, `"warnings": null`) {
			t.Fatalf("invalid validate JSON emitted null errors/warnings:\n%s", badOut)
		}
		var badDoc struct {
			Valid  bool `json:"valid"`
			Errors []struct {
				Stage       string `json:"stage"`
				Line        int    `json:"line"`
				Column      int    `json:"column"`
				JSONPointer string `json:"json_pointer"`
				Message     string `json:"message"`
			} `json:"errors"`
			Warnings []any `json:"warnings"`
		}
		if err := json.Unmarshal([]byte(badOut), &badDoc); err != nil {
			t.Fatalf("unmarshal invalid validate JSON: %v\n%s", err, badOut)
		}
		if badDoc.Valid || len(badDoc.Errors) == 0 || badDoc.Warnings == nil {
			t.Fatalf("unexpected invalid validate struct: %+v", badDoc)
		}
		e0 := badDoc.Errors[0]
		if e0.Line <= 0 || e0.Column <= 0 || e0.JSONPointer == "" || e0.Message == "" {
			t.Fatalf("expected line, column, json_pointer, message on Diagnostic, got %+v", e0)
		}
	})

	t.Run("Tool_AuthNoise_KeygenPubkeyAuthorizeRevoke_PreservesComments", func(t *testing.T) {
		env := newIsolatedCLIEnv(t, binPath)
		dir := t.TempDir()

		// List tools for auth.noise
		listOut, _, code := env.run(t, dir, "--format", "json", "tool", "auth.noise")
		if code != 0 || !strings.Contains(listOut, `"keygen"`) || !strings.Contains(listOut, `"revoke"`) {
			t.Fatalf("tool auth.noise list failed: code=%d out=%s", code, listOut)
		}

		// keygen
		playerKey := filepath.Join(dir, "player_b.cwmkey")
		kgOut, kgErr, code := env.run(t, dir, "--format", "json", "tool", "auth.noise", "keygen", "--name", "PlayerB", "--out", playerKey)
		if code != 0 {
			t.Fatalf("tool keygen failed: code=%d out=%s err=%s", code, kgOut, kgErr)
		}
		var kgDoc struct {
			NodeID    string `json:"node_id"`
			PublicKey string `json:"public_key"`
		}
		if err := json.Unmarshal([]byte(kgOut), &kgDoc); err != nil {
			t.Fatalf("unmarshal keygen json: %v", err)
		}
		if !strings.HasPrefix(kgDoc.NodeID, "n_") || !strings.HasPrefix(kgDoc.PublicKey, "base64:") {
			t.Fatalf("unexpected keygen output: %+v", kgDoc)
		}

		// pubkey
		pkOut, _, code := env.run(t, dir, "--format", "json", "tool", "auth.noise", "pubkey", playerKey)
		if code != 0 {
			t.Fatalf("tool pubkey failed: code=%d", code)
		}
		var pkDoc struct {
			NodeID    string `json:"node_id"`
			PublicKey string `json:"public_key"`
		}
		if err := json.Unmarshal([]byte(pkOut), &pkDoc); err != nil || pkDoc.NodeID != kgDoc.NodeID || pkDoc.PublicKey != kgDoc.PublicKey {
			t.Fatalf("pubkey mismatch: err=%v pk=%+v kg=%+v", err, pkDoc, kgDoc)
		}

		// authorize & revoke preserving JSONC comments
		hostID := newNoiseNodeIdentity(t, "tool-host", true)
		hostPath := filepath.Join(dir, "host.jsonc")
		hostCommented := `{
  // TOP_KEEP_COMMENT: 房主主配置
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [{
    "id": "default",
    "auth": {
      "type": "auth.noise",
      // AUTH_KEEP_COMMENT: 认证配置
      "config": {
        "key_file": ` + mustJSON(t, hostID.KeyPath) + `,
        "authorized_peers": []
      }
    }
  }]
}`
		if err := os.WriteFile(hostPath, []byte(hostCommented), 0o600); err != nil {
			t.Fatal(err)
		}

		authOut, authErr, code := env.run(t, dir, "tool", "auth.noise", "authorize", "--profile", hostPath, "--name", "PlayerB", "--key", playerKey)
		if code != 0 {
			t.Fatalf("tool authorize failed: code=%d out=%s err=%s", code, authOut, authErr)
		}
		afterAuth, err := os.ReadFile(hostPath)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"TOP_KEEP_COMMENT", "AUTH_KEEP_COMMENT", kgDoc.PublicKey, `"PlayerB"`} {
			if !strings.Contains(string(afterAuth), want) {
				t.Fatalf("after authorize missing %q:\n%s", want, string(afterAuth))
			}
		}

		revOut, revErr, code := env.run(t, dir, "tool", "auth.noise", "revoke", "--profile", hostPath, "--name", "PlayerB")
		if code != 0 {
			t.Fatalf("tool revoke failed: code=%d out=%s err=%s", code, revOut, revErr)
		}
		afterRev, err := os.ReadFile(hostPath)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"TOP_KEEP_COMMENT", "AUTH_KEEP_COMMENT"} {
			if !strings.Contains(string(afterRev), want) {
				t.Fatalf("after revoke missing %q:\n%s", want, string(afterRev))
			}
		}
		stdRev, err := hujson.Standardize(afterRev)
		if err != nil {
			t.Fatalf("standardize after revoke: %v", err)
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
		if err := json.Unmarshal(stdRev, &revDoc); err != nil {
			t.Fatalf("unmarshal after revoke: %v", err)
		}
		if len(revDoc.Networks) != 1 || len(revDoc.Networks[0].Auth.Config.AuthorizedPeers) != 1 || !revDoc.Networks[0].Auth.Config.AuthorizedPeers[0].Disabled {
			t.Fatalf("expected PlayerB to have disabled=true after revoke, got %+v", revDoc)
		}
	})

	t.Run("Up_DryRun_LiveStatus_MultiInstance_StaleCleanup_And_Exit4", func(t *testing.T) {
		env := newIsolatedCLIEnv(t, binPath)
		dir := t.TempDir()

		hostID := newNoiseNodeIdentity(t, "live-host", true)
		cliID := newNoiseNodeIdentity(t, "live-cli", false)
		unauthID := newNoiseNodeIdentity(t, "live-unauth", false)

		// Dry-run valid & missing key_file -> exit 2
		missingKeyProfile := filepath.Join(dir, "missing_key.jsonc")
		if err := os.WriteFile(missingKeyProfile, []byte(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [{
    "id": "default",
    "auth": {"type": "auth.noise", "config": {"key_file": "./does_not_exist.cwmkey"}}
  }]
}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, code := env.run(t, dir, "up", "--dry-run", "-c", missingKeyProfile); code != 2 {
			t.Fatalf("up --dry-run missing key exit=%d, want 2", code)
		}

		echoAddr, stopEcho := startTCPEchoServer(t)
		defer stopEcho()

		hostTCPAddr := allocFreeTCPAddr(t)
		hostUDPAddr := allocFreeUDPAddr(t)

		hostPath := filepath.Join(dir, "host.jsonc")
		hostJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": {
    "console": {"level": "warn"},
    "admin_ipc": {"enabled": true},
    "shutdown_timeout": "3s"
  },
  "networks": [{
    "id": "default",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, hostID.KeyPath) + `,
        "authorized_peers": [` + mustJSON(t, cliID.Entry) + `]
      }
    },
    "packet_sockets": [{"id": "host_udp", "bind": ` + mustJSON(t, hostUDPAddr) + `}],
    "inbounds": [
      {"id": "tcp_in", "transport": {"type": "transport.tcp", "config": {"listen": ` + mustJSON(t, hostTCPAddr) + `}}},
      {"id": "udp_in", "transport": {"type": "transport.udp", "config": {"socket": "host_udp"}}}
    ],
    "services": [{
      "id": "exp",
      "service": {"type": "service.tcp_export", "config": {"service_id": "live-echo", "target": ` + mustJSON(t, echoAddr) + `}}
    }]
  }]
}`
		if err := os.WriteFile(hostPath, []byte(hostJSONC), 0o600); err != nil {
			t.Fatal(err)
		}

		if _, errOut, code := env.run(t, dir, "up", "--dry-run", "-c", hostPath); code != 0 {
			t.Fatalf("up --dry-run valid exit=%d, err=%s", code, errOut)
		}

		cliPath := filepath.Join(dir, "client.jsonc")
		cliJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": {
    "console": {"level": "warn"},
    "admin_ipc": {"enabled": true},
    "shutdown_timeout": "3s"
  },
  "networks": [{
    "id": "default",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, cliID.KeyPath) + `,
        "trusted_hosts": [` + mustJSON(t, hostID.Entry) + `]
      }
    },
    "mux": {
      "type": "mux.multipath",
      "config": {"probe_warmup_interval": "50ms", "probe_warmup_count": 2, "probe_interval": "200ms"}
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
        {"id": "tcp1", "handler_type": "transport.tcp", "priority": 100, "spec": {"address": ` + mustJSON(t, hostTCPAddr) + `}},
        {"id": "udp1", "handler_type": "transport.udp", "priority": 200, "spec": {"address": ` + mustJSON(t, hostUDPAddr) + `}, "local_options": {"socket": "cli_udp"}}
      ]
    }],
    "connection": {"dial_stagger": "120ms"},
    "services": [{
      "id": "imp",
      "service": {"type": "service.tcp_import", "config": {"service_id": "live-echo", "listen": "127.0.0.1:0", "wait_for_catalog": true}}
    }]
  }]
}`
		if err := os.WriteFile(cliPath, []byte(cliJSONC), 0o600); err != nil {
			t.Fatal(err)
		}

		// Start live Host and Client using --format json.
		hostProc := startLiveCWMUp(t, env, dir, "--format", "json", "up", "-c", hostPath)
		hostProc.waitEvent(t, 10*time.Second, func(ev map[string]any) bool {
			return ev["type"] == "engine.started"
		})

		cliProc := startLiveCWMUp(t, env, dir, "--format", "json", "up", "-c", cliPath)
		cliProc.waitEvent(t, 10*time.Second, func(ev map[string]any) bool {
			return ev["type"] == "engine.started"
		})
		cliProc.waitEvent(t, 10*time.Second, func(ev map[string]any) bool {
			return ev["type"] == "session.up"
		})
		cliProc.waitEvent(t, 10*time.Second, func(ev map[string]any) bool {
			return ev["type"] == "path.primary_changed"
		})

		// Read live discovery files to verify Bearer tokens are never leaked in `cwm status` JSON output.
		runDirLive := filepath.Join(env.xdgDir, "cwm", "run")
		liveEntries, err := os.ReadDir(runDirLive)
		if err != nil {
			t.Fatalf("readdir %s: %v", runDirLive, err)
		}
		var liveTokens []string
		for _, ent := range liveEntries {
			if !strings.HasPrefix(ent.Name(), "instance-") || !strings.HasSuffix(ent.Name(), ".json") {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(runDirLive, ent.Name()))
			if err != nil {
				t.Fatalf("read discovery %s: %v", ent.Name(), err)
			}
			var rec struct {
				Token string `json:"token"`
			}
			if err := json.Unmarshal(raw, &rec); err != nil || rec.Token == "" {
				t.Fatalf("unexpected discovery file %s: err=%v raw=%s", ent.Name(), err, string(raw))
			}
			liveTokens = append(liveTokens, rec.Token)
		}
		if len(liveTokens) != 2 {
			t.Fatalf("expected 2 live discovery tokens, got %d", len(liveTokens))
		}

		assertRedactedInstancesJSON := func(label, rawOut string) {
			t.Helper()
			var doc struct {
				Error     string           `json:"error"`
				Instances []map[string]any `json:"instances"`
			}
			if err := json.Unmarshal([]byte(rawOut), &doc); err != nil || len(doc.Instances) != 2 {
				t.Fatalf("%s JSON unexpected: err=%v out=%s", label, err, rawOut)
			}
			if strings.Contains(rawOut, `"token"`) {
				t.Fatalf("%s JSON leaked \"token\" key:\n%s", label, rawOut)
			}
			for _, tok := range liveTokens {
				if strings.Contains(rawOut, tok) {
					t.Fatalf("%s JSON leaked discovery Bearer token %q:\n%s", label, tok, rawOut)
				}
			}
			for i, inst := range doc.Instances {
				for _, reqField := range []string{"pid", "addr", "profile", "started_at"} {
					if v, ok := inst[reqField]; !ok || v == nil || v == "" {
						t.Fatalf("%s instance[%d] missing %q: %+v", label, i, reqField, inst)
					}
				}
				if _, hasTok := inst["token"]; hasTok {
					t.Fatalf("%s instance[%d] leaked token field: %+v", label, i, inst)
				}
			}
		}

		// Multi-instance cwm status without --pid MUST exit 2 and never leak IPC tokens.
		ambigOut, _, code := env.run(t, dir, "--format", "json", "status")
		if code != 2 {
			t.Fatalf("status with 2 running instances exit=%d, want 2; out=%s", code, ambigOut)
		}
		assertRedactedInstancesJSON("status ambiguous", ambigOut)

		// Unknown --pid with running instances MUST exit 2 and never leak IPC tokens.
		missingPIDOut, _, code := env.run(t, dir, "--format", "json", "status", "--pid", "999999")
		if code != 2 {
			t.Fatalf("status --pid 999999 exit=%d, want 2; out=%s", code, missingPIDOut)
		}
		assertRedactedInstancesJSON("status --pid not found", missingPIDOut)

		// Disambiguate with --pid <cliPID> (text and json).
		cliPID := strconv.Itoa(cliProc.cmd.Process.Pid)
		stText, stErr, code := env.run(t, dir, "status", "--pid", cliPID)
		if code != 0 || !strings.Contains(stText, "StreamPrimary=") || !strings.Contains(stText, "LocalEndpoints:") {
			t.Fatalf("status --pid text failed: code=%d err=%s out=%s", code, stErr, stText)
		}
		stJSON, stErr, code := env.run(t, dir, "--format", "json", "status", "--pid", cliPID)
		if code != 0 {
			t.Fatalf("status --pid json failed: code=%d err=%s", code, stErr)
		}
		var snapDoc struct {
			Networks []struct {
				ID       string `json:"id"`
				Sessions []struct {
					StreamPrimary uint64           `json:"stream_primary"`
					Links         []map[string]any `json:"links"`
				} `json:"sessions"`
			} `json:"networks"`
		}
		if err := json.Unmarshal([]byte(stJSON), &snapDoc); err != nil || len(snapDoc.Networks) != 1 || len(snapDoc.Networks[0].Sessions) == 0 {
			t.Fatalf("status --pid json unexpected: err=%v out=%s", err, stJSON)
		}
		if snapDoc.Networks[0].Sessions[0].StreamPrimary == 0 {
			t.Fatalf("expected non-zero stream_primary in status JSON:\n%s", stJSON)
		}

		// Unauthorized peer -> exit 4 with base64: public key in output (while host is still running).
		unauthPath := filepath.Join(dir, "unauth.jsonc")
		unauthJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": {
    "console": {"level": "error"},
    "admin_ipc": {"enabled": false}
  },
  "networks": [{
    "id": "default",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, unauthID.KeyPath) + `,
        "trusted_hosts": [` + mustJSON(t, hostID.Entry) + `]
      }
    },
    "upstreams": [{
      "id": "host",
      "target_node": ` + mustJSON(t, string(hostID.NodeID)) + `,
      "reconnect_backoff_min": "30ms",
      "reconnect_backoff_max": "60ms",
      "bootstrap_candidates": [
        {"id": "tcp1", "handler_type": "transport.tcp", "priority": 100, "spec": {"address": ` + mustJSON(t, hostTCPAddr) + `}}
      ]
    }]
  }]
}`
		if err := os.WriteFile(unauthPath, []byte(unauthJSONC), 0o600); err != nil {
			t.Fatal(err)
		}
		unauthOut, unauthErr, unauthCode := env.run(t, dir, "up", "-c", unauthPath)
		if unauthCode != 4 {
			t.Fatalf("unauthorized peer cwm up exit=%d, want 4; stdout=%q stderr=%q", unauthCode, unauthOut, unauthErr)
		}
		wantUnauthPub := unauthID.Entry.PublicKey
		if !strings.Contains(unauthErr, wantUnauthPub) {
			t.Fatalf("exit 4 stderr missing local base64 public key %q:\n%s", wantUnauthPub, unauthErr)
		}

		// Gracefully stop client & host via SIGINT -> exit 0 and engine.stopped(exit_code=0).
		if exitCode := cliProc.stopGraceful(t); exitCode != 0 {
			t.Fatalf("client graceful stop exit=%d, want 0", exitCode)
		}
		cliProc.waitEvent(t, 5*time.Second, func(ev map[string]any) bool {
			ec, ok := ev["exit_code"].(float64)
			return ev["type"] == "engine.stopped" && ok && int(ec) == 0
		})
		if exitCode := hostProc.stopGraceful(t); exitCode != 0 {
			t.Fatalf("host graceful stop exit=%d, want 0", exitCode)
		}
		hostProc.waitEvent(t, 5*time.Second, func(ev map[string]any) bool {
			ec, ok := ev["exit_code"].(float64)
			return ev["type"] == "engine.stopped" && ok && int(ec) == 0
		})

		// Stale discovery cleanup test: plant a bogus instance file in XDG run dir and run `cwm status`.
		runDir := filepath.Join(env.xdgDir, "cwm", "run")
		if err := os.MkdirAll(runDir, 0o700); err != nil {
			t.Fatal(err)
		}
		staleFile := filepath.Join(runDir, "instance-999999.json")
		if err := os.WriteFile(staleFile, []byte(`{"pid":999999,"addr":"127.0.0.1:1","token":"deadbeef","profile":"stale.jsonc","started_at":"2026-01-01T00:00:00Z"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		stAfter, stAfterErr, code := env.run(t, dir, "--format", "json", "status")
		if code != 0 {
			t.Fatalf("status after stop failed: code=%d err=%s out=%s", code, stAfterErr, stAfter)
		}
		if _, err := os.Stat(staleFile); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected stale discovery file %s to be cleaned up, stat err=%v", staleFile, err)
		}
	})

	t.Run("Bundle_MultiPlatformStaticInspection_And_LiveLinuxSmoke", func(t *testing.T) {
		env := newIsolatedCLIEnv(t, binPath)
		dir := t.TempDir()

		// 1. Pre-validation failure -> exit 2
		badBundleProfile := filepath.Join(dir, "bad.jsonc")
		if err := os.WriteFile(badBundleProfile, []byte(`{"schema_version":"cwm.config/v1","kind":"profile"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, code := env.run(t, dir, "bundle", "-c", badBundleProfile, "--out", filepath.Join(dir, "bad_out")); code != 2 {
			t.Fatalf("bundle invalid profile exit=%d, want 2", code)
		}

		// 2. Setup live echo server + live host + starter-based client profile.
		echoAddr, stopEcho := startTCPEchoServer(t)
		defer stopEcho()

		hostID := newNoiseNodeIdentity(t, "bundle-host", true)
		cliID := newNoiseNodeIdentity(t, "bundle-cli", false)

		hostTCPAddr := allocFreeTCPAddr(t)
		hostPath := filepath.Join(dir, "host.jsonc")
		hostJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": {"console": {"level": "warn"}, "admin_ipc": {"enabled": false}},
  "networks": [{
    "id": "default",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, hostID.KeyPath) + `,
        "authorized_peers": [` + mustJSON(t, cliID.Entry) + `]
      }
    },
    "inbounds": [
      {"id": "tcp_in", "transport": {"type": "transport.tcp", "config": {"listen": ` + mustJSON(t, hostTCPAddr) + `}}}
    ],
    "services": [{
      "id": "exp",
      "service": {"type": "service.tcp_export", "config": {"service_id": "bundle-echo", "target": ` + mustJSON(t, echoAddr) + `}}
    }]
  }]
}`
		if err := os.WriteFile(hostPath, []byte(hostJSONC), 0o600); err != nil {
			t.Fatal(err)
		}

		// Initialize client profile via `cwm template init` so we also verify extends & params stripping.
		cliSrcDir := filepath.Join(dir, "src")
		cliTemplateProfile := filepath.Join(cliSrcDir, "player_b.jsonc")
		if _, initErr, code := env.run(t, dir, "template", "init", cliTemplateProfile, "--from", "builtin:client-basic"); code != 0 {
			t.Fatalf("template init for bundle failed: code=%d err=%s", code, initErr)
		}

		includeFile := filepath.Join(dir, "notes.txt")
		if err := os.WriteFile(includeFile, []byte("extra-bundle-note\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		// Prepare --binary-dir with real host binary + Windows/macOS platform binaries.
		hostPlatform := goruntime.GOOS + "/" + goruntime.GOARCH
		hostBinName := fmt.Sprintf("cwm-%s-%s", goruntime.GOOS, goruntime.GOARCH)
		if goruntime.GOOS == "windows" {
			hostBinName += ".exe"
		}
		binDir := filepath.Join(dir, "release")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		realBinBytes, err := os.ReadFile(binPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, hostBinName), realBinBytes, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, stub := range []string{"cwm-linux-amd64", "cwm-windows-amd64.exe", "cwm-darwin-arm64"} {
			if stub == hostBinName {
				continue
			}
			if err := os.WriteFile(filepath.Join(binDir, stub), []byte("stub-binary-"+stub), 0o755); err != nil {
				t.Fatal(err)
			}
		}

		localPort := allocFreeTCPPort(t)
		bundleOutDir := filepath.Join(dir, "dist", "PlayerB")
		platformsArg := hostPlatform + ",linux/amd64,windows/amd64,darwin/arm64"

		bOut, bErr, code := env.run(t, dir, "--format", "json", "bundle",
			"--profile", cliTemplateProfile,
			"-p", "key_file="+cliID.KeyPath,
			"-p", "host_public_key="+hostID.Entry.PublicKey,
			"-p", "host_address="+hostTCPAddr,
			"-p", "service_id=bundle-echo",
			"-p", "local_port="+strconv.Itoa(localPort),
			"--include", includeFile,
			"--name", "BundlePlayerB",
			"--out", bundleOutDir,
			"--platforms", platformsArg,
			"--binary-dir", binDir,
		)
		if code != 0 {
			t.Fatalf("cwm bundle failed: code=%d out=%s err=%s", code, bOut, bErr)
		}

		// 3. Static inspection of bundle outputs.
		var bundleJSON struct {
			OutDir   string   `json:"out_dir"`
			Profile  string   `json:"profile"`
			Binaries []string `json:"binaries"`
			Assets   []string `json:"assets"`
			Scripts  []string `json:"scripts"`
		}
		if err := json.Unmarshal([]byte(bOut), &bundleJSON); err != nil {
			t.Fatalf("unmarshal bundle json: %v\n%s", err, bOut)
		}
		if len(bundleJSON.Scripts) != 3 {
			t.Fatalf("expected 3 startup scripts for linux+windows+darwin bundle, got %v", bundleJSON.Scripts)
		}

		// Check binaries & 0755 permissions.
		for _, binName := range []string{hostBinName, "cwm-windows-amd64.exe", "cwm-darwin-arm64"} {
			info, err := os.Stat(filepath.Join(bundleOutDir, binName))
			if err != nil {
				t.Fatalf("missing bundled binary %s: %v", binName, err)
			}
			if goruntime.GOOS != "windows" && info.Mode().Perm() != 0o755 {
				t.Fatalf("bundled binary %s perm=%o, want 0755", binName, info.Mode().Perm())
			}
		}

		// Check copied .cwmkey (0600) and --include asset.
		keyBase := filepath.Base(cliID.KeyPath)
		keyInfo, err := os.Stat(filepath.Join(bundleOutDir, keyBase))
		if err != nil {
			t.Fatalf("missing bundled key %s: %v", keyBase, err)
		}
		if goruntime.GOOS != "windows" && keyInfo.Mode().Perm() != 0o600 {
			t.Fatalf("bundled key %s perm=%o, want 0600", keyBase, keyInfo.Mode().Perm())
		}
		if _, err := os.Stat(filepath.Join(bundleOutDir, "notes.txt")); err != nil {
			t.Fatalf("missing included asset notes.txt: %v", err)
		}

		// Check resolved profile.jsonc ($schema preserved, extends/params stripped, rewritten ./<key>).
		profRaw, err := os.ReadFile(filepath.Join(bundleOutDir, "profile.jsonc"))
		if err != nil {
			t.Fatal(err)
		}
		var profDoc map[string]any
		if err := json.Unmarshal(profRaw, &profDoc); err != nil {
			t.Fatalf("unmarshal bundled profile.jsonc: %v\n%s", err, string(profRaw))
		}
		if profDoc["$schema"] != "./cwm.schema.json" {
			t.Fatalf("bundled profile.jsonc $schema=%v, want ./cwm.schema.json", profDoc["$schema"])
		}
		if _, hasExtends := profDoc["extends"]; hasExtends {
			t.Fatalf("bundled profile.jsonc must not contain extends")
		}
		if _, hasParams := profDoc["params"]; hasParams {
			t.Fatalf("bundled profile.jsonc must not contain params")
		}
		if !strings.Contains(string(profRaw), `"./`+keyBase+`"`) {
			t.Fatalf("bundled profile.jsonc did not rewrite key_file to ./%s:\n%s", keyBase, string(profRaw))
		}

		// Check startup scripts & permissions.
		winBat, err := os.ReadFile(filepath.Join(bundleOutDir, "start-windows.bat"))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(winBat, []byte("\r\n")) || !strings.Contains(string(winBat), "cwm-windows-amd64.exe up --profile profile.jsonc --log-file logs\\cwm.log") {
			t.Fatalf("unexpected start-windows.bat:\n%s", string(winBat))
		}

		for _, shName := range []string{"start-macos.command", "start-linux.sh"} {
			shPath := filepath.Join(bundleOutDir, shName)
			info, err := os.Stat(shPath)
			if err != nil {
				t.Fatalf("missing %s: %v", shName, err)
			}
			if goruntime.GOOS != "windows" && info.Mode().Perm() != 0o755 {
				t.Fatalf("%s perm=%o, want 0755", shName, info.Mode().Perm())
			}
			raw, err := os.ReadFile(shPath)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(raw, []byte("\r\n")) || !strings.HasPrefix(string(raw), "#!/bin/sh\n") {
				t.Fatalf("%s expected LF + #!/bin/sh:\n%s", shName, string(raw))
			}
		}

		// Check README.txt mandatory notices (06 §3.3).
		readmeBytes, err := os.ReadFile(filepath.Join(bundleOutDir, "README.txt"))
		if err != nil {
			t.Fatal(err)
		}
		readme := string(readmeBytes)
		for _, want := range []string{
			"BundlePlayerB",
			".cwmkey",
			"xattr -dr com.apple.quarantine",
			"SmartScreen",
			"logs/cwm.log",
		} {
			if !strings.Contains(readme, want) {
				t.Fatalf("README.txt missing required notice %q:\n%s", want, readme)
			}
		}

		// 3b. Platform-matched startup script check: Windows-only bundle MUST only generate start-windows.bat.
		winOnlyOutDir := filepath.Join(dir, "dist", "PlayerB_WinOnly")
		winOut, winErr, winCode := env.run(t, dir, "--format", "json", "bundle",
			"--profile", cliTemplateProfile,
			"-p", "key_file="+cliID.KeyPath,
			"-p", "host_public_key="+hostID.Entry.PublicKey,
			"-p", "host_address="+hostTCPAddr,
			"-p", "service_id=bundle-echo",
			"-p", "local_port="+strconv.Itoa(localPort),
			"--name", "BundlePlayerBWin",
			"--out", winOnlyOutDir,
			"--platforms", "windows/amd64",
			"--binary-dir", binDir,
		)
		if winCode != 0 {
			t.Fatalf("windows-only cwm bundle failed: code=%d out=%s err=%s", winCode, winOut, winErr)
		}
		var winBundleJSON struct {
			Scripts []string `json:"scripts"`
		}
		if err := json.Unmarshal([]byte(winOut), &winBundleJSON); err != nil {
			t.Fatalf("unmarshal windows-only bundle json: %v\n%s", err, winOut)
		}
		if len(winBundleJSON.Scripts) != 1 || winBundleJSON.Scripts[0] != "start-windows.bat" {
			t.Fatalf("windows-only bundle scripts = %v, want [start-windows.bat]", winBundleJSON.Scripts)
		}
		if _, err := os.Stat(filepath.Join(winOnlyOutDir, "start-windows.bat")); err != nil {
			t.Fatalf("windows-only bundle missing start-windows.bat: %v", err)
		}
		for _, unwanted := range []string{"start-macos.command", "start-linux.sh"} {
			if _, err := os.Stat(filepath.Join(winOnlyOutDir, unwanted)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("windows-only bundle must NOT create %s (stat err=%v)", unwanted, err)
			}
		}
		winOnlyBat, err := os.ReadFile(filepath.Join(winOnlyOutDir, "start-windows.bat"))
		if err != nil || !strings.Contains(string(winOnlyBat), "cwm-windows-amd64.exe up --profile profile.jsonc --log-file logs\\cwm.log") {
			t.Fatalf("windows-only start-windows.bat invalid: err=%v content=%s", err, string(winOnlyBat))
		}
		winOnlyReadme, err := os.ReadFile(filepath.Join(winOnlyOutDir, "README.txt"))
		if err != nil {
			t.Fatalf("read windows-only README.txt: %v", err)
		}
		for _, want := range []string{".cwmkey", "xattr -dr com.apple.quarantine", "SmartScreen", "logs/cwm.log"} {
			if !strings.Contains(string(winOnlyReadme), want) {
				t.Fatalf("windows-only README.txt missing required notice %q:\n%s", want, string(winOnlyReadme))
			}
		}

		// 4. Live Linux smoke test executing ./start-linux.sh against the live host!
		if goruntime.GOOS != "linux" {
			t.Skip("live ./start-linux.sh smoke test runs on linux only")
		}

		hostProc := startLiveCWMUp(t, env, dir, "--format", "json", "up", "-c", hostPath)
		hostProc.waitEvent(t, 10*time.Second, func(ev map[string]any) bool {
			return ev["type"] == "engine.started"
		})
		defer func() {
			_ = hostProc.stopGraceful(t)
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		shCmd := exec.CommandContext(ctx, filepath.Join(bundleOutDir, "start-linux.sh"))
		shCmd.Dir = bundleOutDir
		shCmd.Env = env.environ()
		shCmd.Stdin = strings.NewReader("") // EOF immediately for `read _`
		var shOut bytes.Buffer
		shCmd.Stdout = &shOut
		shCmd.Stderr = &shOut
		if err := shCmd.Start(); err != nil {
			t.Fatalf("start ./start-linux.sh: %v", err)
		}

		shWaitCh := make(chan error, 1)
		go func() {
			shWaitCh <- shCmd.Wait()
		}()
		t.Cleanup(func() {
			if shCmd.Process != nil {
				_ = shCmd.Process.Kill()
			}
		})

		// Wait for bundled client's tcp_import listener to accept and echo data.
		importAddr := fmt.Sprintf("127.0.0.1:%d", localPort)
		var conn net.Conn
		deadline := time.Now().Add(12 * time.Second)
		for time.Now().Before(deadline) {
			c, err := net.DialTimeout("tcp", importAddr, 200*time.Millisecond)
			if err == nil {
				conn = c
				break
			}
			select {
			case wErr := <-shWaitCh:
				t.Fatalf("start-linux.sh exited prematurely: %v\noutput:\n%s", wErr, shOut.String())
			default:
			}
			time.Sleep(50 * time.Millisecond)
		}
		if conn == nil {
			t.Fatalf("timed out waiting for bundled tcp_import %s\noutput:\n%s", importAddr, shOut.String())
		}

		payload := []byte("hello-from-bundled-linux-script")
		if _, err := conn.Write(payload); err != nil {
			conn.Close()
			t.Fatalf("write to bundled tcp_import: %v", err)
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		echoGot, err := io.ReadAll(conn)
		conn.Close()
		if err != nil {
			t.Fatalf("read from bundled tcp_import: %v", err)
		}
		if !bytes.Equal(echoGot, payload) {
			t.Fatalf("bundled TCP forward mismatch: got %q, want %q", echoGot, payload)
		}

		// Find the bundled cwm PID via `cwm --format json status` (ambig or single since host has admin_ipc disabled -> single!).
		statusOut, statusErr, code := env.run(t, dir, "--format", "json", "status")
		if code != 0 {
			t.Fatalf("status for bundled linux process failed: code=%d err=%s out=%s", code, statusErr, statusOut)
		}
		// Read discovery dir directly or parse PID from `cwm status` text to send SIGINT cleanly to the cwm child process.
		runDir := filepath.Join(env.xdgDir, "cwm", "run")
		entries, err := os.ReadDir(runDir)
		if err != nil || len(entries) != 1 {
			t.Fatalf("expected 1 discovery file in %s, got %v (err=%v)", runDir, entries, err)
		}
		rawRec, err := os.ReadFile(filepath.Join(runDir, entries[0].Name()))
		if err != nil {
			t.Fatal(err)
		}
		var rec struct {
			PID int `json:"pid"`
		}
		if err := json.Unmarshal(rawRec, &rec); err != nil || rec.PID <= 0 {
			t.Fatalf("invalid discovery record: %v %s", err, string(rawRec))
		}
		proc, err := os.FindProcess(rec.PID)
		if err != nil {
			t.Fatal(err)
		}
		if err := proc.Signal(os.Interrupt); err != nil {
			t.Fatalf("signal SIGINT to bundled cwm pid %d: %v", rec.PID, err)
		}

		select {
		case wErr := <-shWaitCh:
			if wErr != nil {
				t.Fatalf("start-linux.sh exited with error after SIGINT: %v\noutput:\n%s", wErr, shOut.String())
			}
		case <-time.After(8 * time.Second):
			t.Fatalf("timed out waiting for start-linux.sh to exit after SIGINT\noutput:\n%s", shOut.String())
		}

		// Verify logs/cwm.log was created and is non-empty.
		logPath := filepath.Join(bundleOutDir, "logs", "cwm.log")
		logInfo, err := os.Stat(logPath)
		if err != nil || logInfo.Size() == 0 {
			t.Fatalf("expected non-empty %s, err=%v info=%v", logPath, err, logInfo)
		}
	})
}

func compileDraft202012FromBytes(t *testing.T, raw []byte) (*jv6.Schema, error) {
	t.Helper()
	doc, err := jv6.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	c := jv6.NewCompiler()
	c.DefaultDraft(jv6.Draft2020)
	const memURL = "mem://cwm/dumped-schema.json"
	if err := c.AddResource(memURL, doc); err != nil {
		return nil, err
	}
	return c.Compile(memURL)
}

func allocFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocFreeTCPPort: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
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

type liveCWMProcess struct {
	cmd    *exec.Cmd
	events chan map[string]any
	waitCh chan error
	mu     sync.Mutex
	stderr syncBuffer
	rawOut []string
	seen   []map[string]any
}

func startLiveCWMUp(t *testing.T, env cliTestEnv, workDir string, args ...string) *liveCWMProcess {
	t.Helper()
	cmd := exec.Command(env.binPath, args...)
	cmd.Dir = workDir
	cmd.Env = env.environ()

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	p := &liveCWMProcess{
		cmd:    cmd,
		events: make(chan map[string]any, 64),
		waitCh: make(chan error, 1),
	}
	cmd.Stderr = &p.stderr

	if err := cmd.Start(); err != nil {
		t.Fatalf("start cwm %v: %v", args, err)
	}

	go func() {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			line := sc.Text()
			p.mu.Lock()
			p.rawOut = append(p.rawOut, line)
			p.mu.Unlock()
			var ev map[string]any
			if err := json.Unmarshal([]byte(line), &ev); err == nil {
				p.events <- ev
			}
		}
		p.waitCh <- cmd.Wait()
	}()

	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	})
	return p
}

func (p *liveCWMProcess) waitEvent(t *testing.T, timeout time.Duration, match func(map[string]any) bool) map[string]any {
	t.Helper()
	p.mu.Lock()
	for _, ev := range p.seen {
		if match(ev) {
			p.mu.Unlock()
			return ev
		}
	}
	p.mu.Unlock()

	deadline := time.After(timeout)
	for {
		select {
		case ev := <-p.events:
			p.mu.Lock()
			p.seen = append(p.seen, ev)
			p.mu.Unlock()
			if match(ev) {
				return ev
			}
		case err := <-p.waitCh:
			for {
				select {
				case ev := <-p.events:
					p.mu.Lock()
					p.seen = append(p.seen, ev)
					p.mu.Unlock()
					if match(ev) {
						return ev
					}
				default:
					p.mu.Lock()
					out := strings.Join(p.rawOut, "\n")
					p.mu.Unlock()
					errStr := p.stderr.String()
					t.Fatalf("cwm exited early while waiting for event: err=%v\nstdout:\n%s\nstderr:\n%s", err, out, errStr)
					return nil
				}
			}
		case <-deadline:
			p.mu.Lock()
			out := strings.Join(p.rawOut, "\n")
			p.mu.Unlock()
			errStr := p.stderr.String()
			t.Fatalf("timed out after %s waiting for cwm JSONL event\nstdout:\n%s\nstderr:\n%s", timeout, out, errStr)
			return nil
		}
	}
}

func (p *liveCWMProcess) stopGraceful(t *testing.T) int {
	t.Helper()
	if p.cmd.Process == nil {
		return -1
	}
	_ = p.cmd.Process.Signal(syscall.SIGINT)
	select {
	case err := <-p.waitCh:
		if err == nil {
			return 0
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		t.Fatalf("wait graceful stop: %v", err)
		return -1
	case <-time.After(8 * time.Second):
		_ = p.cmd.Process.Kill()
		t.Fatalf("timed out waiting for cwm graceful stop")
		return -1
	}
}
