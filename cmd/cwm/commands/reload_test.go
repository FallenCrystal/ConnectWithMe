package commands

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ConnectWithMe/cmd/cwm/adminipc"
	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/templates"
	"github.com/spf13/cobra"
)

func TestMousetrapDisabledAndAppOptionsBranding(t *testing.T) {
	if cobra.MousetrapHelpText != "" {
		t.Fatalf("cobra.MousetrapHelpText = %q, want empty string", cobra.MousetrapHelpText)
	}

	customRan := false
	extra := &cobra.Command{
		Use:   "custom-ping",
		Short: "custom subcommand",
		RunE: func(cmd *cobra.Command, _ []string) error {
			customRan = true
			fmt.Fprintln(cmd.OutOrStdout(), "pong")
			return nil
		},
	}

	app := AppOptions{
		Use:           "mytool",
		Short:         "My custom wrapper",
		Version:       "9.9.9-custom",
		ExtraCommands: []*cobra.Command{extra},
	}

	var outBuf, errBuf bytes.Buffer
	code := ExecuteWithOptions(app, []string{"custom-ping"}, strings.NewReader(""), &outBuf, &errBuf)
	if code != 0 || !customRan || strings.TrimSpace(outBuf.String()) != "pong" {
		t.Fatalf("extra command failed: code=%d ran=%v out=%q err=%q", code, customRan, outBuf.String(), errBuf.String())
	}

	outBuf.Reset()
	errBuf.Reset()
	code = ExecuteWithOptions(app, []string{"--format", "json", "version"}, strings.NewReader(""), &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("custom version failed: code=%d err=%s", code, errBuf.String())
	}
	var ver struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(outBuf.Bytes(), &ver); err != nil {
		t.Fatalf("unmarshal version: %v", err)
	}
	if ver.Version != "9.9.9-custom" {
		t.Fatalf("version = %q, want 9.9.9-custom", ver.Version)
	}

	outBuf.Reset()
	errBuf.Reset()
	code = ExecuteWithOptions(app, nil, strings.NewReader(""), &outBuf, &errBuf)
	if code != 2 || !strings.Contains(errBuf.String(), "用法: mytool") || !strings.Contains(errBuf.String(), "reload") {
		t.Fatalf("custom usage unexpected: code=%d stderr=%s", code, errBuf.String())
	}
}

func TestReloadCLI_NoInstanceReturnsExit1(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("HOME", cfgHome)

	code, _, stderr := runCLI(t, "reload")
	if code != 1 {
		t.Fatalf("cwm reload with no instances exit=%d, want 1; stderr=%s", code, stderr)
	}

	code, stdout, _ := runCLI(t, "--format", "json", "reload")
	if code != 1 || !strings.Contains(stdout, `"error"`) {
		t.Fatalf("cwm reload --format json with no instances exit=%d, stdout=%s", code, stdout)
	}
}

func TestUpAndReload_IPC_Invalid422ZeroDisruption_LogLevel_FileWatch(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("HOME", cfgHome)

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "host.cwmkey")
	code, _, stderr := runCLI(t, "tool", "auth.noise", "keygen", "--name", "ReloadHost", "--out", keyPath)
	if code != 0 {
		t.Fatalf("keygen failed: %s", stderr)
	}

	peersPath := filepath.Join(dir, "peers.jsonc")
	if err := os.WriteFile(peersPath, []byte(`[]`), 0o644); err != nil {
		t.Fatal(err)
	}

	profilePath := filepath.Join(dir, "host.jsonc")
	writeProfile := func(consoleLevel string, watch bool) {
		t.Helper()
		content := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "profile_meta": { "name": "Reload E2E Host" },
  "runtime": {
    "console": { "level": %q, "format": "json" },
    "admin_ipc": { "enabled": true },
    "reload": {
      "watch": %t,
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
}
`, consoleLevel, watch)
		if err := os.WriteFile(profilePath, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeProfile("info", true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var outBuf, errBuf syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- ExecuteArgsContext(ctx, []string{"--format", "json", "up", "--profile", profilePath}, strings.NewReader(""), &outBuf, &errBuf)
	}()

	waitForOut := func(substr string, timeout time.Duration) bool {
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			if strings.Contains(outBuf.String(), substr) {
				return true
			}
			time.Sleep(25 * time.Millisecond)
		}
		return false
	}

	if !waitForOut(`"engine.started"`, 5*time.Second) {
		cancel()
		<-done
		t.Fatalf("timed out waiting for engine.started; stdout=%s stderr=%s", outBuf.String(), errBuf.String())
	}

	pidStr := fmt.Sprintf("%d", os.Getpid())

	// 1. Trigger valid reload via `cwm reload --pid <pid> --format json` -> exit 0 + ReloadResponse
	writeProfile("debug", true)
	code, reloadOut, reloadErr := runCLI(t, "--format", "json", "reload", "--pid", pidStr)
	if code != 0 {
		cancel()
		<-done
		t.Fatalf("cwm reload (valid) exit=%d, stderr=%s, stdout=%s", code, reloadErr, reloadOut)
	}
	var resp adminipc.ReloadResponse
	if err := json.Unmarshal([]byte(reloadOut), &resp); err != nil {
		cancel()
		<-done
		t.Fatalf("unmarshal ReloadResponse: %v\n%s", err, reloadOut)
	}
	if resp.Summary.Generation < 1 || resp.Summary.Reason != "ipc" || !resp.Summary.LogLevelChanged {
		cancel()
		<-done
		t.Fatalf("unexpected ReloadResponse summary: %+v", resp.Summary)
	}

	// 2. Write invalid JSONC -> `cwm reload` must return exit 2 with diagnostics while instance stays healthy!
	if err := os.WriteFile(profilePath, []byte(`{ "schema_version": "cwm.config/v1", "kind": "profile", "networks": [ INVALID`), 0o644); err != nil {
		t.Fatal(err)
	}
	code, badOut, badErr := runCLI(t, "reload", "--pid", pidStr)
	if code != 2 {
		cancel()
		<-done
		t.Fatalf("cwm reload (invalid JSONC) exit=%d, want 2; stdout=%s stderr=%s", code, badOut, badErr)
	}
	if !strings.Contains(badErr, "host.jsonc") {
		cancel()
		<-done
		t.Fatalf("expected file diagnostic in stderr, got:\n%s", badErr)
	}

	// Verify instance is still alive and serving status after rejected reload.
	code, statusOut, statusErr := runCLI(t, "--format", "json", "status", "--pid", pidStr)
	if code != 0 || !strings.Contains(statusOut, "ReloadHost") {
		cancel()
		<-done
		t.Fatalf("instance should remain healthy after 422 reload: code=%d err=%s out=%s", code, statusErr, statusOut)
	}

	// 3. Restore valid profile with console level "warn" and let ConfigWatcher auto-reload on file change!
	writeProfile("warn", true)
	if !waitForOut(`"reason":"watch"`, 4*time.Second) {
		cancel()
		<-done
		t.Fatalf("expected ConfigWatcher to trigger automatic reload (reason=watch); stdout=%s\nstderr=%s", outBuf.String(), errBuf.String())
	}

	// 4. Unknown --pid returns exit 2.
	if code, _, _ := runCLI(t, "reload", "--pid", "99999999"); code != 2 {
		cancel()
		<-done
		t.Fatalf("reload unknown --pid exit=%d, want 2", code)
	}

	cancel()
	if exitCode := <-done; exitCode != 0 {
		t.Fatalf("cwm up graceful shutdown exit=%d, stderr=%s", exitCode, errBuf.String())
	}
}

func TestLiveReloader_BeginShutdownCancelsInFlightBackgroundReloadAndUnblocksQueuedIPC(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "host.cwmkey")
	code, _, stderr := runCLI(t, "tool", "auth.noise", "keygen", "--name", "ShutdownHost", "--out", keyPath)
	if code != 0 {
		t.Fatalf("keygen failed: %s", stderr)
	}
	profilePath := filepath.Join(dir, "host.jsonc")
	if err := os.WriteFile(profilePath, []byte(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [
    {
      "id": "main",
      "auth": { "type": "auth.noise", "config": { "key_file": "./host.cwmkey" } }
    }
  ]
}`), 0o644); err != nil {
		t.Fatal(err)
	}

	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()
	workerCtx, cancelWorker := context.WithCancel(runCtx)
	defer cancelWorker()

	enteredSlowReload := make(chan struct{})
	reloader := &liveReloader{
		loadOpts: config.LoadOptions{
			ProfilePath: profilePath,
			EnvLookup:   os.LookupEnv,
			BuiltinFS:   templates.FS,
			Registry:    registry.Default(),
		},
		runCtx:       runCtx,
		cancelWorker: cancelWorker,
		triggerCh:    make(chan string, 1),
		reloadEngineFn: func(ctx context.Context, _ *config.LoadResult, _ string) (contract.ConfigReloadedEvent, error) {
			close(enteredSlowReload)
			<-ctx.Done()
			return contract.ConfigReloadedEvent{}, ctx.Err()
		},
	}

	// Simulate background worker executing a slow reload holding execMu.
	bgDone := make(chan error, 1)
	go func() {
		reloadCtx, cancel := context.WithTimeout(workerCtx, 15*time.Second)
		defer cancel()
		_, err := reloader.Reload(reloadCtx, "watch")
		bgDone <- err
	}()

	<-enteredSlowReload

	// Simulate an IPC POST /v1/reload arriving and blocking on r.execMu.Lock().
	ipcDone := make(chan error, 1)
	go func() {
		_, err := reloader.Reload(context.Background(), "ipc")
		ipcDone <- err
	}()
	time.Sleep(40 * time.Millisecond)

	// BeginShutdown() MUST cancel workerCtx immediately so both background reload and queued IPC unblock promptly!
	start := time.Now()
	reloader.BeginShutdown()

	select {
	case err := <-bgDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("background reload err = %v, want context.Canceled", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("BeginShutdown did not cancel in-flight background reload promptly")
	}

	select {
	case err := <-ipcDone:
		if !errors.Is(err, adminipc.ErrReloadConflict) {
			t.Fatalf("queued IPC reload err = %v, want adminipc.ErrReloadConflict", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("queued IPC reload did not unblock promptly after BeginShutdown")
	}

	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("BeginShutdown unblocking took %v, expected < 500ms", elapsed)
	}
}
