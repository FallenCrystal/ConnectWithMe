//go:build !windows

package commands

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestUp_SIGHUPTriggersReload(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("HOME", cfgHome)

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "host.cwmkey")
	code, _, stderr := runCLI(t, "tool", "auth.noise", "keygen", "--name", "SighupHost", "--out", keyPath)
	if code != 0 {
		t.Fatalf("keygen failed: %s", stderr)
	}

	profilePath := filepath.Join(dir, "host.jsonc")
	writeProfile := func(level string) {
		t.Helper()
		content := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": {
    "console": { "level": %q },
    "admin_ipc": { "enabled": false }
  },
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": { "key_file": "./host.cwmkey" }
      }
    }
  ]
}
`, level)
		if err := os.WriteFile(profilePath, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeProfile("info")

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

	// Update console level and send SIGHUP to self.
	writeProfile("debug")
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		cancel()
		<-done
		t.Fatalf("send SIGHUP: %v", err)
	}

	if !waitForOut(`"reason":"sighup"`, 5*time.Second) {
		cancel()
		<-done
		t.Fatalf("expected config.reloaded event with reason=sighup; stdout=%s\nstderr=%s", outBuf.String(), errBuf.String())
	}

	cancel()
	if exitCode := <-done; exitCode != 0 {
		t.Fatalf("cwm up exit=%d, stderr=%s", exitCode, errBuf.String())
	}
}
