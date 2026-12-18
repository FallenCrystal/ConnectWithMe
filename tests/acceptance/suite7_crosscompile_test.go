package acceptance_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("failed to locate repository root (go.mod) from %s", dir)
		}
		dir = parent
	}
}

func TestSuite7_CrossCompilation(t *testing.T) {
	repoRoot := findRepoRoot(t)
	outDir := t.TempDir()

	targets := []struct {
		goos   string
		goarch string
		ext    string
	}{
		{goos: "linux", goarch: "amd64"},
		{goos: "linux", goarch: "arm64"},
		{goos: "windows", goarch: "amd64", ext: ".exe"},
		{goos: "windows", goarch: "arm64", ext: ".exe"},
		{goos: "darwin", goarch: "amd64"},
		{goos: "darwin", goarch: "arm64"},
	}

	for _, tc := range targets {
		tc := tc
		name := tc.goos + "/" + tc.goarch
		t.Run(name, func(t *testing.T) {
			outName := "cwm-" + tc.goos + "-" + tc.goarch + tc.ext
			outPath := filepath.Join(outDir, outName)

			cmd := exec.Command("go", "build", "-o", outPath, "./cmd/cwm")
			cmd.Dir = repoRoot
			cmd.Env = append(os.Environ(),
				"CGO_ENABLED=0",
				"GOOS="+tc.goos,
				"GOARCH="+tc.goarch,
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("go build for %s (CGO_ENABLED=0) failed: %v\n%s", name, err, string(out))
			}

			info, err := os.Stat(outPath)
			if err != nil {
				t.Fatalf("stat built binary %s: %v", outPath, err)
			}
			if !info.Mode().IsRegular() || info.Size() == 0 {
				t.Fatalf("expected non-empty regular binary at %s, got mode=%v size=%d", outPath, info.Mode(), info.Size())
			}
		})
	}
}
