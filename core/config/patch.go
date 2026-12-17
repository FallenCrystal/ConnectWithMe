package config

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/tailscale/hujson"
)

// PatchJSONC applies an RFC 6902 JSON Patch (in JSON or HuJSON format) to the
// JSONC file at path while preserving comments and formatting.
func PatchJSONC(path string, patchJSON []byte) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("config: read %s: %w", path, err)
	}
	info, err := os.Stat(path)
	mode := os.FileMode(0644)
	if err == nil {
		mode = info.Mode().Perm()
	}

	val, err := hujson.Parse(raw)
	if err != nil {
		return fmt.Errorf("config: parse %s: %w", path, err)
	}
	if err := val.Patch(patchJSON); err != nil {
		return fmt.Errorf("config: patch %s: %w", path, err)
	}
	val.Format()
	out := val.Pack()

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".cwm-patch-*")
	if err != nil {
		return fmt.Errorf("config: create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(out); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("config: write patched %s: %w", path, err)
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("config: chmod patched %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("config: close patched %s: %w", path, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("config: replace %s: %w", path, err)
	}
	cleanup = false
	return nil
}
