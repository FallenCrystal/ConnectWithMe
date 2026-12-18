package config_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/templates"

	_ "ConnectWithMe/plugins/standard"
)

func TestRuntimeReloadDefaultsAndSchema(t *testing.T) {
	rc := config.DefaultRuntimeConfig()
	if rc.Reload.Watch {
		t.Fatal("default Reload.Watch should be false")
	}
	if rc.Reload.WatchInterval.AsDuration() != 2*time.Second {
		t.Fatalf("default WatchInterval = %v, want 2s", rc.Reload.WatchInterval.AsDuration())
	}
	if rc.Reload.Debounce.AsDuration() != 500*time.Millisecond {
		t.Fatalf("default Debounce = %v, want 500ms", rc.Reload.Debounce.AsDuration())
	}

	// Verify Draft 2020-12 JSON Schema generation includes runtime.reload fields.
	var inputs []schema.PluginSchemaInput
	for _, ps := range registry.Default().All() {
		in := schema.PluginSchemaInput{
			Type:         ps.Type,
			Category:     string(ps.Category),
			Summary:      ps.Summary,
			ConfigSample: ps.NewConfig(),
		}
		for _, cs := range ps.Connectors {
			in.Connectors = append(in.Connectors, schema.ConnectorSchemaInput{
				HandlerType:  cs.HandlerType,
				DialSpec:     cs.NewDialSpec(),
				LocalOptions: cs.NewLocalOptions(),
			})
		}
		inputs = append(inputs, in)
	}
	bundle, err := schema.GenerateSchemas(&config.RootConfig{}, inputs)
	if err != nil {
		t.Fatalf("GenerateSchemas: %v", err)
	}
	strictJSON, err := bundle.StrictJSON()
	if err != nil {
		t.Fatalf("StrictJSON: %v", err)
	}
	for _, key := range []string{`"reload"`, `"watch"`, `"watch_interval"`, `"debounce"`} {
		if !strings.Contains(string(strictJSON), key) {
			t.Errorf("Strict JSON schema missing key %s", key)
		}
	}
}

func TestStage7ReloadValidationBounds(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "node.cwmkey")
	if err := os.WriteFile(keyPath, []byte(`{"name":"n","public_key":"base64:AAAA","private_key":"base64:AAAA"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	writeProfile := func(name, reloadBlock string) string {
		p := filepath.Join(dir, name)
		content := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": {
    "reload": ` + reloadBlock + `
  },
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": { "key_file": "node.cwmkey" }
      }
    }
  ]
}`
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	load := func(p string) (*config.LoadResult, error) {
		return config.Load(config.LoadOptions{
			ProfilePath: p,
			BuiltinFS:   templates.FS,
			Registry:    registry.Default(),
		})
	}

	// Too small watch_interval (< 200ms) -> rejected
	if _, err := load(writeProfile("bad_interval.jsonc", `{"watch": true, "watch_interval": "100ms"}`)); err == nil {
		t.Fatal("expected Stage 7 error for watch_interval < 200ms")
	}

	// Too small debounce (< 50ms) -> rejected
	if _, err := load(writeProfile("bad_debounce.jsonc", `{"watch": true, "debounce": "20ms"}`)); err == nil {
		t.Fatal("expected Stage 7 error for debounce < 50ms")
	}

	// Exact lower bounds (200ms, 50ms) -> accepted
	res, err := load(writeProfile("ok_bounds.jsonc", `{"watch": true, "watch_interval": "200ms", "debounce": "50ms"}`))
	if err != nil {
		t.Fatalf("expected valid bounds to load, got: %v", err)
	}
	if !res.Root.Runtime.Reload.Watch ||
		res.Root.Runtime.Reload.WatchInterval.AsDuration() != 200*time.Millisecond ||
		res.Root.Runtime.Reload.Debounce.AsDuration() != 50*time.Millisecond {
		t.Fatalf("unexpected decoded Reload config: %+v", res.Root.Runtime.Reload)
	}
}

func TestLoadResultLoadedFilesAndWatchFiles(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.jsonc")
	profilePath := filepath.Join(dir, "profile.jsonc")
	paramFilePath := filepath.Join(dir, "vars.env")
	peersPath := filepath.Join(dir, "peers.jsonc")
	keyPath := filepath.Join(dir, "node.cwmkey")
	logPath := filepath.Join(dir, "app.log")

	if err := os.WriteFile(keyPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(peersPath, []byte(`[]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paramFilePath, []byte("NET_NAME=main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(basePath, []byte(`{
  "schema_version": "cwm.config/v1",
  "kind": "template",
  "params": {
    "NET_NAME": { "type": "string", "default": "fallback" }
  },
  "runtime": {
    "log_file": { "path": "app.log" }
  }
}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profilePath, []byte(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "extends": ["base.jsonc"],
  "networks": [
    {
      "id": "${param.NET_NAME}",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": "node.cwmkey",
          "authorized_peers_file": "peers.jsonc"
        }
      }
    }
  ]
}`), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := config.Load(config.LoadOptions{
		ProfilePath: profilePath,
		ParamFile:   paramFilePath,
		BuiltinFS:   templates.FS,
		Registry:    registry.Default(),
	})
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}

	for _, want := range []string{profilePath, basePath, paramFilePath} {
		if !slices.Contains(res.LoadedFiles, want) {
			t.Errorf("LoadedFiles = %v, missing %q", res.LoadedFiles, want)
		}
	}

	watchFiles := res.WatchFiles()
	for _, want := range []string{profilePath, basePath, paramFilePath, keyPath, peersPath} {
		if !slices.Contains(watchFiles, want) {
			t.Errorf("WatchFiles = %v, missing %q", watchFiles, want)
		}
	}
	if slices.Contains(watchFiles, logPath) {
		t.Errorf("WatchFiles must exclude runtime.log_file.path (%q), got %v", logPath, watchFiles)
	}
	for _, f := range watchFiles {
		if strings.HasPrefix(f, "builtin:") {
			t.Errorf("WatchFiles must exclude builtin:* paths, got %q", f)
		}
	}
	if !slices.IsSorted(watchFiles) {
		t.Errorf("WatchFiles must be sorted, got %v", watchFiles)
	}
}
