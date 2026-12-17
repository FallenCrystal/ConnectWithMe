package config_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/registry"
	"github.com/tailscale/hujson"
)

func buildChallengerRegistry(t *testing.T) *registry.Registry {
	t.Helper()
	reg := registry.New()

	if err := reg.RegisterErr(contract.PluginSpec{
		Type:         "outbound.mock_direct",
		Category:     contract.CategoryOutbound,
		SlotDefault:  true,
		OutboundCaps: contract.OutboundCaps{Stream: true, Packet: true},
		NewConfig:    func() any { return &mockDirectCfg{} },
		NewPlugin:    func() contract.Plugin { return mockPlugin{"outbound.mock_direct"} },
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.RegisterErr(contract.PluginSpec{
		Type:         "outbound.mock_socks5",
		Category:     contract.CategoryOutbound,
		OutboundCaps: contract.OutboundCaps{Stream: true, Packet: true},
		NewConfig:    func() any { return &mockRelayOutboundCfg{} },
		NewPlugin:    func() contract.Plugin { return mockPlugin{"outbound.mock_socks5"} },
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.RegisterErr(contract.PluginSpec{
		Type:      "auth.mock",
		Category:  contract.CategoryAuth,
		NewConfig: func() any { return &mockAuthCfg{} },
		NewPlugin: func() contract.Plugin { return mockPlugin{"auth.mock"} },
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.RegisterErr(contract.PluginSpec{
		Type:        "mux.mock",
		Category:    contract.CategoryMux,
		SlotDefault: true,
		NewConfig:   func() any { return &mockMuxCfg{MaxStreamFramePayload: 16384} },
		NewPlugin:   func() contract.Plugin { return mockPlugin{"mux.mock"} },
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.RegisterErr(contract.PluginSpec{
		Type:        "path.mock",
		Category:    contract.CategoryPathPolicy,
		SlotDefault: true,
		NewConfig:   func() any { return &contract.EmptyConfig{} },
		NewPlugin:   func() contract.Plugin { return mockPlugin{"path.mock"} },
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.RegisterErr(contract.PluginSpec{
		Type:                 "transport.mock_tcp",
		Category:             contract.CategoryTransport,
		LinkKinds:            contract.LinkKindStream,
		RequiredOutboundCaps: contract.OutboundCaps{Stream: true},
		NewConfig:            func() any { return &mockTCPCfg{} },
		NewPlugin:            func() contract.Plugin { return mockPlugin{"transport.mock_tcp"} },
		Connectors: []contract.ConnectorSpec{
			{
				HandlerType:     "transport.mock_tcp",
				NewDialSpec:     func() any { return &mockTCPDialSpec{} },
				NewLocalOptions: func() any { return &mockTCPLocalOpts{NoDelay: true} },
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.RegisterErr(contract.PluginSpec{
		Type:      "decorator.mock_proxy",
		Category:  contract.CategoryDecorator,
		LinkKinds: contract.LinkKindStream,
		NewConfig: func() any { return &mockProxyDecCfg{RequireHdr: true} },
		NewPlugin: func() contract.Plugin { return mockPlugin{"decorator.mock_proxy"} },
	}); err != nil {
		t.Fatal(err)
	}
	return reg
}

func TestChallenger_ExtendsDeepMergeNullDeletionAndRelativeFilePath(t *testing.T) {
	reg := buildChallengerRegistry(t)
	dir := t.TempDir()

	basePath := filepath.Join(dir, "base.template.jsonc")
	baseJSONC := `{
		"schema_version": "cwm.config/v1",
		"kind": "template",
		"networks": [
			{
				"id": "main",
				"mux": { "type": "mux.mock", "config": { "max_stream_frame_payload": 2048 } },
				"auth": {
					"type": "auth.mock",
					"config": {
						"key_file": "./from_template.cwmkey",
						"token": "tmpl-secret"
					}
				},
				"inbounds": [
					{
						"id": "in1",
						"transport": { "type": "transport.mock_tcp", "config": { "listen": "127.0.0.1:7001" } },
						"decorators": [
							{ "id": "d1", "type": "decorator.mock_proxy", "config": { "trusted_cidrs": ["127.0.0.0/8"], "require_header": true } }
						],
						"tags": ["base-tag"]
					}
				]
			}
		]
	}`
	if err := os.WriteFile(basePath, []byte(baseJSONC), 0644); err != nil {
		t.Fatal(err)
	}

	profilePath := filepath.Join(dir, "profile.jsonc")
	profileJSONC := `{
		"schema_version": "cwm.config/v1",
		"kind": "profile",
		"extends": ["./base.template.jsonc"],
		"networks": [
			{
				"id": "main",
				"mux": null, // delete explicit mux -> Stage 4 should materialize default
				"auth": {
					"config": {
						"token": null // delete token
					}
				},
				"inbounds": [
					{
						"id": "in1",
						"transport": { "config": { "listen": "127.0.0.1:8001" } },
						"decorators": [
							{ "id": "d1", "config": { "require_header": false } }
						],
						"tags": ["profile-tag"] // non-ID array replaces base
					}
				]
			}
		]
	}`
	if err := os.WriteFile(profilePath, []byte(profileJSONC), 0644); err != nil {
		t.Fatal(err)
	}

	res, err := config.Load(config.LoadOptions{
		ProfilePath: profilePath,
		Registry:    reg,
	})
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	// Null deletion on mux should have caused Stage 4 default materialization (16384 instead of 2048).
	muxCfg := res.Networks[0].Mux.Config.(*mockMuxCfg)
	if muxCfg.MaxStreamFramePayload != 16384 {
		t.Fatalf("mux.MaxStreamFramePayload = %d, want 16384 (default after null deletion)", muxCfg.MaxStreamFramePayload)
	}

	// Null deletion on auth.config.token.
	authCfg := res.Networks[0].Auth.Config.(*mockAuthCfg)
	if authCfg.Token != "" {
		t.Fatalf("auth.Token = %q, want empty after null deletion", authCfg.Token)
	}

	// Deeply nested override in merge-by-ID inbounds -> decorators.
	inb := res.Networks[0].Inbounds[0]
	if inb.Transport.Config.(*mockTCPCfg).Listen != "127.0.0.1:8001" {
		t.Fatalf("listen = %q, want 127.0.0.1:8001", inb.Transport.Config.(*mockTCPCfg).Listen)
	}
	decCfg := inb.Decorators[0].Config.(*mockProxyDecCfg)
	if decCfg.RequireHdr {
		t.Fatalf("require_header = true, want false")
	}
	if len(inb.Mount.Tags) != 1 || inb.Mount.Tags[0] != "profile-tag" {
		t.Fatalf("tags = %v, want [profile-tag]", inb.Mount.Tags)
	}

	// Relative FilePath from template should emit a warning, whereas profile-originated FilePath should not.
	if len(res.Warnings) == 0 {
		t.Fatalf("expected relative FilePath warning for template-inherited key_file")
	}
	foundWarn := false
	for _, w := range res.Warnings {
		if strings.Contains(w.JSONPointer, "key_file") && strings.HasSuffix(w.File, "base.template.jsonc") {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("expected warning pointing to base.template.jsonc key_file, got %+v", res.Warnings)
	}
}

func TestChallenger_CircularExtends(t *testing.T) {
	reg := buildChallengerRegistry(t)
	dir := t.TempDir()

	aPath := filepath.Join(dir, "a.template.jsonc")
	bPath := filepath.Join(dir, "b.template.jsonc")
	pPath := filepath.Join(dir, "profile.jsonc")

	if err := os.WriteFile(aPath, []byte(`{"schema_version":"cwm.config/v1","kind":"template","extends":["./b.template.jsonc"]}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bPath, []byte(`{"schema_version":"cwm.config/v1","kind":"template","extends":["./a.template.jsonc"]}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pPath, []byte(`{"schema_version":"cwm.config/v1","kind":"profile","extends":["./a.template.jsonc"],"networks":[]}`), 0644); err != nil {
		t.Fatal(err)
	}

	_, err := config.Load(config.LoadOptions{ProfilePath: pPath, Registry: reg})
	if !errors.Is(err, config.ErrCircularExtends) {
		t.Fatalf("expected ErrCircularExtends, got %v", err)
	}
}

func TestChallenger_MultiBraceInterpolationWithLiteralBraces(t *testing.T) {
	reg := buildChallengerRegistry(t)
	dir := t.TempDir()
	pPath := filepath.Join(dir, "profile.jsonc")

	// Multi-brace string containing ${param.x} plus literal {tag} (and ends with '}').
	profile := `{
		"schema_version": "cwm.config/v1",
		"kind": "profile",
		"params": {
			"host": { "type": "string", "default": "alpha" },
			"port": { "type": "integer", "default": 9000 }
		},
		"profile_meta": {
			"name": "${param.host} {tag}",
			"description": "${param.port} {tag}"
		},
		"networks": [
			{
				"id": "main",
				"auth": { "type": "auth.mock", "config": { "key_file": "./k.cwmkey" } }
			}
		]
	}`
	if err := os.WriteFile(pPath, []byte(profile), 0644); err != nil {
		t.Fatal(err)
	}

	res, err := config.Load(config.LoadOptions{ProfilePath: pPath, Registry: reg})
	if err != nil {
		t.Fatalf("Load failed on multi-brace string with literal {}: %v", err)
	}
	if res.Root.ProfileMeta == nil || res.Root.ProfileMeta.Name != "alpha {tag}" {
		t.Fatalf("ProfileMeta.Name = %q, want %q", res.Root.ProfileMeta.Name, "alpha {tag}")
	}
	if res.Root.ProfileMeta.Description != "9000 {tag}" {
		t.Fatalf("ProfileMeta.Description = %q, want %q", res.Root.ProfileMeta.Description, "9000 {tag}")
	}
}

func TestChallenger_SecretRedactionInDisabledEnvelopesAndNetworks(t *testing.T) {
	reg := buildChallengerRegistry(t)
	dir := t.TempDir()
	pPath := filepath.Join(dir, "profile.jsonc")

	profile := `{
		"schema_version": "cwm.config/v1",
		"kind": "profile",
		"networks": [
			{
				"id": "active_net",
				"auth": { "type": "auth.mock", "config": { "key_file": "./k.cwmkey", "token": "active-secret" } },
				"outbounds": [
					{ "id": "direct", "type": "outbound.mock_direct" },
					{ "id": "disabled_socks", "enabled": false, "type": "outbound.mock_socks5", "config": { "upstream": "direct", "password": "disabled-outbound-secret" } }
				]
			},
			{
				"id": "disabled_net",
				"enabled": false,
				"auth": { "type": "auth.mock", "config": { "key_file": "./k2.cwmkey", "token": "disabled-net-secret" } }
			}
		]
	}`
	if err := os.WriteFile(pPath, []byte(profile), 0644); err != nil {
		t.Fatal(err)
	}

	res, err := config.Load(config.LoadOptions{ProfilePath: pPath, Registry: reg})
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	redacted, err := res.PrintResolved(false)
	if err != nil {
		t.Fatalf("PrintResolved(false) failed: %v", err)
	}
	s := string(redacted)
	if strings.Contains(s, "active-secret") {
		t.Fatalf("active-secret leaked in PrintResolved(false):\n%s", s)
	}
	if strings.Contains(s, "disabled-outbound-secret") {
		t.Fatalf("disabled-outbound-secret leaked in PrintResolved(false):\n%s", s)
	}
	if strings.Contains(s, "disabled-net-secret") {
		t.Fatalf("disabled-net-secret leaked in PrintResolved(false):\n%s", s)
	}

	unredacted, err := res.PrintResolved(true)
	if err != nil {
		t.Fatalf("PrintResolved(true) failed: %v", err)
	}
	if !strings.Contains(string(unredacted), "disabled-outbound-secret") {
		t.Fatalf("PrintResolved(true) should show secrets")
	}
}

func TestChallenger_PatchJSONCPreservesCommentsAndValidJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "host.jsonc")
	orig := `{
  // Top-level comment
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [
    {
      "id": "main",
      /* inline auth block comment */
      "auth": {
        "type": "auth.mock",
        "config": {
          "key_file": "./host.cwmkey", // trailing comment
          "items": [
            {"name": "alice"}, // trailing comma
          ],
        },
      },
    },
  ],
}
`
	if err := os.WriteFile(path, []byte(orig), 0644); err != nil {
		t.Fatal(err)
	}

	patch := `[{"op":"add","path":"/networks/0/auth/config/items/-","value":{"name":"bob"}}]`
	if err := config.PatchJSONC(path, []byte(patch)); err != nil {
		t.Fatalf("PatchJSONC failed: %v", err)
	}

	patchedBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	patched := string(patchedBytes)
	if !strings.Contains(patched, "// Top-level comment") || !strings.Contains(patched, "/* inline auth block comment */") {
		t.Fatalf("comments were lost after PatchJSONC:\n%s", patched)
	}
	if !strings.Contains(patched, `"bob"`) {
		t.Fatalf("patched value missing:\n%s", patched)
	}

	// Ensure result standardizes to valid JSON and parses back.
	std, err := hujson.Standardize(patchedBytes)
	if err != nil {
		t.Fatalf("Standardize patched JSONC failed: %v\n%s", err, patched)
	}
	var v map[string]any
	if err := json.Unmarshal(std, &v); err != nil {
		t.Fatalf("Unmarshal standardized patched JSON failed: %v\n%s", err, string(std))
	}
}
