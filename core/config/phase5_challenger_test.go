package config_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
)

type bundleMockOutboundWithFile struct {
	KeyFile schema.FilePath `json:"key_file,omitempty" jsonschema:"description=Outbound key file"`
}

type bundleMockServiceWithFile struct {
	AssetFile schema.FilePath `json:"asset_file,omitempty" jsonschema:"description=Service asset file"`
}

type bundleMockCodecWithFile struct {
	DictFile schema.FilePath `json:"dict_file,omitempty" jsonschema:"description=Codec dictionary file"`
}

type bundleMockAuthWithMapFiles struct {
	KeyFile schema.FilePath            `json:"key_file" jsonschema:"required,description=Key file"`
	Extras  map[string]schema.FilePath `json:"extras,omitempty" jsonschema:"description=Extra file paths keyed by arbitrary names"`
}

type bundleMockDialOptsWithFile struct {
	contract.CommonLocalOptions
	CAFile schema.FilePath `json:"ca_file,omitempty" jsonschema:"description=CA file"`
}

func buildBundleChallengerRegistry(t *testing.T) *registry.Registry {
	t.Helper()
	reg := registry.New()

	mustReg := func(spec contract.PluginSpec) {
		t.Helper()
		if err := reg.RegisterErr(spec); err != nil {
			t.Fatalf("RegisterErr(%s): %v", spec.Type, err)
		}
	}

	mustReg(contract.PluginSpec{
		Type:         "outbound.mock_direct",
		Category:     contract.CategoryOutbound,
		SlotDefault:  true,
		OutboundCaps: contract.OutboundCaps{Stream: true, Packet: true},
		NewConfig:    func() any { return &bundleMockOutboundWithFile{} },
		NewPlugin:    func() contract.Plugin { return mockPlugin{"outbound.mock_direct"} },
	})
	mustReg(contract.PluginSpec{
		Type:      "auth.mock_map",
		Category:  contract.CategoryAuth,
		NewConfig: func() any { return &bundleMockAuthWithMapFiles{} },
		NewPlugin: func() contract.Plugin { return mockPlugin{"auth.mock_map"} },
	})
	mustReg(contract.PluginSpec{
		Type:        "mux.mock",
		Category:    contract.CategoryMux,
		SlotDefault: true,
		NewConfig:   func() any { return &mockMuxCfg{MaxStreamFramePayload: 16384} },
		NewPlugin:   func() contract.Plugin { return mockPlugin{"mux.mock"} },
	})
	mustReg(contract.PluginSpec{
		Type:        "path.mock",
		Category:    contract.CategoryPathPolicy,
		SlotDefault: true,
		NewConfig:   func() any { return &contract.EmptyConfig{} },
		NewPlugin:   func() contract.Plugin { return mockPlugin{"path.mock"} },
	})
	mustReg(contract.PluginSpec{
		Type:                 "transport.mock_asset",
		Category:             contract.CategoryTransport,
		LinkKinds:            contract.LinkKindStream,
		RequiredOutboundCaps: contract.OutboundCaps{Stream: true},
		NewConfig:            func() any { return &mockTCPCfg{} },
		NewPlugin:            func() contract.Plugin { return mockPlugin{"transport.mock_asset"} },
		Connectors: []contract.ConnectorSpec{
			{
				HandlerType:     "transport.mock_asset",
				NewDialSpec:     func() any { return &mockAssetDialSpec{} },
				NewLocalOptions: func() any { return &bundleMockDialOptsWithFile{} },
			},
		},
	})
	mustReg(contract.PluginSpec{
		Type:      "decorator.mock_tls_file",
		Category:  contract.CategoryDecorator,
		LinkKinds: contract.LinkKindStream,
		NewConfig: func() any { return &mockTLSDecCfgWithFiles{} },
		NewPlugin: func() contract.Plugin { return mockPlugin{"decorator.mock_tls_file"} },
	})
	mustReg(contract.PluginSpec{
		Type:      "discovery.mock_static",
		Category:  contract.CategoryDiscovery,
		NewConfig: func() any { return &mockStaticDiscoveryCfg{} },
		NewPlugin: func() contract.Plugin { return mockPlugin{"discovery.mock_static"} },
	})
	mustReg(contract.PluginSpec{
		Type:      "service.mock_file",
		Category:  contract.CategoryService,
		NewConfig: func() any { return &bundleMockServiceWithFile{} },
		NewPlugin: func() contract.Plugin { return mockPlugin{"service.mock_file"} },
	})
	mustReg(contract.PluginSpec{
		Type:      "codec.mock_file",
		Category:  contract.CategoryCodec,
		NewConfig: func() any { return &bundleMockCodecWithFile{} },
		NewPlugin: func() contract.Plugin { return mockPlugin{"codec.mock_file"} },
	})
	return reg
}

func TestChallenger_CollectFilePaths_DisabledArraysAndJSONPointerSpecialChars(t *testing.T) {
	reg := buildBundleChallengerRegistry(t)
	dir := t.TempDir()

	profilePath := filepath.Join(dir, "profile.jsonc")
	profile := `{
		"$schema": "./cwm.schema.json",
		"schema_version": "cwm.config/v1",
		"kind": "profile",
		"params": {
			"key_name": { "type": "string", "default": "main.cwmkey" }
		},
		"runtime": {
			"log_file": { "path": "./logs/runtime.log" }
		},
		"networks": [
			{
				"id": "net_disabled",
				"enabled": false,
				"auth": {
					"type": "auth.mock_map",
					"config": { "key_file": "./disabled/net0.cwmkey" }
				}
			},
			{
				"id": "net_enabled",
				"default_outbound": "ob_en",
				"auth": {
					"type": "auth.mock_map",
					"config": {
						"key_file": "./keys/${param.key_name}",
						"extras": {
							"a/b": "./extras/slash.pem",
							"c~d": "./extras/tilde.pem",
							"~1/0": "./extras/combo.pem"
						}
					}
				},
				"outbounds": [
					{ "id": "ob_dis", "enabled": false, "type": "outbound.mock_direct", "config": { "key_file": "./disabled/ob0.key" } },
					{ "id": "ob_en", "type": "outbound.mock_direct", "config": { "key_file": "./keys/ob1.key" } }
				],
				"services": [
					{
						"id": "svc_dis",
						"enabled": false,
						"service": { "type": "service.mock_file", "config": { "asset_file": "./disabled/svc0.bin" } }
					},
					{
						"id": "svc_en",
						"service": { "type": "service.mock_file", "config": { "asset_file": "./svc/svc1.bin" } },
						"codecs": [
							{ "id": "cd_dis", "enabled": false, "type": "codec.mock_file", "config": { "dict_file": "./disabled/cd0.dict" } },
							{ "id": "cd_en", "type": "codec.mock_file", "config": { "dict_file": "./codecs/cd1.dict" } }
						]
					}
				],
				"connection": {
					"candidate_policy": {
						"dial_profiles": [
							{
								"id": "dp0",
								"match_handler_types": ["transport.mock_asset"],
								"local_options": { "ca_file": "./certs/dp_ca.pem" },
								"decorators": [
									{ "id": "dp_d_dis", "enabled": false, "type": "decorator.mock_tls_file", "config": { "mode": "client", "cert_file": "./disabled/dp0.pem" } },
									{ "id": "dp_d_en", "type": "decorator.mock_tls_file", "config": { "mode": "client", "cert_file": "./certs/dp1.pem" } }
								]
							}
						]
					}
				},
				"discovery": [
					{ "id": "disc_dis", "enabled": false, "type": "discovery.mock_static", "config": { "candidates": [] } },
					{
						"id": "disc_en",
						"type": "discovery.mock_static",
						"config": {
							"candidates": [
								{
									"handler_type": "transport.mock_asset",
									"spec": { "address": "198.51.100.9:7001", "cert_file": "./certs/static.pem" }
								}
							]
						}
					}
				]
			}
		]
	}`
	if err := os.WriteFile(profilePath, []byte(profile), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := config.Load(config.LoadOptions{
		ProfilePath: profilePath,
		Registry:    reg,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	refs := res.CollectFilePaths()
	got := make(map[string]config.FilePathRef, len(refs))
	for _, ref := range refs {
		got[ref.JSONPointer] = ref
	}

	expected := map[string]string{
		"/networks/1/auth/config/key_file":                                                "./keys/main.cwmkey",
		"/networks/1/auth/config/extras/a~1b":                                             "./extras/slash.pem",
		"/networks/1/auth/config/extras/c~0d":                                             "./extras/tilde.pem",
		"/networks/1/auth/config/extras/~01~10":                                           "./extras/combo.pem",
		"/networks/1/outbounds/1/config/key_file":                                         "./keys/ob1.key",
		"/networks/1/services/1/service/config/asset_file":                                "./svc/svc1.bin",
		"/networks/1/services/1/codecs/1/config/dict_file":                                "./codecs/cd1.dict",
		"/networks/1/connection/candidate_policy/dial_profiles/0/local_options/ca_file":   "./certs/dp_ca.pem",
		"/networks/1/connection/candidate_policy/dial_profiles/0/decorators/1/config/cert_file": "./certs/dp1.pem",
		"/networks/1/discovery/1/config/candidates/0/spec/cert_file":                      "./certs/static.pem",
	}

	if len(got) != len(expected) {
		t.Fatalf("CollectFilePaths returned %d refs, want %d:\ngot=%#v", len(got), len(expected), refs)
	}
	for ptr, wantVal := range expected {
		ref, ok := got[ptr]
		if !ok {
			t.Fatalf("missing expected pointer %q; got=%#v", ptr, refs)
		}
		if string(ref.Value) != wantVal {
			t.Fatalf("ref[%q].Value = %q, want %q", ptr, ref.Value, wantVal)
		}
	}

	// Rewrite all pointers and verify profile_meta is created when absent.
	rewrites := make(map[string]string, len(expected))
	for ptr := range expected {
		rewrites[ptr] = "./rewritten" + strings.ReplaceAll(ptr, "/", "_")
	}
	bundleBytes, err := res.ResolvedBundleJSON(rewrites, "Created Meta Name")
	if err != nil {
		t.Fatalf("ResolvedBundleJSON: %v", err)
	}

	var doc map[string]any
	if err := json.Unmarshal(bundleBytes, &doc); err != nil {
		t.Fatalf("Unmarshal bundle JSON: %v", err)
	}
	if doc["$schema"] != "./cwm.schema.json" {
		t.Fatalf("$schema = %v, want ./cwm.schema.json", doc["$schema"])
	}
	if _, ok := doc["params"]; ok {
		t.Fatal("params should be stripped")
	}
	pm, ok := doc["profile_meta"].(map[string]any)
	if !ok || pm["name"] != "Created Meta Name" {
		t.Fatalf("profile_meta = %#v, want name='Created Meta Name'", doc["profile_meta"])
	}

	nets := doc["networks"].([]any)
	n1 := nets[1].(map[string]any)
	extras := n1["auth"].(map[string]any)["config"].(map[string]any)["extras"].(map[string]any)
	if extras["a/b"] != rewrites["/networks/1/auth/config/extras/a~1b"] {
		t.Fatalf("extras['a/b'] = %v, want %v", extras["a/b"], rewrites["/networks/1/auth/config/extras/a~1b"])
	}
	if extras["c~d"] != rewrites["/networks/1/auth/config/extras/c~0d"] {
		t.Fatalf("extras['c~d'] = %v, want %v", extras["c~d"], rewrites["/networks/1/auth/config/extras/c~0d"])
	}
	if extras["~1/0"] != rewrites["/networks/1/auth/config/extras/~01~10"] {
		t.Fatalf("extras['~1/0'] = %v, want %v", extras["~1/0"], rewrites["/networks/1/auth/config/extras/~01~10"])
	}

	// Ensure runtime.log_file.path was NOT touched by CollectFilePaths/rewrites.
	rtMap := doc["runtime"].(map[string]any)
	logPath := rtMap["log_file"].(map[string]any)["path"]
	if logPath != "./logs/runtime.log" {
		t.Fatalf("runtime.log_file.path = %v, want ./logs/runtime.log", logPath)
	}
}

func TestChallenger_InspectParams_DiamondExtendsAndErrors(t *testing.T) {
	dir := t.TempDir()

	common := filepath.Join(dir, "common.template.jsonc")
	left := filepath.Join(dir, "left.template.jsonc")
	right := filepath.Join(dir, "right.template.jsonc")
	leaf := filepath.Join(dir, "leaf.profile.jsonc")

	_ = os.WriteFile(common, []byte(`{
		"schema_version": "cwm.config/v1",
		"kind": "template",
		"params": {
			"shared": { "type": "string", "default": "from-common", "secret": true },
			"only_common": { "type": "integer", "default": 1 }
		}
	}`), 0o644)
	_ = os.WriteFile(left, []byte(`{
		"schema_version": "cwm.config/v1",
		"kind": "template",
		"extends": ["./common.template.jsonc"],
		"params": {
			"shared": { "default": "from-left" }
		}
	}`), 0o644)
	_ = os.WriteFile(right, []byte(`{
		"schema_version": "cwm.config/v1",
		"kind": "template",
		"extends": ["./common.template.jsonc"],
		"params": {
			"shared": { "default": "from-right" }
		}
	}`), 0o644)
	_ = os.WriteFile(leaf, []byte(`{
		"schema_version": "cwm.config/v1",
		"kind": "profile",
		"extends": ["./left.template.jsonc", "./right.template.jsonc"],
		"networks": []
	}`), 0o644)

	params, err := config.InspectParams(leaf, fstest.MapFS{})
	if err != nil {
		t.Fatalf("diamond InspectParams failed: %v", err)
	}
	if params["shared"].Default != "from-right" || !params["shared"].Secret {
		t.Fatalf("unexpected diamond merged param 'shared': %#v", params["shared"])
	}
	if params["only_common"].Type != "integer" {
		t.Fatalf("missing common param: %#v", params)
	}

	// Error paths
	if _, err := config.InspectParams("", nil); err == nil {
		t.Fatal("expected error for empty path")
	}
	if _, err := config.InspectParams("builtin:nonexistent", fstest.MapFS{}); !errors.Is(err, config.ErrExtendsKind) {
		t.Fatalf("expected ErrExtendsKind for missing builtin, got %v", err)
	}
	badKind := filepath.Join(dir, "badkind.jsonc")
	_ = os.WriteFile(badKind, []byte(`{"schema_version":"cwm.config/v1","kind":"bundle"}`), 0o644)
	if _, err := config.InspectParams(badKind, nil); !errors.Is(err, config.ErrExtendsKind) {
		t.Fatalf("expected ErrExtendsKind for invalid kind, got %v", err)
	}
}
