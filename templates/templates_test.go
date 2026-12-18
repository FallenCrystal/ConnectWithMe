package templates_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/templates"

	jv6 "github.com/santhosh-tekuri/jsonschema/v6"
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

func TestBuiltinTemplatesAndStarters_ValidateAgainstSchemasAndLoad(t *testing.T) {
	bundle, err := config.BuildSchemaBundle(registry.Default())
	if err != nil {
		t.Fatalf("BuildSchemaBundle: %v", err)
	}
	editorCompiled, err := schema.CompileAndValidateDraft202012(bundle.Editor)
	if err != nil {
		t.Fatalf("Compile Editor schema: %v", err)
	}
	tmplCompiled, err := schema.CompileAndValidateDraft202012(bundle.Template)
	if err != nil {
		t.Fatalf("Compile Template schema: %v", err)
	}

	infos := templates.ListBuiltinTemplates()
	if len(infos) != 4 {
		t.Fatalf("len(ListBuiltinTemplates()) = %d, want 4", len(infos))
	}

	samplePubKey := "base64:" + strings.Repeat("A", 43) + "="

	paramsByTemplate := map[string]map[string]string{
		"client-basic": {
			"host_public_key": samplePubKey,
			"host_address":    "198.51.100.10:17001",
		},
		"host-basic": {
			"public_address": "198.51.100.10:17001",
		},
		"host-forwarded": {
			"public_address": "198.51.100.10:7001",
		},
		"client-socks5": {
			"host_public_key": samplePubKey,
			"host_address":    "198.51.100.10:17001",
			"socks5_server":   "127.0.0.1:1080",
		},
	}

	for _, info := range infos {
		t.Run(info.Name, func(t *testing.T) {
			// 1. Validate builtin template against cwm.template.schema.json.
			tmplRaw, err := templates.FS.ReadFile(info.Name + ".template.jsonc")
			if err != nil {
				t.Fatalf("ReadFile(%s.template.jsonc): %v", info.Name, err)
			}
			tmplStd, err := hujson.Standardize(tmplRaw)
			if err != nil {
				t.Fatalf("hujson.Standardize template: %v", err)
			}
			tmplInst, err := jv6.UnmarshalJSON(bytes.NewReader(tmplStd))
			if err != nil {
				t.Fatalf("UnmarshalJSON template: %v", err)
			}
			if err := tmplCompiled.Validate(tmplInst); err != nil {
				t.Fatalf("template %s failed cwm.template.schema.json validation: %v", info.Name, err)
			}

			// 2. InspectParams on builtin:<name>.
			builtinParams, err := config.InspectParams("builtin:"+info.Name, templates.FS)
			if err != nil {
				t.Fatalf("InspectParams(builtin:%s): %v", info.Name, err)
			}
			if len(builtinParams) == 0 {
				t.Fatalf("InspectParams(builtin:%s) returned 0 params", info.Name)
			}

			// 3. Validate starter profile against cwm.schema.json (Editor variant).
			starterRaw, err := templates.StarterProfile(info.Name)
			if err != nil {
				t.Fatalf("StarterProfile(%s): %v", info.Name, err)
			}
			starterByPrefix, err := templates.StarterProfile("builtin:" + info.Name)
			if err != nil {
				t.Fatalf("StarterProfile(builtin:%s): %v", info.Name, err)
			}
			if !bytes.Equal(starterRaw, starterByPrefix) {
				t.Fatalf("StarterProfile(%q) differed from StarterProfile(%q)", info.Name, "builtin:"+info.Name)
			}

			starterStd, err := hujson.Standardize(starterRaw)
			if err != nil {
				t.Fatalf("hujson.Standardize starter: %v", err)
			}
			starterInst, err := jv6.UnmarshalJSON(bytes.NewReader(starterStd))
			if err != nil {
				t.Fatalf("UnmarshalJSON starter: %v", err)
			}
			if err := editorCompiled.Validate(starterInst); err != nil {
				t.Fatalf("starter profile %s failed cwm.schema.json validation: %v", info.Name, err)
			}

			// 4. Write starter profile to temp dir, verify InspectParams merges inherited params,
			//    and verify full 7-stage config.Load succeeds with required params.
			dir := t.TempDir()
			starterPath := filepath.Join(dir, info.Name+".jsonc")
			if err := os.WriteFile(starterPath, starterRaw, 0o644); err != nil {
				t.Fatal(err)
			}

			mergedKind, mergedMeta, mergedParams, err := config.InspectTemplateMeta(starterPath, templates.FS)
			if err != nil {
				t.Fatalf("InspectTemplateMeta(%s): %v", starterPath, err)
			}
			if mergedKind != config.KindProfile {
				t.Fatalf("kind = %q, want %q", mergedKind, config.KindProfile)
			}
			if mergedMeta == nil || mergedMeta.Name == "" {
				t.Fatalf("expected non-empty profile_meta.name, got %#v", mergedMeta)
			}
			for k := range builtinParams {
				if _, ok := mergedParams[k]; !ok {
					t.Fatalf("merged starter params missing inherited param %q", k)
				}
			}

			loadRes, err := config.Load(config.LoadOptions{
				ProfilePath: starterPath,
				Params:      paramsByTemplate[info.Name],
				BuiltinFS:   templates.FS,
				Registry:    registry.Default(),
			})
			if err != nil {
				t.Fatalf("config.Load(%s) failed: %v", info.Name, err)
			}
			if len(loadRes.Networks) != 1 {
				t.Fatalf("expected 1 network, got %d", len(loadRes.Networks))
			}

			// Verify ResolvedBundleJSON produces clean standalone JSON without extends/params.
			bundled, err := loadRes.ResolvedBundleJSON(nil, "Smoke Bundle")
			if err != nil {
				t.Fatalf("ResolvedBundleJSON: %v", err)
			}
			var doc map[string]any
			if err := json.Unmarshal(bundled, &doc); err != nil {
				t.Fatalf("Unmarshal bundled JSON: %v", err)
			}
			if _, ok := doc["extends"]; ok {
				t.Fatalf("bundled JSON must not contain extends")
			}
			if _, ok := doc["params"]; ok {
				t.Fatalf("bundled JSON must not contain params")
			}
		})
	}

	if _, err := templates.StarterProfile("nonexistent"); err == nil {
		t.Fatalf("expected error for unknown builtin template")
	}
}
