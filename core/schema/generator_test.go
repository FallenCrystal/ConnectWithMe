package schema_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"ConnectWithMe/core/schema"
	jv6 "github.com/santhosh-tekuri/jsonschema/v6"
)

type testConfigWithReq struct {
	Listen  string          `json:"listen" jsonschema:"required,description=Listen address"`
	Port    int             `json:"port,omitempty" jsonschema:"default=7001,minimum=1,maximum=65535,description=Port"`
	Timeout schema.Duration `json:"timeout,omitempty" jsonschema:"description=Timeout"`
	KeyFile schema.FilePath `json:"key_file" jsonschema:"required,description=Key file"`
	Enabled bool            `json:"enabled,omitempty" jsonschema:"default=true,description=Enabled"`
	Mode    string          `json:"mode,omitempty" jsonschema:"enum=fast,enum=safe,description=Mode"`
}

type testOptionalConfig struct {
	Note string `json:"note,omitempty" jsonschema:"description=Optional note"`
}

type testDialSpec struct {
	Address string `json:"address" jsonschema:"required,description=Remote address"`
}

type testLocalOpts struct {
	Outbound string `json:"outbound,omitempty" jsonschema:"description=Outbound ID"`
}

type testRoot struct {
	SchemaVersion string `json:"schema_version" jsonschema:"required,description=Version"`
	Kind          string `json:"kind" jsonschema:"required,enum=profile,enum=template,description=Kind"`
	Port          int    `json:"port,omitempty" jsonschema:"description=Port"`
	Ratio         float64 `json:"ratio,omitempty" jsonschema:"description=Ratio"`
	Flag          bool   `json:"flag,omitempty" jsonschema:"description=Flag"`
	Timeout       schema.Duration `json:"timeout,omitempty" jsonschema:"description=Timeout"`
	Size          schema.ByteSize `json:"size,omitempty" jsonschema:"description=Size"`
	KeyFile       schema.FilePath `json:"key_file,omitempty" jsonschema:"description=Key file"`
	CIDR          schema.CIDR     `json:"cidr,omitempty" jsonschema:"description=CIDR"`
	Extra         map[string]string `json:"extra,omitempty" jsonschema:"description=Extra map"`
}

func TestGenerateSchemas_Draft202012AndZeroPlugins(t *testing.T) {
	// Only populate 2 categories so the other 7 categories have 0 registered plugins.
	plugins := []schema.PluginSchemaInput{
		{
			Type:         "transport.mock_tcp",
			Category:     "transport",
			Summary:      "Mock TCP",
			ConfigSample: &testConfigWithReq{},
			Connectors: []schema.ConnectorSchemaInput{
				{
					HandlerType:  "transport.mock_tcp",
					DialSpec:     &testDialSpec{},
					LocalOptions: &testLocalOpts{},
				},
			},
		},
		{
			Type:         "auth.mock_none",
			Category:     "auth",
			Summary:      "Mock Auth",
			ConfigSample: &testOptionalConfig{},
		},
	}

	bundle, err := schema.GenerateSchemas(&testRoot{}, plugins)
	if err != nil {
		t.Fatalf("GenerateSchemas failed: %v", err)
	}

	// All 3 variants MUST compile cleanly against Draft 2020-12 meta-schema.
	strictCompiled, err := schema.CompileAndValidateDraft202012(bundle.Strict)
	if err != nil {
		t.Fatalf("Strict schema failed Draft 2020-12 validation: %v", err)
	}
	editorCompiled, err := schema.CompileAndValidateDraft202012(bundle.Editor)
	if err != nil {
		t.Fatalf("Editor schema failed Draft 2020-12 validation: %v", err)
	}
	tmplCompiled, err := schema.CompileAndValidateDraft202012(bundle.Template)
	if err != nil {
		t.Fatalf("Template schema failed Draft 2020-12 validation: %v", err)
	}

	// Verify 0-plugin categories omit "enum" and emit pattern instead.
	strictJSON, err := bundle.StrictJSON()
	if err != nil {
		t.Fatalf("StrictJSON: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(strictJSON, &raw); err != nil {
		t.Fatalf("Unmarshal strictJSON: %v", err)
	}
	defs := raw["$defs"].(map[string]any)
	slotMux := defs["slot.mux"].(map[string]any)
	muxProps := slotMux["properties"].(map[string]any)
	muxType := muxProps["type"].(map[string]any)
	if _, hasEnum := muxType["enum"]; hasEnum {
		t.Fatalf("0-plugin slot.mux should omit enum, got %#v", muxType)
	}
	if pat, _ := muxType["pattern"].(string); !strings.Contains(pat, `^mux\.`) {
		t.Fatalf("0-plugin slot.mux expected ^mux pattern, got %q", pat)
	}

	// Verify populated category has enum and required config rule when plugin has required fields.
	slotTr := defs["slot.transport"].(map[string]any)
	trType := slotTr["properties"].(map[string]any)["type"].(map[string]any)
	if enumSlice, ok := trType["enum"].([]any); !ok || len(enumSlice) != 1 || enumSlice[0] != "transport.mock_tcp" {
		t.Fatalf("expected slot.transport type enum [transport.mock_tcp], got %#v", trType["enum"])
	}

	// Verify common.* definitions exist.
	for _, name := range []string{"common.Duration", "common.ByteSize", "common.CIDR", "common.CIDRList", "common.SecretString", "common.FilePath"} {
		if _, ok := defs[name]; !ok {
			t.Fatalf("missing common definition %q", name)
		}
	}

	// Editor accepts placeholders on non-string scalars, Duration, ByteSize, FilePath; Strict rejects them.
	withPlaceholders := []byte(`{
		"schema_version": "cwm.config/v1",
		"kind": "profile",
		"port": "${param.port}",
		"ratio": "${param.ratio}",
		"flag": "${env.ENABLE_FLAG:-true}",
		"timeout": "${param.timeout}",
		"size": "${param.buf_size}",
		"key_file": "${param.dir}/node.cwmkey",
		"extra": {"foo": "bar"}
	}`)
	inst, err := jv6.UnmarshalJSON(bytes.NewReader(withPlaceholders))
	if err != nil {
		t.Fatalf("UnmarshalJSON: %v", err)
	}
	if err := editorCompiled.Validate(inst); err != nil {
		t.Fatalf("Editor schema should accept placeholders, got: %v", err)
	}
	if err := strictCompiled.Validate(inst); err == nil {
		t.Fatalf("Strict schema should reject placeholder strings on integer/boolean/duration fields")
	}

	// Template accepts partial fragments missing required fields (schema_version, kind).
	partialTemplate := []byte(`{"port": "${param.port}"}`)
	tmplInst, err := jv6.UnmarshalJSON(bytes.NewReader(partialTemplate))
	if err != nil {
		t.Fatalf("UnmarshalJSON: %v", err)
	}
	if err := tmplCompiled.Validate(tmplInst); err != nil {
		t.Fatalf("Template schema should accept partial fragment, got: %v", err)
	}
	if err := editorCompiled.Validate(tmplInst); err == nil {
		t.Fatalf("Editor schema should reject missing required fields")
	}

	// Standalone plugin schema generation works.
	pDoc, err := schema.GeneratePluginSchema(plugins[0])
	if err != nil {
		t.Fatalf("GeneratePluginSchema failed: %v", err)
	}
	if !strings.Contains(string(pDoc), `"transport.mock_tcp"`) || !strings.Contains(string(pDoc), `"dial_spec"`) {
		t.Fatalf("unexpected GeneratePluginSchema output: %s", string(pDoc))
	}
}
