package config_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
	jv6 "github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/tailscale/hujson"
)

// --- Mock Plugins for Unit Tests (zero hardcoded names in core/config) ---

type mockPlugin struct{ typ string }

func (p mockPlugin) Type() string { return p.typ }

type mockDirectCfg struct {
	Buf schema.ByteSize `json:"socket_buffer,omitempty" jsonschema:"description=Socket buffer"`
}

type mockRelayOutboundCfg struct {
	Upstream string              `json:"upstream" jsonschema:"required,description=Upstream outbound ID"`
	Password schema.SecretString `json:"password,omitempty" jsonschema:"description=Proxy password"`
}

func (c mockRelayOutboundCfg) ReferencedOutbounds() []contract.OutboundRef {
	if c.Upstream == "" {
		return nil
	}
	return []contract.OutboundRef{{ID: c.Upstream, RequiredCaps: contract.OutboundCaps{Stream: true}}}
}

type mockTCPCfg struct {
	Listen string `json:"listen" jsonschema:"required,description=Listen address"`
}

type mockTCPDialSpec struct {
	Address string `json:"address" jsonschema:"required,description=Remote TCP address"`
}

func (s *mockTCPDialSpec) Validate() error {
	if !strings.Contains(s.Address, ":") {
		return errors.New("address must contain host:port")
	}
	return nil
}

type mockStaticCandidate struct {
	HandlerType string          `json:"handler_type" jsonschema:"required,description=Handler type"`
	Spec        json.RawMessage `json:"spec" jsonschema:"required,description=Dial spec"`
}

type mockAssetDialSpec struct {
	CertFile schema.FilePath `json:"cert_file,omitempty" jsonschema:"description=Optional cert file"`
	Address  string          `json:"address" jsonschema:"required,description=Remote address"`
}

type mockTLSDecCfgWithFiles struct {
	Mode     string          `json:"mode" jsonschema:"required,enum=server,enum=client,description=TLS mode"`
	CertFile schema.FilePath `json:"cert_file,omitempty" jsonschema:"description=Cert file"`
}

func (c mockTLSDecCfgWithFiles) AllowedDirections() (inbound, outbound bool) {
	return c.Mode == "server", c.Mode == "client"
}

type mockStaticDiscoveryCfg struct {
	Candidates []mockStaticCandidate `json:"candidates" jsonschema:"required,description=Static candidates"`
}

func (c *mockStaticDiscoveryCfg) CandidateSpecs() []contract.CandidateSpecEntry {
	out := make([]contract.CandidateSpecEntry, len(c.Candidates))
	for i, cand := range c.Candidates {
		out[i] = contract.CandidateSpecEntry{
			HandlerType: cand.HandlerType,
			Spec:        cand.Spec,
		}
	}
	return out
}

type mockTCPLocalOpts struct {
	contract.CommonLocalOptions
	NoDelay bool `json:"no_delay,omitempty" jsonschema:"default=true,description=TCP_NODELAY"`
}

type mockUDPCfg struct {
	Socket string `json:"socket" jsonschema:"required,description=Packet socket ID"`
}

func (c mockUDPCfg) ReferencedSockets() []string { return []string{c.Socket} }

type mockUDPDialSpec struct {
	Address string `json:"address" jsonschema:"required,description=Remote UDP address"`
}

type mockUDPLocalOpts struct {
	contract.CommonLocalOptions
	Socket string `json:"socket,omitempty" jsonschema:"description=Packet socket ID"`
}

func (c mockUDPLocalOpts) ReferencedSockets() []string {
	if c.Socket == "" {
		return nil
	}
	return []string{c.Socket}
}

type mockWSCfg struct {
	Listen          string `json:"listen" jsonschema:"required,description=Listen address"`
	MaxMessageBytes int    `json:"max_message_bytes,omitempty" jsonschema:"default=65535,description=Max message bytes"`
}

func (c mockWSCfg) MaxReliableFrameBytes() (int, bool) {
	return c.MaxMessageBytes, true
}

type mockProxyDecCfg struct {
	TrustedCIDRs schema.CIDRList `json:"trusted_cidrs" jsonschema:"required,description=Trusted proxy CIDRs"`
	RequireHdr   bool            `json:"require_header,omitempty" jsonschema:"default=true,description=Require header"`
}

type mockTLSDecCfg struct {
	Mode string `json:"mode" jsonschema:"required,enum=server,enum=client,description=TLS mode"`
}

func (c mockTLSDecCfg) AllowedDirections() (inbound, outbound bool) {
	return c.Mode == "server", c.Mode == "client"
}

type mockAuthCfg struct {
	KeyFile schema.FilePath     `json:"key_file" jsonschema:"required,description=Path to node key file"`
	Token   schema.SecretString `json:"token,omitempty" jsonschema:"description=Optional secret token"`
}

func (c mockAuthCfg) Validate() error {
	if strings.Contains(string(c.KeyFile), "INVALID") {
		return errors.New("bad key_file marker")
	}
	return nil
}

type mockMuxCfg struct {
	MaxStreamFramePayload int `json:"max_stream_frame_payload,omitempty" jsonschema:"default=16384,description=Max stream frame payload"`
}

func (c mockMuxCfg) MinReliableCarrierBytes() int {
	return c.MaxStreamFramePayload + 41
}

type mockPrivSvcCfg struct {
	TunName string `json:"tun_name" jsonschema:"required,description=TUN interface name"`
}

func newMockRegistry() *registry.Registry {
	r := registry.New()

	r.Register(contract.PluginSpec{
		Type:         "outbound.mock_direct",
		Category:     contract.CategoryOutbound,
		Summary:      "Mock direct outbound",
		SlotDefault:  true,
		OutboundCaps: contract.OutboundCaps{Stream: true, Packet: true},
		NewConfig:    func() any { return &mockDirectCfg{Buf: 4 * 1024 * 1024} },
		NewPlugin:    func() contract.Plugin { return mockPlugin{"outbound.mock_direct"} },
	})
	r.Register(contract.PluginSpec{
		Type:         "outbound.mock_stream_only",
		Category:     contract.CategoryOutbound,
		Summary:      "Mock stream-only outbound",
		OutboundCaps: contract.OutboundCaps{Stream: true, Packet: false},
		NewConfig:    func() any { return &contract.EmptyConfig{} },
		NewPlugin:    func() contract.Plugin { return mockPlugin{"outbound.mock_stream_only"} },
	})
	r.Register(contract.PluginSpec{
		Type:         "outbound.mock_chain",
		Category:     contract.CategoryOutbound,
		Summary:      "Mock chained outbound",
		OutboundCaps: contract.OutboundCaps{Stream: true, Packet: false},
		NewConfig:    func() any { return &mockRelayOutboundCfg{} },
		NewPlugin:    func() contract.Plugin { return mockPlugin{"outbound.mock_chain"} },
	})

	r.Register(contract.PluginSpec{
		Type:                 "transport.mock_tcp",
		Category:             contract.CategoryTransport,
		Summary:              "Mock TCP",
		LinkKinds:            contract.LinkKindStream,
		RequiredOutboundCaps: contract.OutboundCaps{Stream: true},
		NewConfig:            func() any { return &mockTCPCfg{} },
		NewPlugin:            func() contract.Plugin { return mockPlugin{"transport.mock_tcp"} },
		Connectors: []contract.ConnectorSpec{{
			HandlerType:     "transport.mock_tcp",
			NewDialSpec:     func() any { return &mockTCPDialSpec{} },
			NewLocalOptions: func() any { return &mockTCPLocalOpts{NoDelay: true} },
		}},
	})
	r.Register(contract.PluginSpec{
		Type:                 "transport.mock_udp",
		Category:             contract.CategoryTransport,
		Summary:              "Mock UDP",
		LinkKinds:            contract.LinkKindPacket,
		RequiredOutboundCaps: contract.OutboundCaps{Packet: true},
		NewConfig:            func() any { return &mockUDPCfg{} },
		NewPlugin:            func() contract.Plugin { return mockPlugin{"transport.mock_udp"} },
		Connectors: []contract.ConnectorSpec{{
			HandlerType:     "transport.mock_udp",
			NewDialSpec:     func() any { return &mockUDPDialSpec{} },
			NewLocalOptions: func() any { return &mockUDPLocalOpts{} },
		}},
	})
	r.Register(contract.PluginSpec{
		Type:                 "transport.mock_ws",
		Category:             contract.CategoryTransport,
		Summary:              "Mock WS",
		LinkKinds:            contract.LinkKindPacket,
		RequiredOutboundCaps: contract.OutboundCaps{Stream: true},
		NewConfig:            func() any { return &mockWSCfg{MaxMessageBytes: 65535} },
		NewPlugin:            func() contract.Plugin { return mockPlugin{"transport.mock_ws"} },
	})

	r.Register(contract.PluginSpec{
		Type:      "decorator.mock_proxy",
		Category:  contract.CategoryDecorator,
		Summary:   "Mock PROXY protocol",
		LinkKinds: contract.LinkKindStream,
		NewConfig: func() any { return &mockProxyDecCfg{RequireHdr: true} },
		NewPlugin: func() contract.Plugin { return mockPlugin{"decorator.mock_proxy"} },
	})
	r.Register(contract.PluginSpec{
		Type:      "decorator.mock_tls",
		Category:  contract.CategoryDecorator,
		Summary:   "Mock TLS",
		LinkKinds: contract.LinkKindStream,
		NewConfig: func() any { return &mockTLSDecCfg{} },
		NewPlugin: func() contract.Plugin { return mockPlugin{"decorator.mock_tls"} },
	})

	r.Register(contract.PluginSpec{
		Type:      "auth.mock",
		Category:  contract.CategoryAuth,
		Summary:   "Mock auth",
		NewConfig: func() any { return &mockAuthCfg{} },
		NewPlugin: func() contract.Plugin { return mockPlugin{"auth.mock"} },
	})
	r.Register(contract.PluginSpec{
		Type:        "mux.mock",
		Category:    contract.CategoryMux,
		Summary:     "Mock mux",
		SlotDefault: true,
		NewConfig:   func() any { return &mockMuxCfg{MaxStreamFramePayload: 16384} },
		NewPlugin:   func() contract.Plugin { return mockPlugin{"mux.mock"} },
	})
	r.Register(contract.PluginSpec{
		Type:        "path.mock",
		Category:    contract.CategoryPathPolicy,
		Summary:     "Mock path",
		SlotDefault: true,
		NewConfig:   func() any { return &contract.EmptyConfig{} },
		NewPlugin:   func() contract.Plugin { return mockPlugin{"path.mock"} },
	})
	r.Register(contract.PluginSpec{
		Type:              "service.mock_priv",
		Category:          contract.CategoryService,
		Summary:           "Mock privileged service",
		RequiresPrivilege: true,
		NewConfig:         func() any { return &mockPrivSvcCfg{} },
		NewPlugin:         func() contract.Plugin { return mockPlugin{"service.mock_priv"} },
	})
	r.Register(contract.PluginSpec{
		Type:      "discovery.mock_dup",
		Category:  contract.CategoryDiscovery,
		Summary:   "Mock discovery with connector",
		NewConfig: func() any { return &contract.EmptyConfig{} },
		NewPlugin: func() contract.Plugin { return mockPlugin{"discovery.mock_dup"} },
		Connectors: []contract.ConnectorSpec{{
			HandlerType:     "discovery.custom",
			NewDialSpec:     func() any { return &mockTCPDialSpec{} },
			NewLocalOptions: func() any { return &contract.EmptyConfig{} },
		}},
	})
	r.Register(contract.PluginSpec{
		Type:      "discovery.mock_dup2",
		Category:  contract.CategoryDiscovery,
		Summary:   "Second mock discovery with no connector",
		NewConfig: func() any { return &contract.EmptyConfig{} },
		NewPlugin: func() contract.Plugin { return mockPlugin{"discovery.mock_dup2"} },
	})
	r.Register(contract.PluginSpec{
		Type:      "discovery.mock_static",
		Category:  contract.CategoryDiscovery,
		Summary:   "Mock static discovery with CandidateSpecProvider",
		NewConfig: func() any { return &mockStaticDiscoveryCfg{} },
		NewPlugin: func() contract.Plugin { return mockPlugin{"discovery.mock_static"} },
	})
	r.Register(contract.PluginSpec{
		Type:      "decorator.mock_tls_file",
		Category:  contract.CategoryDecorator,
		Summary:   "Mock TLS with file",
		LinkKinds: contract.LinkKindStream,
		NewConfig: func() any { return &mockTLSDecCfgWithFiles{} },
		NewPlugin: func() contract.Plugin { return mockPlugin{"decorator.mock_tls_file"} },
	})
	r.Register(contract.PluginSpec{
		Type:                 "transport.mock_asset",
		Category:             contract.CategoryTransport,
		Summary:              "Mock transport with FilePath dial spec",
		LinkKinds:            contract.LinkKindStream,
		RequiredOutboundCaps: contract.OutboundCaps{Stream: true},
		NewConfig:            func() any { return &mockTCPCfg{} },
		NewPlugin:            func() contract.Plugin { return mockPlugin{"transport.mock_asset"} },
		Connectors: []contract.ConnectorSpec{{
			HandlerType:     "transport.mock_asset",
			NewDialSpec:     func() any { return &mockAssetDialSpec{} },
			NewLocalOptions: func() any { return &mockTCPLocalOpts{NoDelay: true} },
		}},
	})

	_ = context.Background()
	_ = model.NetworkID("")
	return r
}

func TestSchemaVariants_Draft202012AndPlaceholders(t *testing.T) {
	reg := newMockRegistry()
	bundle, err := config.BuildSchemaBundle(reg)
	if err != nil {
		t.Fatalf("BuildSchemaBundle: %v", err)
	}

	strict, err := schema.CompileAndValidateDraft202012(bundle.Strict)
	if err != nil {
		t.Fatalf("Strict schema invalid: %v", err)
	}
	editor, err := schema.CompileAndValidateDraft202012(bundle.Editor)
	if err != nil {
		t.Fatalf("Editor schema invalid: %v", err)
	}
	tmpl, err := schema.CompileAndValidateDraft202012(bundle.Template)
	if err != nil {
		t.Fatalf("Template schema invalid: %v", err)
	}

	// Profile with placeholders in integer, duration, file_path
	editorProfile := []byte(`{
		"schema_version": "cwm.config/v1",
		"kind": "profile",
		"runtime": {
			"shutdown_timeout": "${param.shut}"
		},
		"networks": [
			{
				"id": "default",
				"auth": {
					"type": "auth.mock",
					"config": { "key_file": "${param.key_file}" }
				},
				"connection": {
					"max_concurrent_dials": "${param.dials}"
				}
			}
		]
	}`)
	inst, err := jv6.UnmarshalJSON(bytes.NewReader(editorProfile))
	if err != nil {
		t.Fatalf("UnmarshalJSON: %v", err)
	}
	if err := editor.Validate(inst); err != nil {
		t.Fatalf("Editor schema rejected valid placeholders: %v", err)
	}
	if err := strict.Validate(inst); err == nil {
		t.Fatalf("Strict schema should reject unresolved placeholders")
	}

	// Partial template fragment omitting auth and type
	partialTmpl := []byte(`{
		"schema_version": "cwm.config/v1",
		"kind": "template",
		"networks": [
			{
				"id": "default",
				"inbounds": [
					{
						"id": "in1",
						"transport": {
							"config": { "listen": "127.0.0.1:7001" }
						}
					}
				]
			}
		]
	}`)
	tInst, err := jv6.UnmarshalJSON(bytes.NewReader(partialTmpl))
	if err != nil {
		t.Fatalf("UnmarshalJSON: %v", err)
	}
	if err := tmpl.Validate(tInst); err != nil {
		t.Fatalf("Template schema should allow partial fragments: %v", err)
	}
	if err := editor.Validate(tInst); err == nil {
		t.Fatalf("Editor schema should reject missing required auth/type")
	}
}

func TestLoader_EndToEndMergeInterpolateMaterializeAndPrintResolved(t *testing.T) {
	dir := t.TempDir()
	reg := newMockRegistry()

	basePath := filepath.Join(dir, "base.template.jsonc")
	baseJSONC := `{
  // Base template with trailing commas
  "schema_version": "cwm.config/v1",
  "kind": "template",
  "params": {
    "dials": { "type": "integer", "default": 4, "minimum": 1, "maximum": 16 },
    "api_secret": { "type": "string", "secret": true, "default": "super-secret" },
    "literal_escape": { "type": "string", "default": "ok" },
  },
  "networks": [
    {
      "id": "default",
      "auth": {
        "type": "auth.mock",
        "config": {
          "key_file": "./from_template.cwmkey",
          "token": "${param.api_secret}",
        },
      },
      "inbounds": [
        {
          "id": "in_tcp",
          "transport": { "type": "transport.mock_tcp", "config": { "listen": "127.0.0.1:17001" } },
          "decorators": [
            { "id": "proxy", "type": "decorator.mock_proxy", "config": { "trusted_cidrs": ["127.0.0.0/8"] } },
          ],
        },
      ],
    },
  ],
}
`
	if err := os.WriteFile(basePath, []byte(baseJSONC), 0644); err != nil {
		t.Fatal(err)
	}

	profilePath := filepath.Join(dir, "profile.jsonc")
	profileJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "extends": ["./base.template.jsonc", "builtin:extra"],
  "runtime": {
    "console": { "level": "${env.LOG_LVL:-warn}" },
  },
  "networks": [
    {
      "id": "default",
      "connection": {
        "max_concurrent_dials": "${param.dials}",
      },
      "inbounds": [
        {
          "id": "in_tcp",
          "decorators": [
            { "id": "proxy", "config": { "require_header": false } },
          ],
        },
      ],
      "upstreams": [
        {
          "id": "host",
          "bootstrap_candidates": [
            {
              "id": "c1",
              "handler_type": "transport.mock_tcp",
              "spec": { "address": "1.2.3.4:7001" },
              "local_options": { "no_delay": true },
            },
          ],
        },
      ],
    },
  ],
}
`
	if err := os.WriteFile(profilePath, []byte(profileJSONC), 0644); err != nil {
		t.Fatal(err)
	}

	builtinFS := fstest.MapFS{
		"extra.template.jsonc": &fstest.MapFile{
			Data: []byte(`{
				"schema_version": "cwm.config/v1",
				"kind": "template",
				"profile_meta": { "name": "Test $${escaped}" }
			}`),
		},
	}

	res, err := config.Load(config.LoadOptions{
		ProfilePath: profilePath,
		Params:      map[string]string{"dials": "8"},
		EnvLookup:   func(string) (string, bool) { return "", false },
		BuiltinFS:   builtinFS,
		Registry:    reg,
	})
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	// Check strong-typed int param substitution and env default
	if res.Root.Networks[0].Connection.MaxConcurrentDials != 8 {
		t.Fatalf("expected MaxConcurrentDials=8, got %d", res.Root.Networks[0].Connection.MaxConcurrentDials)
	}
	if res.Root.Runtime.Console.Level != "warn" {
		t.Fatalf("expected console level 'warn', got %q", res.Root.Runtime.Console.Level)
	}
	if res.Root.ProfileMeta == nil || res.Root.ProfileMeta.Name != "Test ${escaped}" {
		t.Fatalf("expected escaped $${ -> ${, got %#v", res.Root.ProfileMeta)
	}
	// Check slot default materialization
	if res.Root.Networks[0].Mux == nil || res.Root.Networks[0].Mux.Type != "mux.mock" {
		t.Fatalf("expected materialized mux.mock, got %#v", res.Root.Networks[0].Mux)
	}
	if res.Root.Networks[0].PathPolicy == nil || res.Root.Networks[0].PathPolicy.Type != "path.mock" {
		t.Fatalf("expected materialized path.mock, got %#v", res.Root.Networks[0].PathPolicy)
	}
	if len(res.Root.Networks[0].Outbounds) != 1 || res.Root.Networks[0].Outbounds[0].ID != "direct" || res.Root.Networks[0].Outbounds[0].Type != "outbound.mock_direct" {
		t.Fatalf("expected materialized direct outbound, got %#v", res.Root.Networks[0].Outbounds)
	}
	// Check merge-by-ID on decorator "proxy" preserved trusted_cidrs from template and updated require_header from profile
	decCfg := res.Networks[0].Inbounds[0].Decorators[0].Config.(*mockProxyDecCfg)
	if len(decCfg.TrustedCIDRs) != 1 || decCfg.RequireHdr != false {
		t.Fatalf("unexpected merged decorator config: %#v", decCfg)
	}
	// Check default deny_remote_cidrs applied when omitted
	if len(res.Root.Networks[0].Connection.CandidatePolicy.DenyRemoteCIDRs) == 0 {
		t.Fatalf("expected default deny_remote_cidrs")
	}

	// Check relative FilePath inherited from template produced warning
	if len(res.Warnings) != 1 || res.Warnings[0].File != basePath {
		t.Fatalf("expected 1 relative FilePath warning pointing to %s, got %#v", basePath, res.Warnings)
	}

	// Check PrintResolved redaction
	redacted, err := res.PrintResolved(false)
	if err != nil {
		t.Fatalf("PrintResolved(false): %v", err)
	}
	if strings.Contains(string(redacted), "super-secret") || !strings.Contains(string(redacted), "[REDACTED]") {
		t.Fatalf("expected secret redacted in PrintResolved(false), got:\n%s", string(redacted))
	}
	shown, err := res.PrintResolved(true)
	if err != nil {
		t.Fatalf("PrintResolved(true): %v", err)
	}
	if !strings.Contains(string(shown), "super-secret") {
		t.Fatalf("expected secret shown in PrintResolved(true), got:\n%s", string(shown))
	}
}

func TestLoader_DiagnosticsOriginAndDidYouMean(t *testing.T) {
	dir := t.TempDir()
	reg := newMockRegistry()

	basePath := filepath.Join(dir, "base.template.jsonc")
	baseJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "template",
  "networks": [
    {
      "id": "default",
      "auth": { "type": "auth.mock", "config": { "key_file": "/abs/host.cwmkey" } },
      "inbounds": [
        {
          "id": "in1",
          "transport": { "type": "transport.mock_tcp", "config": { "listen": "127.0.0.1:7001" } },
          "decorators": [
            {
              "id": "dec1",
              "type": "decorator.mock_proxy",
              "config": {
                "trust_cidrs": ["127.0.0.0/8"]
              }
            }
          ]
        }
      ]
    }
  ]
}
`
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
      "id": "default",
      "inbounds": [
        {
          "id": "in_extra",
          "transport": { "type": "transport.mock_tcp", "config": { "listen": "127.0.0.1:7002" } }
        }
      ]
    }
  ]
}
`
	if err := os.WriteFile(profilePath, []byte(profileJSONC), 0644); err != nil {
		t.Fatal(err)
	}

	_, err := config.Load(config.LoadOptions{ProfilePath: profilePath, Registry: reg})
	if !errors.Is(err, config.ErrSchemaViolation) {
		t.Fatalf("expected ErrSchemaViolation, got %v", err)
	}
	diags := config.ExtractDiagnostics(err)
	var foundTypo bool
	for _, d := range diags {
		if strings.Contains(d.Message, "did you mean 'trusted_cidrs'?") {
			foundTypo = true
			if d.File != basePath || d.Line != 17 || d.Column != 17 {
				t.Fatalf("expected origin %s:17:17, got %s:%d:%d", basePath, d.File, d.Line, d.Column)
			}
		}
	}
	if !foundTypo {
		t.Fatalf("expected did you mean suggestion in diagnostics, got %#v", diags)
	}
}

func TestLoader_ErrorCases(t *testing.T) {
	reg := newMockRegistry()

	t.Run("circular extends", func(t *testing.T) {
		dir := t.TempDir()
		a := filepath.Join(dir, "a.jsonc")
		b := filepath.Join(dir, "b.jsonc")
		_ = os.WriteFile(a, []byte(`{"schema_version":"cwm.config/v1","kind":"profile","extends":["./b.jsonc"],"networks":[{"id":"n","auth":{"type":"auth.mock","config":{"key_file":"k"}}}]}`), 0644)
		_ = os.WriteFile(b, []byte(`{"schema_version":"cwm.config/v1","kind":"template","extends":["./b.jsonc"]}`), 0644)
		_, err := config.Load(config.LoadOptions{ProfilePath: a, Registry: reg})
		if !errors.Is(err, config.ErrCircularExtends) {
			t.Fatalf("expected ErrCircularExtends, got %v", err)
		}
	})

	t.Run("extends non-template", func(t *testing.T) {
		dir := t.TempDir()
		a := filepath.Join(dir, "a.jsonc")
		b := filepath.Join(dir, "b.jsonc")
		_ = os.WriteFile(a, []byte(`{"schema_version":"cwm.config/v1","kind":"profile","extends":["./b.jsonc"],"networks":[]}`), 0644)
		_ = os.WriteFile(b, []byte(`{"schema_version":"cwm.config/v1","kind":"profile","networks":[{"id":"n","auth":{"type":"auth.mock","config":{"key_file":"k"}}}]}`), 0644)
		_, err := config.Load(config.LoadOptions{ProfilePath: a, Registry: reg})
		if !errors.Is(err, config.ErrExtendsKind) {
			t.Fatalf("expected ErrExtendsKind, got %v", err)
		}
	})

	t.Run("missing param and undefined env", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "p.jsonc")
		_ = os.WriteFile(p, []byte(`{"schema_version":"cwm.config/v1","kind":"profile","params":{"x":{"type":"integer"}},"networks":[{"id":"n","auth":{"type":"auth.mock","config":{"key_file":"k"}}}]}`), 0644)
		_, err := config.Load(config.LoadOptions{ProfilePath: p, Registry: reg})
		if !errors.Is(err, config.ErrMissingParam) {
			t.Fatalf("expected ErrMissingParam, got %v", err)
		}

		_ = os.WriteFile(p, []byte(`{"schema_version":"cwm.config/v1","kind":"profile","networks":[{"id":"n","auth":{"type":"auth.mock","config":{"key_file":"${env.NO_SUCH_VAR}"}}}]}`), 0644)
		_, err = config.Load(config.LoadOptions{ProfilePath: p, EnvLookup: func(string) (string, bool) { return "", false }, Registry: reg})
		if !errors.Is(err, config.ErrUndefinedEnv) {
			t.Fatalf("expected ErrUndefinedEnv, got %v", err)
		}
	})

	t.Run("no slot default", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "p.jsonc")
		_ = os.WriteFile(p, []byte(`{"schema_version":"cwm.config/v1","kind":"profile","networks":[{"id":"n","auth":{"type":"auth.mock","config":{"key_file":"k"}}}]}`), 0644)
		emptyReg := registry.New()
		_, err := config.Load(config.LoadOptions{ProfilePath: p, Registry: emptyReg})
		if !errors.Is(err, config.ErrNoSlotDefault) {
			t.Fatalf("expected ErrNoSlotDefault, got %v", err)
		}
	})

	t.Run("dangling socket and outbound", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "p.jsonc")
		_ = os.WriteFile(p, []byte(`{
			"schema_version":"cwm.config/v1","kind":"profile",
			"networks":[{
				"id":"n",
				"auth":{"type":"auth.mock","config":{"key_file":"k"}},
				"inbounds":[{"id":"u1","transport":{"type":"transport.mock_udp","config":{"socket":"missing_sock"}}}]
			}]
		}`), 0644)
		_, err := config.Load(config.LoadOptions{ProfilePath: p, Registry: reg})
		if !errors.Is(err, config.ErrDanglingReference) {
			t.Fatalf("expected ErrDanglingReference for socket, got %v", err)
		}

		_ = os.WriteFile(p, []byte(`{
			"schema_version":"cwm.config/v1","kind":"profile",
			"networks":[{
				"id":"n",
				"auth":{"type":"auth.mock","config":{"key_file":"k"}},
				"packet_sockets":[{"id":"s1","outbound":"missing_ob"}]
			}]
		}`), 0644)
		_, err = config.Load(config.LoadOptions{ProfilePath: p, Registry: reg})
		if !errors.Is(err, config.ErrDanglingReference) {
			t.Fatalf("expected ErrDanglingReference for outbound, got %v", err)
		}
	})

	t.Run("incompatible link kind and direction", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "p.jsonc")
		// Stream decorator on Packet transport
		_ = os.WriteFile(p, []byte(`{
			"schema_version":"cwm.config/v1","kind":"profile",
			"networks":[{
				"id":"n",
				"auth":{"type":"auth.mock","config":{"key_file":"k"}},
				"packet_sockets":[{"id":"s1"}],
				"inbounds":[{
					"id":"u1",
					"transport":{"type":"transport.mock_udp","config":{"socket":"s1"}},
					"decorators":[{"type":"decorator.mock_proxy","config":{"trusted_cidrs":["127.0.0.0/8"]}}]
				}]
			}]
		}`), 0644)
		_, err := config.Load(config.LoadOptions{ProfilePath: p, Registry: reg})
		if !errors.Is(err, config.ErrIncompatibleLinkKind) {
			t.Fatalf("expected ErrIncompatibleLinkKind, got %v", err)
		}

		// Client TLS decorator on inbound
		_ = os.WriteFile(p, []byte(`{
			"schema_version":"cwm.config/v1","kind":"profile",
			"networks":[{
				"id":"n",
				"auth":{"type":"auth.mock","config":{"key_file":"k"}},
				"inbounds":[{
					"id":"t1",
					"transport":{"type":"transport.mock_tcp","config":{"listen":"127.0.0.1:7001"}},
					"decorators":[{"type":"decorator.mock_tls","config":{"mode":"client"}}]
				}]
			}]
		}`), 0644)
		_, err = config.Load(config.LoadOptions{ProfilePath: p, Registry: reg})
		if !errors.Is(err, config.ErrIncompatibleLinkKind) {
			t.Fatalf("expected ErrIncompatibleLinkKind for client TLS on inbound, got %v", err)
		}
	})

	t.Run("insufficient reliable capacity", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "p.jsonc")
		_ = os.WriteFile(p, []byte(`{
			"schema_version":"cwm.config/v1","kind":"profile",
			"networks":[{
				"id":"n",
				"auth":{"type":"auth.mock","config":{"key_file":"k"}},
				"inbounds":[{
					"id":"w1",
					"transport":{"type":"transport.mock_ws","config":{"listen":"127.0.0.1:8080","max_message_bytes":1000}}
				}]
			}]
		}`), 0644)
		_, err := config.Load(config.LoadOptions{ProfilePath: p, Registry: reg})
		if !errors.Is(err, config.ErrInsufficientCapacity) {
			t.Fatalf("expected ErrInsufficientCapacity, got %v", err)
		}
	})

	t.Run("slot category mismatch", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "p.jsonc")
		_ = os.WriteFile(p, []byte(`{
			"schema_version":"cwm.config/v1","kind":"profile",
			"networks":[{
				"id":"n",
				"auth":{"type":"auth.mock","config":{"key_file":"k"}},
				"inbounds":[{
					"id":"t1",
					"transport":{"type":"transport.mock_tcp","config":{"listen":"127.0.0.1:7001"}},
					"decorators":[{"type":"transport.mock_tcp","config":{"listen":"127.0.0.1:7002"}}]
				}]
			}]
		}`), 0644)
		_, err := config.Load(config.LoadOptions{ProfilePath: p, Registry: reg})
		if !errors.Is(err, config.ErrSlotCategory) {
			t.Fatalf("expected ErrSlotCategory, got %v", err)
		}
	})

	t.Run("privilege required", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "p.jsonc")
		_ = os.WriteFile(p, []byte(`{
			"schema_version":"cwm.config/v1","kind":"profile",
			"networks":[{
				"id":"n",
				"auth":{"type":"auth.mock","config":{"key_file":"k"}},
				"services":[{"id":"s1","service":{"type":"service.mock_priv","config":{"tun_name":"cwm0"}}}]
			}]
		}`), 0644)
		_, err := config.Load(config.LoadOptions{
			ProfilePath:    p,
			Registry:       reg,
			CheckPrivilege: func() bool { return false },
		})
		if !errors.Is(err, config.ErrPrivilegeRequired) {
			t.Fatalf("expected ErrPrivilegeRequired, got %v", err)
		}
	})

	t.Run("outbound chain depth > 4 and capability mismatch", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "p.jsonc")
		_ = os.WriteFile(p, []byte(`{
			"schema_version":"cwm.config/v1","kind":"profile",
			"networks":[{
				"id":"n",
				"auth":{"type":"auth.mock","config":{"key_file":"k"}},
				"outbounds":[
					{"id":"ob1","type":"outbound.mock_chain","config":{"upstream":"ob2"}},
					{"id":"ob2","type":"outbound.mock_chain","config":{"upstream":"ob3"}},
					{"id":"ob3","type":"outbound.mock_chain","config":{"upstream":"ob4"}},
					{"id":"ob4","type":"outbound.mock_chain","config":{"upstream":"ob5"}},
					{"id":"ob5","type":"outbound.mock_direct"}
				]
			}]
		}`), 0644)
		_, err := config.Load(config.LoadOptions{ProfilePath: p, Registry: reg})
		if !errors.Is(err, config.ErrDanglingReference) {
			t.Fatalf("expected ErrDanglingReference for chain depth > 4, got %v", err)
		}

		// Stream-only outbound used by packet_socket
		_ = os.WriteFile(p, []byte(`{
			"schema_version":"cwm.config/v1","kind":"profile",
			"networks":[{
				"id":"n",
				"auth":{"type":"auth.mock","config":{"key_file":"k"}},
				"outbounds":[{"id":"so","type":"outbound.mock_stream_only"}],
				"packet_sockets":[{"id":"ps1","outbound":"so"}]
			}]
		}`), 0644)
		_, err = config.Load(config.LoadOptions{ProfilePath: p, Registry: reg})
		if !errors.Is(err, config.ErrIncompatibleLinkKind) {
			t.Fatalf("expected ErrIncompatibleLinkKind for packet_socket on stream-only outbound, got %v", err)
		}
	})
}

func TestPatchJSONC_PreservesComments(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "host.jsonc")
	orig := `{
  // Keep this important comment
  "name": "host",
  "peers": [
    "alice", // trailing comment
  ],
}
`
	if err := os.WriteFile(path, []byte(orig), 0644); err != nil {
		t.Fatal(err)
	}
	patch := []byte(`[{"op": "add", "path": "/peers/-", "value": "bob"}]`)
	if err := config.PatchJSONC(path, patch); err != nil {
		t.Fatalf("PatchJSONC: %v", err)
	}
	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := string(updated)
	if !strings.Contains(s, "// Keep this important comment") || !strings.Contains(s, `"bob"`) {
		t.Fatalf("expected comment preserved and bob added, got:\n%s", s)
	}
	// Ensure JSON validity after hujson patch
	std, err := hujson.Standardize(updated)
	if err != nil {
		t.Fatalf("hujson.Standardize: %v\n%s", err, s)
	}
	var m struct {
		Name  string   `json:"name"`
		Peers []string `json:"peers"`
	}
	if err := json.Unmarshal(std, &m); err != nil {
		t.Fatalf("json.Unmarshal standardized patched JSON: %v\n%s", err, string(std))
	}
	if m.Name != "host" || len(m.Peers) != 2 || m.Peers[0] != "alice" || m.Peers[1] != "bob" {
		t.Fatalf("unexpected patched content: %+v", m)
	}
}

func TestStage7_CandidateSpecProviderValidation(t *testing.T) {
	reg := newMockRegistry()
	dir := t.TempDir()
	p := filepath.Join(dir, "profile.jsonc")

	// 1. Unknown handler_type -> ErrDanglingReference
	_ = os.WriteFile(p, []byte(`{
		"schema_version":"cwm.config/v1","kind":"profile",
		"networks":[{
			"id":"n",
			"auth":{"type":"auth.mock","config":{"key_file":"k"}},
			"discovery":[{
				"type":"discovery.mock_static",
				"config":{"candidates":[{"handler_type":"transport.nonexistent","spec":{"address":"1.2.3.4:7001"}}]}
			}]
		}]
	}`), 0644)
	if _, err := config.Load(config.LoadOptions{ProfilePath: p, Registry: reg}); !errors.Is(err, config.ErrDanglingReference) {
		t.Fatalf("expected ErrDanglingReference for unknown handler_type, got %v", err)
	}

	// 2. Unknown field in spec -> ErrSchemaViolation (DisallowUnknownFields)
	_ = os.WriteFile(p, []byte(`{
		"schema_version":"cwm.config/v1","kind":"profile",
		"networks":[{
			"id":"n",
			"auth":{"type":"auth.mock","config":{"key_file":"k"}},
			"discovery":[{
				"type":"discovery.mock_static",
				"config":{"candidates":[{"handler_type":"transport.mock_tcp","spec":{"address":"1.2.3.4:7001","extra_field":true}}]}
			}]
		}]
	}`), 0644)
	if _, err := config.Load(config.LoadOptions{ProfilePath: p, Registry: reg}); !errors.Is(err, config.ErrSchemaViolation) {
		t.Fatalf("expected ErrSchemaViolation for unknown spec field, got %v", err)
	}

	// 3. DialSpec Validator.Validate() failure -> ErrSchemaViolation
	_ = os.WriteFile(p, []byte(`{
		"schema_version":"cwm.config/v1","kind":"profile",
		"networks":[{
			"id":"n",
			"auth":{"type":"auth.mock","config":{"key_file":"k"}},
			"discovery":[{
				"type":"discovery.mock_static",
				"config":{"candidates":[{"handler_type":"transport.mock_tcp","spec":{"address":"no-port"}}]}
			}]
		}]
	}`), 0644)
	if _, err := config.Load(config.LoadOptions{ProfilePath: p, Registry: reg}); !errors.Is(err, config.ErrSchemaViolation) {
		t.Fatalf("expected ErrSchemaViolation for invalid DialSpec, got %v", err)
	}

	// 4. Valid CandidateSpecProvider -> succeeds
	_ = os.WriteFile(p, []byte(`{
		"schema_version":"cwm.config/v1","kind":"profile",
		"networks":[{
			"id":"n",
			"auth":{"type":"auth.mock","config":{"key_file":"k"}},
			"discovery":[{
				"type":"discovery.mock_static",
				"config":{"candidates":[{"handler_type":"transport.mock_tcp","spec":{"address":"1.2.3.4:7001"}}]}
			}]
		}]
	}`), 0644)
	if _, err := config.Load(config.LoadOptions{ProfilePath: p, Registry: reg}); err != nil {
		t.Fatalf("expected valid CandidateSpecProvider config to succeed, got %v", err)
	}
}

func TestInspectParams_WithExtends(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.template.jsonc")
	if err := os.WriteFile(basePath, []byte(`{
		"schema_version": "cwm.config/v1",
		"kind": "template",
		"params": {
			"key_file": { "type": "string", "description": "base key" },
			"port": { "type": "integer", "default": 18080, "description": "base port" }
		}
	}`), 0o644); err != nil {
		t.Fatal(err)
	}

	bfs := fstest.MapFS{
		"extra.template.jsonc": &fstest.MapFile{
			Data: []byte(`{
				"schema_version": "cwm.config/v1",
				"kind": "template",
				"params": {
					"from_builtin": { "type": "boolean", "default": true }
				}
			}`),
		},
	}

	profilePath := filepath.Join(dir, "p.profile.jsonc")
	if err := os.WriteFile(profilePath, []byte(`{
		"schema_version": "cwm.config/v1",
		"kind": "profile",
		"profile_meta": { "name": "Inspect Test" },
		"extends": ["./base.template.jsonc", "builtin:extra"],
		"params": {
			"port": { "type": "integer", "default": 19000, "description": "overridden port" },
			"extra_p": { "type": "string", "default": "abc" }
		},
		"networks": []
	}`), 0o644); err != nil {
		t.Fatal(err)
	}

	kind, meta, params, err := config.InspectTemplateMeta(profilePath, bfs)
	if err != nil {
		t.Fatalf("InspectTemplateMeta: %v", err)
	}
	if kind != config.KindProfile {
		t.Fatalf("kind = %q, want %q", kind, config.KindProfile)
	}
	if meta == nil || meta.Name != "Inspect Test" {
		t.Fatalf("meta = %#v, want Name='Inspect Test'", meta)
	}

	params2, err := config.InspectParams(profilePath, bfs)
	if err != nil {
		t.Fatalf("InspectParams: %v", err)
	}
	if len(params) != 4 || len(params2) != 4 {
		t.Fatalf("expected 4 merged params, got %d / %d: %#v", len(params), len(params2), params)
	}
	if params2["key_file"].Type != "string" || params2["key_file"].Default != nil {
		t.Fatalf("unexpected key_file decl: %#v", params2["key_file"])
	}
	if params2["from_builtin"].Type != "boolean" || params2["from_builtin"].Default != true {
		t.Fatalf("unexpected from_builtin decl: %#v", params2["from_builtin"])
	}
	if params2["port"].Description != "overridden port" {
		t.Fatalf("expected overridden port description, got %#v", params2["port"])
	}

	// Cycle check in InspectParams
	cycA := filepath.Join(dir, "cyc_a.template.jsonc")
	cycB := filepath.Join(dir, "cyc_b.template.jsonc")
	_ = os.WriteFile(cycA, []byte(`{"schema_version":"cwm.config/v1","kind":"template","extends":["./cyc_b.template.jsonc"]}`), 0o644)
	_ = os.WriteFile(cycB, []byte(`{"schema_version":"cwm.config/v1","kind":"template","extends":["./cyc_a.template.jsonc"]}`), 0o644)
	if _, err := config.InspectParams(cycA, bfs); !errors.Is(err, config.ErrCircularExtends) {
		t.Fatalf("expected ErrCircularExtends, got %v", err)
	}

	// Extended target must be template
	nonTmpl := filepath.Join(dir, "bad_ext.profile.jsonc")
	_ = os.WriteFile(nonTmpl, []byte(`{"schema_version":"cwm.config/v1","kind":"profile","extends":["./p.profile.jsonc"]}`), 0o644)
	if _, err := config.InspectParams(nonTmpl, bfs); !errors.Is(err, config.ErrExtendsKind) {
		t.Fatalf("expected ErrExtendsKind, got %v", err)
	}
}

func TestCollectFilePaths_And_ResolvedBundleJSON(t *testing.T) {
	reg := newMockRegistry()
	dir := t.TempDir()

	basePath := filepath.Join(dir, "base.template.jsonc")
	if err := os.WriteFile(basePath, []byte(`{
		"schema_version": "cwm.config/v1",
		"kind": "template",
		"params": {
			"node_key": { "type": "string" }
		}
	}`), 0o644); err != nil {
		t.Fatal(err)
	}

	profilePath := filepath.Join(dir, "profile.jsonc")
	if err := os.WriteFile(profilePath, []byte(`{
		"$schema": "./cwm.schema.json",
		"schema_version": "cwm.config/v1",
		"kind": "profile",
		"profile_meta": { "name": "Original Name", "version": "1.0.0" },
		"extends": ["./base.template.jsonc"],
		"runtime": {
			"log_file": { "path": "./logs/cwm.log" }
		},
		"networks": [
			{
				"id": "default",
				"auth": {
					"type": "auth.mock",
					"config": { "key_file": "./keys/node.cwmkey" }
				},
				"inbounds": [
					{
						"id": "disabled_inb",
						"enabled": false,
						"transport": { "type": "transport.mock_tcp", "config": { "listen": "127.0.0.1:17000" } },
						"decorators": [
							{ "type": "decorator.mock_tls_file", "config": { "mode": "server", "cert_file": "./certs/ignored.pem" } }
						]
					},
					{
						"id": "enabled_inb",
						"transport": { "type": "transport.mock_tcp", "config": { "listen": "127.0.0.1:17001" } },
						"decorators": [
							{ "id": "d_disabled", "enabled": false, "type": "decorator.mock_tls_file", "config": { "mode": "server", "cert_file": "./certs/disabled_dec.pem" } },
							{ "id": "d_enabled", "type": "decorator.mock_tls_file", "config": { "mode": "server", "cert_file": "./certs/server.pem" } }
						]
					}
				],
				"upstreams": [
					{
						"id": "u_disabled",
						"enabled": false,
						"bootstrap_candidates": []
					},
					{
						"id": "u_enabled",
						"bootstrap_candidates": [
							{
								"id": "c_disabled",
								"enabled": false,
								"handler_type": "transport.mock_asset",
								"spec": { "address": "1.2.3.4:7000", "cert_file": "./certs/cand_disabled.pem" }
							},
							{
								"id": "c_enabled",
								"handler_type": "transport.mock_asset",
								"spec": { "address": "1.2.3.4:7001", "cert_file": "./certs/cand.pem" },
								"decorators": [
									{ "id": "cd_disabled", "enabled": false, "type": "decorator.mock_tls_file", "config": { "mode": "client", "cert_file": "./certs/cd_disabled.pem" } },
									{ "id": "cd_enabled", "type": "decorator.mock_tls_file", "config": { "mode": "client", "cert_file": "./certs/cd.pem" } }
								]
							}
						]
					}
				],
				"discovery": [
					{ "id": "disc_disabled", "enabled": false, "type": "discovery.mock_dup2" },
					{
						"id": "disc_static",
						"type": "discovery.mock_static",
						"config": {
							"candidates": [
								{
									"handler_type": "transport.mock_asset",
									"spec": { "address": "5.6.7.8:7001", "cert_file": "./certs/static.pem" }
								}
							]
						}
					}
				]
			}
		]
	}`), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := config.Load(config.LoadOptions{
		ProfilePath: profilePath,
		Params:      map[string]string{"node_key": "unused"},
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
		"/networks/0/auth/config/key_file":                                             "./keys/node.cwmkey",
		"/networks/0/inbounds/1/decorators/1/config/cert_file":                         "./certs/server.pem",
		"/networks/0/upstreams/1/bootstrap_candidates/1/spec/cert_file":                "./certs/cand.pem",
		"/networks/0/upstreams/1/bootstrap_candidates/1/decorators/1/config/cert_file": "./certs/cd.pem",
		"/networks/0/discovery/1/config/candidates/0/spec/cert_file":                   "./certs/static.pem",
	}
	if len(got) != len(expected) {
		t.Fatalf("CollectFilePaths returned %d refs, want %d: %#v", len(got), len(expected), refs)
	}
	for ptr, wantVal := range expected {
		ref, ok := got[ptr]
		if !ok {
			t.Fatalf("missing expected FilePathRef %q; got %#v", ptr, refs)
		}
		if string(ref.Value) != wantVal {
			t.Fatalf("ref[%q].Value = %q, want %q", ptr, ref.Value, wantVal)
		}
		wantAbs := filepath.Join(dir, filepath.FromSlash(wantVal))
		if ref.ResolvedAbs != wantAbs {
			t.Fatalf("ref[%q].ResolvedAbs = %q, want %q", ptr, ref.ResolvedAbs, wantAbs)
		}
	}

	rewrites := map[string]string{
		"/networks/0/auth/config/key_file":                                             "./node.cwmkey",
		"/networks/0/inbounds/1/decorators/1/config/cert_file":                         "./server.pem",
		"/networks/0/upstreams/1/bootstrap_candidates/1/spec/cert_file":                "./cand.pem",
		"/networks/0/upstreams/1/bootstrap_candidates/1/decorators/1/config/cert_file": "./cd.pem",
		"/networks/0/discovery/1/config/candidates/0/spec/cert_file":                   "./static.pem",
	}
	bundleBytes, err := res.ResolvedBundleJSON(rewrites, "Bundled User")
	if err != nil {
		t.Fatalf("ResolvedBundleJSON: %v", err)
	}
	var bundleDoc map[string]any
	if err := json.Unmarshal(bundleBytes, &bundleDoc); err != nil {
		t.Fatalf("Unmarshal bundle JSON: %v", err)
	}
	if _, hasExt := bundleDoc["extends"]; hasExt {
		t.Fatalf("ResolvedBundleJSON must strip extends")
	}
	if _, hasParams := bundleDoc["params"]; hasParams {
		t.Fatalf("ResolvedBundleJSON must strip params")
	}
	if bundleDoc["$schema"] != "./cwm.schema.json" {
		t.Fatalf("ResolvedBundleJSON $schema = %v, want ./cwm.schema.json", bundleDoc["$schema"])
	}
	pm := bundleDoc["profile_meta"].(map[string]any)
	if pm["name"] != "Bundled User" {
		t.Fatalf("profile_meta.name = %v, want Bundled User", pm["name"])
	}
	nets := bundleDoc["networks"].([]any)
	n0 := nets[0].(map[string]any)
	authCfg := n0["auth"].(map[string]any)["config"].(map[string]any)
	if authCfg["key_file"] != "./node.cwmkey" {
		t.Fatalf("rewritten key_file = %v, want ./node.cwmkey", authCfg["key_file"])
	}
	disc1 := n0["discovery"].([]any)[1].(map[string]any)
	cand0Spec := disc1["config"].(map[string]any)["candidates"].([]any)[0].(map[string]any)["spec"].(map[string]any)
	if cand0Spec["cert_file"] != "./static.pem" {
		t.Fatalf("rewritten static candidate cert_file = %v, want ./static.pem", cand0Spec["cert_file"])
	}
}
