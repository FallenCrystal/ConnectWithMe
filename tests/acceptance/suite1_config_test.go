package acceptance_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
	jv6 "github.com/santhosh-tekuri/jsonschema/v6"
)

// --- Isolated mock plugins (decoupled from plugins/*, core/runtime, internal/testsim) ---

type s1MockPlugin struct{ typ string }

func (p s1MockPlugin) Type() string { return p.typ }

type s1DirectOutboundCfg struct {
	SocketBuffer schema.ByteSize `json:"socket_buffer,omitempty" jsonschema:"description=Socket buffer size"`
}

type s1ChainedOutboundCfg struct {
	Upstream string              `json:"upstream" jsonschema:"required,description=Upstream outbound ID"`
	Password schema.SecretString `json:"password,omitempty" jsonschema:"description=Proxy auth password"`
}

func (c s1ChainedOutboundCfg) ReferencedOutbounds() []contract.OutboundRef {
	if c.Upstream == "" {
		return nil
	}
	return []contract.OutboundRef{{ID: c.Upstream, RequiredCaps: contract.OutboundCaps{Stream: true}}}
}

type s1AuthCfg struct {
	KeyFile schema.FilePath     `json:"key_file" jsonschema:"required,description=Path to node key file"`
	Secret  schema.SecretString `json:"secret,omitempty" jsonschema:"description=Optional shared secret"`
}

type s1MuxCfg struct {
	MaxStreamFramePayload int `json:"max_stream_frame_payload,omitempty" jsonschema:"default=16384,description=Max stream frame payload"`
}

func (c s1MuxCfg) MinReliableCarrierBytes() int {
	return c.MaxStreamFramePayload + 41
}

type s1TCPCfg struct {
	Listen string `json:"listen" jsonschema:"required,description=TCP listen address"`
	Port   int    `json:"port,omitempty" jsonschema:"minimum=1,maximum=65535,description=Optional port override"`
}

type s1TCPDialSpec struct {
	Address string `json:"address" jsonschema:"required,description=Remote TCP address"`
}

type s1TCPLocalOpts struct {
	contract.CommonLocalOptions
	NoDelay bool `json:"no_delay,omitempty" jsonschema:"default=true,description=Enable TCP_NODELAY"`
}

type s1UDPCfg struct {
	Socket string `json:"socket" jsonschema:"required,description=Shared packet socket ID"`
}

func (c s1UDPCfg) ReferencedSockets() []string { return []string{c.Socket} }

type s1UDPDialSpec struct {
	Address string `json:"address" jsonschema:"required,description=Remote UDP address"`
}

type s1UDPLocalOpts struct {
	contract.CommonLocalOptions
	Socket string `json:"socket,omitempty" jsonschema:"description=Shared packet socket ID"`
}

func (c s1UDPLocalOpts) ReferencedSockets() []string {
	if c.Socket == "" {
		return nil
	}
	return []string{c.Socket}
}

type s1WSCfg struct {
	Listen          string `json:"listen" jsonschema:"required,description=WebSocket listen address"`
	MaxMessageBytes int    `json:"max_message_bytes,omitempty" jsonschema:"default=65535,description=Max WebSocket frame bytes"`
}

func (c s1WSCfg) MaxReliableFrameBytes() (int, bool) {
	return c.MaxMessageBytes, true
}

type s1ProxyDecCfg struct {
	TrustedCIDRs schema.CIDRList `json:"trusted_cidrs" jsonschema:"required,description=Trusted proxy source CIDRs"`
	RequireHdr   bool            `json:"require_header,omitempty" jsonschema:"default=true,description=Require proxy header"`
	ReadTimeout  schema.Duration `json:"read_timeout,omitempty" jsonschema:"default=3s,description=Header read timeout"`
}

type s1UDPDropDecCfg struct {
	Rate float64 `json:"rate,omitempty" jsonschema:"minimum=0,maximum=1,description=Drop rate"`
}

type s1ServiceCfg struct {
	ServiceID string `json:"service_id" jsonschema:"required,description=Service identifier"`
	Target    string `json:"target" jsonschema:"required,description=Target address"`
}

type s1CodecCfg struct {
	Delimiter string `json:"delimiter,omitempty" jsonschema:"default=line_lf,enum=line_lf,enum=u32be_len,description=Frame delimiter"`
}

type s1DiscoveryCfg struct {
	EnableRelayServer bool `json:"enable_relay_server,omitempty" jsonschema:"default=false,description=Enable relay"`
}

func newSuite1MockRegistry(includeAll bool) *registry.Registry {
	r := registry.New()

	r.Register(contract.PluginSpec{
		Type:         "outbound.mock_direct",
		Category:     contract.CategoryOutbound,
		Summary:      "Mock direct outbound",
		SlotDefault:  true,
		OutboundCaps: contract.OutboundCaps{Stream: true, Packet: true},
		NewConfig:    func() any { return &s1DirectOutboundCfg{SocketBuffer: 4 * 1024 * 1024} },
		NewPlugin:    func() contract.Plugin { return s1MockPlugin{"outbound.mock_direct"} },
	})
	r.Register(contract.PluginSpec{
		Type:         "outbound.mock_stream_only",
		Category:     contract.CategoryOutbound,
		Summary:      "Mock stream-only outbound",
		OutboundCaps: contract.OutboundCaps{Stream: true, Packet: false},
		NewConfig:    func() any { return &contract.EmptyConfig{} },
		NewPlugin:    func() contract.Plugin { return s1MockPlugin{"outbound.mock_stream_only"} },
	})
	r.Register(contract.PluginSpec{
		Type:         "outbound.mock_chain",
		Category:     contract.CategoryOutbound,
		Summary:      "Mock chained outbound",
		OutboundCaps: contract.OutboundCaps{Stream: true, Packet: false},
		NewConfig:    func() any { return &s1ChainedOutboundCfg{} },
		NewPlugin:    func() contract.Plugin { return s1MockPlugin{"outbound.mock_chain"} },
	})

	r.Register(contract.PluginSpec{
		Type:      "auth.mock_noise",
		Category:  contract.CategoryAuth,
		Summary:   "Mock noise authenticator",
		NewConfig: func() any { return &s1AuthCfg{} },
		NewPlugin: func() contract.Plugin { return s1MockPlugin{"auth.mock_noise"} },
	})

	r.Register(contract.PluginSpec{
		Type:        "mux.mock_multipath",
		Category:    contract.CategoryMux,
		Summary:     "Mock multipath mux",
		SlotDefault: true,
		NewConfig:   func() any { return &s1MuxCfg{MaxStreamFramePayload: 16384} },
		NewPlugin:   func() contract.Plugin { return s1MockPlugin{"mux.mock_multipath"} },
	})

	r.Register(contract.PluginSpec{
		Type:        "path.mock_latency",
		Category:    contract.CategoryPathPolicy,
		Summary:     "Mock latency-first path policy",
		SlotDefault: true,
		NewConfig:   func() any { return &contract.EmptyConfig{} },
		NewPlugin:   func() contract.Plugin { return s1MockPlugin{"path.mock_latency"} },
	})

	r.Register(contract.PluginSpec{
		Type:                 "transport.mock_tcp",
		Category:             contract.CategoryTransport,
		Summary:              "Mock TCP transport",
		LinkKinds:            contract.LinkKindStream,
		RequiredOutboundCaps: contract.OutboundCaps{Stream: true},
		NewConfig:            func() any { return &s1TCPCfg{} },
		NewPlugin:            func() contract.Plugin { return s1MockPlugin{"transport.mock_tcp"} },
		Connectors: []contract.ConnectorSpec{
			{
				HandlerType:     "transport.mock_tcp",
				NewDialSpec:     func() any { return &s1TCPDialSpec{} },
				NewLocalOptions: func() any { return &s1TCPLocalOpts{NoDelay: true} },
			},
		},
	})
	r.Register(contract.PluginSpec{
		Type:                 "transport.mock_udp",
		Category:             contract.CategoryTransport,
		Summary:              "Mock UDP transport",
		LinkKinds:            contract.LinkKindPacket,
		RequiredOutboundCaps: contract.OutboundCaps{Packet: true},
		NewConfig:            func() any { return &s1UDPCfg{} },
		NewPlugin:            func() contract.Plugin { return s1MockPlugin{"transport.mock_udp"} },
		Connectors: []contract.ConnectorSpec{
			{
				HandlerType:     "transport.mock_udp",
				NewDialSpec:     func() any { return &s1UDPDialSpec{} },
				NewLocalOptions: func() any { return &s1UDPLocalOpts{} },
			},
		},
	})
	r.Register(contract.PluginSpec{
		Type:                 "transport.mock_ws",
		Category:             contract.CategoryTransport,
		Summary:              "Mock WS transport",
		LinkKinds:            contract.LinkKindPacket,
		RequiredOutboundCaps: contract.OutboundCaps{Stream: true},
		NewConfig:            func() any { return &s1WSCfg{MaxMessageBytes: 65535} },
		NewPlugin:            func() contract.Plugin { return s1MockPlugin{"transport.mock_ws"} },
	})

	r.Register(contract.PluginSpec{
		Type:      "decorator.mock_proxy_protocol",
		Category:  contract.CategoryDecorator,
		Summary:   "Mock proxy protocol decorator",
		LinkKinds: contract.LinkKindStream,
		NewConfig: func() any { return &s1ProxyDecCfg{RequireHdr: true} },
		NewPlugin: func() contract.Plugin { return s1MockPlugin{"decorator.mock_proxy_protocol"} },
	})
	r.Register(contract.PluginSpec{
		Type:      "decorator.mock_packet_only",
		Category:  contract.CategoryDecorator,
		Summary:   "Mock packet-only decorator",
		LinkKinds: contract.LinkKindPacket,
		NewConfig: func() any { return &s1UDPDropDecCfg{} },
		NewPlugin: func() contract.Plugin { return s1MockPlugin{"decorator.mock_packet_only"} },
	})

	if includeAll {
		r.Register(contract.PluginSpec{
			Type:      "discovery.mock_relay",
			Category:  contract.CategoryDiscovery,
			Summary:   "Mock discovery relay",
			NewConfig: func() any { return &s1DiscoveryCfg{} },
			NewPlugin: func() contract.Plugin { return s1MockPlugin{"discovery.mock_relay"} },
		})
		r.Register(contract.PluginSpec{
			Type:      "codec.mock_delimiter",
			Category:  contract.CategoryCodec,
			Summary:   "Mock delimiter codec",
			NewConfig: func() any { return &s1CodecCfg{Delimiter: "line_lf"} },
			NewPlugin: func() contract.Plugin { return s1MockPlugin{"codec.mock_delimiter"} },
		})
		r.Register(contract.PluginSpec{
			Type:      "service.mock_forward",
			Category:  contract.CategoryService,
			Summary:   "Mock forward service",
			NewConfig: func() any { return &s1ServiceCfg{} },
			NewPlugin: func() contract.Plugin { return s1MockPlugin{"service.mock_forward"} },
		})
	}

	return r
}

func compileDraft202012JSON(t *testing.T, schemaBytes []byte) *jv6.Schema {
	t.Helper()
	doc, err := jv6.UnmarshalJSON(bytes.NewReader(schemaBytes))
	if err != nil {
		t.Fatalf("UnmarshalJSON schema: %v", err)
	}
	c := jv6.NewCompiler()
	c.DefaultDraft(jv6.Draft2020)
	const url = "mem://suite1/schema.json"
	if err := c.AddResource(url, doc); err != nil {
		t.Fatalf("AddResource: %v", err)
	}
	compiled, err := c.Compile(url)
	if err != nil {
		t.Fatalf("Compile Draft 2020-12: %v", err)
	}
	return compiled
}

func writeTestFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", path, err)
	}
	return path
}

func TestSuite1_ExportedSchemasAndVariants(t *testing.T) {
	// 1. Test sparse registry (discovery, codec, service have 0 registered plugins)
	sparseReg := newSuite1MockRegistry(false)
	sparseBundle, err := config.BuildSchemaBundle(sparseReg)
	if err != nil {
		t.Fatalf("BuildSchemaBundle(sparse) failed: %v", err)
	}

	for name, getter := range map[string]func() ([]byte, error){
		"Strict":   sparseBundle.StrictJSON,
		"Editor":   sparseBundle.EditorJSON,
		"Template": sparseBundle.TemplateJSON,
	} {
		raw, err := getter()
		if err != nil {
			t.Fatalf("%sJSON failed: %v", name, err)
		}
		compileDraft202012JSON(t, raw)
	}

	// Verify 0-plugin category uses pattern (not "enum": []).
	strictBytes, _ := sparseBundle.StrictJSON()
	var strictMap map[string]any
	if err := json.Unmarshal(strictBytes, &strictMap); err != nil {
		t.Fatalf("unmarshal strict schema: %v", err)
	}
	defs := strictMap["$defs"].(map[string]any)
	slotDisc := defs["slot.discovery"].(map[string]any)
	discType := slotDisc["properties"].(map[string]any)["type"].(map[string]any)
	if _, hasEnum := discType["enum"]; hasEnum {
		t.Fatalf("empty slot.discovery must omit enum, got %#v", discType["enum"])
	}
	if pat, _ := discType["pattern"].(string); !strings.Contains(pat, `^discovery\.`) {
		t.Fatalf("empty slot.discovery expected ^discovery pattern, got %q", pat)
	}

	// 2. Full mock registry: test Strict vs Editor vs Template behavioral differences.
	fullReg := newSuite1MockRegistry(true)
	bundle, err := config.BuildSchemaBundle(fullReg)
	if err != nil {
		t.Fatalf("BuildSchemaBundle(full) failed: %v", err)
	}
	editorJSON, err := bundle.EditorJSON()
	if err != nil {
		t.Fatalf("EditorJSON: %v", err)
	}
	templateJSON, err := bundle.TemplateJSON()
	if err != nil {
		t.Fatalf("TemplateJSON: %v", err)
	}
	strictJSON, err := bundle.StrictJSON()
	if err != nil {
		t.Fatalf("StrictJSON: %v", err)
	}

	strictCompiled := compileDraft202012JSON(t, strictJSON)
	editorCompiled := compileDraft202012JSON(t, editorJSON)
	templateCompiled := compileDraft202012JSON(t, templateJSON)

	// Profile with ${param.*} placeholders on integer, boolean, duration, byte_size, file_path:
	// Editor MUST accept; Strict MUST reject.
	placeholderProfile := `{
		"schema_version": "cwm.config/v1",
		"kind": "profile",
		"params": {
			"port": { "type": "integer", "default": 17001 },
			"nodelay": { "type": "boolean", "default": true },
			"timeout": { "type": "string", "default": "5s" },
			"buf_size": { "type": "string", "default": "8MiB" },
			"key_dir": { "type": "string", "default": "./keys" }
		},
		"runtime": {
			"shutdown_timeout": "${param.timeout}"
		},
		"networks": [
			{
				"id": "default",
				"auth": {
					"type": "auth.mock_noise",
					"config": { "key_file": "${param.key_dir}/node.cwmkey" }
				},
				"outbounds": [
					{
						"id": "direct",
						"type": "outbound.mock_direct",
						"config": { "socket_buffer": "${param.buf_size}" }
					}
				],
				"inbounds": [
					{
						"id": "tcp_in",
						"transport": {
							"type": "transport.mock_tcp",
							"config": { "listen": "127.0.0.1:17001", "port": "${param.port}" }
						},
						"decorators": [
							{
								"type": "decorator.mock_proxy_protocol",
								"config": {
									"trusted_cidrs": ["127.0.0.0/8"],
									"require_header": "${env.REQUIRE_HDR:-true}",
									"read_timeout": "${param.timeout}"
								}
							}
						]
					}
				],
				"upstreams": [
					{
						"id": "main_host",
						"bootstrap_candidates": [
							{
								"id": "c1",
								"handler_type": "transport.mock_tcp",
								"spec": { "address": "host.example.com:7001" },
								"local_options": { "no_delay": "${param.nodelay}" }
							}
						]
					}
				]
			}
		]
	}`
	inst, err := jv6.UnmarshalJSON(strings.NewReader(placeholderProfile))
	if err != nil {
		t.Fatalf("UnmarshalJSON placeholderProfile: %v", err)
	}
	if err := editorCompiled.Validate(inst); err != nil {
		t.Fatalf("Editor schema (cwm.schema.json) rejected valid placeholders: %v", err)
	}
	if err := strictCompiled.Validate(inst); err == nil {
		t.Fatal("Strict schema unexpectedly accepted ${param.*}/${env.*} placeholders on non-string/common fields")
	}

	// Partial fragment missing required fields (schema_version, networks, auth, config.listen):
	// Template MUST accept; Editor MUST reject.
	partialFragment := `{
		"kind": "template",
		"networks": [
			{
				"id": "default",
				"inbounds": [
					{
						"id": "tcp_in",
						"transport": {
							"type": "transport.mock_tcp",
							"config": { "port": "${param.port}" }
						}
					}
				]
			}
		]
	}`
	tmplInst, err := jv6.UnmarshalJSON(strings.NewReader(partialFragment))
	if err != nil {
		t.Fatalf("UnmarshalJSON partialFragment: %v", err)
	}
	if err := templateCompiled.Validate(tmplInst); err != nil {
		t.Fatalf("Template schema (cwm.template.schema.json) rejected partial fragment: %v", err)
	}
	if err := editorCompiled.Validate(tmplInst); err == nil {
		t.Fatal("Editor schema unexpectedly accepted partial fragment missing required fields")
	}
}

func TestSuite1_JSONC_Extends_Params_SlotDefaults_And_Secrets(t *testing.T) {
	reg := newSuite1MockRegistry(true)
	dir := t.TempDir()

	// Base template with comments, trailing commas, secret param, env interpolation, and $${ escape.
	basePath := writeTestFile(t, filepath.Join(dir, "base.template.jsonc"), `{
		// Base template comment
		"schema_version": "cwm.config/v1",
		"kind": "template",
		"params": {
			"listen_port": { "type": "integer", "default": 17000, "minimum": 1, "maximum": 65535 },
			"no_delay": { "type": "boolean", "default": true },
			"api_secret": { "type": "string", "secret": true, "default": "super-secret-param" },
		},
		"networks": [
			{
				"id": "default",
				"auth": {
					"type": "auth.mock_noise",
					"config": {
						"key_file": "./node.cwmkey",
						"secret": "${param.api_secret}",
					},
				},
				"inbounds": [
					{
						"id": "in_first",
						"transport": {
							"type": "transport.mock_tcp",
							"config": { "listen": "127.0.0.1:17000", "port": 17000 },
						},
						"decorators": [
							{
								"id": "dec_proxy",
								"type": "decorator.mock_proxy_protocol",
								"config": {
									"trusted_cidrs": ["127.0.0.0/8"],
									"require_header": true,
								},
							},
						],
					},
				],
				"upstreams": [
					{
						"id": "host_up",
						"bootstrap_candidates": [
							{
								"id": "cand_1",
								"handler_type": "transport.mock_tcp",
								"spec": { "address": "198.51.100.10:7001" },
								"local_options": { "no_delay": "${param.no_delay}" },
							},
						],
					},
				],
			},
		],
	}`)

	// Overlay template merges by ID on networks/default, updates in_first/dec_proxy, and adds service + codec.
	overlayPath := writeTestFile(t, filepath.Join(dir, "overlay.template.jsonc"), `{
		/* Multi-line
		   overlay comment */
		"schema_version": "cwm.config/v1",
		"kind": "template",
		"extends": ["./base.template.jsonc"],
		"networks": [
			{
				"id": "default",
				"inbounds": [
					{
						"id": "in_first",
						"decorators": [
							{
								"id": "dec_proxy",
								"config": {
									"require_header": false,
								},
							},
						],
					},
				],
				"services": [
					{
						"id": "svc_1",
						"service": {
							"type": "service.mock_forward",
							"config": {
								"service_id": "demo",
								"target": "${env.CWM_TEST_TARGET:-127.0.0.1:25565}",
							},
						},
						"codecs": [
							{ "id": "cd_1", "type": "codec.mock_delimiter" },
						],
					},
				],
			},
		],
	}`)
	_ = basePath
	_ = overlayPath

	// Top-level profile: omits mux, path_policy, and outbounds (testing Stage 4 materialization),
	// overrides listen_port via Params, uses $${literal} escape and strong-typed ${param.*}.
	profilePath := writeTestFile(t, filepath.Join(dir, "profile.jsonc"), `{
		"$schema": "./cwm.schema.json",
		"schema_version": "cwm.config/v1",
		"kind": "profile",
		"profile_meta": {
			"name": "Suite1 Profile",
			"description": "Literal escape $${param.not_interpolated}",
		},
		"extends": ["./overlay.template.jsonc"],
		"networks": [
			{
				"id": "default",
				"inbounds": [
					{
						"id": "in_first",
						"transport": {
							"config": {
								"listen": "127.0.0.1:${param.listen_port}",
								"port": "${param.listen_port}",
							},
						},
					},
				],
				"upstreams": [
					{
						"id": "host_up",
						"bootstrap_candidates": [
							{
								"id": "cand_1",
								"local_options": { "no_delay": "${param.no_delay}" },
							},
						],
					},
				],
			},
		],
	}`)

	res, err := config.Load(config.LoadOptions{
		ProfilePath: profilePath,
		Params: map[string]string{
			"listen_port": "18080",
			"no_delay":    "false",
		},
		EnvLookup: func(key string) (string, bool) {
			return "", false // force :-default fallback
		},
		Registry: reg,
	})
	if err != nil {
		t.Fatalf("config.Load failed: %v", err)
	}

	// Verify $${ escape produced literal ${...}
	if res.Root.ProfileMeta == nil || res.Root.ProfileMeta.Description != "Literal escape ${param.not_interpolated}" {
		t.Fatalf("escaped description = %+v", res.Root.ProfileMeta)
	}

	if len(res.Networks) != 1 {
		t.Fatalf("len(Networks) = %d, want 1", len(res.Networks))
	}
	net0 := res.Networks[0]

	// Stage 4 slot default materialization assertions
	if net0.Mux.Spec.Type != "mux.mock_multipath" {
		t.Fatalf("materialized Mux = %q, want mux.mock_multipath", net0.Mux.Spec.Type)
	}
	if net0.PathPolicy.Spec.Type != "path.mock_latency" {
		t.Fatalf("materialized PathPolicy = %q, want path.mock_latency", net0.PathPolicy.Spec.Type)
	}
	if len(net0.Outbounds) != 1 || net0.Outbounds[0].Envelope.ID != "direct" || net0.Outbounds[0].Spec.Type != "outbound.mock_direct" {
		t.Fatalf("materialized Outbounds = %+v", net0.Outbounds)
	}

	// Verify strong-typed & embedded interpolation + extends merge-by-ID
	trCfg := net0.Inbounds[0].Transport.Config.(*s1TCPCfg)
	if trCfg.Listen != "127.0.0.1:18080" || trCfg.Port != 18080 {
		t.Fatalf("transport config = %+v, want listen 127.0.0.1:18080 port 18080", trCfg)
	}
	decCfg := net0.Inbounds[0].Decorators[0].Config.(*s1ProxyDecCfg)
	if decCfg.RequireHdr != false {
		t.Fatalf("overlay decorator require_header = %v, want false", decCfg.RequireHdr)
	}
	loCfg := net0.Upstreams[0].Candidates[0].LocalOptions.(*s1TCPLocalOpts)
	if loCfg.NoDelay != false {
		t.Fatalf("strong-typed boolean param no_delay = %v, want false", loCfg.NoDelay)
	}
	svcCfg := net0.Services[0].Service.Config.(*s1ServiceCfg)
	if svcCfg.Target != "127.0.0.1:25565" {
		t.Fatalf("env default target = %q, want 127.0.0.1:25565", svcCfg.Target)
	}

	// Verify PrintResolved strong-typed JSON output & SecretString redaction
	redactedBytes, err := res.PrintResolved(false)
	if err != nil {
		t.Fatalf("PrintResolved(false): %v", err)
	}
	redactedStr := string(redactedBytes)
	if strings.Contains(redactedStr, "super-secret-param") {
		t.Fatalf("PrintResolved(false) leaked secret:\n%s", redactedStr)
	}
	if !strings.Contains(redactedStr, "[REDACTED]") {
		t.Fatalf("PrintResolved(false) missing [REDACTED]:\n%s", redactedStr)
	}
	// Strong-typed integer/boolean in resolved JSON (unquoted 18080 and false)
	if !strings.Contains(redactedStr, `"port": 18080`) {
		t.Fatalf("PrintResolved did not emit integer JSON for ${param.listen_port}:\n%s", redactedStr)
	}
	if !strings.Contains(redactedStr, `"no_delay": false`) {
		t.Fatalf("PrintResolved did not emit boolean JSON for ${param.no_delay}:\n%s", redactedStr)
	}

	revealedBytes, err := res.PrintResolved(true)
	if err != nil {
		t.Fatalf("PrintResolved(true): %v", err)
	}
	if !strings.Contains(string(revealedBytes), "super-secret-param") {
		t.Fatalf("PrintResolved(true) did not reveal secret:\n%s", string(revealedBytes))
	}

	// Verify PatchJSONC preserves comments & formatting
	patchTarget := writeTestFile(t, filepath.Join(dir, "patch_target.jsonc"), "{\n  // Keep this comment\n  \"kind\": \"profile\",\n  \"items\": [\"a\"],\n}\n")
	if err := config.PatchJSONC(patchTarget, []byte(`[{"op":"add","path":"/items/-","value":"b"}]`)); err != nil {
		t.Fatalf("PatchJSONC failed: %v", err)
	}
	patchedRaw, err := os.ReadFile(patchTarget)
	if err != nil {
		t.Fatalf("ReadFile patched: %v", err)
	}
	if !strings.Contains(string(patchedRaw), "// Keep this comment") || !strings.Contains(string(patchedRaw), `"b"`) {
		t.Fatalf("PatchJSONC did not preserve comment or apply patch:\n%s", string(patchedRaw))
	}
}

func TestSuite1_DiagnosticsOriginAcrossExtendsAndTypoDidYouMean(t *testing.T) {
	reg := newSuite1MockRegistry(true)
	dir := t.TempDir()

	// Place a typo "trust_cidrs" (should be "trusted_cidrs") on an exact known line/col in base.template.jsonc,
	// AND shift its array index via merge-by-ID in profile.jsonc!
	baseContent := strings.Join([]string{
		`{`,
		`  "schema_version": "cwm.config/v1",`,
		`  "kind": "template",`,
		`  "networks": [`,
		`    {`,
		`      "id": "net_a",`,
		`      "auth": { "type": "auth.mock_noise", "config": { "key_file": "./a.cwmkey" } },`,
		`      "inbounds": [`,
		`        {`,
		`          "id": "in_from_base",`,
		`          "transport": { "type": "transport.mock_tcp", "config": { "listen": "127.0.0.1:7001" } },`,
		`          "decorators": [`,
		`            {`,
		`              "id": "proxy_dec",`,
		`              "type": "decorator.mock_proxy_protocol",`,
		`              "config": {`,
		`                "trust_cidrs": ["127.0.0.0/8"]`, // line 17, col 17
		`              }`,
		`            }`,
		`          ]`,
		`        }`,
		`      ]`,
		`    }`,
		`  ]`,
		`}`,
	}, "\n")
	basePath := writeTestFile(t, filepath.Join(dir, "base.template.jsonc"), baseContent)

	// Profile introduces another network before/alongside and merges net_a by ID.
	profilePath := writeTestFile(t, filepath.Join(dir, "profile.jsonc"), `{
		"schema_version": "cwm.config/v1",
		"kind": "profile",
		"extends": ["./base.template.jsonc"],
		"networks": [
			{
				"id": "net_a",
				"inbounds": [
					{
						"id": "in_from_profile",
						"transport": { "type": "transport.mock_tcp", "config": { "listen": "127.0.0.1:7002" } }
					},
					{
						"id": "in_from_base",
						"tags": ["merged"]
					}
				]
			}
		]
	}`)

	_, err := config.Load(config.LoadOptions{
		ProfilePath: profilePath,
		Registry:    reg,
	})
	if !errors.Is(err, config.ErrSchemaViolation) {
		t.Fatalf("expected ErrSchemaViolation, got: %v", err)
	}
	diags := config.ExtractDiagnostics(err)
	if len(diags) == 0 {
		t.Fatalf("expected structured diagnostics, got none")
	}

	foundTypo := false
	for _, d := range diags {
		if strings.Contains(d.Message, "trust_cidrs") && strings.Contains(d.Message, "did you mean 'trusted_cidrs'") {
			foundTypo = true
			if d.Stage != config.StageJSONSchema {
				t.Fatalf("typo diagnostic Stage = %q, want %q", d.Stage, config.StageJSONSchema)
			}
			if d.File != basePath {
				t.Fatalf("typo diagnostic File = %q, want original template %q", d.File, basePath)
			}
			if d.Line != 17 || d.Column != 17 {
				t.Fatalf("typo diagnostic Line:Col = %d:%d, want 17:17", d.Line, d.Column)
			}
		}
	}
	if !foundTypo {
		t.Fatalf("expected typo 'did you mean' diagnostic, got: %+v", diags)
	}
}

func TestSuite1_CrossReferencesAndSemanticErrors(t *testing.T) {
	reg := newSuite1MockRegistry(true)

	t.Run("dangling outbound reference", func(t *testing.T) {
		dir := t.TempDir()
		p := writeTestFile(t, filepath.Join(dir, "profile.jsonc"), `{
			"schema_version": "cwm.config/v1",
			"kind": "profile",
			"networks": [{
				"id": "default",
				"auth": { "type": "auth.mock_noise", "config": { "key_file": "./k.cwmkey" } },
				"packet_sockets": [{ "id": "udp_main", "outbound": "missing_ob", "bind": "0.0.0.0:0" }]
			}]
		}`)
		_, err := config.Load(config.LoadOptions{ProfilePath: p, Registry: reg})
		if !errors.Is(err, config.ErrDanglingReference) {
			t.Fatalf("got %v, want ErrDanglingReference", err)
		}
	})

	t.Run("dangling packet socket reference", func(t *testing.T) {
		dir := t.TempDir()
		p := writeTestFile(t, filepath.Join(dir, "profile.jsonc"), `{
			"schema_version": "cwm.config/v1",
			"kind": "profile",
			"networks": [{
				"id": "default",
				"auth": { "type": "auth.mock_noise", "config": { "key_file": "./k.cwmkey" } },
				"inbounds": [{
					"id": "udp_in",
					"transport": { "type": "transport.mock_udp", "config": { "socket": "nonexistent_sock" } }
				}]
			}]
		}`)
		_, err := config.Load(config.LoadOptions{ProfilePath: p, Registry: reg})
		if !errors.Is(err, config.ErrDanglingReference) {
			t.Fatalf("got %v, want ErrDanglingReference", err)
		}
	})

	t.Run("incompatible LinkKinds between decorator and transport", func(t *testing.T) {
		dir := t.TempDir()
		p := writeTestFile(t, filepath.Join(dir, "profile.jsonc"), `{
			"schema_version": "cwm.config/v1",
			"kind": "profile",
			"networks": [{
				"id": "default",
				"auth": { "type": "auth.mock_noise", "config": { "key_file": "./k.cwmkey" } },
				"packet_sockets": [{ "id": "udp_main", "bind": "0.0.0.0:0" }],
				"inbounds": [{
					"id": "udp_in",
					"transport": { "type": "transport.mock_udp", "config": { "socket": "udp_main" } },
					"decorators": [{
						"type": "decorator.mock_proxy_protocol",
						"config": { "trusted_cidrs": ["127.0.0.0/8"] }
					}]
				}]
			}]
		}`)
		_, err := config.Load(config.LoadOptions{ProfilePath: p, Registry: reg})
		if !errors.Is(err, config.ErrIncompatibleLinkKind) {
			t.Fatalf("got %v, want ErrIncompatibleLinkKind", err)
		}
	})

	t.Run("insufficient transport reliable frame capacity for mux", func(t *testing.T) {
		dir := t.TempDir()
		p := writeTestFile(t, filepath.Join(dir, "profile.jsonc"), `{
			"schema_version": "cwm.config/v1",
			"kind": "profile",
			"networks": [{
				"id": "default",
				"auth": { "type": "auth.mock_noise", "config": { "key_file": "./k.cwmkey" } },
				"mux": { "type": "mux.mock_multipath", "config": { "max_stream_frame_payload": 16384 } },
				"inbounds": [{
					"id": "ws_in",
					"transport": {
						"type": "transport.mock_ws",
						"config": { "listen": "127.0.0.1:8080", "max_message_bytes": 16400 }
					}
				}]
			}]
		}`)
		_, err := config.Load(config.LoadOptions{ProfilePath: p, Registry: reg})
		if !errors.Is(err, config.ErrInsufficientCapacity) {
			t.Fatalf("got %v, want ErrInsufficientCapacity", err)
		}
	})

	t.Run("missing SlotDefault returns ErrNoSlotDefault", func(t *testing.T) {
		noDefaultReg := registry.New()
		noDefaultReg.Register(contract.PluginSpec{
			Type:      "auth.mock_noise",
			Category:  contract.CategoryAuth,
			NewConfig: func() any { return &s1AuthCfg{} },
			NewPlugin: func() contract.Plugin { return s1MockPlugin{"auth.mock_noise"} },
		})
		dir := t.TempDir()
		p := writeTestFile(t, filepath.Join(dir, "profile.jsonc"), `{
			"schema_version": "cwm.config/v1",
			"kind": "profile",
			"networks": [{
				"id": "default",
				"auth": { "type": "auth.mock_noise", "config": { "key_file": "./k.cwmkey" } }
			}]
		}`)
		_, err := config.Load(config.LoadOptions{ProfilePath: p, Registry: noDefaultReg})
		if !errors.Is(err, config.ErrNoSlotDefault) {
			t.Fatalf("got %v, want ErrNoSlotDefault", err)
		}
	})

	t.Run("undefined env var returns ErrUndefinedEnv", func(t *testing.T) {
		dir := t.TempDir()
		p := writeTestFile(t, filepath.Join(dir, "profile.jsonc"), `{
			"schema_version": "cwm.config/v1",
			"kind": "profile",
			"networks": [{
				"id": "default",
				"auth": { "type": "auth.mock_noise", "config": { "key_file": "${env.MISSING_CWM_KEY}" } }
			}]
		}`)
		_, err := config.Load(config.LoadOptions{
			ProfilePath: p,
			EnvLookup:   func(string) (string, bool) { return "", false },
			Registry:    reg,
		})
		if !errors.Is(err, config.ErrUndefinedEnv) {
			t.Fatalf("got %v, want ErrUndefinedEnv", err)
		}
	})
}
