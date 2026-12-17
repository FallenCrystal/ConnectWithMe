package static_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/plugins/discovery/static"

	_ "ConnectWithMe/plugins/auth/noise"
	_ "ConnectWithMe/plugins/mux/multipath"
	_ "ConnectWithMe/plugins/outbound/direct"
	_ "ConnectWithMe/plugins/path/hysteresis"
	_ "ConnectWithMe/plugins/transport/tcp"
)

type stubHost struct {
	local model.PeerIdentity

	mu        sync.Mutex
	published map[string]model.Candidate
	withdrawn []string
}

func newStubHost(local model.NodeID) *stubHost {
	return &stubHost{
		local:     model.PeerIdentity{NodeID: local},
		published: make(map[string]model.Candidate),
	}
}

func (h *stubHost) NetworkID() model.NetworkID                                  { return "test-net" }
func (h *stubHost) Local() model.PeerIdentity                                   { return h.local }
func (h *stubHost) Logger() *slog.Logger                                        { return slog.Default() }
func (h *stubHost) Outbound(string) (contract.OutboundPlugin, bool)             { return nil, false }
func (h *stubHost) PacketSocket(string) (contract.SharedPacketSocket, bool)     { return nil, false }
func (h *stubHost) Connector(string) (contract.CandidateConnector, bool)        { return nil, false }
func (h *stubHost) EngineAttachment(_ string, c func() any) any                 { return c() }
func (h *stubHost) SubscribeEvents(...contract.EventType) (<-chan contract.RuntimeEvent, func()) {
	return nil, func() {}
}
func (h *stubHost) AnnounceLocalEndpoint(string, model.EndpointDesc) {}
func (h *stubHost) PublishCandidate(c model.Candidate) {
	h.mu.Lock()
	h.published[c.ID] = c
	h.mu.Unlock()
}
func (h *stubHost) WithdrawCandidate(id string) {
	h.mu.Lock()
	delete(h.published, id)
	h.withdrawn = append(h.withdrawn, id)
	h.mu.Unlock()
}
func (h *stubHost) RemoteCandidates(model.NodeID) []model.Candidate { return nil }
func (h *stubHost) AcceptDynamicInbound(context.Context, contract.RawLink, []contract.LinkDecoratorPlugin) error {
	return nil
}
func (h *stubHost) AttachDynamicOutbound(context.Context, model.NodeID, string, contract.RawLink) error {
	return nil
}
func (h *stubHost) RegisterSignalHandler(string, contract.SignalHandler) func() { return func() {} }
func (h *stubHost) SendSignal(context.Context, model.NodeID, string, []byte) error {
	return nil
}
func (h *stubHost) RegisterExtDatagramHandler(model.ExtFrameID, contract.ExtDatagramHandler) func() {
	return func() {}
}
func (h *stubHost) SendExtDatagram(model.NodeID, model.ExtFrameID, *model.Buffer) error { return nil }
func (h *stubHost) Sessions() []contract.SessionInfo                                   { return nil }
func (h *stubHost) EnsureSession(context.Context, model.NodeID) error                  { return nil }
func (h *stubHost) PublishService(model.ServiceDescriptor, []contract.ProtocolCodecPlugin, contract.InboundServiceHandler) (func(), error) {
	return func() {}, nil
}
func (h *stubHost) WatchServices(contract.ServiceFilter) (<-chan contract.ServiceCatalogEvent, func()) {
	return nil, func() {}
}
func (h *stubHost) OpenServiceChannel(context.Context, contract.OpenServiceRequest) (contract.Channel, error) {
	return nil, nil
}

func TestStaticSchemaAndValidation(t *testing.T) {
	spec, ok := registry.Default().Lookup(static.PluginType)
	if !ok {
		t.Fatalf("plugin %q not registered", static.PluginType)
	}
	if spec.Category != contract.CategoryDiscovery {
		t.Fatalf("unexpected category %q", spec.Category)
	}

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
	if _, err := schema.CompileAndValidateDraft202012(bundle.Strict); err != nil {
		t.Fatalf("Strict schema Draft 2020-12: %v", err)
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Editor); err != nil {
		t.Fatalf("Editor schema Draft 2020-12: %v", err)
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Template); err != nil {
		t.Fatalf("Template schema Draft 2020-12: %v", err)
	}

	strictBytes, err := bundle.StrictJSON()
	if err != nil {
		t.Fatalf("StrictJSON: %v", err)
	}
	var root map[string]any
	if err := json.Unmarshal(strictBytes, &root); err != nil {
		t.Fatalf("unmarshal strict schema: %v", err)
	}
	defs := root["$defs"].(map[string]any)
	scDef, ok := defs["discovery.static.StaticCandidate"].(map[string]any)
	if !ok {
		t.Fatalf("missing discovery.static.StaticCandidate def in %v", defs)
	}
	specProp := scDef["properties"].(map[string]any)["spec"].(map[string]any)
	if specProp["type"] != "object" {
		t.Fatalf("expected StaticCandidate.spec schema type=object, got %#v", specProp)
	}

	cfg := &static.Config{
		Candidates: []static.StaticCandidate{
			{
				ID:          "tcp-line1",
				HandlerType: "transport.tcp",
				Priority:    100,
				Spec:        json.RawMessage(`{"address":"203.0.113.10:7001"}`),
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if specs := cfg.CandidateSpecs(); len(specs) != 1 || specs[0].HandlerType != "transport.tcp" {
		t.Fatalf("unexpected CandidateSpecs: %+v", specs)
	}

	badConfigs := []static.Config{
		{Candidates: []static.StaticCandidate{{HandlerType: "", Spec: json.RawMessage(`{}`)}}},
		{Candidates: []static.StaticCandidate{{HandlerType: "transport.tcp", Scope: "bad_scope", Spec: json.RawMessage(`{}`)}}},
		{Candidates: []static.StaticCandidate{{HandlerType: "transport.tcp", TTLMs: -1, Spec: json.RawMessage(`{}`)}}},
		{Candidates: []static.StaticCandidate{{HandlerType: "transport.tcp", CostWeight: -1, Spec: json.RawMessage(`{}`)}}},
		{Candidates: []static.StaticCandidate{{HandlerType: "transport.tcp", Spec: json.RawMessage(`"not-an-object"`)}}},
		{Candidates: []static.StaticCandidate{
			{ID: "dup", HandlerType: "transport.tcp", Spec: json.RawMessage(`{"address":"1.2.3.4:1"}`)},
			{ID: "dup", HandlerType: "transport.tcp", Spec: json.RawMessage(`{"address":"1.2.3.4:2"}`)},
		}},
	}
	for i, bc := range badConfigs {
		if err := bc.Validate(); err == nil {
			t.Fatalf("badConfigs[%d] unexpectedly passed Validate()", i)
		}
	}
}

func TestStaticStage7ConfigLoadValidation(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "node.cwmkey")
	keyJSON := `{"type":"cwm.node_key","version":1,"name":"host","private_key":"base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`
	if err := os.WriteFile(keyPath, []byte(keyJSON), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	validProfile := filepath.Join(dir, "valid.jsonc")
	validContent := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [{
    "id": "default",
    "auth": {"type": "auth.noise", "config": {"key_file": "./node.cwmkey"}},
    "discovery": [{
      "type": "discovery.static",
      "config": {
        "candidates": [
          {"handler_type": "transport.tcp", "priority": 100, "spec": {"address": "203.0.113.10:7001"}}
        ]
      }
    }]
  }]
}`
	if err := os.WriteFile(validProfile, []byte(validContent), 0o644); err != nil {
		t.Fatalf("write valid profile: %v", err)
	}
	if _, err := config.Load(config.LoadOptions{ProfilePath: validProfile, Registry: registry.Default()}); err != nil {
		t.Fatalf("config.Load(valid) failed: %v", err)
	}

	badSpecProfile := filepath.Join(dir, "bad_spec.jsonc")
	badSpecContent := strings.ReplaceAll(validContent, `"address": "203.0.113.10:7001"`, `"address": "203.0.113.10:7001", "unknown_field": 1`)
	if err := os.WriteFile(badSpecProfile, []byte(badSpecContent), 0o644); err != nil {
		t.Fatalf("write bad spec profile: %v", err)
	}
	if _, err := config.Load(config.LoadOptions{ProfilePath: badSpecProfile, Registry: registry.Default()}); err == nil {
		t.Fatalf("expected Stage 7 error for unknown field in discovery.static spec")
	}
}

func TestStaticPublishAndWithdrawLifecycle(t *testing.T) {
	p := static.New()
	host := newStubHost("n_host_1")
	cfg := &static.Config{
		Candidates: []static.StaticCandidate{
			{
				ID:          "explicit_1",
				HandlerType: "transport.tcp",
				Priority:    90,
				IsRelay:     true,
				CostWeight:  150,
				Tags:        []string{"line-1"},
				Spec:        json.RawMessage(`{"address":"203.0.113.10:7001"}`),
				Scope:       model.ScopeHostOnly,
				TTLMs:       30000,
			},
			{
				HandlerType: "transport.tcp",
				Priority:    80,
				Spec:        json.RawMessage(`{"address":"198.51.100.20:7001"}`),
			},
		},
	}

	if err := p.Provision(contract.ProvisionContext{InstanceID: "static_0"}, cfg); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	p.BindNetworkHost(host)

	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	// Idempotent Start
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("second Start: %v", err)
	}

	host.mu.Lock()
	if len(host.published) != 2 {
		host.mu.Unlock()
		t.Fatalf("expected 2 published candidates, got %d", len(host.published))
	}
	c1, ok := host.published["explicit_1"]
	if !ok {
		host.mu.Unlock()
		t.Fatalf("missing explicit_1 candidate")
	}
	if c1.TargetNode != "n_host_1" || c1.SourcePlugin != "static_0" || c1.Scope != model.ScopeHostOnly || c1.IssuedAt.IsZero() {
		host.mu.Unlock()
		t.Fatalf("unexpected c1: %+v", c1)
	}
	var autoID string
	for id, c := range host.published {
		if id != "explicit_1" {
			autoID = id
			if c.Scope != model.ScopeNetwork || c.TargetNode != "n_host_1" || c.IssuedAt.IsZero() {
				host.mu.Unlock()
				t.Fatalf("unexpected auto candidate: %+v", c)
			}
		}
	}
	host.mu.Unlock()
	if autoID == "" {
		t.Fatalf("expected deterministic auto-generated candidate ID")
	}

	if err := p.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	// Idempotent Stop
	if err := p.Stop(context.Background()); err != nil {
		t.Fatalf("second Stop: %v", err)
	}

	host.mu.Lock()
	defer host.mu.Unlock()
	if len(host.published) != 0 {
		t.Fatalf("expected 0 published candidates after Stop, got %d", len(host.published))
	}
	if len(host.withdrawn) != 2 {
		t.Fatalf("expected 2 withdrawals, got %v", host.withdrawn)
	}
}
