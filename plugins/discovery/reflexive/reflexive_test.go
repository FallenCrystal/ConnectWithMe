package reflexive_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/events"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/plugins/discovery/reflexive"
)

type stubHost struct {
	netID model.NetworkID
	local model.PeerIdentity
	bus   *events.EventBus

	mu        sync.Mutex
	sessions  []contract.SessionInfo
	published map[string]model.Candidate
	pubOrder  []string
	withdrawn []string
	notifyCh  chan struct{}
}

func newStubHost(local model.NodeID) *stubHost {
	return &stubHost{
		netID:     "test-net",
		local:     model.PeerIdentity{NodeID: local},
		bus:       events.NewBus(),
		published: make(map[string]model.Candidate),
		notifyCh:  make(chan struct{}, 16),
	}
}

func (h *stubHost) setSessions(s []contract.SessionInfo) {
	h.mu.Lock()
	h.sessions = s
	h.mu.Unlock()
}

func (h *stubHost) NetworkID() model.NetworkID                              { return h.netID }
func (h *stubHost) Local() model.PeerIdentity                               { return h.local }
func (h *stubHost) Logger() *slog.Logger                                    { return slog.Default() }
func (h *stubHost) Outbound(string) (contract.OutboundPlugin, bool)         { return nil, false }
func (h *stubHost) PacketSocket(string) (contract.SharedPacketSocket, bool) { return nil, false }
func (h *stubHost) Connector(string) (contract.CandidateConnector, bool)    { return nil, false }
func (h *stubHost) EngineAttachment(_ string, c func() any) any             { return c() }
func (h *stubHost) SubscribeEvents(types ...contract.EventType) (<-chan contract.RuntimeEvent, func()) {
	return h.bus.Subscribe(h.netID, types...)
}
func (h *stubHost) AnnounceLocalEndpoint(string, model.EndpointDesc) {}
func (h *stubHost) PublishCandidate(c model.Candidate) {
	h.mu.Lock()
	h.published[c.ID] = c
	h.pubOrder = append(h.pubOrder, c.ID)
	h.mu.Unlock()
	select {
	case h.notifyCh <- struct{}{}:
	default:
	}
}
func (h *stubHost) WithdrawCandidate(id string) {
	h.mu.Lock()
	delete(h.published, id)
	h.withdrawn = append(h.withdrawn, id)
	h.mu.Unlock()
	select {
	case h.notifyCh <- struct{}{}:
	default:
	}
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
func (h *stubHost) Sessions() []contract.SessionInfo {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]contract.SessionInfo, len(h.sessions))
	copy(out, h.sessions)
	return out
}
func (h *stubHost) EnsureSession(context.Context, model.NodeID) error { return nil }
func (h *stubHost) PublishService(model.ServiceDescriptor, []contract.ProtocolCodecPlugin, contract.InboundServiceHandler) (func(), error) {
	return func() {}, nil
}
func (h *stubHost) WatchServices(contract.ServiceFilter) (<-chan contract.ServiceCatalogEvent, func()) {
	return nil, func() {}
}
func (h *stubHost) OpenServiceChannel(context.Context, contract.OpenServiceRequest) (contract.Channel, error) {
	return nil, nil
}

func TestReflexiveSchemaAndDefaults(t *testing.T) {
	spec, ok := registry.Default().Lookup(reflexive.PluginType)
	if !ok {
		t.Fatalf("plugin %q not registered", reflexive.PluginType)
	}
	if spec.Category != contract.CategoryDiscovery {
		t.Fatalf("unexpected category %q", spec.Category)
	}
	def := spec.NewConfig().(*reflexive.Config)
	if !def.PublishUDPReflexive || def.Priority != 50 {
		t.Fatalf("unexpected defaults: %+v", def)
	}

	bundle, err := schema.GenerateSchemas(&config.RootConfig{}, []schema.PluginSchemaInput{
		{
			Type:         spec.Type,
			Category:     string(spec.Category),
			Summary:      spec.Summary,
			ConfigSample: spec.NewConfig(),
		},
	})
	if err != nil {
		t.Fatalf("GenerateSchemas: %v", err)
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Strict); err != nil {
		t.Fatalf("Strict schema Draft 2020-12: %v", err)
	}
}

func TestReflexiveObservationFilteringAndReplacement(t *testing.T) {
	host := newStubHost("n_client")
	defer host.bus.Close()

	host.setSessions([]contract.SessionInfo{
		{
			Peer:  model.PeerIdentity{NodeID: "n_anchor", Grants: model.PeerGrants{IsAnchor: true}},
			State: contract.SessionActive,
		},
		{
			Peer:  model.PeerIdentity{NodeID: "n_peer", Grants: model.PeerGrants{IsAnchor: false}},
			State: contract.SessionActive,
		},
	})

	p := reflexive.New()
	if err := p.Provision(contract.ProvisionContext{InstanceID: "refl_0"}, reflexive.DefaultConfig()); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	p.BindNetworkHost(host)
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = p.Stop(context.Background()) }()

	emit := func(ev contract.ObservedEndpointEvent) {
		host.bus.Publish(contract.RuntimeEvent{
			Type:    contract.EventObservedEndpoint,
			Network: "test-net",
			Peer:    ev.Reporter,
			Data:    ev,
		})
	}

	// Non-anchor, TCP, empty socket_id, invalid IP -> must all be ignored.
	emit(contract.ObservedEndpointEvent{
		Reporter:  "n_peer",
		Endpoint:  model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.5:5000"},
		Transport: "udp",
		SocketID:  "udp_main",
	})
	emit(contract.ObservedEndpointEvent{
		Reporter:  "n_anchor",
		Endpoint:  model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.5:5001"},
		Transport: "tcp",
		SocketID:  "udp_main",
	})
	emit(contract.ObservedEndpointEvent{
		Reporter:  "n_anchor",
		Endpoint:  model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.5:5002"},
		Transport: "udp",
		SocketID:  "",
	})
	emit(contract.ObservedEndpointEvent{
		Reporter:  "n_anchor",
		Endpoint:  model.EndpointDesc{Kind: model.EndpointKindIP, Value: "not-an-addr"},
		Transport: "udp",
		SocketID:  "udp_main",
	})
	emit(contract.ObservedEndpointEvent{
		Reporter:  "n_anchor",
		Endpoint:  model.EndpointDesc{Kind: model.EndpointKindIP, Value: "0.0.0.0:5002"},
		Transport: "udp",
		SocketID:  "udp_main",
	})

	// Valid anchor UDP observation -> published!
	emit(contract.ObservedEndpointEvent{
		Reporter:  "n_anchor",
		Endpoint:  model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.10:40001"},
		Transport: "udp",
		SocketID:  "udp_main",
	})

	select {
	case <-host.notifyCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for reflexive candidate publish")
	}

	host.mu.Lock()
	if len(host.published) != 1 {
		host.mu.Unlock()
		t.Fatalf("expected 1 published candidate, got %d (%+v)", len(host.published), host.published)
	}
	var firstID string
	var firstCand model.Candidate
	for id, c := range host.published {
		firstID = id
		firstCand = c
	}
	host.mu.Unlock()

	if firstCand.HandlerType != "transport.udp" || firstCand.Priority != 50 || firstCand.Scope != model.ScopeNetwork || firstCand.IssuedAt.IsZero() {
		t.Fatalf("unexpected candidate metadata: %+v", firstCand)
	}
	if len(firstCand.Tags) != 2 || firstCand.Tags[0] != "reflexive" || firstCand.Tags[1] != "socket:udp_main" {
		t.Fatalf("unexpected candidate tags: %v", firstCand.Tags)
	}
	var specObj struct {
		Address string `json:"address"`
	}
	if err := json.Unmarshal(firstCand.Spec, &specObj); err != nil || specObj.Address != "203.0.113.10:40001" {
		t.Fatalf("unexpected candidate spec %s (err=%v)", string(firstCand.Spec), err)
	}

	// Endpoint changes on the same SocketID -> must withdraw old and publish new.
	emit(contract.ObservedEndpointEvent{
		Reporter:  "n_anchor",
		Endpoint:  model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.10:40002"},
		Transport: "udp",
		SocketID:  "udp_main",
	})

	deadline := time.Now().Add(2 * time.Second)
	for {
		host.mu.Lock()
		_, oldStillPresent := host.published[firstID]
		count := len(host.published)
		host.mu.Unlock()
		if !oldStillPresent && count == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for reflexive candidate replacement")
		}
		time.Sleep(10 * time.Millisecond)
	}

	if err := p.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := p.Stop(context.Background()); err != nil {
		t.Fatalf("second Stop: %v", err)
	}
	host.mu.Lock()
	rem := len(host.published)
	host.mu.Unlock()
	if rem != 0 {
		t.Fatalf("expected 0 published candidates after Stop, got %d", rem)
	}
}

func TestReflexiveDisabled(t *testing.T) {
	host := newStubHost("n_client")
	defer host.bus.Close()

	host.setSessions([]contract.SessionInfo{
		{
			Peer:  model.PeerIdentity{NodeID: "n_anchor", Grants: model.PeerGrants{IsAnchor: true}},
			State: contract.SessionActive,
		},
	})

	p := reflexive.New()
	if err := p.Provision(contract.ProvisionContext{}, &reflexive.Config{PublishUDPReflexive: false, Priority: 50}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	p.BindNetworkHost(host)
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = p.Stop(context.Background()) }()

	host.bus.Publish(contract.RuntimeEvent{
		Type:    contract.EventObservedEndpoint,
		Network: "test-net",
		Peer:    "n_anchor",
		Data: contract.ObservedEndpointEvent{
			Reporter:  "n_anchor",
			Endpoint:  model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.10:40001"},
			Transport: "udp",
			SocketID:  "udp_main",
		},
	})
	time.Sleep(50 * time.Millisecond)

	host.mu.Lock()
	n := len(host.published)
	host.mu.Unlock()
	if n != 0 {
		t.Fatalf("expected no published candidates when publish_udp_reflexive=false, got %d", n)
	}
}
