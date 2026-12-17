package hostrelay_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/events"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/runtime"
	"ConnectWithMe/core/schema"
	noiseauth "ConnectWithMe/plugins/auth/noise"
	"ConnectWithMe/plugins/discovery/hostrelay"
	"ConnectWithMe/plugins/mux/multipath"
	"ConnectWithMe/plugins/path/hysteresis"
	"ConnectWithMe/plugins/transport/loopback"
	"golang.org/x/crypto/curve25519"
)

func TestHostRelaySchemaDefaultsAndDialSpec(t *testing.T) {
	spec, ok := registry.Default().Lookup(hostrelay.PluginType)
	if !ok {
		t.Fatalf("plugin %q not registered", hostrelay.PluginType)
	}
	if spec.Category != contract.CategoryDiscovery {
		t.Fatalf("unexpected category %q", spec.Category)
	}
	if len(spec.ExtFrames) != 1 || spec.ExtFrames[0].ID != hostrelay.RelayExtFrameID || spec.ExtFrames[0].Name != hostrelay.RelayNamespace {
		t.Fatalf("unexpected ExtFrames: %+v", spec.ExtFrames)
	}
	if len(spec.Connectors) != 1 || spec.Connectors[0].HandlerType != hostrelay.PluginType {
		t.Fatalf("unexpected Connectors: %+v", spec.Connectors)
	}

	def := spec.NewConfig().(*hostrelay.Config)
	if !def.EnableRelayServer || !def.EnableRelayClient || def.MaxRelayBandwidth != 0 ||
		def.RelayMTU != 1150 || def.RelayIdleTimeout.AsDuration() != 60*time.Second ||
		def.RelayCostWeight != 250 || def.RelayPriority != 0 {
		t.Fatalf("unexpected defaults: %+v", def)
	}

	bundle, err := schema.GenerateSchemas(&config.RootConfig{}, []schema.PluginSchemaInput{
		{
			Type:         spec.Type,
			Category:     string(spec.Category),
			Summary:      spec.Summary,
			ConfigSample: spec.NewConfig(),
			Connectors: []schema.ConnectorSchemaInput{
				{
					HandlerType:  spec.Connectors[0].HandlerType,
					DialSpec:     spec.Connectors[0].NewDialSpec(),
					LocalOptions: spec.Connectors[0].NewLocalOptions(),
				},
			},
		},
	})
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

	// Config bounds validation
	badMTU := *def
	badMTU.RelayMTU = 511
	if err := badMTU.Validate(); err == nil {
		t.Fatal("expected relay_mtu < 512 to fail Validate")
	}
	badMTU.RelayMTU = 1195
	if err := badMTU.Validate(); err == nil {
		t.Fatal("expected relay_mtu > 1194 to fail Validate")
	}

	ds := hostrelay.DialSpec{Via: "n_host_1"}
	if err := ds.Validate(); err != nil {
		t.Fatalf("DialSpec.Validate: %v", err)
	}
	eps := ds.TargetEndpoints()
	if len(eps) != 1 || eps[0].Kind != model.EndpointKindRelay || eps[0].Value != "relay://n_host_1" || eps[0].Transport != "relay" {
		t.Fatalf("unexpected TargetEndpoints: %+v", eps)
	}
	if err := (&hostrelay.DialSpec{}).Validate(); err == nil {
		t.Fatal("expected empty DialSpec.Via to fail Validate")
	}
}

// --- Lightweight mock NetworkHost for unit testing edge cases ---

type mockRelayHost struct {
	netID model.NetworkID
	local model.PeerIdentity
	bus   *events.EventBus

	mu            sync.Mutex
	sessions      []contract.SessionInfo
	published     map[string]model.Candidate
	sigHandlers   map[string]contract.SignalHandler
	extHandlers   map[model.ExtFrameID]contract.ExtDatagramHandler
	sentSignals   []contract.SignalMessage
	sentDatagrams []sentDgram
	onSendSignal  func(ctx context.Context, target model.NodeID, ns string, payload []byte) error
	onSendDgram   func(target model.NodeID, id model.ExtFrameID, payload *model.Buffer) error
	onAcceptInb   func(ctx context.Context, link contract.RawLink, decs []contract.LinkDecoratorPlugin) error
}

type sentDgram struct {
	target model.NodeID
	id     model.ExtFrameID
	data   []byte
}

func newMockRelayHost(local model.NodeID) *mockRelayHost {
	return &mockRelayHost{
		netID:       "relay-test",
		local:       model.PeerIdentity{NodeID: local},
		bus:         events.NewBus(),
		published:   make(map[string]model.Candidate),
		sigHandlers: make(map[string]contract.SignalHandler),
		extHandlers: make(map[model.ExtFrameID]contract.ExtDatagramHandler),
	}
}

func (h *mockRelayHost) NetworkID() model.NetworkID                              { return h.netID }
func (h *mockRelayHost) Local() model.PeerIdentity                               { return h.local }
func (h *mockRelayHost) Logger() *slog.Logger                                    { return slog.Default() }
func (h *mockRelayHost) Outbound(string) (contract.OutboundPlugin, bool)         { return nil, false }
func (h *mockRelayHost) PacketSocket(string) (contract.SharedPacketSocket, bool) { return nil, false }
func (h *mockRelayHost) Connector(string) (contract.CandidateConnector, bool)    { return nil, false }
func (h *mockRelayHost) EngineAttachment(_ string, c func() any) any             { return c() }
func (h *mockRelayHost) SubscribeEvents(types ...contract.EventType) (<-chan contract.RuntimeEvent, func()) {
	return h.bus.Subscribe(h.netID, types...)
}
func (h *mockRelayHost) AnnounceLocalEndpoint(string, model.EndpointDesc) {}
func (h *mockRelayHost) PublishCandidate(c model.Candidate) {
	h.mu.Lock()
	h.published[c.ID] = c
	h.mu.Unlock()
}
func (h *mockRelayHost) WithdrawCandidate(id string) {
	h.mu.Lock()
	delete(h.published, id)
	h.mu.Unlock()
}
func (h *mockRelayHost) RemoteCandidates(model.NodeID) []model.Candidate { return nil }
func (h *mockRelayHost) AcceptDynamicInbound(ctx context.Context, link contract.RawLink, decs []contract.LinkDecoratorPlugin) error {
	h.mu.Lock()
	cb := h.onAcceptInb
	h.mu.Unlock()
	if cb != nil {
		return cb(ctx, link, decs)
	}
	return nil
}
func (h *mockRelayHost) AttachDynamicOutbound(context.Context, model.NodeID, string, contract.RawLink) error {
	return nil
}
func (h *mockRelayHost) RegisterSignalHandler(ns string, fn contract.SignalHandler) func() {
	h.mu.Lock()
	h.sigHandlers[ns] = fn
	h.mu.Unlock()
	return func() {
		h.mu.Lock()
		delete(h.sigHandlers, ns)
		h.mu.Unlock()
	}
}
func (h *mockRelayHost) SendSignal(ctx context.Context, target model.NodeID, ns string, payload []byte) error {
	h.mu.Lock()
	h.sentSignals = append(h.sentSignals, contract.SignalMessage{
		From:      h.local.NodeID,
		To:        target,
		Namespace: ns,
		Payload:   append([]byte(nil), payload...),
	})
	cb := h.onSendSignal
	h.mu.Unlock()
	if cb != nil {
		return cb(ctx, target, ns, payload)
	}
	return nil
}
func (h *mockRelayHost) RegisterExtDatagramHandler(id model.ExtFrameID, fn contract.ExtDatagramHandler) func() {
	h.mu.Lock()
	h.extHandlers[id] = fn
	h.mu.Unlock()
	return func() {
		h.mu.Lock()
		delete(h.extHandlers, id)
		h.mu.Unlock()
	}
}
func (h *mockRelayHost) SendExtDatagram(target model.NodeID, id model.ExtFrameID, payload *model.Buffer) error {
	cp := append([]byte(nil), payload.Bytes()...)
	h.mu.Lock()
	h.sentDatagrams = append(h.sentDatagrams, sentDgram{target: target, id: id, data: cp})
	cb := h.onSendDgram
	h.mu.Unlock()
	if cb != nil {
		return cb(target, id, payload)
	}
	payload.Release()
	return nil
}
func (h *mockRelayHost) Sessions() []contract.SessionInfo {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]contract.SessionInfo, len(h.sessions))
	copy(out, h.sessions)
	return out
}
func (h *mockRelayHost) EnsureSession(context.Context, model.NodeID) error { return nil }
func (h *mockRelayHost) PublishService(model.ServiceDescriptor, []contract.ProtocolCodecPlugin, contract.InboundServiceHandler) (func(), error) {
	return func() {}, nil
}
func (h *mockRelayHost) WatchServices(contract.ServiceFilter) (<-chan contract.ServiceCatalogEvent, func()) {
	return nil, func() {}
}
func (h *mockRelayHost) OpenServiceChannel(context.Context, contract.OpenServiceRequest) (contract.Channel, error) {
	return nil, nil
}

func TestHostRelayWarmingUpFallbackAndMTUChecks(t *testing.T) {
	hHost := newMockRelayHost("n_host")
	defer hHost.bus.Close()

	makeLink := func(st contract.LinkState, maxFrame int) contract.LinkMetricsSnapshot {
		ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.1:1234", Transport: "udp"}
		meta := model.NewLinkMeta(model.DirectionInbound, "udp", ep, ep, model.LinkCapabilities{
			NativeReliability: model.ReliabilityUnreliablePacket,
			MaxFrameBytes:     maxFrame,
		})
		return contract.LinkMetricsSnapshot{
			LinkID: 1,
			Meta:   meta,
			State:  st,
		}
	}

	hHost.mu.Lock()
	hHost.sessions = []contract.SessionInfo{
		{
			Peer:  model.PeerIdentity{NodeID: "n_b", Grants: model.PeerGrants{AllowRelay: true}},
			State: contract.SessionActive,
			Links: []contract.LinkMetricsSnapshot{makeLink(contract.LinkWarmingUp, 1227)}, // 1227 - 33 = 1194 >= 1150
		},
		{
			Peer:  model.PeerIdentity{NodeID: "n_a", Grants: model.PeerGrants{AllowRelay: true}},
			State: contract.SessionActive,
			Links: []contract.LinkMetricsSnapshot{makeLink(contract.LinkWarmingUp, 1227)},
		},
	}
	hHost.mu.Unlock()

	p := hostrelay.New()
	if err := p.Provision(contract.ProvisionContext{InstanceID: "hr"}, hostrelay.DefaultConfig()); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	p.BindNetworkHost(hHost)
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = p.Stop(context.Background()) }()

	// Verify relay candidates were published for both n_b and n_a.
	hHost.mu.Lock()
	if len(hHost.published) != 2 {
		hHost.mu.Unlock()
		t.Fatalf("expected 2 published relay candidates, got %d", len(hHost.published))
	}
	sigHandler := hHost.sigHandlers[hostrelay.RelayNamespace]
	hHost.mu.Unlock()

	// Send relay_open while both sessions only have LinkWarmingUp links (1227 bytes) -> MUST succeed!
	openBytes, _ := json.Marshal(map[string]any{"type": "relay_open", "req_id": 7, "target": "n_a"})
	sigHandler(context.Background(), contract.SignalMessage{
		From:      "n_b",
		To:        "n_host",
		Namespace: hostrelay.RelayNamespace,
		Payload:   openBytes,
	})

	hHost.mu.Lock()
	if len(hHost.sentSignals) != 2 {
		hHost.mu.Unlock()
		t.Fatalf("expected 2 signals (relay_incoming + relay_open_ok), got %d", len(hHost.sentSignals))
	}
	if hHost.sentSignals[0].To != "n_a" || hHost.sentSignals[1].To != "n_b" {
		hHost.mu.Unlock()
		t.Fatalf("expected relay_incoming to n_a then relay_open_ok to n_b, got %+v", hHost.sentSignals)
	}
	var okResp struct {
		Type string `json:"type"`
		CID  uint32 `json:"cid"`
		MTU  int    `json:"mtu"`
	}
	_ = json.Unmarshal(hHost.sentSignals[1].Payload, &okResp)
	hHost.sentSignals = nil
	hHost.mu.Unlock()
	if okResp.Type != "relay_open_ok" || okResp.CID == 0 || okResp.MTU != 1150 {
		t.Fatalf("unexpected relay_open_ok: %+v", okResp)
	}

	// Now lower n_a's link MaxFrameBytes below 1150 + 33 = 1183 -> MUST reject with insufficient_mtu!
	hHost.mu.Lock()
	hHost.sessions[1].Links = []contract.LinkMetricsSnapshot{makeLink(contract.LinkActive, 1182)}
	hHost.mu.Unlock()

	openBytes2, _ := json.Marshal(map[string]any{"type": "relay_open", "req_id": 8, "target": "n_a"})
	sigHandler(context.Background(), contract.SignalMessage{
		From:      "n_b",
		To:        "n_host",
		Namespace: hostrelay.RelayNamespace,
		Payload:   openBytes2,
	})

	hHost.mu.Lock()
	if len(hHost.sentSignals) != 1 {
		hHost.mu.Unlock()
		t.Fatalf("expected 1 error signal, got %d", len(hHost.sentSignals))
	}
	var errResp struct {
		Type string `json:"type"`
		Code string `json:"code"`
	}
	_ = json.Unmarshal(hHost.sentSignals[0].Payload, &errResp)
	hHost.sentSignals = nil
	hHost.mu.Unlock()
	if errResp.Type != "relay_open_err" || errResp.Code != "insufficient_mtu" {
		t.Fatalf("expected relay_open_err insufficient_mtu, got %+v", errResp)
	}

	// SessionDown withdraws candidate for n_a.
	hHost.bus.Publish(contract.RuntimeEvent{
		Type:    contract.EventSessionDown,
		Network: "relay-test",
		Peer:    "n_a",
	})
	deadline := time.Now().Add(2 * time.Second)
	for {
		hHost.mu.Lock()
		n := len(hHost.published)
		hHost.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for EventSessionDown candidate withdrawal, remaining=%d", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestHostRelaySynchronousIncomingAndImmediateDatagram(t *testing.T) {
	// Verify that on A, relay_incoming synchronously registers RelayLink BEFORE AcceptDynamicInbound
	// completes, so an EXT_DATAGRAM arriving immediately after relay_incoming is queued and readable!
	hA := newMockRelayHost("n_a")
	defer hA.bus.Close()

	gate := make(chan struct{})
	linkCh := make(chan contract.RawLink, 1)
	hA.onAcceptInb = func(_ context.Context, link contract.RawLink, _ []contract.LinkDecoratorPlugin) error {
		linkCh <- link
		<-gate
		return nil
	}

	pA := hostrelay.New()
	if err := pA.Provision(contract.ProvisionContext{InstanceID: "hr_a"}, hostrelay.DefaultConfig()); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	pA.BindNetworkHost(hA)
	if err := pA.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		close(gate)
		_ = pA.Stop(context.Background())
	}()

	hA.mu.Lock()
	sigH := hA.sigHandlers[hostrelay.RelayNamespace]
	extH := hA.extHandlers[hostrelay.RelayExtFrameID]
	hA.mu.Unlock()

	inBytes, _ := json.Marshal(map[string]any{
		"type": "relay_incoming",
		"cid":  42,
		"from": "n_b",
		"mtu":  1150,
	})
	// Call relay_incoming synchronously, then IMMEDIATELY invoke extH before AcceptDynamicInbound unblocks!
	sigH(context.Background(), contract.SignalMessage{
		From:      "n_host",
		To:        "n_a",
		Namespace: hostrelay.RelayNamespace,
		Payload:   inBytes,
	})

	buf := model.AcquireBuffer(9)
	binary.BigEndian.PutUint32(buf.Bytes()[:4], 42)
	copy(buf.Bytes()[4:], []byte("hello"))
	extH("n_host", buf)

	// Also send an unknown CID & short buffer to verify clean Release without panic.
	badCID := model.AcquireBuffer(8)
	binary.BigEndian.PutUint32(badCID.Bytes()[:4], 999)
	extH("n_host", badCID)
	shortBuf := model.AcquireBuffer(2)
	extH("n_host", shortBuf)

	var gotLink contract.RawLink
	select {
	case gotLink = <-linkCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for AcceptDynamicInbound")
	}

	frame, err := gotLink.Packet().RecvFrame(context.Background())
	if err != nil {
		t.Fatalf("RecvFrame: %v", err)
	}
	defer frame.Release()
	if string(frame.Bytes()) != "hello" {
		t.Fatalf("expected 'hello', got %q", string(frame.Bytes()))
	}
	if gotLink.Meta().EffectiveRemote().Value != "relay://n_host/n_b" {
		t.Fatalf("unexpected EffectiveRemote: %+v", gotLink.Meta().EffectiveRemote())
	}
}

func TestHostRelayBandwidthAndIdleTimeout(t *testing.T) {
	hHost := newMockRelayHost("n_host")
	defer hHost.bus.Close()

	makeLink := func() contract.LinkMetricsSnapshot {
		ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.1:1234", Transport: "udp"}
		meta := model.NewLinkMeta(model.DirectionInbound, "udp", ep, ep, model.LinkCapabilities{
			NativeReliability: model.ReliabilityUnreliablePacket,
			MaxFrameBytes:     1227,
		})
		return contract.LinkMetricsSnapshot{LinkID: 1, Meta: meta, State: contract.LinkActive}
	}
	hHost.mu.Lock()
	hHost.sessions = []contract.SessionInfo{
		{Peer: model.PeerIdentity{NodeID: "n_b", Grants: model.PeerGrants{AllowRelay: true}}, State: contract.SessionActive, Links: []contract.LinkMetricsSnapshot{makeLink()}},
		{Peer: model.PeerIdentity{NodeID: "n_a", Grants: model.PeerGrants{AllowRelay: true}}, State: contract.SessionActive, Links: []contract.LinkMetricsSnapshot{makeLink()}},
	}
	hHost.mu.Unlock()

	cfg := hostrelay.DefaultConfig()
	cfg.MaxRelayBandwidth = schema.ByteSize(2000) // 2000 B/s (~1154B initial burst)
	cfg.RelayIdleTimeout = schema.Duration(80 * time.Millisecond)

	p := hostrelay.New()
	if err := p.Provision(contract.ProvisionContext{InstanceID: "hr"}, cfg); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	p.BindNetworkHost(hHost)
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = p.Stop(context.Background()) }()

	hHost.mu.Lock()
	sigH := hHost.sigHandlers[hostrelay.RelayNamespace]
	extH := hHost.extHandlers[hostrelay.RelayExtFrameID]
	hHost.mu.Unlock()

	openBytes, _ := json.Marshal(map[string]any{"type": "relay_open", "req_id": 1, "target": "n_a"})
	sigH(context.Background(), contract.SignalMessage{
		From:      "n_b",
		To:        "n_host",
		Namespace: hostrelay.RelayNamespace,
		Payload:   openBytes,
	})

	hHost.mu.Lock()
	var okResp struct {
		CID uint32 `json:"cid"`
	}
	_ = json.Unmarshal(hHost.sentSignals[1].Payload, &okResp)
	hHost.sentSignals = nil
	hHost.mu.Unlock()

	// Blast 20 frames of 500 bytes (10,000 bytes) immediately -> token bucket must drop most!
	for i := 0; i < 20; i++ {
		buf := model.AcquireBuffer(500)
		binary.BigEndian.PutUint32(buf.Bytes()[:4], okResp.CID)
		extH("n_b", buf)
	}

	hHost.mu.Lock()
	forwarded := len(hHost.sentDatagrams)
	hHost.mu.Unlock()
	if forwarded == 0 || forwarded >= 10 {
		t.Fatalf("expected token bucket to forward 1..9 frames, forwarded %d", forwarded)
	}

	// Wait past RelayIdleTimeout (80ms) -> expect relay_close signals sent to both peers.
	deadline := time.Now().Add(2 * time.Second)
	for {
		hHost.mu.Lock()
		nSigs := len(hHost.sentSignals)
		hHost.mu.Unlock()
		if nSigs >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for idle timeout relay_close signals, got %d", nSigs)
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Sending another datagram on expired circuit must be cleanly dropped.
	afterBuf := model.AcquireBuffer(100)
	binary.BigEndian.PutUint32(afterBuf.Bytes()[:4], okResp.CID)
	extH("n_b", afterBuf)

	hHost.mu.Lock()
	afterForwarded := len(hHost.sentDatagrams)
	hHost.mu.Unlock()
	if afterForwarded != forwarded {
		t.Fatalf("expected expired circuit to drop frames, before=%d after=%d", forwarded, afterForwarded)
	}
}

// --- Full End-to-End Integration Test across B <-> H <-> A using real NetworkRuntime + auth.noise + mux.multipath ---

func generateTestNodeKey(t *testing.T, dir, name string) (keyFile schema.FilePath, pubB64 string, nodeID model.NodeID) {
	t.Helper()
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatalf("X25519: %v", err)
	}
	privB64 := "base64:" + base64.StdEncoding.EncodeToString(priv[:])
	pubB64 = "base64:" + base64.StdEncoding.EncodeToString(pub)

	fp := filepath.Join(dir, name+".cwmkey")
	content := fmt.Sprintf(`{"type":"cwm.node_key","version":1,"name":%q,"private_key":%q}`, name, privB64)
	if err := os.WriteFile(fp, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile key: %v", err)
	}
	var pubArr [32]byte
	copy(pubArr[:], pub)
	return schema.FilePath(fp), pubB64, noiseauth.DeriveNodeID(pubArr)
}

func TestHostRelayEndToEndRuntimeRelaySession(t *testing.T) {
	dir := t.TempDir()
	keyH, pubH, idH := generateTestNodeKey(t, dir, "host")
	keyA, pubA, idA := generateTestNodeKey(t, dir, "peerA")
	keyB, pubB, idB := generateTestNodeKey(t, dir, "peerB")

	bus := events.NewBus()
	defer bus.Close()
	eng := runtime.NewEmptyEngine(registry.Default())
	eng.Events = bus

	allowTrue := true
	newRuntime := func(netID model.NetworkID, authCfg *noiseauth.Config, relayCfg *hostrelay.Config, listenLoopback string) (*runtime.NetworkRuntime, *hostrelay.Plugin) {
		authSpec, _ := registry.Default().Lookup(noiseauth.PluginType)
		muxSpec, _ := registry.Default().Lookup(multipath.PluginType)
		pathSpec, _ := registry.Default().Lookup(hysteresis.PluginType)

		authInst := authSpec.NewPlugin().(contract.AuthenticatorPlugin)
		if err := authInst.(contract.Provisioner).Provision(contract.ProvisionContext{
			Context:    context.Background(),
			NetworkID:  netID,
			InstanceID: "auth",
			Logger:     slog.Default(),
			ResolvePath: func(p schema.FilePath) string {
				return string(p)
			},
		}, authCfg); err != nil {
			t.Fatalf("auth Provision(%s): %v", netID, err)
		}

		muxCfg := muxSpec.NewConfig()
		pathCfg := pathSpec.NewConfig()

		rt := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
			ID:       netID,
			Engine:   eng,
			Events:   bus,
			Auth:     authInst,
			MuxSpec:  muxSpec,
			MuxCfg:   muxCfg,
			PathSpec: pathSpec,
			PathCfg:  pathCfg,
		})
		if hb, ok := authInst.(contract.HostBinder); ok {
			hb.BindNetworkHost(rt.Host)
		}

		// Register loopback connector for dialing H.
		lbSpec, _ := registry.Default().Lookup(loopback.PluginType)
		lbConnInst := lbSpec.NewPlugin()
		if hb, ok := lbConnInst.(contract.HostBinder); ok {
			hb.BindNetworkHost(rt.Host)
		}
		if cp, ok := lbConnInst.(contract.ConnectorProvider); ok {
			if c, ok := cp.Connector(loopback.PluginType); ok {
				rt.RegisterConnector(loopback.PluginType, c)
			}
		}

		if listenLoopback != "" {
			ln := lbSpec.NewPlugin().(contract.TransportListener)
			if err := ln.(contract.Provisioner).Provision(contract.ProvisionContext{
				Context:    context.Background(),
				NetworkID:  netID,
				InstanceID: "lb_in",
			}, &loopback.ListenerConfig{ChannelName: listenLoopback, QueueDepth: 256}); err != nil {
				t.Fatalf("loopback listener Provision: %v", err)
			}
			if hb, ok := ln.(contract.HostBinder); ok {
				hb.BindNetworkHost(rt.Host)
			}
			if err := ln.Listen(context.Background(), func(ctx context.Context, link contract.RawLink) {
				_, _, _ = rt.AcceptInbound(ctx, link, nil, nil)
			}); err != nil {
				t.Fatalf("loopback Listen: %v", err)
			}
			t.Cleanup(func() { _ = ln.Close() })
		}

		hr := hostrelay.New()
		if err := hr.Provision(contract.ProvisionContext{
			Context:    context.Background(),
			NetworkID:  netID,
			InstanceID: "host_relay",
		}, relayCfg); err != nil {
			t.Fatalf("hostrelay Provision(%s): %v", netID, err)
		}
		hr.BindNetworkHost(rt.Host)
		if c, ok := hr.Connector(hostrelay.PluginType); ok {
			rt.RegisterConnector(hostrelay.PluginType, c)
		}
		if err := eng.AddNetwork(rt); err != nil {
			t.Fatalf("AddNetwork(%s): %v", netID, err)
		}
		return rt, hr
	}

	rtH, hrH := newRuntime("net-h", &noiseauth.Config{
		KeyFile: keyH,
		AuthorizedPeers: []noiseauth.PeerEntry{
			{Name: "A", PublicKey: pubA, AllowRelay: &allowTrue, PublishServices: []string{"*"}},
			{Name: "B", PublicKey: pubB, AllowRelay: &allowTrue},
		},
		ShareRoster: true,
	}, hostrelay.DefaultConfig(), "relay-hub")

	clientRelayCfg := hostrelay.DefaultConfig()
	clientRelayCfg.EnableRelayServer = false

	rtA, hrA := newRuntime("net-a", &noiseauth.Config{
		KeyFile:      keyA,
		TrustedHosts: []noiseauth.PeerEntry{{Name: "H", PublicKey: pubH}},
		AcceptRoster: true,
	}, clientRelayCfg, "")

	rtB, hrB := newRuntime("net-b", &noiseauth.Config{
		KeyFile:      keyB,
		TrustedHosts: []noiseauth.PeerEntry{{Name: "H", PublicKey: pubH}},
		AcceptRoster: true,
	}, clientRelayCfg, "")

	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("eng.Start: %v", err)
	}
	defer func() {
		_ = hrB.Stop(context.Background())
		_ = hrA.Stop(context.Background())
		_ = hrH.Stop(context.Background())
		_ = eng.Stop(context.Background())
	}()

	if err := hrH.Start(context.Background()); err != nil {
		t.Fatalf("hrH.Start: %v", err)
	}
	if err := hrA.Start(context.Background()); err != nil {
		t.Fatalf("hrA.Start: %v", err)
	}
	if err := hrB.Start(context.Background()); err != nil {
		t.Fatalf("hrB.Start: %v", err)
	}

	// Publish a test service on A so we can exercise an end-to-end channel over the relay link.
	unpub, err := rtA.Host.PublishService(model.ServiceDescriptor{
		ServiceID:      "echo",
		Kind:           "test.echo",
		Delivery:       model.DeliveryReliableOrdered,
		AcceptedProtos: []string{model.ProtoRawBytes},
	}, nil, func(_ context.Context, ch contract.Channel) {
		defer ch.Close()
		s, err := ch.AsStream()
		if err != nil {
			return
		}
		defer s.Close()
		_, _ = io.Copy(s, s)
	})
	if err != nil {
		t.Fatalf("PublishService: %v", err)
	}
	defer unpub()

	// Connect A -> H and B -> H via transport.loopback.
	dialLoopback := func(from *runtime.NetworkRuntime, target model.NodeID) {
		conn, ok := from.Host.Connector(loopback.PluginType)
		if !ok {
			t.Fatalf("missing loopback connector")
		}
		raw, err := conn.Connect(context.Background(), target, &loopback.DialSpec{ChannelName: "relay-hub"}, nil)
		if err != nil {
			t.Fatalf("loopback Connect: %v", err)
		}
		if _, _, err := from.EstablishOutbound(context.Background(), target, "lb", raw, nil, ""); err != nil {
			t.Fatalf("EstablishOutbound(%s -> %s): %v", from.Host.Local().NodeID, target, err)
		}
	}
	dialLoopback(rtA, idH)
	dialLoopback(rtB, idH)

	// Wait for H to publish relay candidate for A and sync it to B, and for roster to sync to A & B.
	deadline := time.Now().Add(5 * time.Second)
	var relayCand *model.Candidate
	for time.Now().Before(deadline) {
		cands := rtB.Host.RemoteCandidates(idA)
		for i := range cands {
			if cands[i].HandlerType == hostrelay.PluginType {
				c := cands[i]
				relayCand = &c
				break
			}
		}
		if relayCand != nil {
			if _, okA := rtA.Auth.LookupPeer(idB); okA {
				if _, okB := rtB.Auth.LookupPeer(idA); okB {
					break
				}
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if relayCand == nil {
		t.Fatalf("B did not receive host_relay candidate for A from H")
	}

	// Dial A via discovery.host_relay connector from B!
	var dialSpec hostrelay.DialSpec
	if err := json.Unmarshal(relayCand.Spec, &dialSpec); err != nil {
		t.Fatalf("unmarshal relay candidate spec: %v", err)
	}
	if dialSpec.Via != idH {
		t.Fatalf("expected relay via %s, got %s", idH, dialSpec.Via)
	}
	relayConn, ok := rtB.Host.Connector(hostrelay.PluginType)
	if !ok {
		t.Fatalf("missing host_relay connector on B")
	}
	rawRelay, err := relayConn.Connect(context.Background(), idA, &dialSpec, &hostrelay.LocalOptions{})
	if err != nil {
		t.Fatalf("host_relay Connect: %v", err)
	}
	if rawRelay.Meta().Capabilities().NativeReliability != model.ReliabilityUnreliablePacket ||
		!rawRelay.Meta().Capabilities().IsRelay ||
		rawRelay.Meta().Capabilities().MaxFrameBytes != 1150 {
		t.Fatalf("unexpected RelayLink capabilities: %+v", rawRelay.Meta().Capabilities())
	}

	pl, sessBtoA, err := rtB.EstablishOutbound(context.Background(), idA, relayCand.ID, rawRelay, nil, "")
	if err != nil {
		t.Fatalf("EstablishOutbound over RelayLink failed: %v", err)
	}
	if sessBtoA.State != contract.SessionActive || pl.Meta.Capabilities().CostWeight != 250 {
		t.Fatalf("unexpected session/link state: state=%v caps=%+v", sessBtoA.State, pl.Meta.Capabilities())
	}

	// Open a reliable stream channel over the relayed B <-> A session and verify echo!
	ch, err := rtB.Host.OpenServiceChannel(context.Background(), contract.OpenServiceRequest{
		ServiceID:      "echo",
		PreferredOwner: idA,
	})
	if err != nil {
		t.Fatalf("OpenServiceChannel over relay failed: %v", err)
	}
	stream, err := ch.AsStream()
	if err != nil {
		t.Fatalf("AsStream: %v", err)
	}
	msg := []byte("hello through host_relay and Noise_IK!")
	if _, err := stream.Write(msg); err != nil {
		t.Fatalf("stream.Write: %v", err)
	}
	_ = stream.CloseWrite()
	got, err := io.ReadAll(stream)
	if err != nil {
		t.Fatalf("io.ReadAll: %v", err)
	}
	if string(got) != string(msg) {
		t.Fatalf("echo mismatch: got %q, want %q", got, msg)
	}
	_ = stream.Close()

	// Verify explicit relay_close propagation: closing B's RelayLink sends relay_close to H.
	if err := rawRelay.Close(); err != nil {
		t.Fatalf("rawRelay.Close: %v", err)
	}
	_ = rtH
}

func TestHostRelayExplicitClosePropagates(t *testing.T) {
	hA := newMockRelayHost("n_a")
	hB := newMockRelayHost("n_b")
	hH := newMockRelayHost("n_host")
	defer hA.bus.Close()
	defer hB.bus.Close()
	defer hH.bus.Close()

	makeLink := func() contract.LinkMetricsSnapshot {
		ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.1:1234", Transport: "udp"}
		meta := model.NewLinkMeta(model.DirectionInbound, "udp", ep, ep, model.LinkCapabilities{
			NativeReliability: model.ReliabilityUnreliablePacket,
			MaxFrameBytes:     1227,
		})
		return contract.LinkMetricsSnapshot{LinkID: 1, Meta: meta, State: contract.LinkActive}
	}
	hH.mu.Lock()
	hH.sessions = []contract.SessionInfo{
		{Peer: model.PeerIdentity{NodeID: "n_b", Grants: model.PeerGrants{AllowRelay: true}}, State: contract.SessionActive, Links: []contract.LinkMetricsSnapshot{makeLink()}},
		{Peer: model.PeerIdentity{NodeID: "n_a", Grants: model.PeerGrants{AllowRelay: true}}, State: contract.SessionActive, Links: []contract.LinkMetricsSnapshot{makeLink()}},
	}
	hH.mu.Unlock()

	pH := hostrelay.New()
	pA := hostrelay.New()
	pB := hostrelay.New()
	_ = pH.Provision(contract.ProvisionContext{InstanceID: "h"}, hostrelay.DefaultConfig())
	_ = pA.Provision(contract.ProvisionContext{InstanceID: "a"}, hostrelay.DefaultConfig())
	_ = pB.Provision(contract.ProvisionContext{InstanceID: "b"}, hostrelay.DefaultConfig())
	pH.BindNetworkHost(hH)
	pA.BindNetworkHost(hA)
	pB.BindNetworkHost(hB)

	wireSig := func(fromHost *mockRelayHost, fromID model.NodeID) {
		fromHost.onSendSignal = func(ctx context.Context, target model.NodeID, ns string, payload []byte) error {
			var dst *mockRelayHost
			switch target {
			case "n_host":
				dst = hH
			case "n_a":
				dst = hA
			case "n_b":
				dst = hB
			}
			if dst == nil {
				return contract.ErrNoSession
			}
			dst.mu.Lock()
			fn := dst.sigHandlers[ns]
			dst.mu.Unlock()
			if fn != nil {
				go fn(ctx, contract.SignalMessage{
					From:      fromID,
					To:        target,
					Namespace: ns,
					Payload:   append([]byte(nil), payload...),
				})
			}
			return nil
		}
	}
	wireSig(hH, "n_host")
	wireSig(hA, "n_a")
	wireSig(hB, "n_b")

	linkACh := make(chan contract.RawLink, 1)
	hA.onAcceptInb = func(_ context.Context, link contract.RawLink, _ []contract.LinkDecoratorPlugin) error {
		linkACh <- link
		return nil
	}

	if err := pH.Start(context.Background()); err != nil {
		t.Fatalf("pH.Start: %v", err)
	}
	if err := pA.Start(context.Background()); err != nil {
		t.Fatalf("pA.Start: %v", err)
	}
	if err := pB.Start(context.Background()); err != nil {
		t.Fatalf("pB.Start: %v", err)
	}
	defer func() {
		_ = pB.Stop(context.Background())
		_ = pA.Stop(context.Background())
		_ = pH.Stop(context.Background())
	}()

	connB, _ := pB.Connector(hostrelay.PluginType)
	linkB, err := connB.Connect(context.Background(), "n_a", &hostrelay.DialSpec{Via: "n_host"}, nil)
	if err != nil {
		t.Fatalf("connB.Connect: %v", err)
	}
	var linkA contract.RawLink
	select {
	case linkA = <-linkACh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for A's inbound RelayLink")
	}

	if err := linkB.Close(); err != nil {
		t.Fatalf("linkB.Close: %v", err)
	}

	// Expect linkA to close via relay_close from H.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := linkA.Packet().RecvFrame(ctx); err == nil {
		t.Fatal("expected linkA.RecvFrame to return error after linkB.Close propagated relay_close")
	}
}

func TestHostRelaySpoofedOpenErrIgnoredRealAnchorSucceeds(t *testing.T) {
	hB := newMockRelayHost("n_peer_b")
	defer hB.bus.Close()

	pB := hostrelay.New()
	if err := pB.Provision(contract.ProvisionContext{InstanceID: "hr"}, hostrelay.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	pB.BindNetworkHost(hB)
	if err := pB.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pB.Stop(context.Background()) }()

	conn, _ := pB.Connector(hostrelay.PluginType)
	sentReq := make(chan uint64, 1)
	hB.mu.Lock()
	hB.onSendSignal = func(_ context.Context, target model.NodeID, _ string, payload []byte) error {
		if target == "n_anchor_h" {
			var req struct {
				ReqID uint64 `json:"req_id"`
			}
			if json.Unmarshal(payload, &req) == nil && req.ReqID != 0 {
				sentReq <- req.ReqID
			}
		}
		return nil
	}
	sigFn := hB.sigHandlers[hostrelay.RelayNamespace]
	hB.mu.Unlock()

	type res struct {
		link contract.RawLink
		err  error
	}
	resCh := make(chan res, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go func() {
		l, err := conn.Connect(ctx, "n_peer_a", &hostrelay.DialSpec{Via: "n_anchor_h"}, nil)
		resCh <- res{l, err}
	}()

	reqID := <-sentReq

	// Spoofed relay_open_err and relay_open_ok from attacker must both be ignored.
	spoofErr, _ := json.Marshal(map[string]any{"type": "relay_open_err", "req_id": reqID, "code": "forbidden"})
	sigFn(context.Background(), contract.SignalMessage{From: "n_evil_z", To: "n_peer_b", Namespace: hostrelay.RelayNamespace, Payload: spoofErr})

	spoofOK, _ := json.Marshal(map[string]any{"type": "relay_open_ok", "req_id": reqID, "cid": 888, "mtu": 1150})
	sigFn(context.Background(), contract.SignalMessage{From: "n_evil_z", To: "n_peer_b", Namespace: hostrelay.RelayNamespace, Payload: spoofOK})

	// Real anchor reply must still succeed.
	realOK, _ := json.Marshal(map[string]any{"type": "relay_open_ok", "req_id": reqID, "cid": 123, "mtu": 1150})
	sigFn(context.Background(), contract.SignalMessage{From: "n_anchor_h", To: "n_peer_b", Namespace: hostrelay.RelayNamespace, Payload: realOK})

	r := <-resCh
	if r.err != nil || r.link == nil {
		t.Fatalf("expected Connect to succeed after ignoring spoofed replies, got link=%v err=%v", r.link, r.err)
	}
	_ = r.link.Close()
}
