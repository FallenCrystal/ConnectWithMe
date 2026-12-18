package udppunch_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/events"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/runtime"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/internal/testsim"
	noiseauth "ConnectWithMe/plugins/auth/noise"
	"ConnectWithMe/plugins/discovery/hostrelay"
	"ConnectWithMe/plugins/discovery/stun"
	"ConnectWithMe/plugins/discovery/udppunch"
	"ConnectWithMe/plugins/mux/multipath"
	"ConnectWithMe/plugins/outbound/direct"
	"ConnectWithMe/plugins/path/hysteresis"
	"ConnectWithMe/plugins/transport/loopback"
	udptransport "ConnectWithMe/plugins/transport/udp"
)

// --- Strict Port-Restricted NAT Pinhole PacketSocket Wrapper ---

// natPinholeSocket wraps a contract.PacketSocket and drops ALL inbound datagrams
// from any remote ip:port until this socket has transmitted at least one outbound
// datagram to that exact remote ip:port (simulating a strict port-restricted cone NAT).
type natPinholeSocket struct {
	inner contract.PacketSocket

	mu          sync.RWMutex
	pinholes    map[string]bool
	alwaysAllow map[string]bool // optional exemption (e.g. STUN server)
	blockedIn   atomic.Int64
	allowedIn   atomic.Int64
	primeOut    atomic.Int64
	totalOut    atomic.Int64
	onBlockedIn func(from contract.PacketAddr)
}

func newNATPinholeSocket(inner contract.PacketSocket) *natPinholeSocket {
	return &natPinholeSocket{
		inner:       inner,
		pinholes:    make(map[string]bool),
		alwaysAllow: make(map[string]bool),
	}
}

func (n *natPinholeSocket) AllowPeer(addr string) {
	n.mu.Lock()
	n.alwaysAllow[addr] = true
	n.mu.Unlock()
}

func (n *natPinholeSocket) HasPinhole(addr string) bool {
	n.mu.RLock()
	ok := n.pinholes[addr]
	n.mu.RUnlock()
	return ok
}

func (n *natPinholeSocket) ReadFrom(p []byte) (int, contract.PacketAddr, error) {
	for {
		k, from, err := n.inner.ReadFrom(p)
		if err != nil {
			return 0, nil, err
		}
		key := from.String()
		n.mu.RLock()
		allowed := n.pinholes[key] || n.alwaysAllow[key]
		n.mu.RUnlock()
		if !allowed {
			n.blockedIn.Add(1)
			if n.onBlockedIn != nil {
				n.onBlockedIn(from)
			}
			continue
		}
		n.allowedIn.Add(1)
		return k, from, nil
	}
}

func (n *natPinholeSocket) WriteTo(p []byte, to contract.PacketAddr) (int, error) {
	if to != nil {
		n.mu.Lock()
		n.pinholes[to.String()] = true
		n.mu.Unlock()
	}
	n.totalOut.Add(1)
	if udppunch.IsPrimePacket(p) {
		n.primeOut.Add(1)
	}
	return n.inner.WriteTo(p, to)
}

func (n *natPinholeSocket) ResolveAddr(ep model.EndpointDesc) (contract.PacketAddr, error) {
	return n.inner.ResolveAddr(ep)
}

func (n *natPinholeSocket) LocalEndpoint() model.EndpointDesc {
	return n.inner.LocalEndpoint()
}

func (n *natPinholeSocket) SetReadDeadline(t time.Time) error {
	return n.inner.SetReadDeadline(t)
}

func (n *natPinholeSocket) Close() error {
	return n.inner.Close()
}

// --- Unit Tests ---

func TestUDPPunchSchemaDefaultsAndStage7Validation(t *testing.T) {
	spec, ok := registry.Default().Lookup(udppunch.PluginType)
	if !ok {
		t.Fatalf("plugin %q not registered", udppunch.PluginType)
	}
	if spec.Category != contract.CategoryDiscovery {
		t.Fatalf("unexpected category %q", spec.Category)
	}
	if len(spec.Connectors) != 1 || spec.Connectors[0].HandlerType != udppunch.PluginType {
		t.Fatalf("unexpected Connectors: %+v", spec.Connectors)
	}

	def := spec.NewConfig().(*udppunch.Config)
	if !def.EnablePunch || !def.PublishCandidate || def.MaxRetries != 3 ||
		def.PrimeBurstCount != 5 || def.PrimeBurstInterval.AsDuration() != 50*time.Millisecond ||
		def.SyncDelay.AsDuration() != 50*time.Millisecond || def.SignalTimeout.AsDuration() != 3*time.Second ||
		def.PunchTimeout.AsDuration() != 10*time.Second || def.MaxDatagramBytes != 1232 ||
		def.Priority != 70 || def.CostWeight != 100 || def.Scope != model.ScopeNetwork {
		t.Fatalf("unexpected defaults: %+v", def)
	}
	wantDeny := udppunch.DefaultDenyRemoteCIDRs()
	if len(def.DenyRemoteCIDRs) != len(wantDeny) || len(def.DenyRemoteCIDRs) != 7 {
		t.Fatalf("unexpected default deny_remote_cidrs (%d): %v", len(def.DenyRemoteCIDRs), def.DenyRemoteCIDRs)
	}
	for _, blocked := range []string{"127.0.0.1", "::1", "0.1.2.3", "169.254.1.2", "fe80::1", "224.0.0.1", "ff02::1"} {
		if !def.DenyRemoteCIDRs.Contains(netip.MustParseAddr(blocked)) {
			t.Fatalf("expected default deny_remote_cidrs to block %s", blocked)
		}
	}
	if def.DenyRemoteCIDRs.Contains(netip.MustParseAddr("198.51.100.1")) {
		t.Fatal("default deny_remote_cidrs must not block routable 198.51.100.1")
	}

	// Verify omitting deny_remote_cidrs preserves defaults, while explicit [] overrides to empty.
	cfgOmit := udppunch.DefaultConfig()
	if err := json.Unmarshal([]byte(`{"socket":"udp_main"}`), cfgOmit); err != nil {
		t.Fatalf("unmarshal omit deny_remote_cidrs: %v", err)
	}
	if len(cfgOmit.DenyRemoteCIDRs) != 7 {
		t.Fatalf("expected omitted deny_remote_cidrs to preserve 7 defaults, got %d", len(cfgOmit.DenyRemoteCIDRs))
	}
	cfgEmpty := udppunch.DefaultConfig()
	if err := json.Unmarshal([]byte(`{"socket":"udp_main","deny_remote_cidrs":[]}`), cfgEmpty); err != nil {
		t.Fatalf("unmarshal empty deny_remote_cidrs: %v", err)
	}
	if len(cfgEmpty.DenyRemoteCIDRs) != 0 {
		t.Fatalf("expected explicit empty deny_remote_cidrs to override defaults, got %d", len(cfgEmpty.DenyRemoteCIDRs))
	}

	// Verify Draft 2020-12 Schema generation across Strict, Editor, and Template variants.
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
		t.Fatalf("Strict schema invalid: %v", err)
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Editor); err != nil {
		t.Fatalf("Editor schema invalid: %v", err)
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Template); err != nil {
		t.Fatalf("Template schema invalid: %v", err)
	}

	// Validate DialSpec TargetEndpointProvider & LocalOptions SocketRefProvider.
	ds := udppunch.DialSpec{
		Address:   "203.0.113.10:40001",
		Addresses: []string{"203.0.113.10:40001", "peer.example.com:40002"},
	}
	if err := ds.Validate(); err != nil {
		t.Fatalf("DialSpec.Validate: %v", err)
	}
	eps := ds.TargetEndpoints()
	if len(eps) != 2 || eps[0].Kind != model.EndpointKindIP || eps[1].Kind != model.EndpointKindHostPort {
		t.Fatalf("unexpected DialSpec.TargetEndpoints: %+v", eps)
	}
	for _, badAddr := range []string{
		"0.0.0.0:1234",
		"0.1.2.3:1234",
		"[::]:1234",
		"224.0.0.1:1234",
		"[ff02::1]:1234",
		"[fe80::1%eth0]:1234",
	} {
		if err := (&udppunch.DialSpec{Address: badAddr}).Validate(); err == nil {
			t.Fatalf("expected disallowed IP %q in DialSpec to fail Validate", badAddr)
		}
		badCfg := udppunch.DefaultConfig()
		badCfg.Socket = "udp_main"
		badCfg.AnnounceAddresses = []string{badAddr}
		if err := badCfg.Validate(); err == nil {
			t.Fatalf("expected disallowed IP %q in Config.AnnounceAddresses to fail Validate", badAddr)
		}
	}

	lo := udppunch.LocalOptions{Socket: "udp_main", MaxDatagramBytes: 1232}
	if err := lo.Validate(); err != nil {
		t.Fatalf("LocalOptions.Validate: %v", err)
	}
	if refs := lo.ReferencedSockets(); len(refs) != 1 || refs[0] != "udp_main" {
		t.Fatalf("unexpected LocalOptions.ReferencedSockets: %v", refs)
	}

	// Stage 7 socket reference validation via config.Load.
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "node.cwmkey")
	priv, _, err := noiseauth.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	if err := noiseauth.WriteKeyFile(keyPath, "punch-node", priv); err != nil {
		t.Fatalf("WriteKeyFile: %v", err)
	}

	writeProfile := func(name, sockRef string) string {
		p := filepath.Join(dir, name)
		content := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [
    {
      "id": "default",
      "auth": {
        "type": "auth.noise",
        "config": { "key_file": "./node.cwmkey" }
      },
      "packet_sockets": [
        { "id": "udp_main", "bind": "127.0.0.1:0" }
      ],
      "discovery": [
        {
          "type": "discovery.udp_punch",
          "config": {
            "socket": "` + sockRef + `",
            "max_retries": 2,
            "prime_burst_count": 4,
            "prime_burst_interval": "30ms",
            "sync_delay": "40ms"
          }
        }
      ]
    }
  ]
}`
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		return p
	}

	if _, err := config.Load(config.LoadOptions{ProfilePath: writeProfile("good.jsonc", "udp_main"), Registry: registry.Default()}); err != nil {
		t.Fatalf("expected valid udp_punch profile to load: %v", err)
	}
	_, err = config.Load(config.LoadOptions{ProfilePath: writeProfile("bad.jsonc", "missing_sock"), Registry: registry.Default()})
	if !errors.Is(err, config.ErrDanglingReference) {
		t.Fatalf("expected ErrDanglingReference for dangling socket, got %v", err)
	}
}

func TestElectRoleDeterministicSymmetry(t *testing.T) {
	pairs := [][2]model.NodeID{
		{"n_aaa", "n_bbb"},
		{"n_222222222222222222222222", "n_zzzzzzzzzzzzzzzzzzzzzzzz"},
		{"n_a", "n_ab"},
	}
	for _, pair := range pairs {
		r1 := udppunch.ElectRole(pair[0], pair[1])
		r2 := udppunch.ElectRole(pair[1], pair[0])
		if r1 != udppunch.RoleInitiator {
			t.Fatalf("ElectRole(%q, %q) = %q, want initiator", pair[0], pair[1], r1)
		}
		if r2 != udppunch.RoleResponder {
			t.Fatalf("ElectRole(%q, %q) = %q, want responder", pair[1], pair[0], r2)
		}
	}
}

func TestBuildPrimePacketWireFormat(t *testing.T) {
	for i := 0; i < 128; i++ {
		pkt, err := udppunch.BuildPrimePacket()
		if err != nil {
			t.Fatalf("BuildPrimePacket: %v", err)
		}
		if !udppunch.IsPrimePacket(pkt) {
			t.Fatalf("packet %x failed IsPrimePacket", pkt)
		}
		if len(pkt) < 5 || len(pkt) > 21 {
			t.Fatalf("unexpected PRIME packet length %d", len(pkt))
		}
		if pkt[4] != 0x04 {
			t.Fatalf("expected UdpType 0x04, got 0x%02x", pkt[4])
		}
	}
	// Invalid packets must fail IsPrimePacket.
	for _, bad := range [][]byte{
		{0x01, 0x02, 0x03, 0x04},       // too short
		{0x00, 0x00, 0x00, 0x00, 0x04}, // token == 0
		{0xFF, 0xFF, 0xFF, 0xFF, 0x04}, // token == 0xFFFFFFFF
		{0x01, 0x02, 0x03, 0x04, 0x01}, // DATA not PRIME
		bytes.Repeat([]byte{0x04}, 22), // padding > 16
	} {
		if udppunch.IsPrimePacket(bad) {
			t.Fatalf("invalid packet %x passed IsPrimePacket", bad)
		}
	}
}

// --- Mock Host Test for Signal Exchange, Structural JSONConnectorDialer, and PacketSocketWriter ---

type stubPacketAddr struct {
	ep model.EndpointDesc
}

func (a stubPacketAddr) Network() string              { return "udp" }
func (a stubPacketAddr) String() string               { return a.ep.Value }
func (a stubPacketAddr) Endpoint() model.EndpointDesc { return a.ep }

type mockWriterSharedSocket struct {
	contract.SharedPacketSocket
	mu           sync.Mutex
	directWrites int
	directPkts   [][]byte
	directDsts   []string
	resolveFn    func(model.EndpointDesc) (contract.PacketAddr, error)
	captureOnly  bool
}

func (m *mockWriterSharedSocket) ResolveAddr(ep model.EndpointDesc) (contract.PacketAddr, error) {
	if m.resolveFn != nil {
		return m.resolveFn(ep)
	}
	return m.SharedPacketSocket.ResolveAddr(ep)
}

func (m *mockWriterSharedSocket) WriteTo(p []byte, to contract.PacketAddr) (int, error) {
	m.mu.Lock()
	m.directWrites++
	cp := make([]byte, len(p))
	copy(cp, p)
	m.directPkts = append(m.directPkts, cp)
	if to != nil {
		m.directDsts = append(m.directDsts, to.String())
	}
	captureOnly := m.captureOnly
	m.mu.Unlock()
	if captureOnly {
		return len(p), nil
	}
	sub, err := m.SharedPacketSocket.Subscribe("tmp", -2000, func([]byte, contract.PacketAddr) bool { return false })
	if err != nil {
		return 0, err
	}
	defer sub.Close()
	return sub.WriteTo(p, to)
}

type mockPunchHost struct {
	netID model.NetworkID
	local model.PeerIdentity
	bus   *events.EventBus

	mu            sync.Mutex
	sockets       map[string]contract.SharedPacketSocket
	published     map[string]model.Candidate
	remoteCands   map[model.NodeID][]model.Candidate
	sessions      []contract.SessionInfo
	sigHandlers   map[string]contract.SignalHandler
	sendSignalFn  func(ctx context.Context, target model.NodeID, ns string, payload []byte) error
	attachFn      func(ctx context.Context, target model.NodeID, candID string, link contract.RawLink) error
	dialJSONFn    func(ctx context.Context, handlerType string, target model.NodeID, specJSON, localOptionsJSON json.RawMessage) (contract.RawLink, error)
	dialJSONCalls int
	lastSpecJSON  json.RawMessage
	lastLocalJSON json.RawMessage
	dialJSONLink  contract.RawLink
}

func newMockPunchHost(local model.NodeID) *mockPunchHost {
	return &mockPunchHost{
		netID:       "mock-punch",
		local:       model.PeerIdentity{NodeID: local},
		bus:         events.NewBus(),
		sockets:     make(map[string]contract.SharedPacketSocket),
		published:   make(map[string]model.Candidate),
		remoteCands: make(map[model.NodeID][]model.Candidate),
		sigHandlers: make(map[string]contract.SignalHandler),
	}
}

func (h *mockPunchHost) NetworkID() model.NetworkID                      { return h.netID }
func (h *mockPunchHost) Local() model.PeerIdentity                       { return h.local }
func (h *mockPunchHost) Logger() *slog.Logger                            { return slog.Default() }
func (h *mockPunchHost) Outbound(string) (contract.OutboundPlugin, bool) { return nil, false }
func (h *mockPunchHost) PacketSocket(id string) (contract.SharedPacketSocket, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.sockets[id]
	return s, ok
}
func (h *mockPunchHost) Connector(string) (contract.CandidateConnector, bool) { return nil, false }
func (h *mockPunchHost) EngineAttachment(_ string, c func() any) any          { return c() }
func (h *mockPunchHost) SubscribeEvents(types ...contract.EventType) (<-chan contract.RuntimeEvent, func()) {
	return h.bus.Subscribe(h.netID, types...)
}
func (h *mockPunchHost) AnnounceLocalEndpoint(string, model.EndpointDesc) {}
func (h *mockPunchHost) PublishCandidate(c model.Candidate) {
	h.mu.Lock()
	h.published[c.ID] = c
	h.mu.Unlock()
}
func (h *mockPunchHost) WithdrawCandidate(id string) {
	h.mu.Lock()
	delete(h.published, id)
	h.mu.Unlock()
}
func (h *mockPunchHost) RemoteCandidates(target model.NodeID) []model.Candidate {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.remoteCands[target])
}
func (h *mockPunchHost) AcceptDynamicInbound(context.Context, contract.RawLink, []contract.LinkDecoratorPlugin) error {
	return nil
}
func (h *mockPunchHost) AttachDynamicOutbound(ctx context.Context, target model.NodeID, candID string, link contract.RawLink) error {
	h.mu.Lock()
	fn := h.attachFn
	h.mu.Unlock()
	if fn != nil {
		return fn(ctx, target, candID, link)
	}
	return nil
}
func (h *mockPunchHost) RegisterSignalHandler(ns string, fn contract.SignalHandler) func() {
	h.mu.Lock()
	h.sigHandlers[ns] = fn
	h.mu.Unlock()
	return func() {
		h.mu.Lock()
		delete(h.sigHandlers, ns)
		h.mu.Unlock()
	}
}
func (h *mockPunchHost) SendSignal(ctx context.Context, target model.NodeID, ns string, payload []byte) error {
	h.mu.Lock()
	fn := h.sendSignalFn
	h.mu.Unlock()
	if fn != nil {
		return fn(ctx, target, ns, payload)
	}
	return nil
}
func (h *mockPunchHost) RegisterExtDatagramHandler(model.ExtFrameID, contract.ExtDatagramHandler) func() {
	return func() {}
}
func (h *mockPunchHost) SendExtDatagram(model.NodeID, model.ExtFrameID, *model.Buffer) error {
	return nil
}
func (h *mockPunchHost) Sessions() []contract.SessionInfo {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.sessions)
}
func (h *mockPunchHost) EnsureSession(context.Context, model.NodeID) error { return nil }
func (h *mockPunchHost) PublishService(model.ServiceDescriptor, []contract.ProtocolCodecPlugin, contract.InboundServiceHandler) (func(), error) {
	return func() {}, nil
}
func (h *mockPunchHost) WatchServices(contract.ServiceFilter) (<-chan contract.ServiceCatalogEvent, func()) {
	return nil, func() {}
}
func (h *mockPunchHost) OpenServiceChannel(context.Context, contract.OpenServiceRequest) (contract.Channel, error) {
	return nil, nil
}

// DialConnectorJSON satisfies Wave 2's optional contract.JSONConnectorDialer structural interface.
func (h *mockPunchHost) DialConnectorJSON(ctx context.Context, handlerType string, target model.NodeID, specJSON, localOptionsJSON json.RawMessage) (contract.RawLink, error) {
	if handlerType != "transport.udp" {
		return nil, fmt.Errorf("unexpected handlerType %q", handlerType)
	}
	h.mu.Lock()
	h.dialJSONCalls++
	h.lastSpecJSON = slices.Clone(specJSON)
	h.lastLocalJSON = slices.Clone(localOptionsJSON)
	link := h.dialJSONLink
	fn := h.dialJSONFn
	h.mu.Unlock()
	if fn != nil {
		return fn(ctx, handlerType, target, specJSON, localOptionsJSON)
	}
	return link, nil
}

type dummyRawLink struct {
	meta *model.LinkMeta
}

func (d *dummyRawLink) Meta() *model.LinkMeta         { return d.meta }
func (d *dummyRawLink) Stream() contract.RawStream    { return nil }
func (d *dummyRawLink) Packet() contract.FrameCarrier { return nil }
func (d *dummyRawLink) Close() error                  { return nil }

func TestUDPPunchSignalExchangeStructuralInterfacesAndRetries(t *testing.T) {
	sim := testsim.NewSimNetwork()
	rawA, err := sim.ListenPacket(netip.MustParseAddrPort("198.51.100.1:40001"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rawA.Close()
	rawB, err := sim.ListenPacket(netip.MustParseAddrPort("198.51.100.2:40002"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rawB.Close()

	sharedA, err := runtime.NewSharedPacketSocket("udp_main", rawA)
	if err != nil {
		t.Fatal(err)
	}
	defer sharedA.Close()
	sharedB, err := runtime.NewSharedPacketSocket("udp_main", rawB)
	if err != nil {
		t.Fatal(err)
	}
	defer sharedB.Close()

	// Wrap B's socket with PacketSocketWriter to verify structural direct WriteTo path.
	writerB := &mockWriterSharedSocket{SharedPacketSocket: sharedB}

	hostA := newMockPunchHost("n_aaa_initiator")
	defer hostA.bus.Close()
	hostA.sockets["udp_main"] = sharedA
	hostA.dialJSONLink = &dummyRawLink{
		meta: model.NewLinkMeta(model.DirectionOutbound, "transport.udp", sharedA.LocalEndpoint(), sharedB.LocalEndpoint(), model.LinkCapabilities{}),
	}

	hostB := newMockPunchHost("n_bbb_responder")
	defer hostB.bus.Close()
	hostB.sockets["udp_main"] = writerB

	// Wire signaling between A and B, dropping the first proposal to verify retry!
	var proposalsSeen atomic.Int32
	hostA.sendSignalFn = func(ctx context.Context, target model.NodeID, ns string, payload []byte) error {
		if target != hostB.local.NodeID {
			return contract.ErrNoSession
		}
		if proposalsSeen.Add(1) == 1 {
			// Drop first punch_propose to verify SignalTimeout + retry.
			return nil
		}
		hostB.mu.Lock()
		fn := hostB.sigHandlers[ns]
		hostB.mu.Unlock()
		if fn != nil {
			go fn(ctx, contract.SignalMessage{From: hostA.local.NodeID, To: target, Namespace: ns, Payload: payload})
		}
		return nil
	}
	hostB.sendSignalFn = func(ctx context.Context, target model.NodeID, ns string, payload []byte) error {
		if target != hostA.local.NodeID {
			return contract.ErrNoSession
		}
		hostA.mu.Lock()
		fn := hostA.sigHandlers[ns]
		hostA.mu.Unlock()
		if fn != nil {
			go fn(ctx, contract.SignalMessage{From: hostB.local.NodeID, To: target, Namespace: ns, Payload: payload})
		}
		return nil
	}

	cfgA := udppunch.DefaultConfig()
	cfgA.Socket = "udp_main"
	cfgA.SignalTimeout = schema.Duration(120 * time.Millisecond)
	cfgA.MaxRetries = 2
	cfgA.SyncDelay = schema.Duration(20 * time.Millisecond)
	cfgA.PrimeBurstCount = 3
	cfgA.PrimeBurstInterval = schema.Duration(10 * time.Millisecond)

	pA := udppunch.New()
	if err := pA.Provision(contract.ProvisionContext{InstanceID: "punch_a"}, cfgA); err != nil {
		t.Fatal(err)
	}
	pA.BindNetworkHost(hostA)
	if err := pA.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pA.Stop(context.Background()) }()

	cfgB := udppunch.DefaultConfig()
	cfgB.Socket = "udp_main"
	cfgB.PrimeBurstCount = 4
	cfgB.PrimeBurstInterval = schema.Duration(10 * time.Millisecond)
	cfgB.SyncDelay = schema.Duration(20 * time.Millisecond)

	pB := udppunch.New()
	if err := pB.Provision(contract.ProvisionContext{InstanceID: "punch_b"}, cfgB); err != nil {
		t.Fatal(err)
	}
	pB.BindNetworkHost(hostB)
	if err := pB.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pB.Stop(context.Background()) }()

	// Verify auto-published discovery.udp_punch candidates on both sides.
	hostA.mu.Lock()
	pubA := len(hostA.published)
	hostA.mu.Unlock()
	if pubA != 1 {
		t.Fatalf("expected 1 auto-published candidate on A, got %d", pubA)
	}

	// Initiator A calls Connector.Connect -> retries after dropped proposal #1, succeeds on #2,
	// triggers Responder B's PRIME burst via PacketSocketWriter, and dials via DialConnectorJSON!
	connA, ok := pA.Connector(udppunch.PluginType)
	if !ok {
		t.Fatal("missing discovery.udp_punch connector")
	}
	link, err := connA.Connect(context.Background(), hostB.local.NodeID, &udppunch.DialSpec{}, udppunch.DefaultLocalOptions())
	if err != nil {
		t.Fatalf("Connector.Connect failed: %v", err)
	}
	if link == nil {
		t.Fatal("expected non-nil RawLink from Initiator Connect")
	}
	if proposalsSeen.Load() != 2 {
		t.Fatalf("expected 2 punch_propose attempts (1 dropped + 1 retry), got %d", proposalsSeen.Load())
	}

	// Verify Responder B used PacketSocketWriter directly to emit valid PRIME packets.
	waitFor(t, 2*time.Second, "Responder PRIME burst", func() bool {
		writerB.mu.Lock()
		defer writerB.mu.Unlock()
		return writerB.directWrites >= 4
	})
	writerB.mu.Lock()
	for i, pkt := range writerB.directPkts {
		if !udppunch.IsPrimePacket(pkt) {
			writerB.mu.Unlock()
			t.Fatalf("Responder packet %d is not valid PRIME: %x", i, pkt)
		}
	}
	writerB.mu.Unlock()

	// Verify Initiator used DialConnectorJSON with B's address and shared socket "udp_main".
	hostA.mu.Lock()
	calls := hostA.dialJSONCalls
	specJSON := hostA.lastSpecJSON
	localJSON := hostA.lastLocalJSON
	hostA.mu.Unlock()
	if calls != 1 {
		t.Fatalf("expected 1 DialConnectorJSON call, got %d", calls)
	}
	var dsObj struct {
		Address string `json:"address"`
	}
	var loObj struct {
		Socket string `json:"socket"`
	}
	if err := json.Unmarshal(specJSON, &dsObj); err != nil || dsObj.Address != "198.51.100.2:40002" {
		t.Fatalf("unexpected DialConnectorJSON spec %s", string(specJSON))
	}
	if err := json.Unmarshal(localJSON, &loObj); err != nil || loObj.Socket != "udp_main" {
		t.Fatalf("unexpected DialConnectorJSON local_options %s", string(localJSON))
	}
}

func TestUDPPunchCandidateTrackingFromSTUNAndObservedEvents(t *testing.T) {
	sim := testsim.NewSimNetwork()
	raw, err := sim.ListenPacket(netip.MustParseAddrPort("198.51.100.5:41000"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	shared, err := runtime.NewSharedPacketSocket("udp_main", raw)
	if err != nil {
		t.Fatal(err)
	}
	defer shared.Close()

	host := newMockPunchHost("n_tracker")
	defer host.bus.Close()
	host.sockets["udp_main"] = shared

	cfg := udppunch.DefaultConfig()
	cfg.Socket = "udp_main"
	p := udppunch.New()
	if err := p.Provision(contract.ProvisionContext{InstanceID: "punch_track"}, cfg); err != nil {
		t.Fatal(err)
	}
	p.BindNetworkHost(host)
	if err := p.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Stop(context.Background()) }()

	// Simulate discovery.stun publishing a local transport.udp candidate on socket:udp_main.
	stunCand := model.Candidate{
		ID:          "stun_cand_1",
		TargetNode:  host.local.NodeID,
		HandlerType: "transport.udp",
		Spec:        json.RawMessage(`{"address":"203.0.113.77:55555"}`),
		Tags:        []string{"stun", "reflexive", "socket:udp_main"},
		Scope:       model.ScopeNetwork,
	}
	host.bus.Publish(contract.RuntimeEvent{
		Type:    contract.EventCandidates,
		Network: host.netID,
		Data:    stunCand,
	})

	waitFor(t, 2*time.Second, "udp_punch candidate updated with STUN address", func() bool {
		host.mu.Lock()
		defer host.mu.Unlock()
		for _, c := range host.published {
			var ds udppunch.DialSpec
			if json.Unmarshal(c.Spec, &ds) == nil && slices.Contains(ds.AllAddresses(), "203.0.113.77:55555") {
				return true
			}
		}
		return false
	})

	if err := p.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	host.mu.Lock()
	rem := len(host.published)
	host.mu.Unlock()
	if rem != 0 {
		t.Fatalf("expected 0 published candidates after Stop, got %d", rem)
	}
}

// --- Full End-to-End Integration Test: Dual Strict NAT Pinholes + Anchor Relay + Live Channel Upgrade ---

type testPeerNode struct {
	name     string
	nodeID   model.NodeID
	pubKey   string
	rt       *runtime.NetworkRuntime
	natSock  *natPinholeSocket
	shared   *runtime.SharedPacketSocket
	udpLn    *udptransport.Plugin
	relay    *hostrelay.Plugin
	punch    *udppunch.Plugin
	stunPlug *stun.Plugin
}

func makeKeyFile(t *testing.T, dir, name string) (path string, pubStr string, nodeID model.NodeID) {
	t.Helper()
	priv, pub, err := noiseauth.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	path = filepath.Join(dir, name+".cwmkey")
	if err := noiseauth.WriteKeyFile(path, name, priv); err != nil {
		t.Fatalf("WriteKeyFile: %v", err)
	}
	return path, noiseauth.EncodeKey(pub), noiseauth.DeriveNodeID(pub)
}

func newTestAuth(t *testing.T, keyPath string, trusted, authorized []noiseauth.PeerEntry) *noiseauth.Plugin {
	t.Helper()
	authSpec, _ := registry.Default().Lookup(noiseauth.PluginType)
	cfg := authSpec.NewConfig().(*noiseauth.Config)
	cfg.KeyFile = schema.FilePath(keyPath)
	cfg.TrustedHosts = trusted
	cfg.AuthorizedPeers = authorized
	cfg.HandshakeTimeout = schema.Duration(2 * time.Second)
	a := noiseauth.New()
	if err := a.Provision(contract.ProvisionContext{
		InstanceID:  "auth",
		ResolvePath: func(p schema.FilePath) string { return string(p) },
	}, cfg); err != nil {
		t.Fatalf("auth Provision: %v", err)
	}
	return a
}

func buildFullPunchTopology(t *testing.T, enableSTUN bool) (
	eng *runtime.EngineRuntime,
	anchor *runtime.NetworkRuntime,
	initiator *testPeerNode,
	responder *testPeerNode,
) {
	t.Helper()
	dir := t.TempDir()

	// Generate 3 identities: anchor H, and two peers sorted deterministically so initiator.NodeID < responder.NodeID.
	keyH, pubH, idH := makeKeyFile(t, dir, "anchor")
	key1, pub1, id1 := makeKeyFile(t, dir, "peer1")
	key2, pub2, id2 := makeKeyFile(t, dir, "peer2")
	if id2 < id1 {
		key1, key2 = key2, key1
		pub1, pub2 = pub2, pub1
		id1, id2 = id2, id1
	}

	allowTrue := true
	anchorAuth := newTestAuth(t, keyH, nil, []noiseauth.PeerEntry{
		{Name: "init", PublicKey: pub1, PublishServices: []string{"*"}, AllowRelay: &allowTrue},
		{Name: "resp", PublicKey: pub2, PublishServices: []string{"*"}, AllowRelay: &allowTrue},
	})
	initAuth := newTestAuth(t, key1, []noiseauth.PeerEntry{
		{Name: "anchor", PublicKey: pubH, AllowRelay: &allowTrue},
	}, nil)
	respAuth := newTestAuth(t, key2, []noiseauth.PeerEntry{
		{Name: "anchor", PublicKey: pubH, AllowRelay: &allowTrue},
	}, nil)

	muxSpec, _ := registry.Default().Lookup(multipath.PluginType)
	pathSpec, _ := registry.Default().Lookup(hysteresis.PluginType)

	// Fast probe/switch settings for crisp deterministic integration tests.
	fastMuxCfg := func() *multipath.Config {
		c := muxSpec.NewConfig().(*multipath.Config)
		c.ProbeInterval = schema.Duration(200 * time.Millisecond)
		c.ProbeWarmupInterval = schema.Duration(40 * time.Millisecond)
		c.ProbeWarmupCount = 6
		return c
	}
	fastPathCfg := func() *hysteresis.Config {
		c := pathSpec.NewConfig().(*hysteresis.Config)
		c.MinProbeSamples = 3
		c.HoldDownDuration = schema.Duration(200 * time.Millisecond)
		c.MinScoreDeltaMs = 5
		return c
	}

	eng = runtime.NewEmptyEngine(registry.Default())

	makeRuntime := func(netID model.NetworkID, auth *noiseauth.Plugin) *runtime.NetworkRuntime {
		rt := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
			ID:                 netID,
			Engine:             eng,
			Auth:               auth,
			MuxSpec:            muxSpec,
			MuxCfg:             fastMuxCfg(),
			PathSpec:           pathSpec,
			PathCfg:            fastPathCfg(),
			ConfirmTimeout:     3 * time.Second,
			SessionIdleGrace:   10 * time.Second,
			DecodeDialSpec:     makeTestDialSpecDecoder(registry.Default()),
			DecodeLocalOptions: makeTestLocalOptsDecoder(registry.Default()),
		})
		auth.BindNetworkHost(rt.Host)
		rt.AddOutbound("direct", direct.New())
		if err := eng.AddNetwork(rt); err != nil {
			t.Fatalf("AddNetwork(%s): %v", netID, err)
		}
		return rt
	}

	anchor = makeRuntime("net-anchor", anchorAuth)
	rtInit := makeRuntime("net-init", initAuth)
	rtResp := makeRuntime("net-resp", respAuth)

	// Wire loopback transport listener on anchor H, and connectors on both peers.
	lbChan := fmt.Sprintf("anchor-lb-%d", time.Now().UnixNano())
	lbLn := loopback.New()
	if err := lbLn.Provision(contract.ProvisionContext{InstanceID: "lb_in"}, &loopback.ListenerConfig{
		ChannelName: lbChan,
		QueueDepth:  256,
	}); err != nil {
		t.Fatal(err)
	}
	lbLn.BindNetworkHost(anchor.Host)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	if err := lbLn.Listen(ctx, func(linkCtx context.Context, link contract.RawLink) {
		_, _, _ = anchor.AcceptInbound(linkCtx, link, nil, nil)
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lbLn.Close() })

	// Start auth plugins (for roster sharing so initiator & responder can authenticate each other!).
	for _, a := range []*noiseauth.Plugin{anchorAuth, initAuth, respAuth} {
		if err := a.Start(ctx); err != nil {
			t.Fatal(err)
		}
		aCopy := a
		t.Cleanup(func() { _ = aCopy.Stop(context.Background()) })
	}

	// Start discovery.host_relay on Anchor H, Initiator, and Responder.
	startRelay := func(rt *runtime.NetworkRuntime, server, client bool) *hostrelay.Plugin {
		r := hostrelay.New()
		cfg := hostrelay.DefaultConfig()
		cfg.EnableRelayServer = server
		cfg.EnableRelayClient = client
		if err := r.Provision(contract.ProvisionContext{InstanceID: "relay"}, cfg); err != nil {
			t.Fatal(err)
		}
		r.BindNetworkHost(rt.Host)
		if c, ok := r.Connector(hostrelay.PluginType); ok {
			rt.RegisterConnector(hostrelay.PluginType, c)
		}
		if err := r.Start(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.Stop(context.Background()) })
		return r
	}
	_ = startRelay(anchor, true, false)
	relayInit := startRelay(rtInit, false, true)
	relayResp := startRelay(rtResp, false, true)

	// Connect both peers to Anchor H via loopback.
	connectToAnchor := func(rt *runtime.NetworkRuntime) {
		lbDial := loopback.New()
		lbDial.BindNetworkHost(rt.Host)
		conn, _ := lbDial.Connector(loopback.PluginType)
		rt.RegisterConnector(loopback.PluginType, conn)
		raw, err := conn.Connect(ctx, idH, &loopback.DialSpec{ChannelName: lbChan}, &loopback.LocalOptions{})
		if err != nil {
			t.Fatalf("loopback connect to anchor: %v", err)
		}
		if _, _, err := rt.EstablishOutbound(ctx, idH, "lb_anchor", raw, nil, ""); err != nil {
			t.Fatalf("EstablishOutbound to anchor: %v", err)
		}
	}
	connectToAnchor(rtInit)
	connectToAnchor(rtResp)

	// Wait until both peers received the roster from Anchor H so they recognize each other's public keys.
	waitFor(t, 3*time.Second, "initiator learned responder via roster", func() bool {
		_, ok := initAuth.LookupPeer(id2)
		return ok
	})
	waitFor(t, 3*time.Second, "responder learned initiator via roster", func() bool {
		_, ok := respAuth.LookupPeer(id1)
		return ok
	})

	// Optional pure-Go STUN server on real localhost UDP for combined STUN + UDP Punch test.
	var stunAddr string
	if enableSTUN {
		stunPC, err := netListenSTUN(t)
		if err != nil {
			t.Fatal(err)
		}
		stunAddr = stunPC
	}

	// Set up shared UDP sockets wrapped in STRICT NAT pinhole simulators on both peers!
	setupPeerUDP := func(name string, nodeID model.NodeID, pub string, rt *runtime.NetworkRuntime, rel *hostrelay.Plugin) *testPeerNode {
		ob := direct.New()
		rawUDP, err := ob.ListenPacket(ctx, "127.0.0.1:0")
		if err != nil {
			t.Fatalf("ListenPacket %s: %v", name, err)
		}
		natSock := newNATPinholeSocket(rawUDP)
		if stunAddr != "" {
			// Outbound STUN requests also open a pinhole for STUN server automatically via WriteTo.
		}
		shared, err := rt.AddPacketSocket("udp_main", natSock)
		if err != nil {
			t.Fatalf("AddPacketSocket %s: %v", name, err)
		}
		t.Cleanup(func() { _ = shared.Close() })

		// Register transport.udp connector & start inbound listener on the SAME shared socket!
		udpPlug := udptransport.New()
		if err := udpPlug.Provision(contract.ProvisionContext{InstanceID: "udp_in_" + name}, &udptransport.ListenerConfig{
			Socket:                "udp_main",
			MaxDatagramBytes:      1232,
			PendingHandshakeTTL:   schema.Duration(10 * time.Second),
			PendingHandshakeLimit: 1024,
		}); err != nil {
			t.Fatal(err)
		}
		udpPlug.BindNetworkHost(rt.Host)
		if c, ok := udpPlug.Connector(udptransport.PluginType); ok {
			rt.RegisterConnector(udptransport.PluginType, c)
		}
		if err := udpPlug.Listen(ctx, func(linkCtx context.Context, link contract.RawLink) {
			_, _, _ = rt.AcceptInbound(linkCtx, link, nil, nil)
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = udpPlug.Close() })

		// Start discovery.udp_punch on the SAME shared socket!
		// Override default 02 §3.4 deny_remote_cidrs to empty because this integration harness binds 127.0.0.1.
		pCfg := udppunch.DefaultConfig()
		pCfg.Socket = "udp_main"
		pCfg.DenyRemoteCIDRs = schema.CIDRList{}
		pCfg.PrimeBurstCount = 5
		pCfg.PrimeBurstInterval = schema.Duration(25 * time.Millisecond)
		pCfg.SyncDelay = schema.Duration(40 * time.Millisecond)
		pCfg.SignalTimeout = schema.Duration(2 * time.Second)
		pCfg.PunchTimeout = schema.Duration(5 * time.Second)
		pCfg.MaxRetries = 2
		punchPlug := udppunch.New()
		if err := punchPlug.Provision(contract.ProvisionContext{InstanceID: "punch_" + name}, pCfg); err != nil {
			t.Fatal(err)
		}
		punchPlug.BindNetworkHost(rt.Host)
		if c, ok := punchPlug.Connector(udppunch.PluginType); ok {
			rt.RegisterConnector(udppunch.PluginType, c)
		}
		if err := punchPlug.Start(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = punchPlug.Stop(context.Background()) })

		var stPlug *stun.Plugin
		if stunAddr != "" {
			sCfg := stun.DefaultConfig()
			sCfg.Socket = "udp_main"
			sCfg.Servers = []string{stunAddr}
			sCfg.RefreshInterval = schema.Duration(10 * time.Second)
			sCfg.RequestTimeout = schema.Duration(time.Second)
			stPlug = stun.New()
			if err := stPlug.Provision(contract.ProvisionContext{InstanceID: "stun_" + name}, sCfg); err != nil {
				t.Fatal(err)
			}
			stPlug.BindNetworkHost(rt.Host)
			if err := stPlug.Start(ctx); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = stPlug.Stop(context.Background()) })
		}

		return &testPeerNode{
			name:     name,
			nodeID:   nodeID,
			pubKey:   pub,
			rt:       rt,
			natSock:  natSock,
			shared:   shared,
			udpLn:    udpPlug,
			relay:    rel,
			punch:    punchPlug,
			stunPlug: stPlug,
		}
	}

	initiator = setupPeerUDP("initiator", id1, pub1, rtInit, relayInit)
	responder = setupPeerUDP("responder", id2, pub2, rtResp, relayResp)

	t.Cleanup(func() {
		_ = eng.Stop(context.Background())
	})
	return eng, anchor, initiator, responder
}

func netListenSTUN(t *testing.T) (string, error) {
	t.Helper()
	ob := direct.New()
	pc, err := ob.ListenPacket(context.Background(), "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			txID, err := stun.ParseBindingRequest(buf[:n])
			if err != nil {
				continue
			}
			ap, ok := from.Endpoint().TryAddrPort()
			if !ok {
				continue
			}
			resp, err := stun.BuildBindingSuccessResponse(txID, ap, true)
			if err != nil {
				continue
			}
			_, _ = pc.WriteTo(resp, from)
		}
	}()
	t.Cleanup(func() {
		_ = pc.Close()
		wg.Wait()
	})
	return pc.LocalEndpoint().Value, nil
}

func TestUDPPunchNATPinholeBlocksUnsolicitedThenPunchUpgradesRelaySession(t *testing.T) {
	_, anchor, initNode, respNode := buildFullPunchTopology(t, true)
	ctx := context.Background()

	// Step 1: Verify STUN discovered both peers' UDP endpoints on their NATted sockets.
	waitFor(t, 3*time.Second, "STUN discovery on initiator", func() bool {
		_, ok := initNode.stunPlug.LastMappedAddr()
		return ok
	})
	waitFor(t, 3*time.Second, "STUN discovery on responder", func() bool {
		_, ok := respNode.stunPlug.LastMappedAddr()
		return ok
	})

	// Step 2: PROVE the strict NAT pinhole blocks unsolicited direct transport.udp dialing!
	udpConn, ok := initNode.rt.Host.Connector(udptransport.PluginType)
	if !ok {
		t.Fatal("transport.udp connector missing on initiator")
	}
	unsolicitedLink, err := udpConn.Connect(ctx, respNode.nodeID,
		&udptransport.DialSpec{Address: respNode.shared.LocalEndpoint().Value},
		&udptransport.LocalOptions{Socket: "udp_main", MaxDatagramBytes: 1232},
	)
	if err != nil {
		t.Fatalf("unsolicited transport.udp Connect: %v", err)
	}
	shortCtx, shortCancel := context.WithTimeout(ctx, 350*time.Millisecond)
	_, _, directErr := initNode.rt.EstablishOutbound(shortCtx, respNode.nodeID, "unsolicited", unsolicitedLink, nil, "")
	shortCancel()
	if directErr == nil {
		t.Fatal("expected unsolicited direct UDP dial to be blocked by Responder's strict NAT pinhole")
	}
	if respNode.natSock.blockedIn.Load() == 0 {
		t.Fatalf("expected Responder NAT to block unsolicited packets, got blockedIn=0")
	}

	// Step 3: Establish initial A <-> B session via Anchor H's discovery.host_relay and open a live Channel!
	relayConn, ok := initNode.rt.Host.Connector(hostrelay.PluginType)
	if !ok {
		t.Fatal("host_relay connector missing")
	}
	anchorID := anchor.Auth.LocalIdentity().NodeID
	relayLink, err := relayConn.Connect(ctx, respNode.nodeID, &hostrelay.DialSpec{Via: anchorID}, &hostrelay.LocalOptions{})
	if err != nil {
		t.Fatalf("host_relay Connect: %v", err)
	}
	_, sessInitBefore, err := initNode.rt.EstablishOutbound(ctx, respNode.nodeID, "relay_cand", relayLink, nil, "")
	if err != nil {
		t.Fatalf("EstablishOutbound relay: %v", err)
	}
	origSessionID := sessInitBefore.SessionID

	waitFor(t, 3*time.Second, "responder sees relay session active", func() bool {
		s := respNode.rt.GetSession(initNode.nodeID)
		return s != nil && s.SnapshotInfo().State == contract.SessionActive
	})

	// Publish an echo service on Responder and open a live reliable_ordered Channel from Initiator!
	unpub, err := respNode.rt.Host.PublishService(model.ServiceDescriptor{
		ServiceID: "punch-echo",
		Kind:      "test.echo",
		Delivery:  model.DeliveryReliableOrdered,
	}, nil, func(_ context.Context, ch contract.Channel) {
		defer ch.Close()
		st, err := ch.AsStream()
		if err != nil {
			return
		}
		_, _ = io.Copy(st, st)
	})
	if err != nil {
		t.Fatalf("PublishService: %v", err)
	}
	defer unpub()

	waitFor(t, 3*time.Second, "initiator discovers punch-echo service", func() bool {
		_, ok := initNode.rt.Catalog.Lookup(respNode.nodeID, "punch-echo")
		return ok
	})

	ch, err := initNode.rt.Host.OpenServiceChannel(ctx, contract.OpenServiceRequest{
		ServiceID:      "punch-echo",
		PreferredOwner: respNode.nodeID,
	})
	if err != nil {
		t.Fatalf("OpenServiceChannel: %v", err)
	}
	defer ch.Close()
	stream, err := ch.AsStream()
	if err != nil {
		t.Fatalf("AsStream: %v", err)
	}

	// Verify live traffic works BEFORE hole punching.
	checkEcho := func(msg string) {
		t.Helper()
		if _, err := stream.Write([]byte(msg)); err != nil {
			t.Fatalf("stream.Write(%q): %v", msg, err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(stream, buf); err != nil {
			t.Fatalf("stream.Read(%q): %v", msg, err)
		}
		if string(buf) != msg {
			t.Fatalf("echo mismatch: got %q, want %q", string(buf), msg)
		}
	}
	checkEcho("before-punch-over-relay-001")

	// Step 4: Execute coordinated UDP hole punch via discovery.udp_punch Connector!
	punchConn, ok := initNode.rt.Host.Connector(udppunch.PluginType)
	if !ok {
		t.Fatal("discovery.udp_punch connector missing")
	}
	punchedLink, err := punchConn.Connect(ctx, respNode.nodeID, &udppunch.DialSpec{}, udppunch.DefaultLocalOptions())
	if err != nil {
		t.Fatalf("discovery.udp_punch Connector.Connect: %v", err)
	}
	_, sessInitAfter, err := initNode.rt.EstablishOutbound(ctx, respNode.nodeID, "udp_punch_cand", punchedLink, nil, "")
	if err != nil {
		t.Fatalf("EstablishOutbound punched link (bind_session): %v", err)
	}

	// Verify bind_session bound into the EXACT SAME SessionID!
	if sessInitAfter.SessionID != origSessionID {
		t.Fatalf("session ID changed across punch upgrade: got %s, want %s", sessInitAfter.SessionID, origSessionID)
	}

	// Verify Responder emitted PRIME packets and opened its NAT pinhole for Initiator!
	if respNode.natSock.primeOut.Load() == 0 {
		t.Fatal("expected Responder to emit PRIME packets through its shared NAT socket")
	}
	if !respNode.natSock.HasPinhole(initNode.shared.LocalEndpoint().Value) {
		t.Fatalf("expected Responder NAT pinhole open for Initiator %s", initNode.shared.LocalEndpoint().Value)
	}

	// Wait until BOTH sides see the new direct (non-relay) UDP link in their session AND StreamPrimary upgrades!
	hasDirectUDP := func(rt *runtime.NetworkRuntime, peer model.NodeID) bool {
		s := rt.GetSession(peer)
		if s == nil {
			return false
		}
		info := s.SnapshotInfo()
		if info.SessionID != origSessionID {
			return false
		}
		for _, l := range info.Links {
			if l.Meta != nil && !l.Meta.Capabilities().IsRelay && l.Meta.Local().Transport == "udp" &&
				(l.State == contract.LinkActive || l.State == contract.LinkWarmingUp) {
				return true
			}
		}
		return false
	}
	waitFor(t, 3*time.Second, "initiator sees direct UDP link bound to session", func() bool {
		return hasDirectUDP(initNode.rt, respNode.nodeID)
	})
	waitFor(t, 3*time.Second, "responder sees direct UDP link bound to session", func() bool {
		return hasDirectUDP(respNode.rt, initNode.nodeID)
	})

	// Wait for path.quality_hysteresis to promote direct UDP link (CostWeight=100) over relay (CostWeight=250).
	waitFor(t, 4*time.Second, "StreamPrimary switches to direct UDP link", func() bool {
		info := initNode.rt.GetSession(respNode.nodeID).SnapshotInfo()
		for _, l := range info.Links {
			if l.LinkID == info.StreamPrimary && l.Meta != nil && !l.Meta.Capabilities().IsRelay && l.Meta.Local().Transport == "udp" {
				return true
			}
		}
		return false
	})

	// Verify the SAME active Channel continues passing data seamlessly with ZERO disconnect!
	for i := 0; i < 20; i++ {
		checkEcho(fmt.Sprintf("after-punch-direct-udp-payload-%03d", i))
	}
}

func TestUDPPunchTriggeredFromResponderSideDelegatesCleanlyToInitiator(t *testing.T) {
	_, anchor, initNode, respNode := buildFullPunchTopology(t, false)
	ctx := context.Background()

	// Establish initial relay session so both peers have an active session + anchor signaling path.
	relayConn, _ := respNode.rt.Host.Connector(hostrelay.PluginType)
	anchorID := anchor.Auth.LocalIdentity().NodeID
	relayLink, err := relayConn.Connect(ctx, initNode.nodeID, &hostrelay.DialSpec{Via: anchorID}, &hostrelay.LocalOptions{})
	if err != nil {
		t.Fatalf("host_relay Connect: %v", err)
	}
	_, sessRespBefore, err := respNode.rt.EstablishOutbound(ctx, initNode.nodeID, "relay_cand", relayLink, nil, "")
	if err != nil {
		t.Fatalf("EstablishOutbound relay: %v", err)
	}
	origSID := sessRespBefore.SessionID

	waitFor(t, 3*time.Second, "initiator sees relay session active", func() bool {
		s := initNode.rt.GetSession(respNode.nodeID)
		return s != nil && s.SnapshotInfo().State == contract.SessionActive
	})

	// Now RESPONDER triggers Punch(ctx, initiator) — deterministic role election must ensure:
	// - Responder sends punch_propose + PRIME burst on its NAT socket,
	// - Initiator dials via Connector("transport.udp") + AttachDynamicOutbound -> bind_session!
	if err := respNode.punch.Punch(ctx, initNode.nodeID, nil); err != nil {
		t.Fatalf("Responder Punch() failed: %v", err)
	}

	if respNode.natSock.primeOut.Load() == 0 {
		t.Fatal("expected Responder to emit PRIME packets")
	}

	// Verify Connector.Connect called on Responder returns ErrDelegatedToInitiator rather than opening a duplicate dial.
	respConn, _ := respNode.rt.Host.Connector(udppunch.PluginType)
	if _, err := respConn.Connect(ctx, initNode.nodeID, &udppunch.DialSpec{}, udppunch.DefaultLocalOptions()); !errors.Is(err, udppunch.ErrDelegatedToInitiator) {
		t.Fatalf("expected ErrDelegatedToInitiator from Responder Connect, got %v", err)
	}

	// Verify session kept original SessionID and now has a direct non-relay UDP link on both peers.
	for _, pair := range []struct {
		name string
		rt   *runtime.NetworkRuntime
		peer model.NodeID
	}{
		{"initiator", initNode.rt, respNode.nodeID},
		{"responder", respNode.rt, initNode.nodeID},
	} {
		info := pair.rt.GetSession(pair.peer).SnapshotInfo()
		if info.SessionID != origSID {
			t.Fatalf("%s session ID changed: got %s, want %s", pair.name, info.SessionID, origSID)
		}
		foundDirect := false
		for _, l := range info.Links {
			if l.Meta != nil && !l.Meta.Capabilities().IsRelay && l.Meta.Local().Transport == "udp" {
				foundDirect = true
				break
			}
		}
		if !foundDirect {
			t.Fatalf("%s missing direct UDP link after responder-triggered punch", pair.name)
		}
	}
}

func TestUDPPunchViaAnchorRelayedSignalingWithoutRelaySession(t *testing.T) {
	// Neither peer has a direct or host_relay session with the other — ONLY sessions to Anchor H.
	// Punch coordination signals MUST traverse Anchor H (TTL=2), open dual strict NAT pinholes,
	// and establish a brand new direct UDP session between Initiator and Responder!
	_, _, initNode, respNode := buildFullPunchTopology(t, false)
	ctx := context.Background()

	if initNode.rt.GetSession(respNode.nodeID) != nil || respNode.rt.GetSession(initNode.nodeID) != nil {
		t.Fatal("expected no direct/relay session between peers before punch")
	}

	// Execute Punch from Initiator (signaling relayed through Anchor H).
	if err := initNode.punch.Punch(ctx, respNode.nodeID, nil); err != nil {
		t.Fatalf("Punch via anchor-relayed signaling failed: %v", err)
	}

	if respNode.natSock.primeOut.Load() == 0 {
		t.Fatal("expected Responder to emit PRIME packets after receiving anchor-relayed punch_propose")
	}

	waitFor(t, 3*time.Second, "both peers establish direct UDP session", func() bool {
		s1 := initNode.rt.GetSession(respNode.nodeID)
		s2 := respNode.rt.GetSession(initNode.nodeID)
		return s1 != nil && s2 != nil &&
			s1.SnapshotInfo().State == contract.SessionActive &&
			s2.SnapshotInfo().State == contract.SessionActive &&
			s1.SessionID == s2.SessionID
	})
}

func TestUDPPunchSimultaneousPunchBothSidesNoRace(t *testing.T) {
	_, anchor, initNode, respNode := buildFullPunchTopology(t, false)
	ctx := context.Background()

	// Establish initial relay session.
	relayConn, _ := initNode.rt.Host.Connector(hostrelay.PluginType)
	anchorID := anchor.Auth.LocalIdentity().NodeID
	relayLink, err := relayConn.Connect(ctx, respNode.nodeID, &hostrelay.DialSpec{Via: anchorID}, &hostrelay.LocalOptions{})
	if err != nil {
		t.Fatalf("host_relay Connect: %v", err)
	}
	_, sessBefore, err := initNode.rt.EstablishOutbound(ctx, respNode.nodeID, "relay_cand", relayLink, nil, "")
	if err != nil {
		t.Fatalf("EstablishOutbound relay: %v", err)
	}
	origSID := sessBefore.SessionID

	waitFor(t, 3*time.Second, "responder sees relay session active", func() bool {
		s := respNode.rt.GetSession(initNode.nodeID)
		return s != nil && s.SnapshotInfo().State == contract.SessionActive
	})

	// Launch Punch simultaneously from BOTH Initiator and Responder!
	var wg sync.WaitGroup
	errInitCh := make(chan error, 1)
	errRespCh := make(chan error, 1)
	wg.Add(2)
	go func() {
		defer wg.Done()
		errInitCh <- initNode.punch.Punch(ctx, respNode.nodeID, nil)
	}()
	go func() {
		defer wg.Done()
		errRespCh <- respNode.punch.Punch(ctx, initNode.nodeID, nil)
	}()
	wg.Wait()

	if err := <-errInitCh; err != nil {
		t.Fatalf("Initiator simultaneous Punch failed: %v", err)
	}
	if err := <-errRespCh; err != nil {
		t.Fatalf("Responder simultaneous Punch failed: %v", err)
	}

	// Verify session kept original SessionID and upgraded with direct UDP link.
	waitFor(t, 3*time.Second, "both peers have direct UDP link on original session", func() bool {
		for _, pair := range []struct {
			rt   *runtime.NetworkRuntime
			peer model.NodeID
		}{
			{initNode.rt, respNode.nodeID},
			{respNode.rt, initNode.nodeID},
		} {
			s := pair.rt.GetSession(pair.peer)
			if s == nil {
				return false
			}
			info := s.SnapshotInfo()
			if info.SessionID != origSID {
				return false
			}
			hasUDP := false
			for _, l := range info.Links {
				if l.Meta != nil && !l.Meta.Capabilities().IsRelay && l.Meta.Local().Transport == "udp" {
					hasUDP = true
					break
				}
			}
			if !hasUDP {
				return false
			}
		}
		return true
	})
}

func TestUDPPunchDisabledRejectsAndSpoofedSignalIgnored(t *testing.T) {
	sim := testsim.NewSimNetwork()
	rawA, err := sim.ListenPacket(netip.MustParseAddrPort("198.51.100.11:40101"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rawA.Close()
	rawB, err := sim.ListenPacket(netip.MustParseAddrPort("198.51.100.12:40102"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rawB.Close()

	sharedA, err := runtime.NewSharedPacketSocket("udp_main", rawA)
	if err != nil {
		t.Fatal(err)
	}
	defer sharedA.Close()
	sharedB, err := runtime.NewSharedPacketSocket("udp_main", rawB)
	if err != nil {
		t.Fatal(err)
	}
	defer sharedB.Close()

	hostA := newMockPunchHost("n_aaa")
	defer hostA.bus.Close()
	hostA.sockets["udp_main"] = sharedA

	hostB := newMockPunchHost("n_bbb")
	defer hostB.bus.Close()
	hostB.sockets["udp_main"] = sharedB

	var proposeCount atomic.Int32
	hostA.sendSignalFn = func(ctx context.Context, target model.NodeID, ns string, payload []byte) error {
		proposeCount.Add(1)
		// First inject a spoofed punch_ready from a third-party node -> must be ignored!
		var sig struct {
			PunchID string `json:"punch_id"`
		}
		_ = json.Unmarshal(payload, &sig)
		spoof, _ := json.Marshal(map[string]any{
			"type":      "punch_ready",
			"punch_id":  sig.PunchID,
			"role":      "responder",
			"addresses": []string{"198.51.100.99:9999"},
		})
		hostA.mu.Lock()
		fnA := hostA.sigHandlers[ns]
		hostA.mu.Unlock()
		if fnA != nil {
			fnA(ctx, contract.SignalMessage{From: "n_evil_spoofer", To: hostA.local.NodeID, Namespace: ns, Payload: spoof})
		}

		// Deliver real proposal to disabled B.
		hostB.mu.Lock()
		fnB := hostB.sigHandlers[ns]
		hostB.mu.Unlock()
		if fnB != nil {
			go fnB(ctx, contract.SignalMessage{From: hostA.local.NodeID, To: target, Namespace: ns, Payload: payload})
		}
		return nil
	}
	hostB.sendSignalFn = func(ctx context.Context, target model.NodeID, ns string, payload []byte) error {
		hostA.mu.Lock()
		fnA := hostA.sigHandlers[ns]
		hostA.mu.Unlock()
		if fnA != nil {
			go fnA(ctx, contract.SignalMessage{From: hostB.local.NodeID, To: target, Namespace: ns, Payload: payload})
		}
		return nil
	}

	cfgA := udppunch.DefaultConfig()
	cfgA.Socket = "udp_main"
	cfgA.MaxRetries = 3
	cfgA.SignalTimeout = schema.Duration(500 * time.Millisecond)
	pA := udppunch.New()
	if err := pA.Provision(contract.ProvisionContext{InstanceID: "pa"}, cfgA); err != nil {
		t.Fatal(err)
	}
	pA.BindNetworkHost(hostA)
	if err := pA.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pA.Stop(context.Background()) }()

	cfgB := udppunch.DefaultConfig()
	cfgB.Socket = "udp_main"
	cfgB.EnablePunch = false
	pB := udppunch.New()
	if err := pB.Provision(contract.ProvisionContext{InstanceID: "pb"}, cfgB); err != nil {
		t.Fatal(err)
	}
	pB.BindNetworkHost(hostB)
	if err := pB.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pB.Stop(context.Background()) }()

	connA, _ := pA.Connector(udppunch.PluginType)
	_, err = connA.Connect(context.Background(), hostB.local.NodeID, &udppunch.DialSpec{}, udppunch.DefaultLocalOptions())
	if err == nil {
		t.Fatal("expected Connect to fail when peer disabled punching (and spoofed ready ignored)")
	}
	if proposeCount.Load() != 1 {
		t.Fatalf("expected fatal disabled reject to stop without retrying, got %d proposals", proposeCount.Load())
	}
}

func TestUDPPunchResponderConcurrencyCapAndBusyDedup(t *testing.T) {
	t.Run("same_peer_busy_dedup_no_prime_amplification", func(t *testing.T) {
		sim := testsim.NewSimNetwork()
		rawB, err := sim.ListenPacket(netip.MustParseAddrPort("198.51.100.2:40002"), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer rawB.Close()
		sharedB, err := runtime.NewSharedPacketSocket("udp_main", rawB)
		if err != nil {
			t.Fatal(err)
		}
		defer sharedB.Close()

		writerB := &mockWriterSharedSocket{SharedPacketSocket: sharedB, captureOnly: true}
		hostB := newMockPunchHost("n_zzz_responder")
		defer hostB.bus.Close()
		hostB.sockets["udp_main"] = writerB

		firstReadyEntered := make(chan struct{})
		releaseFirstReady := make(chan struct{})
		var readyCount, busyCount atomic.Int32

		hostB.sendSignalFn = func(ctx context.Context, _ model.NodeID, _ string, payload []byte) error {
			var sig struct {
				Type string `json:"type"`
				Code string `json:"code"`
			}
			if err := json.Unmarshal(payload, &sig); err != nil {
				return err
			}
			switch sig.Type {
			case "punch_ready":
				if readyCount.Add(1) == 1 {
					close(firstReadyEntered)
					select {
					case <-releaseFirstReady:
					case <-ctx.Done():
					}
				}
			case "punch_reject":
				if sig.Code == "busy" {
					busyCount.Add(1)
				}
			}
			return nil
		}

		cfgB := udppunch.DefaultConfig()
		cfgB.Socket = "udp_main"
		cfgB.PrimeBurstCount = 5
		cfgB.PrimeBurstInterval = schema.Duration(5 * time.Millisecond)

		pB := udppunch.New()
		if err := pB.Provision(contract.ProvisionContext{InstanceID: "resp_dedup"}, cfgB); err != nil {
			t.Fatal(err)
		}
		pB.BindNetworkHost(hostB)
		if err := pB.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = pB.Stop(context.Background()) }()

		hostB.mu.Lock()
		sigFn := hostB.sigHandlers[udppunch.PunchNamespace]
		hostB.mu.Unlock()
		if sigFn == nil {
			t.Fatal("punch signal handler not registered")
		}

		sendProp := func(id string) {
			payload, _ := json.Marshal(map[string]any{
				"type":      "punch_propose",
				"punch_id":  id,
				"attempt":   1,
				"addresses": []string{"198.51.100.1:40001"},
			})
			sigFn(context.Background(), contract.SignalMessage{
				From:      "n_aaa_initiator",
				To:        hostB.local.NodeID,
				Namespace: udppunch.PunchNamespace,
				Payload:   payload,
			})
		}

		// Proposal #1 claims activeResponder[n_aaa_initiator] and pauses at sendSignalFn.
		sendProp("prop-0")
		select {
		case <-firstReadyEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for first punch_ready")
		}

		// Flood 19 concurrent proposals from the same peer while proposal #1 is priming.
		for i := 1; i <= 19; i++ {
			sendProp(fmt.Sprintf("prop-%d", i))
		}
		waitFor(t, 2*time.Second, "19 busy rejects", func() bool {
			return busyCount.Load() == 19
		})

		writerB.mu.Lock()
		writesWhilePaused := writerB.directWrites
		writerB.mu.Unlock()
		if writesWhilePaused != 1 {
			t.Fatalf("expected only 1 initial PRIME write before release (no amplification from 19 busy proposals), got %d", writesWhilePaused)
		}

		// Release proposal #1 and confirm exact single burst (5 PRIME packets total).
		close(releaseFirstReady)
		waitFor(t, 2*time.Second, "remaining 4 PRIME packets", func() bool {
			writerB.mu.Lock()
			defer writerB.mu.Unlock()
			return writerB.directWrites == 5
		})
		time.Sleep(40 * time.Millisecond)

		writerB.mu.Lock()
		totalWrites := writerB.directWrites
		writerB.mu.Unlock()
		if totalWrites != 5 {
			t.Fatalf("expected exact 5 PRIME packets total, got %d", totalWrites)
		}
		if readyCount.Load() != 1 || busyCount.Load() != 19 {
			t.Fatalf("expected ready=1 busy=19, got ready=%d busy=%d", readyCount.Load(), busyCount.Load())
		}

		// Verify activeResponder was released so a subsequent proposal from the same peer succeeds.
		sendProp("prop-after-release")
		waitFor(t, 2*time.Second, "post-release proposal accepted", func() bool {
			return readyCount.Load() == 2
		})
	})

	t.Run("multi_peer_flood_capped_and_clean_stop", func(t *testing.T) {
		sim := testsim.NewSimNetwork()
		rawB, err := sim.ListenPacket(netip.MustParseAddrPort("198.51.100.3:40003"), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer rawB.Close()
		sharedB, err := runtime.NewSharedPacketSocket("udp_main", rawB)
		if err != nil {
			t.Fatal(err)
		}
		defer sharedB.Close()

		writerB := &mockWriterSharedSocket{SharedPacketSocket: sharedB, captureOnly: true}
		hostB := newMockPunchHost("n_zzz_responder")
		defer hostB.bus.Close()
		hostB.sockets["udp_main"] = writerB

		gate := make(chan struct{})
		var inFlight, maxInFlight, totalEntered atomic.Int32
		hostB.sendSignalFn = func(ctx context.Context, _ model.NodeID, _ string, _ []byte) error {
			cur := inFlight.Add(1)
			totalEntered.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer inFlight.Add(-1)
			select {
			case <-gate:
			case <-ctx.Done():
			}
			return nil
		}

		cfgB := udppunch.DefaultConfig()
		cfgB.Socket = "udp_main"
		cfgB.PrimeBurstCount = 3
		cfgB.PrimeBurstInterval = schema.Duration(20 * time.Millisecond)

		pB := udppunch.New()
		if err := pB.Provision(contract.ProvisionContext{InstanceID: "resp_cap"}, cfgB); err != nil {
			t.Fatal(err)
		}
		pB.BindNetworkHost(hostB)
		if err := pB.Start(context.Background()); err != nil {
			t.Fatal(err)
		}

		hostB.mu.Lock()
		sigFn := hostB.sigHandlers[udppunch.PunchNamespace]
		hostB.mu.Unlock()

		// Fire 64 proposals from 64 distinct peers simultaneously; semaphore cap (32) must drop excess.
		for i := 0; i < 64; i++ {
			payload, _ := json.Marshal(map[string]any{
				"type":      "punch_propose",
				"punch_id":  fmt.Sprintf("flood-%02d", i),
				"attempt":   1,
				"addresses": []string{"198.51.100.10:40010"},
			})
			sigFn(context.Background(), contract.SignalMessage{
				From:      model.NodeID(fmt.Sprintf("n_a%02d", i)),
				To:        hostB.local.NodeID,
				Namespace: udppunch.PunchNamespace,
				Payload:   payload,
			})
		}

		waitFor(t, 2*time.Second, "32 bounded proposal workers in flight", func() bool {
			return inFlight.Load() == 32
		})
		time.Sleep(30 * time.Millisecond)
		if got := maxInFlight.Load(); got != 32 {
			t.Fatalf("expected maxInFlight == 32, got %d", got)
		}
		if got := totalEntered.Load(); got != 32 {
			t.Fatalf("expected 32 accepted and 32 dropped proposals, got totalEntered=%d", got)
		}

		// Stop() must cancel all 32 parked workers promptly even without closing gate.
		stopDone := make(chan error, 1)
		go func() {
			stopDone <- pB.Stop(context.Background())
		}()
		select {
		case err := <-stopDone:
			if err != nil {
				t.Fatalf("Stop returned error: %v", err)
			}
		case <-time.After(2 * time.Second):
			close(gate)
			t.Fatal("Stop hung waiting on bounded proposal workers")
		}
		if rem := inFlight.Load(); rem != 0 {
			t.Fatalf("expected 0 in-flight workers after Stop, got %d", rem)
		}
	})
}

func TestUDPPunchObservedEndpointRequiresAnchorAndIPKind(t *testing.T) {
	sim := testsim.NewSimNetwork()
	raw, err := sim.ListenPacket(netip.MustParseAddrPort("198.51.100.5:41000"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	shared, err := runtime.NewSharedPacketSocket("udp_main", raw)
	if err != nil {
		t.Fatal(err)
	}
	defer shared.Close()

	host := newMockPunchHost("n_obs_peer")
	defer host.bus.Close()
	host.sockets["udp_main"] = shared
	host.sessions = []contract.SessionInfo{
		{
			Peer:  model.PeerIdentity{NodeID: "n_normal_peer", Grants: model.PeerGrants{IsAnchor: false}},
			State: contract.SessionActive,
		},
		{
			Peer:  model.PeerIdentity{NodeID: "n_anchor_peer", Grants: model.PeerGrants{IsAnchor: true}},
			State: contract.SessionActive,
		},
	}

	cfg := udppunch.DefaultConfig()
	cfg.Socket = "udp_main"
	p := udppunch.New()
	if err := p.Provision(contract.ProvisionContext{InstanceID: "punch_obs"}, cfg); err != nil {
		t.Fatal(err)
	}
	p.BindNetworkHost(host)
	if err := p.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Stop(context.Background()) }()

	publishObs := func(reporter model.NodeID, kind, value string) {
		host.bus.Publish(contract.RuntimeEvent{
			Type:    contract.EventObservedEndpoint,
			Network: host.netID,
			Peer:    reporter,
			Data: contract.ObservedEndpointEvent{
				Reporter:  reporter,
				Transport: "udp",
				SocketID:  "udp_main",
				Endpoint:  model.EndpointDesc{Kind: kind, Value: value, Transport: "udp"},
			},
		})
	}

	// All of these MUST be ignored (non-anchor, unknown reporter, non-IP kind, hostname, multicast, zoned, 0.0.0.0/8).
	rejected := []string{
		"203.0.113.55:50001",
		"203.0.113.56:50002",
		"evil.example.com:50003",
		"evil.example.com:50004",
		"224.0.0.1:50005",
		"[fe80::1%eth0]:50006",
		"0.1.2.3:50007",
	}
	publishObs("n_normal_peer", model.EndpointKindIP, rejected[0])
	publishObs("n_stranger", model.EndpointKindIP, rejected[1])
	publishObs("n_anchor_peer", model.EndpointKindHostPort, rejected[2])
	publishObs("n_anchor_peer", "", rejected[3])
	publishObs("n_anchor_peer", model.EndpointKindIP, rejected[4])
	publishObs("n_anchor_peer", model.EndpointKindIP, rejected[5])
	publishObs("n_anchor_peer", model.EndpointKindIP, rejected[6])

	// Legitimate anchor-reported IP observation MUST be accepted.
	const accepted = "203.0.113.88:50009"
	publishObs("n_anchor_peer", model.EndpointKindIP, accepted)

	waitFor(t, 2*time.Second, "anchor-reported observed endpoint published", func() bool {
		host.mu.Lock()
		defer host.mu.Unlock()
		for _, c := range host.published {
			var ds udppunch.DialSpec
			if json.Unmarshal(c.Spec, &ds) == nil && slices.Contains(ds.AllAddresses(), accepted) {
				return true
			}
		}
		return false
	})

	host.mu.Lock()
	var gotAddrs []string
	for _, c := range host.published {
		var ds udppunch.DialSpec
		if err := json.Unmarshal(c.Spec, &ds); err == nil {
			gotAddrs = append(gotAddrs, ds.AllAddresses()...)
		}
	}
	host.mu.Unlock()

	for _, bad := range rejected {
		if slices.Contains(gotAddrs, bad) {
			t.Fatalf("rejected observed endpoint %q poisoned published candidate addresses %v", bad, gotAddrs)
		}
	}
}

func TestUDPPunchDenyRemoteCIDRsAndDNSResolutionFilter(t *testing.T) {
	sim := testsim.NewSimNetwork()
	rawA, err := sim.ListenPacket(netip.MustParseAddrPort("198.51.100.1:40001"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rawA.Close()
	rawB, err := sim.ListenPacket(netip.MustParseAddrPort("198.51.100.2:40002"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rawB.Close()

	sharedA, err := runtime.NewSharedPacketSocket("udp_main", rawA)
	if err != nil {
		t.Fatal(err)
	}
	defer sharedA.Close()
	sharedB, err := runtime.NewSharedPacketSocket("udp_main", rawB)
	if err != nil {
		t.Fatal(err)
	}
	defer sharedB.Close()

	resolveStub := func(ep model.EndpointDesc) (contract.PacketAddr, error) {
		switch ep.Value {
		case "loopback.evil:40001":
			return stubPacketAddr{ep: model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:40001", Transport: "udp"}}, nil
		case "loopback.evil:40002":
			return stubPacketAddr{ep: model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:40002", Transport: "udp"}}, nil
		case "multicast.evil:40001":
			return stubPacketAddr{ep: model.EndpointDesc{Kind: model.EndpointKindIP, Value: "224.0.0.1:40001", Transport: "udp"}}, nil
		case "multicast.evil:40002":
			return stubPacketAddr{ep: model.EndpointDesc{Kind: model.EndpointKindIP, Value: "224.0.0.1:40002", Transport: "udp"}}, nil
		case "good.peer.test:40002":
			return stubPacketAddr{ep: model.EndpointDesc{Kind: model.EndpointKindIP, Value: "198.51.100.2:40002", Transport: "udp"}}, nil
		default:
			if _, err := netip.ParseAddrPort(ep.Value); err == nil {
				return stubPacketAddr{ep: model.EndpointDesc{Kind: model.EndpointKindIP, Value: ep.Value, Transport: "udp"}}, nil
			}
			return nil, fmt.Errorf("unknown test host %q", ep.Value)
		}
	}

	writerA := &mockWriterSharedSocket{SharedPacketSocket: sharedA, captureOnly: true, resolveFn: resolveStub}
	writerB := &mockWriterSharedSocket{SharedPacketSocket: sharedB, captureOnly: true, resolveFn: resolveStub}

	hostA := newMockPunchHost("n_aaa_init")
	defer hostA.bus.Close()
	hostA.sockets["udp_main"] = writerA
	hostA.dialJSONLink = &dummyRawLink{
		meta: model.NewLinkMeta(model.DirectionOutbound, "transport.udp", sharedA.LocalEndpoint(), sharedB.LocalEndpoint(), model.LinkCapabilities{}),
	}

	hostB := newMockPunchHost("n_bbb_resp")
	defer hostB.bus.Close()
	hostB.sockets["udp_main"] = writerB

	// Both plugins use DefaultConfig() with authoritative 02 §3.4 DenyRemoteCIDRs intact.
	cfgA := udppunch.DefaultConfig()
	cfgA.Socket = "udp_main"
	cfgA.MaxRetries = 0
	cfgA.SyncDelay = schema.Duration(5 * time.Millisecond)
	cfgA.SignalTimeout = schema.Duration(300 * time.Millisecond)
	pA := udppunch.New()
	if err := pA.Provision(contract.ProvisionContext{InstanceID: "pa_cidr"}, cfgA); err != nil {
		t.Fatal(err)
	}
	pA.BindNetworkHost(hostA)
	if err := pA.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pA.Stop(context.Background()) }()

	var respReadySent atomic.Int32
	hostB.sendSignalFn = func(_ context.Context, _ model.NodeID, _ string, payload []byte) error {
		var sig struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(payload, &sig) == nil && sig.Type == "punch_ready" {
			respReadySent.Add(1)
		}
		return nil
	}
	cfgB := udppunch.DefaultConfig()
	cfgB.Socket = "udp_main"
	cfgB.PrimeBurstCount = 3
	cfgB.PrimeBurstInterval = schema.Duration(5 * time.Millisecond)
	pB := udppunch.New()
	if err := pB.Provision(contract.ProvisionContext{InstanceID: "pb_cidr"}, cfgB); err != nil {
		t.Fatal(err)
	}
	pB.BindNetworkHost(hostB)
	if err := pB.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pB.Stop(context.Background()) }()

	// Case 1: Responder receives punch_propose with ONLY denied literals and DNS-to-loopback/multicast.
	hostB.mu.Lock()
	sigFnB := hostB.sigHandlers[udppunch.PunchNamespace]
	hostB.mu.Unlock()
	badProp, _ := json.Marshal(map[string]any{
		"type":     "punch_propose",
		"punch_id": "bad-resp-1",
		"attempt":  1,
		"addresses": []string{
			"127.0.0.1:40001",
			"[::1]:40001",
			"169.254.1.2:40001",
			"[fe80::1]:40001",
			"[fe80::1%eth0]:40001",
			"224.0.0.1:40001",
			"[ff02::1]:40001",
			"0.1.2.3:40001",
			"loopback.evil:40001",
			"multicast.evil:40001",
		},
	})
	sigFnB(context.Background(), contract.SignalMessage{
		From:      hostA.local.NodeID,
		To:        hostB.local.NodeID,
		Namespace: udppunch.PunchNamespace,
		Payload:   badProp,
	})
	waitFor(t, 2*time.Second, "responder answered bad proposal", func() bool {
		return respReadySent.Load() == 1
	})
	time.Sleep(30 * time.Millisecond)
	writerB.mu.Lock()
	respWrites := writerB.directWrites
	respDsts := slices.Clone(writerB.directDsts)
	writerB.mu.Unlock()
	if respWrites != 0 {
		t.Fatalf("expected 0 PRIME packets to denied/DNS-loopback targets on Responder, got %d to %v", respWrites, respDsts)
	}

	// Helper to make hostA receive a scripted punch_ready response for any punch_propose.
	replyWithAddrs := func(addrs []string) {
		hostA.mu.Lock()
		hostA.sendSignalFn = func(ctx context.Context, _ model.NodeID, ns string, payload []byte) error {
			var req struct {
				PunchID string `json:"punch_id"`
			}
			_ = json.Unmarshal(payload, &req)
			ready, _ := json.Marshal(map[string]any{
				"type":      "punch_ready",
				"punch_id":  req.PunchID,
				"role":      "responder",
				"addresses": addrs,
			})
			hostA.mu.Lock()
			fnA := hostA.sigHandlers[ns]
			hostA.mu.Unlock()
			if fnA != nil {
				go fnA(ctx, contract.SignalMessage{
					From:      hostB.local.NodeID,
					To:        hostA.local.NodeID,
					Namespace: ns,
					Payload:   ready,
				})
			}
			return nil
		}
		hostA.mu.Unlock()
	}

	connA, ok := pA.Connector(udppunch.PluginType)
	if !ok {
		t.Fatal("missing discovery.udp_punch connector")
	}

	// Case 2: Initiator receives ONLY denied literals + DNS-to-loopback/multicast -> Connect MUST fail with zero PRIME/dial.
	replyWithAddrs([]string{
		"127.0.0.1:40002",
		"[::1]:40002",
		"169.254.1.2:40002",
		"[fe80::1]:40002",
		"[fe80::1%eth0]:40002",
		"224.0.0.1:40002",
		"[ff02::1]:40002",
		"0.1.2.3:40002",
		"loopback.evil:40002",
		"multicast.evil:40002",
	})
	if _, err := connA.Connect(context.Background(), hostB.local.NodeID, &udppunch.DialSpec{}, udppunch.DefaultLocalOptions()); err == nil {
		t.Fatal("expected Initiator Connect to reject punch_ready with only denied/DNS-loopback addresses")
	}
	writerA.mu.Lock()
	initWritesAfterBad := writerA.directWrites
	writerA.mu.Unlock()
	hostA.mu.Lock()
	dialCallsAfterBad := hostA.dialJSONCalls
	hostA.mu.Unlock()
	if initWritesAfterBad != 0 || dialCallsAfterBad != 0 {
		t.Fatalf("expected 0 PRIME writes and 0 dial calls for denied targets, got writes=%d dials=%d", initWritesAfterBad, dialCallsAfterBad)
	}

	// Case 3: Initiator receives mixed denied + DNS-loopback + one valid hostname (good.peer.test:40002 -> 198.51.100.2:40002).
	// Initiator must prime and dial ONLY the vetted resolved IP 198.51.100.2:40002.
	replyWithAddrs([]string{
		"127.0.0.1:40002",
		"loopback.evil:40002",
		"multicast.evil:40002",
		"224.0.0.1:40002",
		"good.peer.test:40002",
	})
	link, err := connA.Connect(context.Background(), hostB.local.NodeID, &udppunch.DialSpec{}, udppunch.DefaultLocalOptions())
	if err != nil || link == nil {
		t.Fatalf("expected mixed Connect with valid DNS target to succeed, got link=%v err=%v", link, err)
	}
	writerA.mu.Lock()
	initDsts := slices.Clone(writerA.directDsts)
	writerA.mu.Unlock()
	if len(initDsts) != 1 || initDsts[0] != "198.51.100.2:40002" {
		t.Fatalf("expected PRIME sent only to resolved 198.51.100.2:40002, got %v", initDsts)
	}
	hostA.mu.Lock()
	dialCalls := hostA.dialJSONCalls
	specJSON := hostA.lastSpecJSON
	hostA.mu.Unlock()
	if dialCalls != 1 {
		t.Fatalf("expected 1 dial call, got %d", dialCalls)
	}
	var dialed struct {
		Address string `json:"address"`
	}
	if err := json.Unmarshal(specJSON, &dialed); err != nil || dialed.Address != "198.51.100.2:40002" {
		t.Fatalf("expected vetted resolved IP 198.51.100.2:40002 in DialConnectorJSON spec, got %s", string(specJSON))
	}
}

func TestUDPPunchInitiatorRetryCountExactMaxRetriesPlusOne(t *testing.T) {
	for _, maxRetries := range []int{0, 2} {
		t.Run(fmt.Sprintf("max_retries=%d", maxRetries), func(t *testing.T) {
			sim := testsim.NewSimNetwork()
			rawA, err := sim.ListenPacket(netip.MustParseAddrPort("198.51.100.1:40001"), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer rawA.Close()
			sharedA, err := runtime.NewSharedPacketSocket("udp_main", rawA)
			if err != nil {
				t.Fatal(err)
			}
			defer sharedA.Close()

			writerA := &mockWriterSharedSocket{SharedPacketSocket: sharedA, captureOnly: true}
			hostA := newMockPunchHost("n_aaa_init")
			defer hostA.bus.Close()
			hostA.sockets["udp_main"] = writerA
			hostA.dialJSONLink = &dummyRawLink{
				meta: model.NewLinkMeta(model.DirectionOutbound, "transport.udp", sharedA.LocalEndpoint(), model.EndpointDesc{
					Kind: model.EndpointKindIP, Value: "198.51.100.2:40002", Transport: "udp",
				}, model.LinkCapabilities{}),
			}

			var attachAttempts, proposeRetries atomic.Int32
			hostA.attachFn = func(_ context.Context, _ model.NodeID, _ string, _ contract.RawLink) error {
				attachAttempts.Add(1)
				return errors.New("simulated attach failure")
			}
			hostA.sendSignalFn = func(ctx context.Context, target model.NodeID, ns string, payload []byte) error {
				var sig struct {
					Type    string `json:"type"`
					PunchID string `json:"punch_id"`
				}
				if err := json.Unmarshal(payload, &sig); err != nil {
					return err
				}
				if sig.Type == "punch_propose" {
					proposeRetries.Add(1)
					ready, _ := json.Marshal(map[string]any{
						"type":      "punch_ready",
						"punch_id":  sig.PunchID,
						"role":      "responder",
						"addresses": []string{"198.51.100.2:40002"},
					})
					hostA.mu.Lock()
					fnA := hostA.sigHandlers[ns]
					hostA.mu.Unlock()
					if fnA != nil {
						go fnA(ctx, contract.SignalMessage{
							From:      target,
							To:        hostA.local.NodeID,
							Namespace: ns,
							Payload:   ready,
						})
					}
				}
				return nil
			}

			cfgA := udppunch.DefaultConfig()
			cfgA.Socket = "udp_main"
			cfgA.MaxRetries = maxRetries
			cfgA.SyncDelay = schema.Duration(5 * time.Millisecond)
			cfgA.SignalTimeout = schema.Duration(200 * time.Millisecond)
			cfgA.PunchTimeout = schema.Duration(3 * time.Second)

			pA := udppunch.New()
			if err := pA.Provision(contract.ProvisionContext{InstanceID: "pa_retry"}, cfgA); err != nil {
				t.Fatal(err)
			}
			pA.BindNetworkHost(hostA)
			if err := pA.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = pA.Stop(context.Background()) }()

			// Trigger Initiator via an inbound Responder punch_propose (exercises initiatorDialAndAttach).
			hostA.mu.Lock()
			sigFnA := hostA.sigHandlers[udppunch.PunchNamespace]
			hostA.mu.Unlock()
			prop, _ := json.Marshal(map[string]any{
				"type":      "punch_propose",
				"punch_id":  "resp-init-trigger",
				"attempt":   1,
				"addresses": []string{"198.51.100.2:40002"},
			})
			sigFnA(context.Background(), contract.SignalMessage{
				From:      "n_bbb_resp",
				To:        hostA.local.NodeID,
				Namespace: udppunch.PunchNamespace,
				Payload:   prop,
			})

			wantAttempts := int32(maxRetries + 1)
			waitFor(t, 2*time.Second, fmt.Sprintf("%d attach attempts", wantAttempts), func() bool {
				return attachAttempts.Load() >= wantAttempts
			})
			// Wait well past additional SyncDelay rounds to prove no off-by-one extra attempt fires.
			time.Sleep(150 * time.Millisecond)

			if got := attachAttempts.Load(); got != wantAttempts {
				t.Fatalf("expected exact %d attach attempts (MaxRetries+1), got %d", wantAttempts, got)
			}
			if got := proposeRetries.Load(); got != int32(maxRetries) {
				t.Fatalf("expected exact %d retry punch_propose signals (MaxRetries), got %d", maxRetries, got)
			}
		})
	}
}

func makeTestDialSpecDecoder(reg *registry.Registry) func(string, json.RawMessage) (any, error) {
	return func(ht string, raw json.RawMessage) (any, error) {
		_, cs, ok := reg.Connector(ht)
		if !ok || cs.NewDialSpec == nil {
			return nil, fmt.Errorf("no connector %q", ht)
		}
		ds := cs.NewDialSpec()
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, ds); err != nil {
				return nil, err
			}
		}
		return ds, nil
	}
}

func makeTestLocalOptsDecoder(reg *registry.Registry) func(string, json.RawMessage) (any, error) {
	return func(ht string, raw json.RawMessage) (any, error) {
		_, cs, ok := reg.Connector(ht)
		if !ok || cs.NewLocalOptions == nil {
			return nil, fmt.Errorf("no connector %q", ht)
		}
		lo := cs.NewLocalOptions()
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, lo); err != nil {
				return nil, err
			}
		}
		return lo, nil
	}
}

func waitFor(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}
