package stun_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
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
	"ConnectWithMe/plugins/discovery/stun"
	_ "ConnectWithMe/plugins/mux/multipath"
	"ConnectWithMe/plugins/outbound/direct"
	"ConnectWithMe/plugins/outbound/socks5"
	_ "ConnectWithMe/plugins/path/hysteresis"
	udptransport "ConnectWithMe/plugins/transport/udp"
)

// --- In-process pure-Go STUN test server ---

type testSTUNServer struct {
	pc       net.PacketConn
	useXOR   bool
	mu       sync.Mutex
	override *netip.AddrPort
	errCode  int
	errMsg   string
	drop     atomic.Bool
	requests atomic.Int64
	wg       sync.WaitGroup
}

func startTestSTUNServer(t *testing.T, useXOR bool) *testSTUNServer {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen test STUN server: %v", err)
	}
	s := &testSTUNServer{
		pc:     pc,
		useXOR: useXOR,
	}
	s.wg.Add(1)
	go s.serve()
	t.Cleanup(func() {
		_ = s.Close()
	})
	return s
}

func (s *testSTUNServer) Addr() string {
	return s.pc.LocalAddr().String()
}

func (s *testSTUNServer) SetOverride(ap *netip.AddrPort) {
	s.mu.Lock()
	if ap == nil {
		s.override = nil
	} else {
		cp := *ap
		s.override = &cp
	}
	s.mu.Unlock()
}

func (s *testSTUNServer) SetError(code int, msg string) {
	s.mu.Lock()
	s.errCode = code
	s.errMsg = msg
	s.mu.Unlock()
}

func (s *testSTUNServer) Close() error {
	err := s.pc.Close()
	s.wg.Wait()
	return err
}

func (s *testSTUNServer) serve() {
	defer s.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, from, err := s.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		txID, err := stun.ParseBindingRequest(buf[:n])
		if err != nil {
			continue
		}
		s.requests.Add(1)
		if s.drop.Load() {
			continue
		}

		s.mu.Lock()
		ov := s.override
		errCode := s.errCode
		errMsg := s.errMsg
		s.mu.Unlock()

		if errCode > 0 {
			resp := stun.BuildBindingErrorResponse(txID, errCode, errMsg)
			_, _ = s.pc.WriteTo(resp, from)
			continue
		}

		var mapped netip.AddrPort
		if ov != nil {
			mapped = *ov
		} else if ua, ok := from.(*net.UDPAddr); ok {
			if ip, ok2 := netip.AddrFromSlice(ua.IP); ok2 {
				mapped = netip.AddrPortFrom(ip.Unmap(), uint16(ua.Port))
			}
		}
		if !mapped.IsValid() {
			continue
		}
		resp, err := stun.BuildBindingSuccessResponse(txID, mapped, s.useXOR)
		if err != nil {
			continue
		}
		_, _ = s.pc.WriteTo(resp, from)
	}
}

// --- Stub NetworkHost for focused STUN unit/integration tests ---

type stubSTUNHost struct {
	netID model.NetworkID
	local model.PeerIdentity
	bus   *events.EventBus

	mu        sync.Mutex
	sockets   map[string]contract.SharedPacketSocket
	outbounds map[string]contract.OutboundPlugin
	published map[string]model.Candidate
	withdrawn []string
	notifyCh  chan struct{}
}

func newStubSTUNHost(local model.NodeID) *stubSTUNHost {
	return &stubSTUNHost{
		netID:     "stun-test",
		local:     model.PeerIdentity{NodeID: local},
		bus:       events.NewBus(),
		sockets:   make(map[string]contract.SharedPacketSocket),
		outbounds: make(map[string]contract.OutboundPlugin),
		published: make(map[string]model.Candidate),
		notifyCh:  make(chan struct{}, 64),
	}
}

func (h *stubSTUNHost) NetworkID() model.NetworkID { return h.netID }
func (h *stubSTUNHost) Local() model.PeerIdentity  { return h.local }
func (h *stubSTUNHost) Logger() *slog.Logger       { return slog.Default() }
func (h *stubSTUNHost) Outbound(id string) (contract.OutboundPlugin, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ob, ok := h.outbounds[id]
	return ob, ok
}
func (h *stubSTUNHost) PacketSocket(id string) (contract.SharedPacketSocket, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.sockets[id]
	return s, ok
}
func (h *stubSTUNHost) Connector(string) (contract.CandidateConnector, bool) { return nil, false }
func (h *stubSTUNHost) EngineAttachment(_ string, c func() any) any          { return c() }
func (h *stubSTUNHost) SubscribeEvents(types ...contract.EventType) (<-chan contract.RuntimeEvent, func()) {
	return h.bus.Subscribe(h.netID, types...)
}
func (h *stubSTUNHost) AnnounceLocalEndpoint(string, model.EndpointDesc) {}
func (h *stubSTUNHost) PublishCandidate(c model.Candidate) {
	h.mu.Lock()
	h.published[c.ID] = c
	h.mu.Unlock()
	select {
	case h.notifyCh <- struct{}{}:
	default:
	}
}
func (h *stubSTUNHost) WithdrawCandidate(id string) {
	h.mu.Lock()
	delete(h.published, id)
	h.withdrawn = append(h.withdrawn, id)
	h.mu.Unlock()
	select {
	case h.notifyCh <- struct{}{}:
	default:
	}
}
func (h *stubSTUNHost) RemoteCandidates(model.NodeID) []model.Candidate { return nil }
func (h *stubSTUNHost) AcceptDynamicInbound(context.Context, contract.RawLink, []contract.LinkDecoratorPlugin) error {
	return nil
}
func (h *stubSTUNHost) AttachDynamicOutbound(context.Context, model.NodeID, string, contract.RawLink) error {
	return nil
}
func (h *stubSTUNHost) RegisterSignalHandler(string, contract.SignalHandler) func() { return func() {} }
func (h *stubSTUNHost) SendSignal(context.Context, model.NodeID, string, []byte) error {
	return nil
}
func (h *stubSTUNHost) RegisterExtDatagramHandler(model.ExtFrameID, contract.ExtDatagramHandler) func() {
	return func() {}
}
func (h *stubSTUNHost) SendExtDatagram(model.NodeID, model.ExtFrameID, *model.Buffer) error {
	return nil
}
func (h *stubSTUNHost) Sessions() []contract.SessionInfo                  { return nil }
func (h *stubSTUNHost) EnsureSession(context.Context, model.NodeID) error { return nil }
func (h *stubSTUNHost) PublishService(model.ServiceDescriptor, []contract.ProtocolCodecPlugin, contract.InboundServiceHandler) (func(), error) {
	return func() {}, nil
}
func (h *stubSTUNHost) WatchServices(contract.ServiceFilter) (<-chan contract.ServiceCatalogEvent, func()) {
	return nil, func() {}
}
func (h *stubSTUNHost) OpenServiceChannel(context.Context, contract.OpenServiceRequest) (contract.Channel, error) {
	return nil, nil
}

func (h *stubSTUNHost) snapshotPublished() []model.Candidate {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]model.Candidate, 0, len(h.published))
	for _, c := range h.published {
		out = append(out, c)
	}
	return out
}

func waitForCondition(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

// --- Tests ---

func TestSTUNSchemaDefaultsAndValidation(t *testing.T) {
	spec, ok := registry.Default().Lookup(stun.PluginType)
	if !ok {
		t.Fatalf("plugin %q not registered", stun.PluginType)
	}
	if spec.Category != contract.CategoryDiscovery {
		t.Fatalf("unexpected category %q", spec.Category)
	}
	if spec.LinkKinds != 0 || spec.OutboundCaps != (contract.OutboundCaps{}) {
		t.Fatalf("unexpected LinkKinds/OutboundCaps on discovery plugin: %+v", spec)
	}

	def := spec.NewConfig().(*stun.Config)
	if def.RefreshInterval.AsDuration() != 30*time.Second ||
		def.RequestTimeout.AsDuration() != 3*time.Second ||
		def.MaxRetries != 2 ||
		def.Priority != 60 ||
		def.CostWeight != 100 ||
		def.PublishTransport != "transport.udp" ||
		def.Scope != model.ScopeNetwork ||
		!def.DetectNATType ||
		!def.PublishOnSymmetric {
		t.Fatalf("unexpected defaults: %+v", def)
	}

	// Verify Draft 2020-12 Schema generation across Strict, Editor, and Template variants.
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
		t.Fatalf("Strict schema Draft 2020-12 invalid: %v", err)
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Editor); err != nil {
		t.Fatalf("Editor schema Draft 2020-12 invalid: %v", err)
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Template); err != nil {
		t.Fatalf("Template schema Draft 2020-12 invalid: %v", err)
	}

	// Validate config bounds and SocketRefProvider.
	valid := *def
	valid.Socket = "udp_main"
	valid.Servers = []string{"198.51.100.1:3478", "[2001:db8::1]:3478", "stun.example.com:3478"}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid config failed Validate: %v", err)
	}
	if refs := valid.ReferencedSockets(); len(refs) != 1 || refs[0] != "udp_main" {
		t.Fatalf("unexpected ReferencedSockets: %v", refs)
	}

	invalidCases := []struct {
		name string
		mod  func(*stun.Config)
	}{
		{"missing socket", func(c *stun.Config) { c.Socket = "" }},
		{"empty servers", func(c *stun.Config) { c.Servers = nil }},
		{"bad server hostport", func(c *stun.Config) { c.Servers = []string{"not-a-hostport"} }},
		{"zero server port", func(c *stun.Config) { c.Servers = []string{"127.0.0.1:0"} }},
		{"unspecified IPv4 server", func(c *stun.Config) { c.Servers = []string{"0.0.0.0:3478"} }},
		{"0.0.0.0/8 server", func(c *stun.Config) { c.Servers = []string{"0.1.2.3:3478"} }},
		{"unspecified IPv6 server", func(c *stun.Config) { c.Servers = []string{"[::]:3478"} }},
		{"multicast IPv4 server", func(c *stun.Config) { c.Servers = []string{"224.0.0.1:3478"} }},
		{"multicast IPv6 server", func(c *stun.Config) { c.Servers = []string{"[ff02::1]:3478"} }},
		{"zoned IPv6 server", func(c *stun.Config) { c.Servers = []string{"[fe80::1%eth0]:3478"} }},
		{"non-positive refresh", func(c *stun.Config) { c.RefreshInterval = 0 }},
		{"non-positive timeout", func(c *stun.Config) { c.RequestTimeout = -1 }},
		{"negative retries", func(c *stun.Config) { c.MaxRetries = -1 }},
		{"excessive retries", func(c *stun.Config) { c.MaxRetries = 11 }},
		{"negative cost", func(c *stun.Config) { c.CostWeight = -1 }},
		{"empty publish_transport", func(c *stun.Config) { c.PublishTransport = "" }},
		{"invalid scope", func(c *stun.Config) { c.Scope = "bogus" }},
		{"negative ttl", func(c *stun.Config) { c.TTLMs = -5 }},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := valid
			tc.mod(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestSTUNStage7SocketReferenceValidation(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "node.cwmkey")
	priv, _, err := noiseauth.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	if err := noiseauth.WriteKeyFile(keyPath, "test-node", priv); err != nil {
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
          "type": "discovery.stun",
          "config": {
            "socket": "` + sockRef + `",
            "servers": ["127.0.0.1:3478"]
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

	goodPath := writeProfile("good.jsonc", "udp_main")
	if _, err := config.Load(config.LoadOptions{ProfilePath: goodPath, Registry: registry.Default()}); err != nil {
		t.Fatalf("expected valid STUN profile to load: %v", err)
	}

	badPath := writeProfile("bad.jsonc", "missing_sock")
	_, err = config.Load(config.LoadOptions{ProfilePath: badPath, Registry: registry.Default()})
	if !errors.Is(err, config.ErrDanglingReference) {
		t.Fatalf("expected ErrDanglingReference for missing socket, got: %v", err)
	}
}

func TestSTUNProtocolCodec_IPv4IPv6XORAndMappedAndErrors(t *testing.T) {
	txID := [stun.TransactionIDSize]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C}

	req := stun.BuildBindingRequest(txID)
	if len(req) != stun.HeaderSize {
		t.Fatalf("request len = %d, want %d", len(req), stun.HeaderSize)
	}
	if binary.BigEndian.Uint32(req[4:8]) != stun.MagicCookie {
		t.Fatalf("bad magic cookie: %x", req[4:8])
	}
	parsedTx, err := stun.ParseBindingRequest(req)
	if err != nil || parsedTx != txID {
		t.Fatalf("ParseBindingRequest = (%x, %v), want %x", parsedTx, err, txID)
	}
	if _, ok := stun.IsSTUNResponseHeader(req); ok {
		t.Fatal("Binding Request must not match IsSTUNResponseHeader")
	}

	cases := []struct {
		name   string
		addr   netip.AddrPort
		useXOR bool
	}{
		{"IPv4 XOR-MAPPED-ADDRESS", netip.MustParseAddrPort("203.0.113.45:54321"), true},
		{"IPv4 MAPPED-ADDRESS", netip.MustParseAddrPort("198.51.100.7:17002"), false},
		{"IPv6 XOR-MAPPED-ADDRESS", netip.MustParseAddrPort("[2001:db8:85a3::8a2e:370:7334]:40001"), true},
		{"IPv6 MAPPED-ADDRESS", netip.MustParseAddrPort("[2001:db8::42]:65000"), false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := stun.BuildBindingSuccessResponse(txID, tc.addr, tc.useXOR)
			if err != nil {
				t.Fatalf("BuildBindingSuccessResponse: %v", err)
			}
			gotTx, ok := stun.IsSTUNResponseHeader(resp)
			if !ok || gotTx != txID {
				t.Fatalf("IsSTUNResponseHeader failed: ok=%v tx=%x", ok, gotTx)
			}
			got, err := stun.ParseBindingResponse(resp, txID)
			if err != nil {
				t.Fatalf("ParseBindingResponse: %v", err)
			}
			if got != tc.addr {
				t.Fatalf("got %s, want %s", got, tc.addr)
			}
			// Wrong txID must fail.
			wrongTx := txID
			wrongTx[0] ^= 0xFF
			if _, err := stun.ParseBindingResponse(resp, wrongTx); !errors.Is(err, stun.ErrTxIDMismatch) {
				t.Fatalf("expected ErrTxIDMismatch, got %v", err)
			}
		})
	}

	// Verify XOR-MAPPED-ADDRESS takes precedence when both MAPPED-ADDRESS and XOR-MAPPED-ADDRESS exist.
	mappedResp, err := stun.BuildBindingSuccessResponse(txID, netip.MustParseAddrPort("192.0.2.1:1111"), false)
	if err != nil {
		t.Fatal(err)
	}
	xorResp, err := stun.BuildBindingSuccessResponse(txID, netip.MustParseAddrPort("203.0.113.99:2222"), true)
	if err != nil {
		t.Fatal(err)
	}
	combined := append(slices.Clone(mappedResp), xorResp[stun.HeaderSize:]...)
	binary.BigEndian.PutUint16(combined[2:4], uint16(len(combined)-stun.HeaderSize))
	got, err := stun.ParseBindingResponse(combined, txID)
	if err != nil {
		t.Fatalf("combined ParseBindingResponse: %v", err)
	}
	if got != netip.MustParseAddrPort("203.0.113.99:2222") {
		t.Fatalf("expected XOR-MAPPED-ADDRESS to take precedence, got %s", got)
	}

	// Error response parsing.
	errResp := stun.BuildBindingErrorResponse(txID, 420, "Unknown Attribute")
	if _, ok := stun.IsSTUNResponseHeader(errResp); !ok {
		t.Fatal("Binding Error Response must match IsSTUNResponseHeader")
	}
	_, err = stun.ParseBindingResponse(errResp, txID)
	var srvErr *stun.ServerError
	if !errors.As(err, &srvErr) || srvErr.Code != 420 || srvErr.Reason != "Unknown Attribute" {
		t.Fatalf("unexpected STUN ServerError: %v", err)
	}

	// Non-routable / multicast / 0.0.0.0/8 mapped addresses must be rejected by ParseBindingResponse.
	badMappedAddrs := []netip.AddrPort{
		netip.MustParseAddrPort("0.0.0.0:3478"),
		netip.MustParseAddrPort("0.1.2.3:3478"),
		netip.MustParseAddrPort("224.0.0.1:3478"),
		netip.MustParseAddrPort("[::]:3478"),
		netip.MustParseAddrPort("[ff02::1]:3478"),
	}
	for _, badAddr := range badMappedAddrs {
		for _, useXOR := range []bool{true, false} {
			resp, err := stun.BuildBindingSuccessResponse(txID, badAddr, useXOR)
			if err != nil {
				t.Fatalf("BuildBindingSuccessResponse(%s, xor=%v): %v", badAddr, useXOR, err)
			}
			if _, err := stun.ParseBindingResponse(resp, txID); !errors.Is(err, stun.ErrNoMappedAddress) {
				t.Fatalf("expected ErrNoMappedAddress for %s (xor=%v), got %v", badAddr, useXOR, err)
			}
		}
	}
	// Port 0 must be rejected by both encoder and parser.
	if _, err := stun.BuildBindingSuccessResponse(txID, netip.MustParseAddrPort("203.0.113.1:0"), true); err == nil {
		t.Fatal("expected BuildBindingSuccessResponse to reject port 0")
	}
	zeroPortPkt, err := stun.BuildBindingSuccessResponse(txID, netip.MustParseAddrPort("203.0.113.1:3478"), false)
	if err != nil {
		t.Fatal(err)
	}
	// Zero the 2-byte MAPPED-ADDRESS port field (header 20 + attr hdr 4 + reserved/family 2 = offset 26..27).
	zeroPortPkt[26] = 0
	zeroPortPkt[27] = 0
	if _, err := stun.ParseBindingResponse(zeroPortPkt, txID); !errors.Is(err, stun.ErrNoMappedAddress) {
		t.Fatalf("expected ErrNoMappedAddress for crafted port-0 response, got %v", err)
	}

	// Non-STUN transport.udp packet must not match IsSTUNResponseHeader.
	udpPkt := make([]byte, 32)
	binary.BigEndian.PutUint32(udpPkt[:4], 0x11223344)
	udpPkt[4] = 0x01 // DATA
	if _, ok := stun.IsSTUNResponseHeader(udpPkt); ok {
		t.Fatal("transport.udp DATA packet matched STUN response header")
	}
}

func TestSTUNDiscoveryFailoverAddressChangeAndStop(t *testing.T) {
	// Server 1 drops everything; Server 2 returns STUN 500 error; Server 3 succeeds (MAPPED-ADDRESS).
	srvDrop := startTestSTUNServer(t, true)
	srvDrop.drop.Store(true)

	srvErr := startTestSTUNServer(t, true)
	srvErr.SetError(500, "Server Error")

	srvOK := startTestSTUNServer(t, false) // Also exercises MAPPED-ADDRESS (0x0001) path!
	firstMapped := netip.MustParseAddrPort("203.0.113.50:41001")
	srvOK.SetOverride(&firstMapped)

	ob := direct.New()
	rawSock, err := ob.ListenPacket(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	shared, err := runtime.NewSharedPacketSocket("udp_main", rawSock)
	if err != nil {
		t.Fatalf("NewSharedPacketSocket: %v", err)
	}
	defer shared.Close()

	host := newStubSTUNHost("n_stun_node")
	defer host.bus.Close()
	host.sockets["udp_main"] = shared

	cfg := stun.DefaultConfig()
	cfg.Socket = "udp_main"
	cfg.Servers = []string{srvDrop.Addr(), srvErr.Addr(), srvOK.Addr()}
	cfg.RequestTimeout = schema.Duration(80 * time.Millisecond)
	cfg.MaxRetries = 1
	cfg.RefreshInterval = schema.Duration(10 * time.Second)
	cfg.Priority = 75
	cfg.CostWeight = 90
	cfg.Tags = []string{"isp-a"}

	p := stun.New()
	if err := p.Provision(contract.ProvisionContext{InstanceID: "stun_0"}, cfg); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	p.BindNetworkHost(host)
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = p.Stop(context.Background()) }()

	waitForCondition(t, 3*time.Second, "initial STUN candidate publish", func() bool {
		return len(host.snapshotPublished()) == 1
	})

	cands := host.snapshotPublished()
	c1 := cands[0]
	if c1.HandlerType != "transport.udp" || c1.Priority != 75 || c1.CostWeight != 90 || c1.Scope != model.ScopeNetwork {
		t.Fatalf("unexpected candidate metadata: %+v", c1)
	}
	for _, wantTag := range []string{"stun", "reflexive", "socket:udp_main", "isp-a"} {
		if !slices.Contains(c1.Tags, wantTag) {
			t.Fatalf("missing expected tag %q in %v", wantTag, c1.Tags)
		}
	}
	var specObj struct {
		Address string `json:"address"`
	}
	if err := json.Unmarshal(c1.Spec, &specObj); err != nil || specObj.Address != firstMapped.String() {
		t.Fatalf("unexpected candidate spec %s (err=%v)", string(c1.Spec), err)
	}
	if srvDrop.requests.Load() < 2 {
		t.Fatalf("expected retries on dropped primary server, got %d requests", srvDrop.requests.Load())
	}
	if srvErr.requests.Load() != 1 {
		t.Fatalf("expected immediate failover without retries on 500 error server, got %d requests", srvErr.requests.Load())
	}

	// Simulate NAT reflexive IP/port change -> RefreshNow must withdraw old candidate and publish new one.
	secondMapped := netip.MustParseAddrPort("198.51.100.88:52002")
	srvOK.SetOverride(&secondMapped)

	gotAddr, err := p.RefreshNow(context.Background())
	if err != nil {
		t.Fatalf("RefreshNow: %v", err)
	}
	if gotAddr != secondMapped {
		t.Fatalf("RefreshNow = %s, want %s", gotAddr, secondMapped)
	}

	cands = host.snapshotPublished()
	if len(cands) != 1 || cands[0].ID == c1.ID {
		t.Fatalf("expected stale candidate %q replaced by 1 new candidate, got %+v", c1.ID, cands)
	}
	if err := json.Unmarshal(cands[0].Spec, &specObj); err != nil || specObj.Address != secondMapped.String() {
		t.Fatalf("unexpected updated spec %s", string(cands[0].Spec))
	}
	host.mu.Lock()
	withdrewFirst := slices.Contains(host.withdrawn, c1.ID)
	host.mu.Unlock()
	if !withdrewFirst {
		t.Fatalf("expected old candidate %q to be withdrawn", c1.ID)
	}

	// Stop must withdraw active candidate and be idempotent.
	if err := p.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := p.Stop(context.Background()); err != nil {
		t.Fatalf("second Stop: %v", err)
	}
	if rem := len(host.snapshotPublished()); rem != 0 {
		t.Fatalf("expected 0 published candidates after Stop, got %d", rem)
	}
}

func TestSTUNSharedSocketConcurrentWithTransportUDP(t *testing.T) {
	srv := startTestSTUNServer(t, true)

	ob := direct.New()
	rawA, err := ob.ListenPacket(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket A: %v", err)
	}
	sockA, err := runtime.NewSharedPacketSocket("udp_shared", rawA)
	if err != nil {
		t.Fatalf("NewSharedPacketSocket A: %v", err)
	}
	defer sockA.Close()

	rawB, err := ob.ListenPacket(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket B: %v", err)
	}
	sockB, err := runtime.NewSharedPacketSocket("udp_b", rawB)
	if err != nil {
		t.Fatalf("NewSharedPacketSocket B: %v", err)
	}
	defer sockB.Close()

	hostA := newStubSTUNHost("n_node_a")
	defer hostA.bus.Close()
	hostA.sockets["udp_shared"] = sockA
	hostA.outbounds["direct"] = ob

	hostB := newStubSTUNHost("n_node_b")
	defer hostB.bus.Close()
	hostB.sockets["udp_b"] = sockB
	hostB.outbounds["direct"] = ob

	// Start transport.udp listener on B.
	lnB := udptransport.New()
	if err := lnB.Provision(contract.ProvisionContext{InstanceID: "udp_in_b"}, &udptransport.ListenerConfig{
		Socket:                "udp_b",
		MaxDatagramBytes:      1232,
		PendingHandshakeTTL:   schema.Duration(10 * time.Second),
		PendingHandshakeLimit: 1024,
	}); err != nil {
		t.Fatalf("Provision B listener: %v", err)
	}
	lnB.BindNetworkHost(hostB)

	inLinkCh := make(chan contract.RawLink, 4)
	if err := lnB.Listen(context.Background(), func(_ context.Context, link contract.RawLink) {
		inLinkCh <- link
	}); err != nil {
		t.Fatalf("Listen B: %v", err)
	}
	defer lnB.Close()

	// Start transport.udp listener AND discovery.stun on the SAME SharedPacketSocket on A.
	lnA := udptransport.New()
	if err := lnA.Provision(contract.ProvisionContext{InstanceID: "udp_in_a"}, &udptransport.ListenerConfig{
		Socket:                "udp_shared",
		MaxDatagramBytes:      1232,
		PendingHandshakeTTL:   schema.Duration(10 * time.Second),
		PendingHandshakeLimit: 1024,
	}); err != nil {
		t.Fatalf("Provision A listener: %v", err)
	}
	lnA.BindNetworkHost(hostA)
	if err := lnA.Listen(context.Background(), func(_ context.Context, link contract.RawLink) {
		_ = link.Close()
	}); err != nil {
		t.Fatalf("Listen A: %v", err)
	}
	defer lnA.Close()

	stunCfg := stun.DefaultConfig()
	stunCfg.Socket = "udp_shared"
	stunCfg.Servers = []string{srv.Addr()}
	stunCfg.RefreshInterval = schema.Duration(5 * time.Second)
	stunCfg.RequestTimeout = schema.Duration(time.Second)

	stunPlug := stun.New()
	if err := stunPlug.Provision(contract.ProvisionContext{InstanceID: "stun_shared"}, stunCfg); err != nil {
		t.Fatalf("Provision STUN: %v", err)
	}
	stunPlug.BindNetworkHost(hostA)
	if err := stunPlug.Start(context.Background()); err != nil {
		t.Fatalf("Start STUN: %v", err)
	}
	defer func() { _ = stunPlug.Stop(context.Background()) }()

	// Establish a transport.udp outbound link from A's SAME shared socket to B.
	udpConn, ok := lnA.Connector(udptransport.PluginType)
	if !ok {
		t.Fatal("transport.udp connector missing")
	}
	outLink, err := udpConn.Connect(context.Background(), "n_node_b",
		&udptransport.DialSpec{Address: sockB.LocalEndpoint().Value},
		&udptransport.LocalOptions{Socket: "udp_shared", MaxDatagramBytes: 1232},
	)
	if err != nil {
		t.Fatalf("transport.udp Connect: %v", err)
	}
	defer outLink.Close()

	// Kick off first packet so B accepts inbound link.
	initBuf := model.AcquireBuffer(5)
	copy(initBuf.Bytes(), "hello")
	if err := outLink.Packet().SendFrame(context.Background(), initBuf); err != nil {
		t.Fatalf("initial SendFrame: %v", err)
	}

	var inLink contract.RawLink
	select {
	case inLink = <-inLinkCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for inbound UDP link on B")
	}
	defer inLink.Close()

	firstFrame, err := inLink.Packet().RecvFrame(context.Background())
	if err != nil || string(firstFrame.Bytes()) != "hello" {
		t.Fatalf("unexpected first frame: err=%v", err)
	}
	firstFrame.Release()

	// Run concurrent transport.udp ping-pong frames AND STUN probes on sockA simultaneously!
	const (
		udpRounds  = 60
		stunRounds = 15
	)
	expectedLocal := sockA.LocalEndpoint().Value

	var wg sync.WaitGroup
	errCh := make(chan error, 4)

	// B echo goroutine
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < udpRounds; i++ {
			f, err := inLink.Packet().RecvFrame(context.Background())
			if err != nil {
				errCh <- err
				return
			}
			if err := inLink.Packet().SendFrame(context.Background(), f); err != nil {
				errCh <- err
				return
			}
		}
	}()

	// A UDP sender/verifier goroutine
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < udpRounds; i++ {
			payload := []byte{0xAA, 0xBB, byte(i), byte(i >> 8), 'u', 'd', 'p'}
			b := model.AcquireBuffer(len(payload))
			copy(b.Bytes(), payload)
			if err := outLink.Packet().SendFrame(context.Background(), b); err != nil {
				errCh <- err
				return
			}
			got, err := outLink.Packet().RecvFrame(context.Background())
			if err != nil {
				errCh <- err
				return
			}
			match := bytes.Equal(got.Bytes(), payload)
			got.Release()
			if !match {
				errCh <- errors.New("corrupted UDP echo payload under concurrent STUN")
				return
			}
		}
	}()

	// A concurrent STUN probe goroutine
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < stunRounds; i++ {
			ap, err := stunPlug.RefreshNow(context.Background())
			if err != nil {
				errCh <- err
				return
			}
			if ap.String() != expectedLocal {
				errCh <- errors.New("unexpected STUN reflexive addr " + ap.String() + " want " + expectedLocal)
				return
			}
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent traffic failure: %v", err)
	}

	if sockA.DroppedUnmatched() != 0 {
		t.Fatalf("expected 0 unmatched drops on shared socket, got %d", sockA.DroppedUnmatched())
	}
}

func TestSTUNProxyMediatedViaSOCKS5UDPAssociate(t *testing.T) {
	stunSrv := startTestSTUNServer(t, true)
	socksSrv, err := testsim.StartSOCKS5Server(testsim.SOCKS5Config{
		Username: "cwm-user",
		Password: "cwm-secret-password",
	})
	if err != nil {
		t.Fatalf("StartSOCKS5Server: %v", err)
	}
	defer socksSrv.Close()

	ob := socks5.New()
	if err := ob.Provision(contract.ProvisionContext{InstanceID: "proxy_socks"}, &socks5.Config{
		Server:         socksSrv.Addr(),
		Username:       "cwm-user",
		Password:       schema.SecretString("cwm-secret-password"),
		ConnectTimeout: schema.Duration(3 * time.Second),
	}); err != nil {
		t.Fatalf("Provision socks5: %v", err)
	}

	rawSock, err := ob.ListenPacket(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("socks5 ListenPacket (UDP ASSOCIATE): %v", err)
	}
	shared, err := runtime.NewSharedPacketSocket("udp_proxy", rawSock)
	if err != nil {
		t.Fatalf("NewSharedPacketSocket: %v", err)
	}
	defer shared.Close()

	host := newStubSTUNHost("n_proxied_client")
	defer host.bus.Close()
	host.sockets["udp_proxy"] = shared

	cfg := stun.DefaultConfig()
	cfg.Socket = "udp_proxy"
	cfg.Servers = []string{stunSrv.Addr()}
	cfg.RefreshInterval = schema.Duration(10 * time.Second)
	cfg.RequestTimeout = schema.Duration(2 * time.Second)

	p := stun.New()
	if err := p.Provision(contract.ProvisionContext{InstanceID: "stun_proxy"}, cfg); err != nil {
		t.Fatalf("Provision STUN: %v", err)
	}
	p.BindNetworkHost(host)
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start STUN: %v", err)
	}
	defer func() { _ = p.Stop(context.Background()) }()

	waitForCondition(t, 3*time.Second, "proxied STUN candidate publish", func() bool {
		return len(host.snapshotPublished()) == 1
	})

	// Verify traffic actually traversed SOCKS5 UDP ASSOCIATE!
	if socksSrv.Stats().UDPAssociateCount.Load() < 1 {
		t.Fatalf("expected SOCKS5 UDP ASSOCIATE count >= 1, got %d", socksSrv.Stats().UDPAssociateCount.Load())
	}
	if socksSrv.Stats().UDPRelayedPackets.Load() < 2 {
		t.Fatalf("expected SOCKS5 relayed UDP packets >= 2, got %d", socksSrv.Stats().UDPRelayedPackets.Load())
	}

	// STUN server must have observed the SOCKS5 proxy's UDP relay endpoint (LocalEndpoint of socks5 socket).
	cands := host.snapshotPublished()
	if len(cands) != 1 {
		t.Fatalf("expected 1 candidate, got %d", len(cands))
	}
	c := cands[0]
	if !slices.Contains(c.Tags, "socket:udp_proxy") {
		t.Fatalf("expected tag socket:udp_proxy in %v", c.Tags)
	}
	var specObj struct {
		Address string `json:"address"`
	}
	if err := json.Unmarshal(c.Spec, &specObj); err != nil {
		t.Fatalf("unmarshal candidate spec: %v", err)
	}
	wantProxyRelay := shared.LocalEndpoint().Value
	if specObj.Address != wantProxyRelay {
		t.Fatalf("proxied STUN mapped address = %q, want SOCKS5 UDP relay endpoint %q", specObj.Address, wantProxyRelay)
	}
}

func TestSTUNPeriodicRefreshCustomPublishTransportAndMalformedPackets(t *testing.T) {
	// Malformed STUN packets must be rejected safely without panicking.
	txID := [stun.TransactionIDSize]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	malformed := [][]byte{
		{},
		make([]byte, 19),
		// Top two bits non-zero
		{0xC1, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12},
		// Wrong magic cookie
		{0x01, 0x01, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12},
		// Unaligned msgLen (not multiple of 4)
		{0x01, 0x01, 0x00, 0x03, 0x21, 0x12, 0xA4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0, 0, 0},
		// Declared msgLen exceeds packet length
		{0x01, 0x01, 0x00, 0x20, 0x21, 0x12, 0xA4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12},
		// Valid header with empty attributes -> ErrNoMappedAddress
		{0x01, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12},
		// Truncated attribute length exceeding attrsEnd
		{0x01, 0x01, 0x00, 0x08, 0x21, 0x12, 0xA4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0x00, 0x20, 0x00, 0x10, 0, 0, 0, 0},
		// Unspecified 0.0.0.0 mapped address
		{0x01, 0x01, 0x00, 0x0C, 0x21, 0x12, 0xA4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0x00, 0x01, 0x00, 0x08, 0x00, 0x01, 0x12, 0x34, 0, 0, 0, 0},
	}
	for i, pkt := range malformed {
		if _, err := stun.ParseBindingResponse(pkt, txID); err == nil {
			t.Fatalf("malformed[%d] unexpectedly succeeded", i)
		}
	}

	// Periodic RefreshInterval + custom publish_transport + inactive txID rejection on shared socket.
	srv := startTestSTUNServer(t, true)
	addr1 := netip.MustParseAddrPort("203.0.113.10:30001")
	addr2 := netip.MustParseAddrPort("203.0.113.10:30002")
	srv.SetOverride(&addr1)

	ob := direct.New()
	rawSock, err := ob.ListenPacket(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	shared, err := runtime.NewSharedPacketSocket("udp_refresh", rawSock)
	if err != nil {
		t.Fatalf("NewSharedPacketSocket: %v", err)
	}
	defer shared.Close()

	host := newStubSTUNHost("n_refresh_node")
	defer host.bus.Close()
	host.sockets["udp_refresh"] = shared

	cfg := stun.DefaultConfig()
	cfg.Socket = "udp_refresh"
	cfg.Servers = []string{srv.Addr()}
	cfg.RefreshInterval = schema.Duration(60 * time.Millisecond)
	cfg.RequestTimeout = schema.Duration(200 * time.Millisecond)
	cfg.PublishTransport = "discovery.udp_punch"

	p := stun.New()
	if err := p.Provision(contract.ProvisionContext{InstanceID: "stun_refresh"}, cfg); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	p.BindNetworkHost(host)
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = p.Stop(context.Background()) }()

	waitForCondition(t, 2*time.Second, "initial publish addr1", func() bool {
		ap, ok := p.LastMappedAddr()
		return ok && ap == addr1
	})

	cands := host.snapshotPublished()
	if len(cands) != 1 || cands[0].HandlerType != "discovery.udp_punch" {
		t.Fatalf("expected custom publish_transport discovery.udp_punch, got %+v", cands)
	}
	oldID := cands[0].ID

	// Inject a spoofed STUN response with an inactive transaction ID directly into shared socket -> must be dropped unmatched.
	spoofTx := [stun.TransactionIDSize]byte{0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4, 5, 6, 7, 8}
	spoofPkt, err := stun.BuildBindingSuccessResponse(spoofTx, netip.MustParseAddrPort("198.51.100.250:9999"), true)
	if err != nil {
		t.Fatal(err)
	}
	spoofSender, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer spoofSender.Close()
	dstUDP, err := net.ResolveUDPAddr("udp4", shared.LocalEndpoint().Value)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = spoofSender.WriteTo(spoofPkt, dstUDP)

	waitForCondition(t, 1*time.Second, "unmatched drop for inactive txID STUN packet", func() bool {
		return shared.DroppedUnmatched() >= 1
	})

	// Now change STUN server override -> periodic refreshLoop must automatically replace candidate!
	srv.SetOverride(&addr2)
	waitForCondition(t, 2*time.Second, "automatic periodic refresh to addr2", func() bool {
		ap, ok := p.LastMappedAddr()
		if !ok || ap != addr2 {
			return false
		}
		cs := host.snapshotPublished()
		return len(cs) == 1 && cs[0].ID != oldID
	})
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newTestSTUNSharedSocket(t *testing.T, id string) contract.SharedPacketSocket {
	t.Helper()
	ob := direct.New()
	rawSock, err := ob.ListenPacket(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	shared, err := runtime.NewSharedPacketSocket(id, rawSock)
	if err != nil {
		_ = rawSock.Close()
		t.Fatalf("NewSharedPacketSocket: %v", err)
	}
	t.Cleanup(func() { _ = shared.Close() })
	return shared
}

func TestSTUNMultiServerNATDetectionAndSymmetricPolicy(t *testing.T) {
	t.Run("cone_nat_eim_tags_and_no_mutation", func(t *testing.T) {
		srv1 := startTestSTUNServer(t, true)
		srv2 := startTestSTUNServer(t, true)
		sameMapped := netip.MustParseAddrPort("203.0.113.10:45000")
		srv1.SetOverride(&sameMapped)
		srv2.SetOverride(&sameMapped)

		shared := newTestSTUNSharedSocket(t, "udp_eim")
		host := newStubSTUNHost("n_eim_node")
		defer host.bus.Close()
		host.sockets["udp_eim"] = shared

		var logBuf syncBuffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

		userTags := []string{"custom-tag"}
		cfg := stun.DefaultConfig()
		cfg.Socket = "udp_eim"
		cfg.Servers = []string{srv1.Addr(), srv2.Addr()}
		cfg.RefreshInterval = schema.Duration(10 * time.Second)
		cfg.RequestTimeout = schema.Duration(300 * time.Millisecond)
		cfg.Tags = userTags

		p := stun.New()
		if err := p.Provision(contract.ProvisionContext{InstanceID: "stun_eim", Logger: logger}, cfg); err != nil {
			t.Fatalf("Provision: %v", err)
		}
		p.BindNetworkHost(host)
		if err := p.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = p.Stop(context.Background()) }()

		waitForCondition(t, 3*time.Second, "EIM candidate publish", func() bool {
			return len(host.snapshotPublished()) == 1
		})

		cands := host.snapshotPublished()
		c := cands[0]
		for _, wantTag := range []string{"stun", "reflexive", "socket:udp_eim", "nat:eim", "custom-tag"} {
			if !slices.Contains(c.Tags, wantTag) {
				t.Fatalf("missing expected tag %q in %v", wantTag, c.Tags)
			}
		}
		if slices.Contains(c.Tags, "nat:edm") || slices.Contains(c.Tags, "nat:unknown") {
			t.Fatalf("unexpected conflicting NAT tag in %v", c.Tags)
		}
		if got := p.LastNATMappingType(); got != stun.NATMappingEIM {
			t.Fatalf("LastNATMappingType = %q, want %q", got, stun.NATMappingEIM)
		}
		// Ensure user-configured Tags slice was NOT mutated.
		if !slices.Equal(userTags, []string{"custom-tag"}) || !slices.Equal(cfg.Tags, []string{"custom-tag"}) {
			t.Fatalf("user Tags slice mutated: userTags=%v cfg.Tags=%v", userTags, cfg.Tags)
		}
		if logs := logBuf.String(); !bytes.Contains([]byte(logs), []byte(`"nat_type":"eim"`)) {
			t.Fatalf("expected NAT type log containing nat_type=eim, got:\n%s", logs)
		}
	})

	t.Run("symmetric_nat_edm_publish_on_symmetric_true", func(t *testing.T) {
		srv1 := startTestSTUNServer(t, true)
		srv2 := startTestSTUNServer(t, true)
		mapped1 := netip.MustParseAddrPort("203.0.113.10:45001")
		mapped2 := netip.MustParseAddrPort("203.0.113.10:45002")
		srv1.SetOverride(&mapped1)
		srv2.SetOverride(&mapped2)

		shared := newTestSTUNSharedSocket(t, "udp_edm_pub")
		host := newStubSTUNHost("n_edm_pub_node")
		defer host.bus.Close()
		host.sockets["udp_edm_pub"] = shared

		var logBuf syncBuffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

		cfg := stun.DefaultConfig()
		cfg.Socket = "udp_edm_pub"
		cfg.Servers = []string{srv1.Addr(), srv2.Addr()}
		cfg.RefreshInterval = schema.Duration(10 * time.Second)
		cfg.RequestTimeout = schema.Duration(300 * time.Millisecond)
		// PublishOnSymmetric defaults to true.

		p := stun.New()
		if err := p.Provision(contract.ProvisionContext{InstanceID: "stun_edm_pub", Logger: logger}, cfg); err != nil {
			t.Fatalf("Provision: %v", err)
		}
		p.BindNetworkHost(host)
		if err := p.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = p.Stop(context.Background()) }()

		waitForCondition(t, 3*time.Second, "EDM candidate publish with publish_on_symmetric=true", func() bool {
			return len(host.snapshotPublished()) == 1
		})

		c := host.snapshotPublished()[0]
		if !slices.Contains(c.Tags, "nat:edm") {
			t.Fatalf("expected nat:edm tag in %v", c.Tags)
		}
		if p.LastNATMappingType() != stun.NATMappingEDM {
			t.Fatalf("LastNATMappingType = %q, want %q", p.LastNATMappingType(), stun.NATMappingEDM)
		}
		if logs := logBuf.String(); !bytes.Contains([]byte(logs), []byte(`"nat_type":"edm"`)) {
			t.Fatalf("expected NAT type warning log containing nat_type=edm, got:\n%s", logs)
		}
	})

	t.Run("symmetric_nat_edm_publish_on_symmetric_false_skips_and_withdraws", func(t *testing.T) {
		srv1 := startTestSTUNServer(t, true)
		srv2 := startTestSTUNServer(t, true)
		mapped1 := netip.MustParseAddrPort("203.0.113.20:46001")
		mapped2 := netip.MustParseAddrPort("203.0.113.20:46002")
		srv1.SetOverride(&mapped1)
		srv2.SetOverride(&mapped2)

		shared := newTestSTUNSharedSocket(t, "udp_edm_skip")
		host := newStubSTUNHost("n_edm_skip_node")
		defer host.bus.Close()
		host.sockets["udp_edm_skip"] = shared

		var logBuf syncBuffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

		cfg := stun.DefaultConfig()
		cfg.Socket = "udp_edm_skip"
		cfg.Servers = []string{srv1.Addr(), srv2.Addr()}
		cfg.RefreshInterval = schema.Duration(10 * time.Second)
		cfg.RequestTimeout = schema.Duration(300 * time.Millisecond)
		cfg.PublishOnSymmetric = false

		p := stun.New()
		if err := p.Provision(contract.ProvisionContext{InstanceID: "stun_edm_skip", Logger: logger}, cfg); err != nil {
			t.Fatalf("Provision: %v", err)
		}
		p.BindNetworkHost(host)
		if err := p.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = p.Stop(context.Background()) }()

		// Wait for initial probe to observe mapped1 and detect EDM.
		waitForCondition(t, 3*time.Second, "initial EDM detection", func() bool {
			ap, ok := p.LastMappedAddr()
			return ok && ap == mapped1 && p.LastNATMappingType() == stun.NATMappingEDM
		})
		if cands := host.snapshotPublished(); len(cands) != 0 {
			t.Fatalf("expected 0 published candidates when symmetric NAT & publish_on_symmetric=false, got %+v", cands)
		}

		// Transition to EIM -> candidate MUST now be published with nat:eim!
		srv2.SetOverride(&mapped1)
		if _, err := p.RefreshNow(context.Background()); err != nil {
			t.Fatalf("RefreshNow EIM transition: %v", err)
		}
		cands := host.snapshotPublished()
		if len(cands) != 1 || !slices.Contains(cands[0].Tags, "nat:eim") {
			t.Fatalf("expected 1 nat:eim candidate after transition to EIM, got %+v", cands)
		}
		eimID := cands[0].ID

		// Transition back to EDM -> previously published candidate MUST be withdrawn!
		mapped3 := netip.MustParseAddrPort("203.0.113.20:46009")
		srv2.SetOverride(&mapped3)
		if _, err := p.RefreshNow(context.Background()); err != nil {
			t.Fatalf("RefreshNow EDM withdrawal: %v", err)
		}
		if cands := host.snapshotPublished(); len(cands) != 0 {
			t.Fatalf("expected 0 published candidates after transition back to EDM, got %+v", cands)
		}
		host.mu.Lock()
		withdrew := slices.Contains(host.withdrawn, eimID)
		host.mu.Unlock()
		if !withdrew {
			t.Fatalf("expected candidate %q to be withdrawn on transition to symmetric NAT", eimID)
		}
		if p.LastNATMappingType() != stun.NATMappingEDM {
			t.Fatalf("LastNATMappingType = %q, want %q", p.LastNATMappingType(), stun.NATMappingEDM)
		}
	})

	t.Run("single_server_secondary_failure_duplicate_and_disabled", func(t *testing.T) {
		// 1. Single server -> nat:unknown.
		srv1 := startTestSTUNServer(t, true)
		mapped1 := netip.MustParseAddrPort("203.0.113.30:47001")
		srv1.SetOverride(&mapped1)

		sharedSingle := newTestSTUNSharedSocket(t, "udp_single")
		hostSingle := newStubSTUNHost("n_single_node")
		defer hostSingle.bus.Close()
		hostSingle.sockets["udp_single"] = sharedSingle

		cfgSingle := stun.DefaultConfig()
		cfgSingle.Socket = "udp_single"
		cfgSingle.Servers = []string{srv1.Addr()}
		cfgSingle.RefreshInterval = schema.Duration(10 * time.Second)
		cfgSingle.RequestTimeout = schema.Duration(200 * time.Millisecond)

		pSingle := stun.New()
		if err := pSingle.Provision(contract.ProvisionContext{InstanceID: "stun_single"}, cfgSingle); err != nil {
			t.Fatalf("Provision single: %v", err)
		}
		pSingle.BindNetworkHost(hostSingle)
		if err := pSingle.Start(context.Background()); err != nil {
			t.Fatalf("Start single: %v", err)
		}
		defer func() { _ = pSingle.Stop(context.Background()) }()

		waitForCondition(t, 2*time.Second, "single-server nat:unknown publish", func() bool {
			return len(hostSingle.snapshotPublished()) == 1
		})
		if c := hostSingle.snapshotPublished()[0]; !slices.Contains(c.Tags, "nat:unknown") {
			t.Fatalf("expected nat:unknown tag for single server, got %v", c.Tags)
		}
		if pSingle.LastNATMappingType() != stun.NATMappingUnknown {
			t.Fatalf("LastNATMappingType = %q, want %q", pSingle.LastNATMappingType(), stun.NATMappingUnknown)
		}

		// 2. Secondary server fails -> nat:unknown, then recovers -> republishes nat:eim even on same AddrPort!
		srv2 := startTestSTUNServer(t, true)
		srv2.drop.Store(true)
		srv2.SetOverride(&mapped1)

		sharedFail := newTestSTUNSharedSocket(t, "udp_sec_fail")
		hostFail := newStubSTUNHost("n_sec_fail_node")
		defer hostFail.bus.Close()
		hostFail.sockets["udp_sec_fail"] = sharedFail

		cfgFail := stun.DefaultConfig()
		cfgFail.Socket = "udp_sec_fail"
		cfgFail.Servers = []string{srv1.Addr(), srv2.Addr()}
		cfgFail.RefreshInterval = schema.Duration(10 * time.Second)
		cfgFail.RequestTimeout = schema.Duration(60 * time.Millisecond)
		cfgFail.MaxRetries = 0

		pFail := stun.New()
		if err := pFail.Provision(contract.ProvisionContext{InstanceID: "stun_sec_fail"}, cfgFail); err != nil {
			t.Fatalf("Provision sec_fail: %v", err)
		}
		pFail.BindNetworkHost(hostFail)
		if err := pFail.Start(context.Background()); err != nil {
			t.Fatalf("Start sec_fail: %v", err)
		}
		defer func() { _ = pFail.Stop(context.Background()) }()

		waitForCondition(t, 2*time.Second, "secondary-failed nat:unknown publish", func() bool {
			return len(hostFail.snapshotPublished()) == 1
		})
		if c := hostFail.snapshotPublished()[0]; !slices.Contains(c.Tags, "nat:unknown") {
			t.Fatalf("expected nat:unknown when 2nd server fails, got %v", c.Tags)
		}

		// Secondary server recovers with same mapped AddrPort -> candidate tags must update to nat:eim!
		srv2.drop.Store(false)
		if _, err := pFail.RefreshNow(context.Background()); err != nil {
			t.Fatalf("RefreshNow after 2nd server recovery: %v", err)
		}
		if c := hostFail.snapshotPublished()[0]; !slices.Contains(c.Tags, "nat:eim") {
			t.Fatalf("expected candidate tags updated to nat:eim on same AddrPort, got %v", c.Tags)
		}

		// 3. detect_nat_type=false with 2 servers -> secondary server is NOT probed.
		srvA := startTestSTUNServer(t, true)
		srvB := startTestSTUNServer(t, true)
		srvA.SetOverride(&mapped1)
		srvB.SetOverride(&mapped1)

		sharedOff := newTestSTUNSharedSocket(t, "udp_detect_off")
		hostOff := newStubSTUNHost("n_detect_off")
		defer hostOff.bus.Close()
		hostOff.sockets["udp_detect_off"] = sharedOff

		cfgOff := stun.DefaultConfig()
		cfgOff.Socket = "udp_detect_off"
		cfgOff.Servers = []string{srvA.Addr(), srvB.Addr()}
		cfgOff.RefreshInterval = schema.Duration(10 * time.Second)
		cfgOff.RequestTimeout = schema.Duration(200 * time.Millisecond)
		cfgOff.DetectNATType = false

		pOff := stun.New()
		if err := pOff.Provision(contract.ProvisionContext{InstanceID: "stun_off"}, cfgOff); err != nil {
			t.Fatalf("Provision detect_off: %v", err)
		}
		pOff.BindNetworkHost(hostOff)
		if err := pOff.Start(context.Background()); err != nil {
			t.Fatalf("Start detect_off: %v", err)
		}
		defer func() { _ = pOff.Stop(context.Background()) }()

		waitForCondition(t, 2*time.Second, "detect_nat_type=false publish", func() bool {
			return len(hostOff.snapshotPublished()) == 1
		})
		if c := hostOff.snapshotPublished()[0]; !slices.Contains(c.Tags, "nat:unknown") {
			t.Fatalf("expected nat:unknown when detect_nat_type=false, got %v", c.Tags)
		}
		if got := srvB.requests.Load(); got != 0 {
			t.Fatalf("expected 0 requests to secondary server when detect_nat_type=false, got %d", got)
		}

		// 4. Duplicate server entries -> skipped as non-distinct -> nat:unknown.
		sharedDup := newTestSTUNSharedSocket(t, "udp_dup_srv")
		hostDup := newStubSTUNHost("n_dup_srv")
		defer hostDup.bus.Close()
		hostDup.sockets["udp_dup_srv"] = sharedDup

		cfgDup := stun.DefaultConfig()
		cfgDup.Socket = "udp_dup_srv"
		cfgDup.Servers = []string{srvA.Addr(), srvA.Addr()}
		cfgDup.RefreshInterval = schema.Duration(10 * time.Second)
		cfgDup.RequestTimeout = schema.Duration(200 * time.Millisecond)

		pDup := stun.New()
		if err := pDup.Provision(contract.ProvisionContext{InstanceID: "stun_dup"}, cfgDup); err != nil {
			t.Fatalf("Provision dup: %v", err)
		}
		pDup.BindNetworkHost(hostDup)
		if err := pDup.Start(context.Background()); err != nil {
			t.Fatalf("Start dup: %v", err)
		}
		defer func() { _ = pDup.Stop(context.Background()) }()

		waitForCondition(t, 2*time.Second, "duplicate server nat:unknown publish", func() bool {
			return len(hostDup.snapshotPublished()) == 1
		})
		if c := hostDup.snapshotPublished()[0]; !slices.Contains(c.Tags, "nat:unknown") {
			t.Fatalf("expected nat:unknown for duplicate STUN servers, got %v", c.Tags)
		}
	})
}
