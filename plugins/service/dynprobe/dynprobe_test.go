package dynprobe_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/runtime"
	"ConnectWithMe/core/schema"
	_ "ConnectWithMe/plugins/mux/multipath"
	_ "ConnectWithMe/plugins/path/hysteresis"
	"ConnectWithMe/plugins/service/dynprobe"
)

// --- In-memory FrameCarrier pair for real MultipathMux testing ---

type memCarrier struct {
	sendCh chan *model.Buffer
	recvCh chan *model.Buffer
	closed chan struct{}
	once   sync.Once
}

func newMemCarrierPair() (contract.FrameCarrier, contract.FrameCarrier) {
	c2s := make(chan *model.Buffer, 256)
	s2c := make(chan *model.Buffer, 256)
	a := &memCarrier{sendCh: c2s, recvCh: s2c, closed: make(chan struct{})}
	b := &memCarrier{sendCh: s2c, recvCh: c2s, closed: make(chan struct{})}
	return a, b
}

func (m *memCarrier) MaxFrameBytes() int { return 65535 }

func (m *memCarrier) SendFrame(ctx context.Context, frame *model.Buffer) error {
	select {
	case <-m.closed:
		frame.Release()
		return contract.ErrClosed
	case <-ctx.Done():
		frame.Release()
		return ctx.Err()
	case m.sendCh <- frame:
		return nil
	}
}

func (m *memCarrier) RecvFrame(ctx context.Context) (*model.Buffer, error) {
	select {
	case <-m.closed:
		return nil, contract.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	case f, ok := <-m.recvCh:
		if !ok {
			return nil, contract.ErrClosed
		}
		return f, nil
	}
}

func (m *memCarrier) SetDeadline(time.Time) error { return nil }

func (m *memCarrier) Close() error {
	m.once.Do(func() {
		close(m.closed)
		for {
			select {
			case b := <-m.recvCh:
				if b != nil {
					b.Release()
				}
			default:
				return
			}
		}
	})
	return nil
}

// --- Test NetworkHost backed by ServiceCatalog + real MultipathMux ---

type testServiceHost struct {
	contract.NetworkHost
	local   model.PeerIdentity
	catalog *runtime.ServiceCatalog
	mux     contract.SessionMuxPlugin
}

func (h *testServiceHost) NetworkID() model.NetworkID { return "test-dynprobe" }
func (h *testServiceHost) Local() model.PeerIdentity  { return h.local }

func (h *testServiceHost) PublishService(desc model.ServiceDescriptor, codecs []contract.ProtocolCodecPlugin, handler contract.InboundServiceHandler) (func(), error) {
	desc.OwnerNode = h.local.NodeID
	h.catalog.RegisterLocal(desc, codecs, handler)
	return func() {
		h.catalog.UnregisterLocal(desc.OwnerNode, desc.ServiceID)
	}, nil
}

func (h *testServiceHost) WatchServices(filter contract.ServiceFilter) (<-chan contract.ServiceCatalogEvent, func()) {
	return h.catalog.Watch(filter)
}

func (h *testServiceHost) OpenServiceChannel(ctx context.Context, req contract.OpenServiceRequest) (contract.Channel, error) {
	desc, ok := h.catalog.Lookup(req.PreferredOwner, req.ServiceID)
	delivery := model.DeliveryReliableOrdered
	proto := model.ProtoRawBytes
	if ok {
		if desc.Delivery != "" {
			delivery = desc.Delivery
		}
		if len(desc.AcceptedProtos) > 0 {
			proto = desc.AcceptedProtos[0]
		}
	}
	return h.mux.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   req.PreferredOwner,
		ServiceID:    req.ServiceID,
		Delivery:     delivery,
		PayloadProto: proto,
		Metadata:     req.Metadata,
	})
}

func setupMuxPair(t *testing.T) (*testServiceHost, *testServiceHost, func()) {
	t.Helper()
	catHost := runtime.NewServiceCatalog()
	catClient := runtime.NewServiceCatalog()

	cA, cB := newMemCarrierPair()
	specMux, ok := registry.Default().Lookup("mux.multipath")
	if !ok {
		t.Fatal("mux.multipath not registered")
	}
	specPath, ok := registry.Default().Lookup("path.quality_hysteresis")
	if !ok {
		t.Fatal("path.quality_hysteresis not registered")
	}

	makeSide := func(id model.NodeID, cat *runtime.ServiceCatalog) (contract.SessionMuxPlugin, contract.PathPolicyPlugin) {
		muxInst := specMux.NewPlugin().(contract.SessionMuxPlugin)
		muxCfg := specMux.NewConfig()
		if err := muxInst.(contract.Provisioner).Provision(contract.ProvisionContext{Context: context.Background()}, muxCfg); err != nil {
			t.Fatalf("provision mux: %v", err)
		}
		pathInst := specPath.NewPlugin().(contract.PathPolicyPlugin)
		if err := pathInst.(contract.Provisioner).Provision(contract.ProvisionContext{Context: context.Background()}, specPath.NewConfig()); err != nil {
			t.Fatalf("provision path: %v", err)
		}
		return muxInst, pathInst
	}

	muxClient, pathClient := makeSide("n_client", catClient)
	muxHost, pathHost := makeSide("n_host", catHost)

	peerHost := model.PeerIdentity{NodeID: "n_host", DisplayName: "Host"}
	peerClient := model.PeerIdentity{NodeID: "n_client", DisplayName: "Client"}

	acceptOn := func(cat *runtime.ServiceCatalog) func(ch contract.Channel) {
		return func(ch contract.Channel) {
			_, _, handler, ok := cat.LookupLocal(ch.Spec().ServiceID)
			if !ok || handler == nil {
				_ = ch.Reset(7)
				return
			}
			go handler(context.Background(), ch)
		}
	}

	if _, err := muxClient.BindSession(contract.SessionBinding{
		IsInitiator:     true,
		Peer:            peerHost,
		Policy:          pathClient,
		OnAcceptChannel: acceptOn(catClient),
	}); err != nil {
		t.Fatalf("bind client mux: %v", err)
	}
	if _, err := muxHost.BindSession(contract.SessionBinding{
		IsInitiator:     false,
		Peer:            peerClient,
		Policy:          pathHost,
		OnAcceptChannel: acceptOn(catHost),
	}); err != nil {
		t.Fatalf("bind host mux: %v", err)
	}

	caps := model.LinkCapabilities{
		NativeReliability: model.ReliabilityOrderedStream,
		MaxFrameBytes:     65535,
		CostWeight:        100,
	}
	metaA := model.NewLinkMeta(model.DirectionOutbound, "test",
		model.EndpointDesc{Kind: model.EndpointKindLoopback, Value: "inproc://client"},
		model.EndpointDesc{Kind: model.EndpointKindLoopback, Value: "inproc://host"}, caps)
	metaB := model.NewLinkMeta(model.DirectionInbound, "test",
		model.EndpointDesc{Kind: model.EndpointKindLoopback, Value: "inproc://host"},
		model.EndpointDesc{Kind: model.EndpointKindLoopback, Value: "inproc://client"}, caps)

	if err := muxClient.AddLink(contract.MuxLinkHandle{ID: 1, Meta: metaA, Carrier: cA}); err != nil {
		t.Fatalf("client AddLink: %v", err)
	}
	if err := muxHost.AddLink(contract.MuxLinkHandle{ID: 1, Meta: metaB, Carrier: cB}); err != nil {
		t.Fatalf("host AddLink: %v", err)
	}

	// Mirror catalog events from host -> client so client OpenServiceChannel sees host's published services.
	evCh, unsubMirror := catHost.Watch(contract.ServiceFilter{})
	mirrorDone := make(chan struct{})
	go func() {
		defer close(mirrorDone)
		for ev := range evCh {
			switch ev.Type {
			case "up", "update":
				catClient.Upsert(ev.Service)
			case "down":
				catClient.Remove(ev.Service.OwnerNode, ev.Service.ServiceID)
			}
		}
	}()

	hostSide := &testServiceHost{local: peerHost, catalog: catHost, mux: muxHost}
	clientSide := &testServiceHost{local: peerClient, catalog: catClient, mux: muxClient}

	cleanup := func() {
		unsubMirror()
		<-mirrorDone
		_ = muxClient.Close(nil)
		_ = muxHost.Close(nil)
	}
	return hostSide, clientSide, cleanup
}

// allocateContiguousTCPPorts finds a contiguous range of N free loopback TCP ports.
func allocateContiguousTCPPorts(t *testing.T, count int) (int, int) {
	t.Helper()
	for base := 32000; base < 55000; base += count + 7 {
		var lns []net.Listener
		ok := true
		for i := 0; i < count; i++ {
			ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", base+i))
			if err != nil {
				ok = false
				break
			}
			lns = append(lns, ln)
		}
		for _, ln := range lns {
			_ = ln.Close()
		}
		if ok {
			return base, base + count - 1
		}
	}
	t.Fatalf("could not allocate %d contiguous TCP ports", count)
	return 0, 0
}

// allocateContiguousUDPPorts finds a contiguous range of N free loopback UDP ports.
func allocateContiguousUDPPorts(t *testing.T, count int) (int, int) {
	t.Helper()
	for base := 36000; base < 58000; base += count + 7 {
		var pcs []*net.UDPConn
		ok := true
		for i := 0; i < count; i++ {
			addr, _ := net.ResolveUDPAddr("udp4", fmt.Sprintf("127.0.0.1:%d", base+i))
			pc, err := net.ListenUDP("udp4", addr)
			if err != nil {
				ok = false
				break
			}
			pcs = append(pcs, pc)
		}
		for _, pc := range pcs {
			_ = pc.Close()
		}
		if ok {
			return base, base + count - 1
		}
	}
	t.Fatalf("could not allocate %d contiguous UDP ports", count)
	return 0, 0
}

func waitForCatalogEvent(t *testing.T, ch <-chan contract.ServiceCatalogEvent, wantType string, timeout time.Duration) contract.ServiceCatalogEvent {
	t.Helper()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				t.Fatalf("catalog watch channel closed while waiting for %q", wantType)
			}
			if ev.Type == wantType {
				return ev
			}
		case <-deadline.C:
			t.Fatalf("timed out waiting for catalog event %q", wantType)
		}
	}
}

func TestDynamicProbe_RegistrationAndSchema(t *testing.T) {
	spec, ok := registry.Default().Lookup(dynprobe.TypeDynamicProbe)
	if !ok {
		t.Fatalf("%s not registered", dynprobe.TypeDynamicProbe)
	}
	if spec.Category != contract.CategoryService {
		t.Fatalf("expected category service, got %q", spec.Category)
	}
	if spec.RequiresPrivilege {
		t.Fatal("dynamic_probe must not require privilege")
	}

	if err := schema.ValidateStructTags(spec.NewConfig()); err != nil {
		t.Fatalf("ValidateStructTags failed: %v", err)
	}

	inputs := []schema.PluginSchemaInput{
		{
			Type:         spec.Type,
			Category:     string(spec.Category),
			Summary:      spec.Summary,
			ConfigSample: spec.NewConfig(),
		},
	}
	bundle, err := schema.GenerateSchemas(&config.RootConfig{}, inputs)
	if err != nil {
		t.Fatalf("GenerateSchemas failed: %v", err)
	}
	for name, s := range map[string]any{
		"strict":   bundle.Strict,
		"editor":   bundle.Editor,
		"template": bundle.Template,
	} {
		_ = name
		_ = s
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Strict); err != nil {
		t.Fatalf("compile strict schema: %v", err)
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Editor); err != nil {
		t.Fatalf("compile editor schema: %v", err)
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Template); err != nil {
		t.Fatalf("compile template schema: %v", err)
	}
	pluginJSON, err := schema.GeneratePluginSchema(inputs[0])
	if err != nil {
		t.Fatalf("GeneratePluginSchema failed: %v", err)
	}
	if !strings.Contains(string(pluginJSON), `"port_range"`) || !strings.Contains(string(pluginJSON), `"expect_hex_prefix"`) {
		t.Fatalf("unexpected plugin schema: %s", string(pluginJSON))
	}

	// Validate a realistic JSON config against the generated plugin config definition.
	rawCfg := `{
		"service_id": "local-app",
		"probe_name": "dynamic-app",
		"strategy": "tcp_connect",
		"host": "127.0.0.1",
		"port_range": "25565..25575",
		"probe_interval": "2s",
		"probe_timeout": "300ms",
		"send_text": "HELLO\n",
		"expect_regex": "WELCOME (?P<ver>[0-9.]+)",
		"metadata": {"region": "lan"}
	}`
	cfg := spec.NewConfig().(*dynprobe.Config)
	if err := json.Unmarshal([]byte(rawCfg), cfg); err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
}

func TestDynamicProbe_ConfigValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		cfg  dynprobe.Config
	}{
		{
			name: "missing port and range",
			cfg:  dynprobe.Config{ServiceID: "svc", Strategy: dynprobe.StrategyTCPConnect},
		},
		{
			name: "both port and range",
			cfg:  dynprobe.Config{ServiceID: "svc", Strategy: dynprobe.StrategyTCPConnect, Port: 8080, PortRange: "8080..8085"},
		},
		{
			name: "reversed port range",
			cfg:  dynprobe.Config{ServiceID: "svc", Strategy: dynprobe.StrategyTCPConnect, PortRange: "9000..8000"},
		},
		{
			name: "invalid strategy",
			cfg:  dynprobe.Config{ServiceID: "svc", Strategy: "icmp", Port: 8080},
		},
		{
			name: "mutually exclusive send_text and send_hex",
			cfg:  dynprobe.Config{ServiceID: "svc", Strategy: dynprobe.StrategyUDPProbe, Port: 8080, SendText: "hi", SendHex: "6869"},
		},
		{
			name: "invalid send_hex",
			cfg:  dynprobe.Config{ServiceID: "svc", Strategy: dynprobe.StrategyUDPProbe, Port: 8080, SendHex: "zzzz"},
		},
		{
			name: "invalid expect_hex_prefix",
			cfg:  dynprobe.Config{ServiceID: "svc", Strategy: dynprobe.StrategyTCPConnect, Port: 8080, ExpectHexPrefix: "abc"},
		},
		{
			name: "invalid expect_regex",
			cfg:  dynprobe.Config{ServiceID: "svc", Strategy: dynprobe.StrategyTCPConnect, Port: 8080, ExpectRegex: "[unclosed"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); err == nil {
				t.Fatalf("expected error for case %q, got nil", tc.name)
			}
		})
	}
}

func startBannerTCPServer(t *testing.T, addr, banner, echoPrefix string) (net.Listener, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen tcp %s: %v", addr, err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() { _ = c.Close() }()
				if banner != "" {
					_, _ = c.Write([]byte(banner))
				}
				buf := make([]byte, 1024)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						if bytes.HasPrefix(buf[:n], []byte("PROBE")) {
							continue
						}
						_, _ = c.Write(append([]byte(echoPrefix), buf[:n]...))
					}
					if err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return ln, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func TestDynamicProbe_TCPDiscoveryPortChangeOfflineAndForwarding(t *testing.T) {
	hostSide, clientSide, cleanupMux := setupMuxPair(t)
	defer cleanupMux()

	startPort, endPort := allocateContiguousTCPPorts(t, 4)
	decoyPort := startPort
	portA := startPort + 1
	portB := startPort + 3

	// Start a decoy TCP server on the lowest port returning a non-matching banner.
	_, stopDecoy := startBannerTCPServer(t, fmt.Sprintf("127.0.0.1:%d", decoyPort), "WRONG-SERVER\n", "decoy:")
	defer stopDecoy()

	// Start real target server on portA with matching hex prefix ("535643" = "SVC") and regex.
	_, stopA := startBannerTCPServer(t, fmt.Sprintf("127.0.0.1:%d", portA), "SVC:v1.2:ready\n", "A:")
	defer func() {
		if stopA != nil {
			stopA()
		}
	}()

	evCh, unsub := hostSide.WatchServices(contract.ServiceFilter{ServiceID: "dyn-tcp"})
	defer unsub()

	p := dynprobe.New()
	cfg := &dynprobe.Config{
		ServiceID:        "dyn-tcp",
		ProbeName:        "local-game-tcp",
		Strategy:         dynprobe.StrategyTCPConnect,
		Host:             "127.0.0.1",
		PortRange:        fmt.Sprintf("%d..%d", startPort, endPort),
		ProbeInterval:    schema.Duration(60 * time.Millisecond),
		ProbeTimeout:     schema.Duration(150 * time.Millisecond),
		FailureThreshold: 2,
		SendText:         "PROBE\n",
		ExpectHexPrefix:  "535643", // "SVC"
		ExpectRegex:      `SVC:(?P<version>v[0-9.]+):ready`,
		Metadata:         map[string]any{"motd": "Dynamic Room"},
	}
	if err := p.Provision(contract.ProvisionContext{Context: context.Background()}, cfg); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	p.BindNetworkHost(hostSide)
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = p.Stop(context.Background()) }()

	// 1. Verify initial discovery skips decoyPort and publishes portA with rich metadata.
	ev1 := waitForCatalogEvent(t, evCh, "up", 3*time.Second)
	wantAddrA := fmt.Sprintf("127.0.0.1:%d", portA)
	if got := ev1.Service.Metadata["discovered_addr"]; got != wantAddrA {
		t.Fatalf("discovered_addr = %v, want %s", got, wantAddrA)
	}
	if got := ev1.Service.Metadata["protocol"]; got != "tcp" {
		t.Fatalf("protocol = %v, want tcp", got)
	}
	if got := ev1.Service.Metadata["probe_name"]; got != "local-game-tcp" {
		t.Fatalf("probe_name = %v, want local-game-tcp", got)
	}
	if got := ev1.Service.Metadata["motd"]; got != "Dynamic Room" {
		t.Fatalf("static metadata motd = %v, want Dynamic Room", got)
	}
	if got := ev1.Service.Metadata["probe_version"]; got != "v1.2" {
		t.Fatalf("captured regex metadata probe_version = %v, want v1.2", got)
	}
	if p.CurrentTarget() != wantAddrA {
		t.Fatalf("CurrentTarget() = %q, want %q", p.CurrentTarget(), wantAddrA)
	}

	// Wait briefly for mirror catalog on clientSide.
	time.Sleep(50 * time.Millisecond)

	// 2. End-to-end TCP forwarding via OpenServiceChannel to portA.
	verifyTCPForward := func(wantPrefix string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		ch, err := clientSide.OpenServiceChannel(ctx, contract.OpenServiceRequest{
			ServiceID:      "dyn-tcp",
			PreferredOwner: "n_host",
		})
		if err != nil {
			t.Fatalf("OpenServiceChannel: %v", err)
		}
		defer func() { _ = ch.Close() }()
		stream, err := ch.AsStream()
		if err != nil {
			t.Fatalf("AsStream: %v", err)
		}
		// Read banner first
		bannerBuf := make([]byte, 64)
		n, err := stream.Read(bannerBuf)
		if err != nil {
			t.Fatalf("read banner: %v", err)
		}
		if !strings.HasPrefix(string(bannerBuf[:n]), "SVC:") {
			t.Fatalf("unexpected banner: %q", string(bannerBuf[:n]))
		}
		if _, err := stream.Write([]byte("ping")); err != nil {
			t.Fatalf("write ping: %v", err)
		}
		_ = stream.CloseWrite()
		reply, err := io.ReadAll(stream)
		if err != nil {
			t.Fatalf("read reply: %v", err)
		}
		if string(reply) != wantPrefix+"ping" {
			t.Fatalf("forwarded reply = %q, want %q", string(reply), wantPrefix+"ping")
		}
	}
	verifyTCPForward("A:")

	// 3. Simulate server restart on a DIFFERENT port (portA -> portB): expect revoke ("down") + republish ("up")!
	stopA()
	stopA = nil
	_, stopB := startBannerTCPServer(t, fmt.Sprintf("127.0.0.1:%d", portB), "SVC:v2.0:ready\n", "B:")
	defer func() {
		if stopB != nil {
			stopB()
		}
	}()

	evDown := waitForCatalogEvent(t, evCh, "down", 3*time.Second)
	if evDown.Service.Metadata["discovered_addr"] != wantAddrA {
		t.Fatalf("expected down event for %s, got %v", wantAddrA, evDown.Service.Metadata["discovered_addr"])
	}
	evUp2 := waitForCatalogEvent(t, evCh, "up", 3*time.Second)
	wantAddrB := fmt.Sprintf("127.0.0.1:%d", portB)
	if got := evUp2.Service.Metadata["discovered_addr"]; got != wantAddrB {
		t.Fatalf("republished discovered_addr = %v, want %s", got, wantAddrB)
	}
	if evUp2.Service.Version <= ev1.Service.Version {
		t.Fatalf("expected strictly increasing version (%d <= %d)", evUp2.Service.Version, ev1.Service.Version)
	}
	if got := evUp2.Service.Metadata["probe_version"]; got != "v2.0" {
		t.Fatalf("republished probe_version = %v, want v2.0", got)
	}

	time.Sleep(50 * time.Millisecond)
	verifyTCPForward("B:")

	// 4. Simulate server going completely offline: expect revocation ("down") after FailureThreshold.
	stopB()
	stopB = nil
	evOffline := waitForCatalogEvent(t, evCh, "down", 3*time.Second)
	if evOffline.Service.Metadata["discovered_addr"] != wantAddrB {
		t.Fatalf("offline down event addr = %v, want %s", evOffline.Service.Metadata["discovered_addr"], wantAddrB)
	}
	if p.CurrentTarget() != "" {
		t.Fatalf("expected empty CurrentTarget after offline, got %q", p.CurrentTarget())
	}
}

func startProbeUDPServer(t *testing.T, addr string, probeReq []byte, probeResp []byte, echoPrefix string) (*net.UDPConn, func()) {
	t.Helper()
	udpAddr, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		t.Fatalf("resolve udp %s: %v", addr, err)
	}
	pc, err := net.ListenUDP("udp4", udpAddr)
	if err != nil {
		t.Fatalf("listen udp %s: %v", addr, err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			n, raddr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if bytes.Equal(buf[:n], probeReq) {
				if probeResp != nil {
					_, _ = pc.WriteToUDP(probeResp, raddr)
				}
				continue
			}
			_, _ = pc.WriteToUDP(append([]byte(echoPrefix), buf[:n]...), raddr)
		}
	}()
	return pc, func() {
		_ = pc.Close()
		wg.Wait()
	}
}

func TestDynamicProbe_UDPDiscoveryPortChangeAndForwarding(t *testing.T) {
	hostSide, clientSide, cleanupMux := setupMuxPair(t)
	defer cleanupMux()

	startPort, endPort := allocateContiguousUDPPorts(t, 4)
	decoyPort := startPort
	port1 := startPort + 1
	port2 := startPort + 2

	probeReq := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	// Decoy responds with wrong prefix.
	_, stopDecoy := startProbeUDPServer(t, fmt.Sprintf("127.0.0.1:%d", decoyPort), probeReq, []byte{0x00, 0x00, 'N', 'O'}, "decoy:")
	defer stopDecoy()

	// Target 1 responds with matching prefix 0xCAFE + ASCII text matching regex.
	_, stopU1 := startProbeUDPServer(t, fmt.Sprintf("127.0.0.1:%d", port1), probeReq, []byte{0xCA, 0xFE, 'O', 'K', '1'}, "U1:")
	defer func() {
		if stopU1 != nil {
			stopU1()
		}
	}()

	evCh, unsub := hostSide.WatchServices(contract.ServiceFilter{ServiceID: "dyn-udp"})
	defer unsub()

	p := dynprobe.New()
	cfg := &dynprobe.Config{
		ServiceID:        "dyn-udp",
		Strategy:         dynprobe.StrategyUDPProbe,
		Host:             "127.0.0.1",
		PortRange:        fmt.Sprintf("%d..%d", startPort, endPort),
		ProbeInterval:    schema.Duration(60 * time.Millisecond),
		ProbeTimeout:     schema.Duration(120 * time.Millisecond),
		FailureThreshold: 2,
		SendHex:          "deadbeef",
		ExpectHexPrefix:  "cafe",
		ExpectRegex:      `OK[0-9]`,
		IdleTimeout:      schema.Duration(2 * time.Second),
	}
	if err := p.Provision(contract.ProvisionContext{Context: context.Background()}, cfg); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	p.BindNetworkHost(hostSide)
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = p.Stop(context.Background()) }()

	// 1. Discover port1
	ev1 := waitForCatalogEvent(t, evCh, "up", 3*time.Second)
	want1 := net.JoinHostPort("127.0.0.1", strconv.Itoa(port1))
	if ev1.Service.Delivery != model.DeliveryUnreliableMessage {
		t.Fatalf("Delivery = %q, want unreliable_message", ev1.Service.Delivery)
	}
	if ev1.Service.Metadata["discovered_addr"] != want1 {
		t.Fatalf("discovered_addr = %v, want %s", ev1.Service.Metadata["discovered_addr"], want1)
	}
	if ev1.Service.Metadata["protocol"] != "udp" {
		t.Fatalf("protocol = %v, want udp", ev1.Service.Metadata["protocol"])
	}

	time.Sleep(50 * time.Millisecond)

	// 2. End-to-end UDP forwarding via OpenServiceChannel
	verifyUDPForward := func(wantPrefix string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		ch, err := clientSide.OpenServiceChannel(ctx, contract.OpenServiceRequest{
			ServiceID:      "dyn-udp",
			PreferredOwner: "n_host",
		})
		if err != nil {
			t.Fatalf("OpenServiceChannel: %v", err)
		}
		defer func() { _ = ch.Close() }()

		pbuf := model.AcquireBuffer(5)
		copy(pbuf.Bytes(), "hello")
		if err := ch.SendEnvelope(ctx, contract.Envelope{Proto: model.ProtoRawDatagram, Payload: pbuf}); err != nil {
			t.Fatalf("SendEnvelope: %v", err)
		}
		env, err := ch.RecvEnvelope(ctx)
		if err != nil {
			t.Fatalf("RecvEnvelope: %v", err)
		}
		defer env.Payload.Release()
		if string(env.Payload.Bytes()) != wantPrefix+"hello" {
			t.Fatalf("UDP reply = %q, want %q", string(env.Payload.Bytes()), wantPrefix+"hello")
		}
	}
	verifyUDPForward("U1:")

	// 3. Migrate UDP service from port1 to port2
	stopU1()
	stopU1 = nil
	_, stopU2 := startProbeUDPServer(t, fmt.Sprintf("127.0.0.1:%d", port2), probeReq, []byte{0xCA, 0xFE, 'O', 'K', '2'}, "U2:")
	defer func() {
		if stopU2 != nil {
			stopU2()
		}
	}()

	_ = waitForCatalogEvent(t, evCh, "down", 3*time.Second)
	ev2 := waitForCatalogEvent(t, evCh, "up", 3*time.Second)
	want2 := net.JoinHostPort("127.0.0.1", strconv.Itoa(port2))
	if ev2.Service.Metadata["discovered_addr"] != want2 {
		t.Fatalf("republished UDP addr = %v, want %s", ev2.Service.Metadata["discovered_addr"], want2)
	}

	time.Sleep(50 * time.Millisecond)
	verifyUDPForward("U2:")

	// 4. Stop plugin idempotently and confirm unpublish
	if err := p.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	_ = waitForCatalogEvent(t, evCh, "down", 2*time.Second)
	if err := p.Stop(context.Background()); err != nil {
		t.Fatalf("second Stop should be idempotent: %v", err)
	}
}
