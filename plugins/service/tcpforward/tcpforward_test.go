package tcpforward_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/runtime"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/plugins/mux/multipath"
	"ConnectWithMe/plugins/path/hysteresis"
	"ConnectWithMe/plugins/service/tcpforward"
	jv6 "github.com/santhosh-tekuri/jsonschema/v6"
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

// --- Test NetworkHost backed by Catalog + MultipathMux ---

type testServiceHost struct {
	contract.NetworkHost
	local     model.PeerIdentity
	catalog   *runtime.ServiceCatalog
	mux       contract.SessionMuxPlugin
	announced []model.EndpointDesc
	annMu     sync.Mutex
}

func (h *testServiceHost) NetworkID() model.NetworkID { return "test-net" }
func (h *testServiceHost) Local() model.PeerIdentity  { return h.local }

func (h *testServiceHost) AnnounceLocalEndpoint(name string, ep model.EndpointDesc) {
	h.annMu.Lock()
	if name == "listen" {
		h.announced = append(h.announced, ep)
	}
	h.annMu.Unlock()
}

func (h *testServiceHost) Announced() []model.EndpointDesc {
	h.annMu.Lock()
	defer h.annMu.Unlock()
	out := make([]model.EndpointDesc, len(h.announced))
	copy(out, h.announced)
	return out
}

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
	ch, err := h.mux.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   req.PreferredOwner,
		ServiceID:    req.ServiceID,
		Delivery:     model.DeliveryReliableOrdered,
		PayloadProto: model.ProtoRawBytes,
		Metadata:     req.Metadata,
	})
	if err != nil {
		return nil, err
	}
	for i := len(req.Codecs) - 1; i >= 0; i-- {
		ch, err = req.Codecs[i].WrapChannel(ctx, ch, contract.CodecSideConsumer)
		if err != nil {
			_ = ch.Close()
			return nil, err
		}
	}
	return ch, nil
}

func setupMuxPair(t *testing.T, catA, catB *runtime.ServiceCatalog) (*testServiceHost, *testServiceHost, func()) {
	t.Helper()
	cA, cB := newMemCarrierPair()

	specMux, ok := registry.Default().Lookup("mux.multipath")
	if !ok {
		t.Fatal("mux.multipath not registered")
	}
	specPath, ok := registry.Default().Lookup("path.quality_hysteresis")
	if !ok {
		t.Fatal("path.quality_hysteresis not registered")
	}

	muxA := specMux.NewPlugin().(contract.SessionMuxPlugin)
	muxB := specMux.NewPlugin().(contract.SessionMuxPlugin)
	_ = muxA.(contract.Provisioner).Provision(contract.ProvisionContext{InstanceID: "muxA"}, specMux.NewConfig())
	_ = muxB.(contract.Provisioner).Provision(contract.ProvisionContext{InstanceID: "muxB"}, specMux.NewConfig())

	pathA := specPath.NewPlugin().(contract.PathPolicyPlugin)
	pathB := specPath.NewPlugin().(contract.PathPolicyPlugin)
	_ = pathA.(contract.Provisioner).Provision(contract.ProvisionContext{InstanceID: "pathA"}, specPath.NewConfig())
	_ = pathB.(contract.Provisioner).Provision(contract.ProvisionContext{InstanceID: "pathB"}, specPath.NewConfig())

	hostA := &testServiceHost{
		local:   model.PeerIdentity{NodeID: "n_provider"},
		catalog: catA,
		mux:     muxA,
	}
	hostB := &testServiceHost{
		local:   model.PeerIdentity{NodeID: "n_consumer"},
		catalog: catB,
		mux:     muxB,
	}

	ctrlA, err := muxA.BindSession(contract.SessionBinding{
		IsInitiator: false,
		Peer:        hostB.local,
		Policy:      pathA,
		OnAcceptChannel: func(ch contract.Channel) {
			spec := ch.Spec()
			_, _, handler, ok := catA.LookupLocal(spec.ServiceID)
			if !ok || handler == nil {
				_ = ch.Reset(7)
				return
			}
			go handler(context.Background(), ch)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctrlB, err := muxB.BindSession(contract.SessionBinding{
		IsInitiator:     true,
		Peer:            hostA.local,
		Policy:          pathB,
		OnAcceptChannel: func(ch contract.Channel) { _ = ch.Reset(7) },
	})
	if err != nil {
		t.Fatal(err)
	}

	drainCtrl := func(ch contract.Channel) {
		for {
			env, err := ch.RecvEnvelope(context.Background())
			if err != nil {
				return
			}
			if env.Payload != nil {
				env.Payload.Release()
			}
		}
	}
	go drainCtrl(ctrlA)
	go drainCtrl(ctrlB)

	metaA := model.NewLinkMeta(model.DirectionInbound, "mem", model.EndpointDesc{Kind: model.EndpointKindLoopback, Value: "inproc://a"}, model.EndpointDesc{Kind: model.EndpointKindLoopback, Value: "inproc://b"}, model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535, CostWeight: 100})
	metaB := model.NewLinkMeta(model.DirectionOutbound, "mem", model.EndpointDesc{Kind: model.EndpointKindLoopback, Value: "inproc://b"}, model.EndpointDesc{Kind: model.EndpointKindLoopback, Value: "inproc://a"}, model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535, CostWeight: 100})

	if err := muxA.AddLink(contract.MuxLinkHandle{ID: 1, Meta: metaA, Carrier: cA}); err != nil {
		t.Fatal(err)
	}
	if err := muxB.AddLink(contract.MuxLinkHandle{ID: 1, Meta: metaB, Carrier: cB}); err != nil {
		t.Fatal(err)
	}

	return hostA, hostB, func() {
		_ = muxB.Close(nil)
		_ = muxA.Close(nil)
	}
}

func TestTCPForward_RegistrationAndDraft202012Schema(t *testing.T) {
	reg := registry.Default()
	for _, typ := range []string{tcpforward.TypeTCPExport, tcpforward.TypeTCPImport} {
		spec, ok := reg.Lookup(typ)
		if !ok {
			t.Fatalf("%s not registered", typ)
		}
		if spec.Category != contract.CategoryService {
			t.Fatalf("%s category = %q, want service", typ, spec.Category)
		}
		if err := schema.ValidateStructTags(spec.NewConfig()); err != nil {
			t.Fatalf("%s tag check failed: %v", typ, err)
		}
	}

	expDef := reg.ByCategory(contract.CategoryService)
	inputs := make([]schema.PluginSchemaInput, 0, len(expDef))
	for _, spec := range expDef {
		inputs = append(inputs, schema.PluginSchemaInput{
			Type:         spec.Type,
			Category:     string(spec.Category),
			Summary:      spec.Summary,
			ConfigSample: spec.NewConfig(),
		})
	}
	bundle, err := schema.GenerateSchemas(&config.RootConfig{}, inputs)
	if err != nil {
		t.Fatalf("GenerateSchemas failed: %v", err)
	}
	strict, err := schema.CompileAndValidateDraft202012(bundle.Strict)
	if err != nil {
		t.Fatalf("CompileAndValidateDraft202012(Strict) failed: %v", err)
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Editor); err != nil {
		t.Fatalf("CompileAndValidateDraft202012(Editor) failed: %v", err)
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Template); err != nil {
		t.Fatalf("CompileAndValidateDraft202012(Template) failed: %v", err)
	}

	// Verify defaults
	expCfg := tcpforward.TypeTCPExport
	specExp, _ := reg.Lookup(expCfg)
	defExp := specExp.NewConfig().(*tcpforward.ExportConfig)
	if defExp.DialTimeout.AsDuration() != 5*time.Second || defExp.Kind != "tcp.forward" {
		t.Fatalf("unexpected export defaults: %+v", defExp)
	}
	specImp, _ := reg.Lookup(tcpforward.TypeTCPImport)
	defImp := specImp.NewConfig().(*tcpforward.ImportConfig)
	if !defImp.WaitForCatalog {
		t.Fatalf("expected wait_for_catalog default true")
	}

	// Validate a profile JSON against Strict Draft 2020-12 schema.
	validDoc := []byte(`{
		"schema_version": "cwm.config/v1",
		"kind": "profile",
		"networks": [{
			"id": "net1",
			"auth": {"type": "auth.mock", "config": {}},
			"services": [
				{
					"id": "exp",
					"service": {
						"type": "service.tcp_export",
						"config": {"service_id": "svc-1", "target": "127.0.0.1:9000"}
					}
				},
				{
					"id": "imp",
					"service": {
						"type": "service.tcp_import",
						"config": {"service_id": "svc-1", "listen": "127.0.0.1:0"}
					}
				}
			]
		}]
	}`)
	inst, err := jv6.UnmarshalJSON(bytes.NewReader(validDoc))
	if err != nil {
		t.Fatal(err)
	}
	if err := strict.Validate(inst); err != nil {
		t.Fatalf("valid doc rejected by strict schema: %v", err)
	}

	// Unknown property must fail strict schema.
	invalidDoc := []byte(`{
		"schema_version": "cwm.config/v1",
		"kind": "profile",
		"networks": [{
			"id": "net1",
			"auth": {"type": "auth.mock", "config": {}},
			"services": [{
				"id": "imp",
				"service": {
					"type": "service.tcp_import",
					"config": {"service_id": "svc-1", "listen": "127.0.0.1:0", "bogus": 1}
				}
			}]
		}]
	}`)
	badInst, err := jv6.UnmarshalJSON(bytes.NewReader(invalidDoc))
	if err != nil {
		t.Fatal(err)
	}
	if err := strict.Validate(badInst); err == nil {
		t.Fatal("expected strict schema to reject unknown field")
	}

	// Validate() negative checks.
	if err := (&tcpforward.ExportConfig{ServiceID: "bad id!", Target: "127.0.0.1:80"}).Validate(); err == nil {
		t.Fatal("expected Validate error for invalid service_id")
	}
	if err := (&tcpforward.ExportConfig{ServiceID: "ok", Target: "127.0.0.1:0"}).Validate(); err == nil {
		t.Fatal("expected Validate error for port 0 dial target")
	}
	if err := (&tcpforward.ImportConfig{ServiceID: "ok", Listen: "bad"}).Validate(); err == nil {
		t.Fatal("expected Validate error for invalid listen")
	}
	var _ = json.Marshal
	var _ = multipath.PluginType
	var _ = hysteresis.PluginType
}

func TestTCPForward_HalfCloseBidirectionalRelay(t *testing.T) {
	// Target server 1: client half-closes first, server reads full request, then sends delayed response and closes.
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()

	var serverErr atomic.Value
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				// Read 1st byte/command to distinguish subtest 1 vs 2
				var hdr [1]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					serverErr.Store(err)
					return
				}
				if hdr[0] == '1' {
					req, err := io.ReadAll(conn)
					if err != nil {
						serverErr.Store(err)
						return
					}
					if string(req) == "ping-client-half-close" {
						// Sleep slightly so any premature Close() on import/export would drop these rx bytes.
						time.Sleep(30 * time.Millisecond)
						_, _ = conn.Write([]byte("pong-after-client-fin"))
					}
					return
				}
				// Case 2: server writes banner and calls CloseWrite first, then reads client's trailing bytes.
				_, _ = conn.Write([]byte("server-banner"))
				if cw, ok := conn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				tail, err := io.ReadAll(conn)
				if err != nil {
					serverErr.Store(err)
					return
				}
				if string(tail) != "client-after-server-fin" {
					serverErr.Store(io.ErrUnexpectedEOF)
				}
			}(c)
		}
	}()

	catA := runtime.NewServiceCatalog()
	catB := runtime.NewServiceCatalog()
	hostA, hostB, cleanup := setupMuxPair(t, catA, catB)
	defer cleanup()

	exp := tcpforward.NewExport()
	if err := exp.Provision(contract.ProvisionContext{InstanceID: "tcp-exp"}, &tcpforward.ExportConfig{
		ServiceID:   "echo-tcp",
		Target:      targetLn.Addr().String(),
		DialTimeout: schema.Duration(2 * time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	exp.BindNetworkHost(hostA)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := exp.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer exp.Stop(context.Background())

	// Simulate catalog sync to consumer
	for _, d := range catA.Snapshot() {
		catB.Upsert(d)
	}

	imp := tcpforward.NewImport()
	if err := imp.Provision(contract.ProvisionContext{InstanceID: "tcp-imp"}, &tcpforward.ImportConfig{
		ServiceID:      "echo-tcp",
		Listen:         "127.0.0.1:0",
		WaitForCatalog: true,
	}); err != nil {
		t.Fatal(err)
	}
	imp.BindNetworkHost(hostB)
	if err := imp.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer imp.Stop(context.Background())

	if imp.Addr() == nil {
		t.Fatal("expected tcp_import to listen synchronously when service already in catalog")
	}

	// Subtest 1: client CloseWrite() first -> receives delayed server response intact.
	conn1, err := net.Dial("tcp", imp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	tc1 := conn1.(*net.TCPConn)
	if _, err := tc1.Write([]byte("1ping-client-half-close")); err != nil {
		t.Fatal(err)
	}
	if err := tc1.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	resp, err := io.ReadAll(tc1)
	if err != nil {
		t.Fatal(err)
	}
	_ = tc1.Close()
	if string(resp) != "pong-after-client-fin" {
		t.Fatalf("got %q, want %q", string(resp), "pong-after-client-fin")
	}

	// Subtest 2: server CloseWrite() first -> client receives EOF on read, then writes remaining payload.
	conn2, err := net.Dial("tcp", imp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	tc2 := conn2.(*net.TCPConn)
	if _, err := tc2.Write([]byte("2")); err != nil {
		t.Fatal(err)
	}
	banner, err := io.ReadAll(tc2)
	if err != nil {
		t.Fatal(err)
	}
	if string(banner) != "server-banner" {
		t.Fatalf("got banner %q, want %q", string(banner), "server-banner")
	}
	if _, err := tc2.Write([]byte("client-after-server-fin")); err != nil {
		t.Fatal(err)
	}
	_ = tc2.Close()

	time.Sleep(50 * time.Millisecond)
	if v := serverErr.Load(); v != nil {
		t.Fatalf("server reported error: %v", v)
	}
}

type spyResetChannel struct {
	contract.Channel
	resetMu   sync.Mutex
	resetCode uint32
	resetDone chan uint32
}

func newSpyResetChannel() *spyResetChannel {
	return &spyResetChannel{resetDone: make(chan uint32, 4)}
}

func (s *spyResetChannel) ID() model.ChannelID            { return 1 }
func (s *spyResetChannel) Spec() contract.ChannelOpenSpec { return contract.ChannelOpenSpec{} }
func (s *spyResetChannel) Peer() model.PeerIdentity       { return model.PeerIdentity{NodeID: "n_peer"} }
func (s *spyResetChannel) AsStream() (contract.HalfClosableStream, error) {
	return nil, contract.ErrClosed
}
func (s *spyResetChannel) Reset(code uint32) error {
	s.resetMu.Lock()
	s.resetCode = code
	s.resetMu.Unlock()
	select {
	case s.resetDone <- code:
	default:
	}
	return nil
}
func (s *spyResetChannel) Close() error { return nil }

type captureHost struct {
	contract.NetworkHost
	catalog *runtime.ServiceCatalog
	handler contract.InboundServiceHandler
	annMu   sync.Mutex
	ann     []model.EndpointDesc
}

func (h *captureHost) Local() model.PeerIdentity { return model.PeerIdentity{NodeID: "n_self"} }
func (h *captureHost) AnnounceLocalEndpoint(name string, ep model.EndpointDesc) {
	if name == "listen" {
		h.annMu.Lock()
		h.ann = append(h.ann, ep)
		h.annMu.Unlock()
	}
}
func (h *captureHost) PublishService(desc model.ServiceDescriptor, codecs []contract.ProtocolCodecPlugin, handler contract.InboundServiceHandler) (func(), error) {
	h.handler = handler
	desc.OwnerNode = "n_self"
	h.catalog.RegisterLocal(desc, codecs, handler)
	return func() {}, nil
}
func (h *captureHost) WatchServices(filter contract.ServiceFilter) (<-chan contract.ServiceCatalogEvent, func()) {
	return h.catalog.Watch(filter)
}

func TestTCPExport_DialFailureResetsWithCode5(t *testing.T) {
	// Grab an ephemeral port and close it immediately so dialing fails quickly.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	h := &captureHost{catalog: runtime.NewServiceCatalog()}
	exp := tcpforward.NewExport()
	if err := exp.Provision(contract.ProvisionContext{InstanceID: "exp"}, &tcpforward.ExportConfig{
		ServiceID:   "dead-svc",
		Target:      closedAddr,
		DialTimeout: schema.Duration(time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	exp.BindNetworkHost(h)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := exp.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer exp.Stop(context.Background())

	spy := newSpyResetChannel()
	h.handler(context.Background(), spy)

	select {
	case code := <-spy.resetDone:
		if code != 5 {
			t.Fatalf("reset code = %d, want 5 (target_unreachable)", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ch.Reset(5)")
	}
}

func TestTCPImport_WaitForCatalogSingleListenAndStop(t *testing.T) {
	cat := runtime.NewServiceCatalog()
	h := &captureHost{catalog: cat}

	imp := tcpforward.NewImport()
	if err := imp.Provision(contract.ProvisionContext{InstanceID: "imp"}, &tcpforward.ImportConfig{
		ServiceID:      "delayed-svc",
		Listen:         "127.0.0.1:0",
		WaitForCatalog: true,
	}); err != nil {
		t.Fatal(err)
	}
	imp.BindNetworkHost(h)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := imp.Start(ctx); err != nil {
		t.Fatal(err)
	}

	// Must NOT be listening yet.
	time.Sleep(30 * time.Millisecond)
	if imp.Addr() != nil {
		t.Fatalf("expected nil Addr before service appears, got %v", imp.Addr())
	}

	// Publish matching service -> should start listening once.
	cat.Upsert(model.ServiceDescriptor{
		ServiceID:      "delayed-svc",
		OwnerNode:      "n_owner1",
		Kind:           "tcp.forward",
		Delivery:       model.DeliveryReliableOrdered,
		AcceptedProtos: []string{model.ProtoRawBytes},
		Version:        1,
	})

	deadline := time.Now().Add(2 * time.Second)
	for imp.Addr() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	firstAddr := imp.Addr()
	if firstAddr == nil {
		t.Fatal("tcp_import did not start listening after catalog update")
	}

	// Subsequent catalog updates must NOT re-listen or announce again.
	cat.Upsert(model.ServiceDescriptor{
		ServiceID:      "delayed-svc",
		OwnerNode:      "n_owner1",
		Kind:           "tcp.forward",
		Delivery:       model.DeliveryReliableOrdered,
		AcceptedProtos: []string{model.ProtoRawBytes},
		Version:        2,
	})
	cat.Upsert(model.ServiceDescriptor{
		ServiceID:      "delayed-svc",
		OwnerNode:      "n_owner2",
		Kind:           "tcp.forward",
		Delivery:       model.DeliveryReliableOrdered,
		AcceptedProtos: []string{model.ProtoRawBytes},
		Version:        1,
	})
	time.Sleep(40 * time.Millisecond)

	if imp.Addr().String() != firstAddr.String() {
		t.Fatalf("listener address changed from %s to %s", firstAddr, imp.Addr())
	}
	h.annMu.Lock()
	annCount := len(h.ann)
	var annEP model.EndpointDesc
	if annCount > 0 {
		annEP = h.ann[0]
	}
	h.annMu.Unlock()
	if annCount != 1 {
		t.Fatalf("AnnounceLocalEndpoint called %d times, want 1", annCount)
	}
	if annEP.Kind != model.EndpointKindIP || annEP.Transport != "tcp" || annEP.Value != firstAddr.String() {
		t.Fatalf("unexpected announced endpoint: %+v", annEP)
	}

	// Stop cleans up listener and is idempotent.
	if err := imp.Stop(context.Background()); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	if err := imp.Stop(context.Background()); err != nil {
		t.Fatalf("second Stop failed: %v", err)
	}
	if _, err := net.DialTimeout("tcp", firstAddr.String(), 200*time.Millisecond); err == nil {
		t.Fatal("expected dial to closed listener to fail after Stop")
	}
}

func TestTCPForward_ExportAcceptChannelVsStopRace(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	for i := 0; i < 40; i++ {
		h := &captureHost{catalog: runtime.NewServiceCatalog()}
		exp := tcpforward.NewExport()
		if err := exp.Provision(contract.ProvisionContext{InstanceID: "exp-race"}, &tcpforward.ExportConfig{
			ServiceID:   "race-svc",
			Target:      ln.Addr().String(),
			DialTimeout: schema.Duration(time.Second),
		}); err != nil {
			t.Fatal(err)
		}
		exp.BindNetworkHost(h)
		if err := exp.Start(context.Background()); err != nil {
			t.Fatal(err)
		}

		var wg sync.WaitGroup
		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				h.handler(context.Background(), newSpyResetChannel())
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = exp.Stop(context.Background())
		}()
		wg.Wait()
	}
}
