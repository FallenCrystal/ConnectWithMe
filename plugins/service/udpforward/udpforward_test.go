package udpforward_test

import (
	"bytes"
	"context"
	"fmt"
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
	"ConnectWithMe/plugins/service/udpforward"
	jv6 "github.com/santhosh-tekuri/jsonschema/v6"
)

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

type testServiceHost struct {
	contract.NetworkHost
	local     model.PeerIdentity
	catalog   *runtime.ServiceCatalog
	mux       contract.SessionMuxPlugin
	annMu     sync.Mutex
	announced []model.EndpointDesc
}

func (h *testServiceHost) NetworkID() model.NetworkID { return "test-net" }
func (h *testServiceHost) Local() model.PeerIdentity  { return h.local }

func (h *testServiceHost) AnnounceLocalEndpoint(name string, ep model.EndpointDesc) {
	if name == "listen" {
		h.annMu.Lock()
		h.announced = append(h.announced, ep)
		h.annMu.Unlock()
	}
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
		Delivery:     model.DeliveryUnreliableMessage,
		PayloadProto: model.ProtoRawDatagram,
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

func TestUDPForward_RegistrationAndDraft202012Schema(t *testing.T) {
	reg := registry.Default()
	for _, typ := range []string{udpforward.TypeUDPExport, udpforward.TypeUDPImport} {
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

	svcSpecs := reg.ByCategory(contract.CategoryService)
	inputs := make([]schema.PluginSchemaInput, 0, len(svcSpecs))
	for _, spec := range svcSpecs {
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

	specExp, _ := reg.Lookup(udpforward.TypeUDPExport)
	defExp := specExp.NewConfig().(*udpforward.UDPExportConfig)
	if defExp.IdleTimeout.AsDuration() != 60*time.Second || defExp.Kind != "udp.forward" {
		t.Fatalf("unexpected export defaults: %+v", defExp)
	}
	specImp, _ := reg.Lookup(udpforward.TypeUDPImport)
	defImp := specImp.NewConfig().(*udpforward.UDPImportConfig)
	if defImp.IdleTimeout.AsDuration() != 60*time.Second || !defImp.WaitForCatalog {
		t.Fatalf("unexpected import defaults: %+v", defImp)
	}

	validDoc := []byte(`{
		"schema_version": "cwm.config/v1",
		"kind": "profile",
		"networks": [{
			"id": "net1",
			"auth": {"type": "auth.mock", "config": {}},
			"services": [
				{
					"id": "uexp",
					"service": {
						"type": "service.udp_export",
						"config": {"service_id": "game-udp", "target": "127.0.0.1:19132"}
					}
				},
				{
					"id": "uimp",
					"service": {
						"type": "service.udp_import",
						"config": {"service_id": "game-udp", "listen": "127.0.0.1:0"}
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

	if err := (&udpforward.UDPExportConfig{ServiceID: "ok", Target: "127.0.0.1:0"}).Validate(); err == nil {
		t.Fatal("expected Validate error for port 0 target")
	}
	if err := (&udpforward.UDPImportConfig{ServiceID: "ok", Listen: "127.0.0.1:0", IdleTimeout: -1}).Validate(); err == nil {
		t.Fatal("expected Validate error for negative idle_timeout")
	}
	var _ = multipath.PluginType
	var _ = hysteresis.PluginType
}

func TestUDPForward_DatagramRoundtripMultipleClients(t *testing.T) {
	// Start UDP echo target server.
	echoPC, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echoPC.Close()

	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := echoPC.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			resp := append([]byte("echo:"), buf[:n]...)
			_, _ = echoPC.WriteToUDPAddrPort(resp, addr)
		}
	}()

	catA := runtime.NewServiceCatalog()
	catB := runtime.NewServiceCatalog()
	hostA, hostB, cleanup := setupMuxPair(t, catA, catB)
	defer cleanup()

	exp := udpforward.NewExport()
	if err := exp.Provision(contract.ProvisionContext{InstanceID: "udp-exp"}, &udpforward.UDPExportConfig{
		ServiceID:   "udp-echo",
		Target:      echoPC.LocalAddr().String(),
		IdleTimeout: schema.Duration(10 * time.Second),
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

	desc, ok := catA.Lookup(hostA.Local().NodeID, "udp-echo")
	if !ok {
		t.Fatal("published udp service not found in catA")
	}
	if desc.Delivery != model.DeliveryUnreliableMessage || len(desc.AcceptedProtos) != 1 || desc.AcceptedProtos[0] != model.ProtoRawDatagram {
		t.Fatalf("unexpected service descriptor: %+v", desc)
	}

	// Copy to consumer catalog.
	catB.Upsert(desc)

	imp := udpforward.NewImport()
	if err := imp.Provision(contract.ProvisionContext{InstanceID: "udp-imp"}, &udpforward.UDPImportConfig{
		ServiceID:      "udp-echo",
		Listen:         "127.0.0.1:0",
		IdleTimeout:    schema.Duration(10 * time.Second),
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
		t.Fatal("expected udp_import to listen synchronously when service already in catalog")
	}
	ann := hostB.Announced()
	if len(ann) != 1 || ann[0].Transport != "udp" || ann[0].Value != imp.Addr().String() {
		t.Fatalf("unexpected announced endpoints: %+v", ann)
	}

	// Two distinct UDP clients sending multiple datagrams each.
	for clientIdx := 0; clientIdx < 2; clientIdx++ {
		c, err := net.Dial("udp", imp.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()

		for pktIdx := 0; pktIdx < 3; pktIdx++ {
			msg := fmt.Sprintf("client-%d-pkt-%d", clientIdx, pktIdx)
			if _, err := c.Write([]byte(msg)); err != nil {
				t.Fatal(err)
			}
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 256)
			n, err := c.Read(buf)
			if err != nil {
				t.Fatalf("client %d pkt %d read failed: %v", clientIdx, pktIdx, err)
			}
			want := "echo:" + msg
			if string(buf[:n]) != want {
				t.Fatalf("got %q, want %q", string(buf[:n]), want)
			}
		}
	}
}

type mockDgramChannel struct {
	id        model.ChannelID
	inCh      chan contract.Envelope
	outCh     chan contract.Envelope
	resetCh   chan uint32
	closed    chan struct{}
	closeOnce sync.Once
}

func newMockDgramChannel(id model.ChannelID) *mockDgramChannel {
	return &mockDgramChannel{
		id:      id,
		inCh:    make(chan contract.Envelope, 16),
		outCh:   make(chan contract.Envelope, 16),
		resetCh: make(chan uint32, 4),
		closed:  make(chan struct{}),
	}
}

func (m *mockDgramChannel) ID() model.ChannelID            { return m.id }
func (m *mockDgramChannel) Spec() contract.ChannelOpenSpec { return contract.ChannelOpenSpec{Delivery: model.DeliveryUnreliableMessage, PayloadProto: model.ProtoRawDatagram} }
func (m *mockDgramChannel) Peer() model.PeerIdentity       { return model.PeerIdentity{NodeID: "n_peer"} }
func (m *mockDgramChannel) AsStream() (contract.HalfClosableStream, error) {
	return nil, contract.ErrStreamNotSupported
}

func (m *mockDgramChannel) SendEnvelope(ctx context.Context, env contract.Envelope) error {
	select {
	case <-m.closed:
		if env.Payload != nil {
			env.Payload.Release()
		}
		return contract.ErrClosed
	case <-ctx.Done():
		if env.Payload != nil {
			env.Payload.Release()
		}
		return ctx.Err()
	case m.outCh <- env:
		return nil
	}
}

func (m *mockDgramChannel) RecvEnvelope(ctx context.Context) (contract.Envelope, error) {
	select {
	case <-m.closed:
		return contract.Envelope{}, contract.ErrClosed
	case <-ctx.Done():
		return contract.Envelope{}, ctx.Err()
	case env, ok := <-m.inCh:
		if !ok {
			return contract.Envelope{}, contract.ErrClosed
		}
		return env, nil
	}
}

func (m *mockDgramChannel) Reset(code uint32) error {
	select {
	case m.resetCh <- code:
	default:
	}
	return m.Close()
}

func (m *mockDgramChannel) Close() error {
	m.closeOnce.Do(func() {
		close(m.closed)
		for {
			select {
			case env := <-m.inCh:
				if env.Payload != nil {
					env.Payload.Release()
				}
			default:
				return
			}
		}
	})
	return nil
}

type mockIdleHost struct {
	contract.NetworkHost
	catalog   *runtime.ServiceCatalog
	exportH   contract.InboundServiceHandler
	openMu    sync.Mutex
	opened    []*mockDgramChannel
	openCount atomic.Int32
}

func (h *mockIdleHost) Local() model.PeerIdentity { return model.PeerIdentity{NodeID: "n_self"} }
func (h *mockIdleHost) AnnounceLocalEndpoint(string, model.EndpointDesc) {}
func (h *mockIdleHost) WatchServices(f contract.ServiceFilter) (<-chan contract.ServiceCatalogEvent, func()) {
	return h.catalog.Watch(f)
}
func (h *mockIdleHost) PublishService(desc model.ServiceDescriptor, codecs []contract.ProtocolCodecPlugin, handler contract.InboundServiceHandler) (func(), error) {
	h.exportH = handler
	return func() {}, nil
}
func (h *mockIdleHost) OpenServiceChannel(ctx context.Context, req contract.OpenServiceRequest) (contract.Channel, error) {
	id := model.ChannelID(h.openCount.Add(1))
	ch := newMockDgramChannel(id)
	h.openMu.Lock()
	h.opened = append(h.opened, ch)
	h.openMu.Unlock()
	return ch, nil
}

func TestUDPImport_IdleTimeoutResetsWithCode4AndReopens(t *testing.T) {
	cat := runtime.NewServiceCatalog()
	cat.Upsert(model.ServiceDescriptor{
		ServiceID:      "udp-idle",
		OwnerNode:      "n_owner",
		Kind:           "udp.forward",
		Delivery:       model.DeliveryUnreliableMessage,
		AcceptedProtos: []string{model.ProtoRawDatagram},
		Version:        1,
	})
	h := &mockIdleHost{catalog: cat}

	imp := udpforward.NewImport()
	if err := imp.Provision(contract.ProvisionContext{InstanceID: "imp"}, &udpforward.UDPImportConfig{
		ServiceID:      "udp-idle",
		Listen:         "127.0.0.1:0",
		IdleTimeout:    schema.Duration(100 * time.Millisecond),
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
	defer imp.Stop(context.Background())

	c, err := net.Dial("udp", imp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	if _, err := c.Write([]byte("hello-1")); err != nil {
		t.Fatal(err)
	}

	// Wait for first channel to receive the packet.
	deadline := time.Now().Add(2 * time.Second)
	for h.openCount.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	h.openMu.Lock()
	ch1 := h.opened[0]
	h.openMu.Unlock()

	select {
	case env := <-ch1.outCh:
		if string(env.Payload.Bytes()) != "hello-1" {
			t.Fatalf("got %q, want hello-1", env.Payload.Bytes())
		}
		env.Payload.Release()
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for datagram on ch1")
	}

	// Go idle -> must reset(4).
	select {
	case code := <-ch1.resetCh:
		if code != 4 {
			t.Fatalf("idle reset code = %d, want 4", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for idle reset(4) on udp_import")
	}

	// Allow cleanup to remove client session from map, then send again -> opens channel #2.
	time.Sleep(30 * time.Millisecond)
	if _, err := c.Write([]byte("hello-2")); err != nil {
		t.Fatal(err)
	}

	deadline = time.Now().Add(2 * time.Second)
	for h.openCount.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if h.openCount.Load() < 2 {
		t.Fatalf("expected second channel to open after idle eviction, openCount=%d", h.openCount.Load())
	}
	h.openMu.Lock()
	ch2 := h.opened[1]
	h.openMu.Unlock()
	select {
	case env := <-ch2.outCh:
		if string(env.Payload.Bytes()) != "hello-2" {
			t.Fatalf("got %q, want hello-2", env.Payload.Bytes())
		}
		env.Payload.Release()
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for datagram on ch2")
	}
}

func TestUDPExport_IdleTimeoutResetsWithCode4AndBadTargetResets5(t *testing.T) {
	echoPC, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echoPC.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := echoPC.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = echoPC.WriteToUDPAddrPort(buf[:n], addr)
		}
	}()

	h := &mockIdleHost{catalog: runtime.NewServiceCatalog()}
	exp := udpforward.NewExport()
	if err := exp.Provision(contract.ProvisionContext{InstanceID: "exp"}, &udpforward.UDPExportConfig{
		ServiceID:   "udp-exp-idle",
		Target:      echoPC.LocalAddr().String(),
		IdleTimeout: schema.Duration(100 * time.Millisecond),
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

	ch := newMockDgramChannel(1)
	go h.exportH(context.Background(), ch)

	p := model.AcquireBuffer(4)
	copy(p.Bytes(), "ping")
	ch.inCh <- contract.Envelope{Proto: model.ProtoRawDatagram, Payload: p}

	select {
	case env := <-ch.outCh:
		if string(env.Payload.Bytes()) != "ping" {
			t.Fatalf("got %q, want ping", env.Payload.Bytes())
		}
		env.Payload.Release()
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for echo from udp_export")
	}

	select {
	case code := <-ch.resetCh:
		if code != 4 {
			t.Fatalf("udp_export idle reset code = %d, want 4", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for udp_export idle reset(4)")
	}

	// Unresolvable target resets with 5.
	expBad := udpforward.NewExport()
	if err := expBad.Provision(contract.ProvisionContext{InstanceID: "exp-bad"}, &udpforward.UDPExportConfig{
		ServiceID:   "udp-exp-bad",
		Target:      "nonexistent.invalid:9999",
		IdleTimeout: schema.Duration(time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	hBad := &mockIdleHost{catalog: runtime.NewServiceCatalog()}
	expBad.BindNetworkHost(hBad)
	if err := expBad.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer expBad.Stop(context.Background())

	chBad := newMockDgramChannel(2)
	hBad.exportH(context.Background(), chBad)
	select {
	case code := <-chBad.resetCh:
		if code != 5 {
			t.Fatalf("bad target reset code = %d, want 5", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for reset(5) on unresolvable target")
	}
}

func TestUDPImport_WaitForCatalogSingleListenAndStop(t *testing.T) {
	cat := runtime.NewServiceCatalog()
	h := &testServiceHost{
		local:   model.PeerIdentity{NodeID: "n_consumer"},
		catalog: cat,
	}

	imp := udpforward.NewImport()
	if err := imp.Provision(contract.ProvisionContext{InstanceID: "uimp"}, &udpforward.UDPImportConfig{
		ServiceID:      "delayed-udp",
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

	time.Sleep(30 * time.Millisecond)
	if imp.Addr() != nil {
		t.Fatalf("expected nil Addr before service appears, got %v", imp.Addr())
	}

	cat.Upsert(model.ServiceDescriptor{
		ServiceID:      "delayed-udp",
		OwnerNode:      "n_owner",
		Kind:           "udp.forward",
		Delivery:       model.DeliveryUnreliableMessage,
		AcceptedProtos: []string{model.ProtoRawDatagram},
		Version:        1,
	})

	deadline := time.Now().Add(2 * time.Second)
	for imp.Addr() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	firstAddr := imp.Addr()
	if firstAddr == nil {
		t.Fatal("udp_import did not start listening after catalog update")
	}

	// Second catalog update must not re-listen.
	cat.Upsert(model.ServiceDescriptor{
		ServiceID:      "delayed-udp",
		OwnerNode:      "n_owner",
		Kind:           "udp.forward",
		Delivery:       model.DeliveryUnreliableMessage,
		AcceptedProtos: []string{model.ProtoRawDatagram},
		Version:        2,
	})
	time.Sleep(40 * time.Millisecond)
	if imp.Addr().String() != firstAddr.String() {
		t.Fatalf("addr changed from %s to %s", firstAddr, imp.Addr())
	}
	if len(h.Announced()) != 1 {
		t.Fatalf("expected 1 AnnounceLocalEndpoint call, got %d", len(h.Announced()))
	}

	if err := imp.Stop(context.Background()); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	if err := imp.Stop(context.Background()); err != nil {
		t.Fatalf("second Stop failed: %v", err)
	}
}

func TestUDPForward_ExportAcceptChannelVsStopRace(t *testing.T) {
	echoPC, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echoPC.Close()

	for i := 0; i < 40; i++ {
		h := &mockIdleHost{catalog: runtime.NewServiceCatalog()}
		exp := udpforward.NewExport()
		if err := exp.Provision(contract.ProvisionContext{InstanceID: "uexp-race"}, &udpforward.UDPExportConfig{
			ServiceID:   "race-udp",
			Target:      echoPC.LocalAddr().String(),
			IdleTimeout: schema.Duration(time.Second),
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
			go func(id int) {
				defer wg.Done()
				h.exportH(context.Background(), newMockDgramChannel(model.ChannelID(id+1)))
			}(g)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = exp.Stop(context.Background())
		}()
		wg.Wait()
	}
}
