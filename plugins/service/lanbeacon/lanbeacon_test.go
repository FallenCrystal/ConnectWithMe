package lanbeacon_test

import (
	"bytes"
	"context"
	"encoding/binary"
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
	"ConnectWithMe/plugins/service/lanbeacon"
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

type testServiceHost struct {
	contract.NetworkHost
	local     model.PeerIdentity
	catalog   *runtime.ServiceCatalog
	mux       contract.SessionMuxPlugin
	annMu     sync.Mutex
	announced map[string]model.EndpointDesc
	revoked   []string
}

func (h *testServiceHost) NetworkID() model.NetworkID { return "test-lanbeacon" }
func (h *testServiceHost) Local() model.PeerIdentity  { return h.local }

func (h *testServiceHost) AnnounceLocalEndpoint(name string, ep model.EndpointDesc) {
	h.annMu.Lock()
	if h.announced == nil {
		h.announced = make(map[string]model.EndpointDesc)
	}
	h.announced[name] = ep
	h.annMu.Unlock()
}

func (h *testServiceHost) RevokeLocalEndpoint(name string) {
	h.annMu.Lock()
	delete(h.announced, name)
	h.revoked = append(h.revoked, name)
	h.annMu.Unlock()
}

func (h *testServiceHost) RevokedEndpoints() []string {
	h.annMu.Lock()
	defer h.annMu.Unlock()
	out := make([]string, len(h.revoked))
	copy(out, h.revoked)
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
	specMux, _ := registry.Default().Lookup("mux.multipath")
	specPath, _ := registry.Default().Lookup("path.quality_hysteresis")

	makeSide := func() (contract.SessionMuxPlugin, contract.PathPolicyPlugin) {
		muxInst := specMux.NewPlugin().(contract.SessionMuxPlugin)
		if err := muxInst.(contract.Provisioner).Provision(contract.ProvisionContext{Context: context.Background()}, specMux.NewConfig()); err != nil {
			t.Fatalf("provision mux: %v", err)
		}
		pathInst := specPath.NewPlugin().(contract.PathPolicyPlugin)
		if err := pathInst.(contract.Provisioner).Provision(contract.ProvisionContext{Context: context.Background()}, specPath.NewConfig()); err != nil {
			t.Fatalf("provision path: %v", err)
		}
		return muxInst, pathInst
	}

	muxClient, pathClient := makeSide()
	muxHost, pathHost := makeSide()

	peerHost := model.PeerIdentity{NodeID: "n_host_room", DisplayName: "Host"}
	peerClient := model.PeerIdentity{NodeID: "n_client_lan", DisplayName: "Client"}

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

func TestLANBeacon_RegistrationAndSchema(t *testing.T) {
	spec, ok := registry.Default().Lookup(lanbeacon.TypeLANBeacon)
	if !ok {
		t.Fatalf("%s not registered", lanbeacon.TypeLANBeacon)
	}
	if spec.Category != contract.CategoryService {
		t.Fatalf("expected category service, got %q", spec.Category)
	}
	if spec.RequiresPrivilege {
		t.Fatal("lan_beacon must not require privilege")
	}

	if err := schema.ValidateStructTags(spec.NewConfig()); err != nil {
		t.Fatalf("ValidateStructTags: %v", err)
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
		t.Fatalf("GenerateSchemas: %v", err)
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

	raw := `{
		"service_prefix": "room-",
		"kind": "tcp.forward",
		"metadata_match": {"game": "sandbox"},
		"bind_address": "127.0.0.1:0",
		"beacon_target": "224.0.2.60:4445",
		"beacon_interval": "1.5s",
		"payload_template": "[MOTD]{{meta.motd:-LAN Room}} ({{owner_node}})[/MOTD][AD]{{port}}[/AD]"
	}`
	cfg := spec.NewConfig().(*lanbeacon.Config)
	if err := json.Unmarshal([]byte(raw), cfg); err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestLANBeacon_ConfigValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		cfg  lanbeacon.Config
	}{
		{
			name: "missing both templates",
			cfg:  lanbeacon.Config{BeaconTarget: "127.0.0.1:4445"},
		},
		{
			name: "both templates set",
			cfg: lanbeacon.Config{
				BeaconTarget:       "127.0.0.1:4445",
				PayloadTemplate:    "PORT={{port}}",
				PayloadHexTemplate: "aa {{port_u16be}}",
			},
		},
		{
			name: "invalid hex template variable",
			cfg: lanbeacon.Config{
				BeaconTarget:       "127.0.0.1:4445",
				PayloadHexTemplate: "dead {{does_not_exist}}",
			},
		},
		{
			name: "invalid hex literal",
			cfg: lanbeacon.Config{
				BeaconTarget:       "127.0.0.1:4445",
				PayloadHexTemplate: "zz {{port_u16be}}",
			},
		},
		{
			name: "missing beacon_target",
			cfg: lanbeacon.Config{
				PayloadTemplate: "{{port}}",
			},
		},
		{
			name: "invalid listen_protocol",
			cfg: lanbeacon.Config{
				ListenProtocol:  "sctp",
				BeaconTarget:    "127.0.0.1:4445",
				PayloadTemplate: "{{port}}",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); err == nil {
				t.Fatalf("expected error for %q", tc.name)
			}
		})
	}
}

func TestLANBeacon_WatchBindBeaconForwardAndRevokeTCP(t *testing.T) {
	hostSide, clientSide, cleanupMux := setupMuxPair(t)
	defer cleanupMux()

	// Listen for UDP LAN beacons on loopback.
	recvAddr, _ := net.ResolveUDPAddr("udp4", "127.0.0.1:0")
	beaconRx, err := net.ListenUDP("udp4", recvAddr)
	if err != nil {
		t.Fatalf("listen beacon rx: %v", err)
	}
	defer func() { _ = beaconRx.Close() }()

	// Provision and start lan_beacon on clientSide filtering by prefix + metadata_match.
	p := lanbeacon.New()
	cfg := &lanbeacon.Config{
		ServicePrefix:   "room-",
		Kind:            "tcp.forward",
		MetadataMatch:   map[string]string{"discoverable": "true"},
		BindAddress:     "127.0.0.1:0",
		BeaconTarget:    beaconRx.LocalAddr().String(),
		BeaconInterval:  schema.Duration(60 * time.Millisecond),
		PayloadTemplate: "[SVC]{{service_id}}[/SVC][OWNER]{{owner_node}}[/OWNER][TITLE]{{meta.title:-Untitled}}[/TITLE][PORT]{{port}}[/PORT]",
	}
	if err := p.Provision(contract.ProvisionContext{Context: context.Background()}, cfg); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	p.BindNetworkHost(clientSide)
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = p.Stop(context.Background()) }()

	// Publish a NON-matching service (metadata mismatch) and verify it does NOT create a binding.
	unpubIgnored, err := hostSide.PublishService(model.ServiceDescriptor{
		ServiceID:      "room-hidden",
		Kind:           "tcp.forward",
		Delivery:       model.DeliveryReliableOrdered,
		AcceptedProtos: []string{model.ProtoRawBytes},
		Metadata:       map[string]any{"discoverable": "false"},
	}, nil, func(_ context.Context, ch contract.Channel) { _ = ch.Close() })
	if err != nil {
		t.Fatalf("publish ignored service: %v", err)
	}
	defer unpubIgnored()

	time.Sleep(100 * time.Millisecond)
	if bindings := p.ActiveBindings(); len(bindings) != 0 {
		t.Fatalf("expected 0 bindings for non-matching service, got %+v", bindings)
	}

	// Publish matching TCP echo service on hostSide.
	unpubMatch, err := hostSide.PublishService(model.ServiceDescriptor{
		ServiceID:      "room-alpha",
		Kind:           "tcp.forward",
		Delivery:       model.DeliveryReliableOrdered,
		AcceptedProtos: []string{model.ProtoRawBytes},
		Metadata:       map[string]any{"discoverable": "true", "title": "Alpha World"},
		Version:        1,
	}, nil, func(_ context.Context, ch contract.Channel) {
		defer func() { _ = ch.Close() }()
		stream, err := ch.AsStream()
		if err != nil {
			return
		}
		data, err := io.ReadAll(stream)
		if err != nil {
			return
		}
		_, _ = stream.Write(append([]byte("ECHO:"), data...))
		_ = stream.CloseWrite()
	})
	if err != nil {
		t.Fatalf("publish matching service: %v", err)
	}

	// 1. Read emitted UDP beacon and extract dynamically advertised local port.
	_ = beaconRx.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := beaconRx.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("read UDP beacon: %v", err)
	}
	payload := string(buf[:n])
	if !strings.Contains(payload, "[SVC]room-alpha[/SVC]") {
		t.Fatalf("beacon missing service_id: %q", payload)
	}
	if !strings.Contains(payload, "[OWNER]n_host_room[/OWNER]") {
		t.Fatalf("beacon missing owner_node: %q", payload)
	}
	if !strings.Contains(payload, "[TITLE]Alpha World[/TITLE]") {
		t.Fatalf("beacon missing metadata title: %q", payload)
	}
	_, portPart, ok := strings.Cut(payload, "[PORT]")
	if !ok {
		t.Fatalf("beacon missing [PORT]: %q", payload)
	}
	portStr, _, ok := strings.Cut(portPart, "[/PORT]")
	if !ok {
		t.Fatalf("beacon missing [/PORT]: %q", payload)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 {
		t.Fatalf("invalid advertised port %q in beacon %q", portStr, payload)
	}

	// 2. Connect a local TCP client directly to the port advertised in the UDP beacon!
	advertisedAddr := fmt.Sprintf("127.0.0.1:%d", port)
	conn, err := net.DialTimeout("tcp", advertisedAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial advertised local TCP port %s: %v", advertisedAddr, err)
	}
	if _, err := conn.Write([]byte("hello lan")); err != nil {
		t.Fatalf("write to advertised port: %v", err)
	}
	_ = conn.(*net.TCPConn).CloseWrite()
	resp, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("read from advertised port: %v", err)
	}
	if string(resp) != "ECHO:hello lan" {
		t.Fatalf("TCP response = %q, want ECHO:hello lan", string(resp))
	}

	// 3. Update service metadata and verify beacon payload updates dynamically without rebinding.
	_, err = hostSide.PublishService(model.ServiceDescriptor{
		ServiceID:      "room-alpha",
		Kind:           "tcp.forward",
		Delivery:       model.DeliveryReliableOrdered,
		AcceptedProtos: []string{model.ProtoRawBytes},
		Metadata:       map[string]any{"discoverable": "true", "title": "Updated World"},
		Version:        2,
	}, nil, func(_ context.Context, ch contract.Channel) { _ = ch.Close() })
	if err != nil {
		t.Fatalf("update service metadata: %v", err)
	}

	updatedSeen := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_ = beaconRx.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, _, err := beaconRx.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		if strings.Contains(string(buf[:n]), "[TITLE]Updated World[/TITLE]") &&
			strings.Contains(string(buf[:n]), fmt.Sprintf("[PORT]%d[/PORT]", port)) {
			updatedSeen = true
			break
		}
	}
	if !updatedSeen {
		t.Fatal("did not observe updated metadata in subsequent UDP beacons")
	}

	// 4. Revoke remote service -> verify beacon stops and local TCP listener closes!
	unpubMatch()

	waitUntil := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitUntil) {
		if len(p.ActiveBindings()) == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if len(p.ActiveBindings()) != 0 {
		t.Fatalf("expected 0 bindings after revocation, got %+v", p.ActiveBindings())
	}

	// Verify local port is actually closed.
	if c, err := net.DialTimeout("tcp", advertisedAddr, 200*time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatalf("expected local TCP listener %s to be closed after revocation", advertisedAddr)
	}

	// Drain any queued UDP beacon emitted right before revocation, then verify silence.
	for {
		_ = beaconRx.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if _, _, err := beaconRx.ReadFromUDP(buf); err != nil {
			break
		}
	}
	_ = beaconRx.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, _, err := beaconRx.ReadFromUDP(buf); err == nil {
		t.Fatalf("received unexpected beacon after revocation: %q", string(buf[:n]))
	}
	if revoked := clientSide.RevokedEndpoints(); len(revoked) == 0 {
		t.Fatal("expected RevokeLocalEndpoint to be called upon service revocation")
	}
}

func TestLANBeacon_HexTemplateAndUDPForwarding(t *testing.T) {
	hostSide, clientSide, cleanupMux := setupMuxPair(t)
	defer cleanupMux()

	recvAddr, _ := net.ResolveUDPAddr("udp4", "127.0.0.1:0")
	beaconRx, err := net.ListenUDP("udp4", recvAddr)
	if err != nil {
		t.Fatalf("listen beacon rx: %v", err)
	}
	defer func() { _ = beaconRx.Close() }()

	p := lanbeacon.New()
	cfg := &lanbeacon.Config{
		ServiceID:          "udp-room",
		BindAddress:        "127.0.0.1:0",
		BeaconTarget:       beaconRx.LocalAddr().String(),
		BeaconInterval:     schema.Duration(60 * time.Millisecond),
		UDPIdleTimeout:     schema.Duration(2 * time.Second),
		PayloadHexTemplate: "CAFE {{port_u16be}} {{meta_hex.tag:-DEF}}",
	}
	if err := p.Provision(contract.ProvisionContext{Context: context.Background()}, cfg); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	p.BindNetworkHost(clientSide)
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = p.Stop(context.Background()) }()

	// Publish remote UDP service on hostSide.
	unpub, err := hostSide.PublishService(model.ServiceDescriptor{
		ServiceID:      "udp-room",
		Kind:           "udp.forward",
		Delivery:       model.DeliveryUnreliableMessage,
		AcceptedProtos: []string{model.ProtoRawDatagram},
		Metadata:       map[string]any{"tag": "GO"},
		Version:        1,
	}, nil, func(_ context.Context, ch contract.Channel) {
		defer func() { _ = ch.Close() }()
		for {
			env, err := ch.RecvEnvelope(context.Background())
			if err != nil {
				return
			}
			in := append([]byte("UDP:"), env.Payload.Bytes()...)
			env.Payload.Release()
			out := model.AcquireBuffer(len(in))
			copy(out.Bytes(), in)
			if err := ch.SendEnvelope(context.Background(), contract.Envelope{
				Proto:   model.ProtoRawDatagram,
				Payload: out,
			}); err != nil {
				return
			}
		}
	})
	if err != nil {
		t.Fatalf("publish UDP service: %v", err)
	}
	defer unpub()

	// Receive binary hex beacon: [0xCA, 0xFE, port_hi, port_lo, 'G', 'O']
	_ = beaconRx.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 256)
	n, _, err := beaconRx.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("read binary beacon: %v", err)
	}
	pkt := buf[:n]
	if len(pkt) != 6 || pkt[0] != 0xCA || pkt[1] != 0xFE || !bytes.Equal(pkt[4:6], []byte("GO")) {
		t.Fatalf("unexpected binary beacon payload: %x", pkt)
	}
	port := int(binary.BigEndian.Uint16(pkt[2:4]))
	if port <= 0 {
		t.Fatalf("invalid binary beacon port: %d", port)
	}

	// Send UDP datagram to the dynamically bound local UDP port advertised in the beacon.
	targetUDP, _ := net.ResolveUDPAddr("udp4", fmt.Sprintf("127.0.0.1:%d", port))
	clientConn, err := net.DialUDP("udp4", nil, targetUDP)
	if err != nil {
		t.Fatalf("dial advertised UDP port: %v", err)
	}
	defer func() { _ = clientConn.Close() }()

	if _, err := clientConn.Write([]byte("ping-udp")); err != nil {
		t.Fatalf("write UDP datagram: %v", err)
	}
	_ = clientConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	rn, err := clientConn.Read(buf)
	if err != nil {
		t.Fatalf("read UDP reply: %v", err)
	}
	if string(buf[:rn]) != "UDP:ping-udp" {
		t.Fatalf("UDP reply = %q, want UDP:ping-udp", string(buf[:rn]))
	}

	// Verify Stop is idempotent.
	if err := p.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := p.Stop(context.Background()); err != nil {
		t.Fatalf("second Stop: %v", err)
	}
}

func TestLANBeacon_OversizedMetadataCapped(t *testing.T) {
	hostSide, clientSide, cleanupMux := setupMuxPair(t)
	defer cleanupMux()

	recvAddr, _ := net.ResolveUDPAddr("udp4", "127.0.0.1:0")
	beaconRx, err := net.ListenUDP("udp4", recvAddr)
	if err != nil {
		t.Fatalf("listen beacon rx: %v", err)
	}
	defer func() { _ = beaconRx.Close() }()

	p := lanbeacon.New()
	cfg := &lanbeacon.Config{
		ServiceID:       "capped-room",
		BindAddress:     "127.0.0.1:0",
		BeaconTarget:    beaconRx.LocalAddr().String(),
		BeaconInterval:  schema.Duration(50 * time.Millisecond),
		MaxBeaconBytes:  128,
		PayloadTemplate: "PORT={{port}} MOTD={{meta.motd}}",
	}
	if err := p.Provision(contract.ProvisionContext{Context: context.Background()}, cfg); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	p.BindNetworkHost(clientSide)
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = p.Stop(context.Background()) }()

	// Publish service with huge untrusted metadata (32 KiB) -> must NOT emit oversized beacon!
	unpub, err := hostSide.PublishService(model.ServiceDescriptor{
		ServiceID:      "capped-room",
		Kind:           "tcp.forward",
		Delivery:       model.DeliveryReliableOrdered,
		AcceptedProtos: []string{model.ProtoRawBytes},
		Metadata:       map[string]any{"motd": strings.Repeat("Z", 32*1024)},
		Version:        1,
	}, nil, func(_ context.Context, ch contract.Channel) { _ = ch.Close() })
	if err != nil {
		t.Fatalf("publish oversized metadata service: %v", err)
	}
	defer unpub()

	buf := make([]byte, 4096)
	_ = beaconRx.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, _, err := beaconRx.ReadFromUDP(buf); err == nil {
		t.Fatalf("expected oversized beacon to be suppressed, but received %d bytes", n)
	}

	// Update metadata to fit within max_beacon_bytes -> beacon must now emit cleanly!
	_, err = hostSide.PublishService(model.ServiceDescriptor{
		ServiceID:      "capped-room",
		Kind:           "tcp.forward",
		Delivery:       model.DeliveryReliableOrdered,
		AcceptedProtos: []string{model.ProtoRawBytes},
		Metadata:       map[string]any{"motd": "small-ok"},
		Version:        2,
	}, nil, func(_ context.Context, ch contract.Channel) { _ = ch.Close() })
	if err != nil {
		t.Fatalf("publish small metadata update: %v", err)
	}

	_ = beaconRx.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := beaconRx.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("expected valid beacon after metadata shrunk: %v", err)
	}
	if !strings.Contains(string(buf[:n]), "MOTD=small-ok") {
		t.Fatalf("unexpected beacon payload: %q", string(buf[:n]))
	}
}

func TestLANBeacon_UDPClientCapEnforced(t *testing.T) {
	hostSide, clientSide, cleanupMux := setupMuxPair(t)
	defer cleanupMux()

	recvAddr, _ := net.ResolveUDPAddr("udp4", "127.0.0.1:0")
	beaconRx, err := net.ListenUDP("udp4", recvAddr)
	if err != nil {
		t.Fatalf("listen beacon rx: %v", err)
	}
	defer func() { _ = beaconRx.Close() }()

	var openCountMu sync.Mutex
	openCount := 0
	unpub, err := hostSide.PublishService(model.ServiceDescriptor{
		ServiceID:      "udp-capped",
		Kind:           "udp.forward",
		Delivery:       model.DeliveryUnreliableMessage,
		AcceptedProtos: []string{model.ProtoRawDatagram},
		Version:        1,
	}, nil, func(_ context.Context, ch contract.Channel) {
		openCountMu.Lock()
		openCount++
		openCountMu.Unlock()
		defer func() { _ = ch.Close() }()
		for {
			env, err := ch.RecvEnvelope(context.Background())
			if err != nil {
				return
			}
			out := model.AcquireBuffer(env.Payload.Len())
			copy(out.Bytes(), env.Payload.Bytes())
			env.Payload.Release()
			if err := ch.SendEnvelope(context.Background(), contract.Envelope{
				Proto:   model.ProtoRawDatagram,
				Payload: out,
			}); err != nil {
				return
			}
		}
	})
	if err != nil {
		t.Fatalf("publish udp-capped: %v", err)
	}
	defer unpub()

	p := lanbeacon.New()
	cfg := &lanbeacon.Config{
		ServiceID:       "udp-capped",
		BindAddress:     "127.0.0.1:0",
		BeaconTarget:    beaconRx.LocalAddr().String(),
		BeaconInterval:  schema.Duration(50 * time.Millisecond),
		UDPIdleTimeout:  schema.Duration(10 * time.Second),
		MaxUDPClients:   2,
		PayloadTemplate: "{{port}}",
	}
	if err := p.Provision(contract.ProvisionContext{Context: context.Background()}, cfg); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	p.BindNetworkHost(clientSide)
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = p.Stop(context.Background()) }()

	buf := make([]byte, 256)
	_ = beaconRx.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := beaconRx.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("read beacon: %v", err)
	}
	port, err := strconv.Atoi(strings.TrimSpace(string(buf[:n])))
	if err != nil || port <= 0 {
		t.Fatalf("invalid beacon port: %q", string(buf[:n]))
	}
	targetUDP, _ := net.ResolveUDPAddr("udp4", fmt.Sprintf("127.0.0.1:%d", port))

	// First 2 distinct UDP clients must succeed.
	var conns []*net.UDPConn
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	for i := 0; i < 2; i++ {
		c, err := net.DialUDP("udp4", nil, targetUDP)
		if err != nil {
			t.Fatalf("dial client %d: %v", i, err)
		}
		conns = append(conns, c)
		msg := fmt.Sprintf("client-%d", i)
		if _, err := c.Write([]byte(msg)); err != nil {
			t.Fatalf("write client %d: %v", i, err)
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		rn, err := c.Read(buf)
		if err != nil {
			t.Fatalf("read client %d reply: %v", i, err)
		}
		if string(buf[:rn]) != msg {
			t.Fatalf("client %d reply = %q, want %q", i, string(buf[:rn]), msg)
		}
	}

	// Clients 3, 4, 5 exceed max_udp_clients=2 and must be dropped without opening new channels!
	for i := 2; i < 5; i++ {
		c, err := net.DialUDP("udp4", nil, targetUDP)
		if err != nil {
			t.Fatalf("dial excess client %d: %v", i, err)
		}
		conns = append(conns, c)
		_, _ = c.Write([]byte("dropped"))
	}
	time.Sleep(150 * time.Millisecond)

	openCountMu.Lock()
	gotOpens := openCount
	openCountMu.Unlock()
	if gotOpens > 2 {
		t.Fatalf("UDP client cap violated: opened %d channels, max_udp_clients=2", gotOpens)
	}
}

func TestLANBeacon_StartEntryAndStopRaceStress(t *testing.T) {
	recvAddr, _ := net.ResolveUDPAddr("udp4", "127.0.0.1:0")
	beaconRx, err := net.ListenUDP("udp4", recvAddr)
	if err != nil {
		t.Fatalf("listen beacon rx: %v", err)
	}
	defer func() { _ = beaconRx.Close() }()

	for iter := 0; iter < 20; iter++ {
		cat := runtime.NewServiceCatalog()
		host := &testServiceHost{
			local:   model.PeerIdentity{NodeID: "n_client"},
			catalog: cat,
		}
		p := lanbeacon.New()
		cfg := &lanbeacon.Config{
			ServicePrefix:   "stress-",
			BindAddress:     "127.0.0.1:0",
			BeaconTarget:    beaconRx.LocalAddr().String(),
			BeaconInterval:  schema.Duration(20 * time.Millisecond),
			PayloadTemplate: "{{service_id}}:{{port}}",
		}
		if err := p.Provision(contract.ProvisionContext{Context: context.Background()}, cfg); err != nil {
			t.Fatalf("Provision: %v", err)
		}
		p.BindNetworkHost(host)
		if err := p.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}

		// Concurrently publish/update/remove services while calling Stop!
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				id := model.ServiceID(fmt.Sprintf("stress-%d", i))
				cat.Upsert(model.ServiceDescriptor{
					ServiceID:      id,
					OwnerNode:      "n_remote",
					Kind:           "tcp.forward",
					Delivery:       model.DeliveryReliableOrdered,
					AcceptedProtos: []string{model.ProtoRawBytes},
					Version:        uint64(i + 1),
				})
				if i%2 == 0 {
					cat.Remove("n_remote", id)
				}
			}
		}()
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(iter%5) * time.Millisecond)
			_ = p.Stop(context.Background())
		}()
		wg.Wait()

		// After Stop completes, no announced endpoints should remain un-revoked.
		host.annMu.Lock()
		remaining := len(host.announced)
		host.annMu.Unlock()
		if remaining != 0 {
			t.Fatalf("iter %d: %d local endpoints remained announced after Stop", iter, remaining)
		}
	}
}
