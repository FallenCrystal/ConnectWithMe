package runtime_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
	noiseauth "ConnectWithMe/plugins/auth/noise"
	"ConnectWithMe/templates"

	_ "ConnectWithMe/plugins/standard"
)

type syncLogBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func loadConfigForTest(t *testing.T, reg *registry.Registry, profilePath string) *config.LoadResult {
	t.Helper()
	if reg == nil {
		reg = registry.Default()
	}
	res, err := config.Load(config.LoadOptions{
		ProfilePath: profilePath,
		BuiltinFS:   templates.FS,
		Registry:    reg,
	})
	if err != nil {
		t.Fatalf("config.Load(%s): %v", profilePath, err)
	}
	return res
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for: %s", timeout, desc)
}

func startTCPEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func writeKeyForTest(t *testing.T, path, name string) (priv [32]byte, pub [32]byte, nodeID model.NodeID) {
	t.Helper()
	var err error
	priv, pub, err = noiseauth.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	if err := noiseauth.WriteKeyFile(path, name, priv); err != nil {
		t.Fatalf("WriteKeyFile: %v", err)
	}
	return priv, pub, noiseauth.DeriveNodeID(pub)
}

func assertNoDuplicateNetworkIDInJSONLogs(t *testing.T, jsonLines string) {
	t.Helper()
	for i, line := range strings.Split(strings.TrimSpace(jsonLines), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if cnt := strings.Count(line, `"network_id":`); cnt > 1 {
			t.Errorf("line %d has duplicate network_id (%d occurrences): %s", i+1, cnt, line)
		}
	}
}

// ============================================================================
// 1. BoundNetworkHost Logger + JSONConnectorDialer + LocalEndpointRevoker + PacketSocketWriter
// ============================================================================

type capProbePlugin struct {
	host contract.NetworkHost
}

func (p *capProbePlugin) Type() string                       { return "discovery.test_cap_probe" }
func (p *capProbePlugin) BindNetworkHost(h contract.NetworkHost) { p.host = h }
func (p *capProbePlugin) Start(context.Context) error        { return nil }
func (p *capProbePlugin) Stop(context.Context) error         { return nil }

func TestPhase6_BoundHostLoggerAndCapabilities(t *testing.T) {
	reg := registry.New()
	for _, spec := range registry.Default().All() {
		reg.Register(spec)
	}
	var probeInst *capProbePlugin
	reg.Register(contract.PluginSpec{
		Type:      "discovery.test_cap_probe",
		Category:  contract.CategoryDiscovery,
		NewConfig: func() any { return &struct{}{} },
		NewPlugin: func() contract.Plugin {
			probeInst = &capProbePlugin{}
			return probeInst
		},
	})

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "node.cwmkey")
	writeKeyForTest(t, keyPath, "capnode")

	profilePath := filepath.Join(dir, "cap.jsonc")
	if err := os.WriteFile(profilePath, []byte(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [
    {
      "id": "capnet",
      "auth": { "type": "auth.noise", "config": { "key_file": "./node.cwmkey" } },
      "packet_sockets": [
        { "id": "udp0", "bind": "127.0.0.1:0" }
      ],
      "discovery": [
        { "id": "probe_inst", "type": "discovery.test_cap_probe", "config": {} }
      ]
    }
  ]
}
`), 0o644); err != nil {
		t.Fatal(err)
	}

	var logBuf syncLogBuf
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	loadRes := loadConfigForTest(t, reg, profilePath)
	eng, err := runtime.NewEngine(loadRes, reg, runtime.WithLogger(logger))
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = eng.Stop(context.Background()) }()

	if probeInst == nil || probeInst.host == nil {
		t.Fatal("probe plugin was not bound to NetworkHost")
	}

	// 1. boundNetworkHost.Logger() must include network_id, plugin_type, plugin_id with no duplicate network_id.
	probeInst.host.Logger().Info("cap probe log check", "marker", "ok")
	logs := logBuf.String()
	assertNoDuplicateNetworkIDInJSONLogs(t, logs)

	foundProbeLog := false
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		if !strings.Contains(line, "cap probe log check") {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("parse log JSON: %v", err)
		}
		if rec["network_id"] == "capnet" &&
			rec["plugin_type"] == "discovery.test_cap_probe" &&
			rec["plugin_id"] == "probe_inst" {
			foundProbeLog = true
		}
	}
	if !foundProbeLog {
		t.Fatalf("boundNetworkHost.Logger() missing expected plugin_type/plugin_id/network_id:\n%s", logs)
	}

	// 2. LocalEndpointRevoker
	probeInst.host.AnnounceLocalEndpoint("dyn_ep", model.EndpointDesc{
		Kind:      model.EndpointKindIP,
		Value:     "127.0.0.1:4242",
		Transport: "tcp",
	})
	hasEndpoint := func(name string) bool {
		snap := eng.Snapshot()
		for _, n := range snap.Networks {
			for _, ep := range n.LocalEndpoints {
				if ep.Name == name {
					return true
				}
			}
		}
		return false
	}
	if !hasEndpoint("dyn_ep") {
		t.Fatal("expected dyn_ep in EngineSnapshot after AnnounceLocalEndpoint")
	}
	revoker, ok := probeInst.host.(contract.LocalEndpointRevoker)
	if !ok {
		t.Fatal("NetworkHost must implement contract.LocalEndpointRevoker")
	}
	revoker.RevokeLocalEndpoint("dyn_ep")
	if hasEndpoint("dyn_ep") {
		t.Fatal("dyn_ep should be removed after RevokeLocalEndpoint")
	}

	// 3. JSONConnectorDialer
	dialer, ok := probeInst.host.(contract.JSONConnectorDialer)
	if !ok {
		t.Fatal("NetworkHost must implement contract.JSONConnectorDialer")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	acceptedCh := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			acceptedCh <- c
		}
	}()

	specJSON := json.RawMessage(fmt.Sprintf(`{"address":%q}`, ln.Addr().String()))
	link, err := dialer.DialConnectorJSON(ctx, "transport.tcp", "n_target", specJSON, nil)
	if err != nil {
		t.Fatalf("DialConnectorJSON(transport.tcp): %v", err)
	}
	_ = link.Close()
	select {
	case c := <-acceptedCh:
		_ = c.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("TCP listener did not receive connection from DialConnectorJSON")
	}
	if _, err := dialer.DialConnectorJSON(ctx, "transport.nonexistent", "n_target", specJSON, nil); err == nil {
		t.Fatal("expected error for unknown handlerType")
	}
	if _, err := dialer.DialConnectorJSON(ctx, "transport.tcp", "n_target", json.RawMessage(`{invalid`), nil); err == nil {
		t.Fatal("expected error for invalid specJSON")
	}

	// 4. PacketSocketWriter on SharedPacketSocket
	sock, ok := probeInst.host.PacketSocket("udp0")
	if !ok {
		t.Fatal("expected packet_socket udp0")
	}
	writer, ok := sock.(contract.PacketSocketWriter)
	if !ok {
		t.Fatal("SharedPacketSocket must implement contract.PacketSocketWriter")
	}
	peerConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peerConn.Close()

	dstAddr, err := sock.ResolveAddr(model.EndpointDesc{
		Kind:      model.EndpointKindIP,
		Value:     peerConn.LocalAddr().String(),
		Transport: "udp",
	})
	if err != nil {
		t.Fatalf("ResolveAddr: %v", err)
	}
	wantPayload := []byte("hello-packet-socket-writer")
	n, err := writer.WriteTo(wantPayload, dstAddr)
	if err != nil || n != len(wantPayload) {
		t.Fatalf("WriteTo = (%d, %v), want (%d, nil)", n, err, len(wantPayload))
	}
	_ = peerConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	rn, _, err := peerConn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("peer ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:rn], wantPayload) {
		t.Fatalf("received %q, want %q", buf[:rn], wantPayload)
	}
}

// ============================================================================
// 2. Codec, Decorator (inbound/upstream/dial_profile), and Transport Starter/Stopper Lifecycle
// ============================================================================

type lifecycleTracker struct {
	mu     sync.Mutex
	events []string
}

func (l *lifecycleTracker) record(ev string) {
	l.mu.Lock()
	l.events = append(l.events, ev)
	l.mu.Unlock()
}

func (l *lifecycleTracker) count(prefix string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, ev := range l.events {
		if ev == prefix {
			n++
		}
	}
	return n
}

func (l *lifecycleTracker) indexOf(ev string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, e := range l.events {
		if e == ev {
			return i
		}
	}
	return -1
}

type lcCodecConfig struct {
	AssetPath schema.FilePath `json:"asset_path,omitempty" jsonschema:"description=test asset file path"`
	Tag       string          `json:"tag,omitempty" jsonschema:"description=test lifecycle tag"`
}

type lcCodec struct {
	tracker *lifecycleTracker
	cfg     lcCodecConfig
}

func (c *lcCodec) Type() string { return "codec.test_lc" }
func (c *lcCodec) Provision(_ contract.ProvisionContext, raw any) error {
	if v, ok := raw.(*lcCodecConfig); ok && v != nil {
		c.cfg = *v
	}
	return nil
}
func (c *lcCodec) Start(context.Context) error {
	c.tracker.record("codec.start:" + c.cfg.Tag)
	return nil
}
func (c *lcCodec) Stop(context.Context) error {
	c.tracker.record("codec.stop:" + c.cfg.Tag)
	return nil
}
func (c *lcCodec) Descriptor() contract.CodecDescriptor {
	return contract.CodecDescriptor{
		ExternalProto:    "raw.bytes",
		InternalProto:    "raw.bytes",
		RequiredDelivery: model.DeliveryReliableOrdered,
	}
}
func (c *lcCodec) WrapChannel(_ context.Context, ch contract.Channel, _ contract.CodecSide) (contract.Channel, error) {
	return ch, nil
}

type lcDecConfig struct {
	Tag string `json:"tag,omitempty" jsonschema:"description=test decorator lifecycle tag"`
}

type lcDecorator struct {
	tracker *lifecycleTracker
	cfg     lcDecConfig
}

func (d *lcDecorator) Type() string { return "decorator.test_lc" }
func (d *lcDecorator) Provision(_ contract.ProvisionContext, raw any) error {
	if v, ok := raw.(*lcDecConfig); ok && v != nil {
		d.cfg = *v
	}
	return nil
}
func (d *lcDecorator) Start(context.Context) error {
	d.tracker.record("dec.start:" + d.cfg.Tag)
	return nil
}
func (d *lcDecorator) Stop(context.Context) error {
	d.tracker.record("dec.stop:" + d.cfg.Tag)
	return nil
}
func (d *lcDecorator) Decorate(_ context.Context, link contract.RawLink) (contract.RawLink, error) {
	return link, nil
}

type lcSvcConfig struct {
	Tag string `json:"tag,omitempty" jsonschema:"description=test service lifecycle tag"`
}

type lcService struct {
	tracker *lifecycleTracker
	cfg     lcSvcConfig
}

func (s *lcService) Type() string { return "service.test_lc" }
func (s *lcService) Provision(_ contract.ProvisionContext, raw any) error {
	if v, ok := raw.(*lcSvcConfig); ok && v != nil {
		s.cfg = *v
	}
	return nil
}
func (s *lcService) Start(context.Context) error {
	s.tracker.record("svc.start:" + s.cfg.Tag)
	return nil
}
func (s *lcService) Stop(context.Context) error {
	s.tracker.record("svc.stop:" + s.cfg.Tag)
	return nil
}

func TestPhase6_CodecDecoratorLifecycleStartStopAndReload(t *testing.T) {
	tracker := &lifecycleTracker{}
	reg := registry.New()
	for _, spec := range registry.Default().All() {
		reg.Register(spec)
	}
	reg.Register(contract.PluginSpec{
		Type:      "codec.test_lc",
		Category:  contract.CategoryCodec,
		NewConfig: func() any { return &lcCodecConfig{} },
		NewPlugin: func() contract.Plugin { return &lcCodec{tracker: tracker} },
	})
	reg.Register(contract.PluginSpec{
		Type:      "decorator.test_lc",
		Category:  contract.CategoryDecorator,
		LinkKinds: contract.LinkKindStream | contract.LinkKindPacket,
		NewConfig: func() any { return &lcDecConfig{} },
		NewPlugin: func() contract.Plugin { return &lcDecorator{tracker: tracker} },
	})
	reg.Register(contract.PluginSpec{
		Type:      "service.test_lc",
		Category:  contract.CategoryService,
		NewConfig: func() any { return &lcSvcConfig{} },
		NewPlugin: func() contract.Plugin { return &lcService{tracker: tracker} },
	})

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "node.cwmkey")
	writeKeyForTest(t, keyPath, "lcnode")
	assetPath := filepath.Join(dir, "dummy.wasm")
	if err := os.WriteFile(assetPath, []byte("wasm"), 0o644); err != nil {
		t.Fatal(err)
	}

	profilePath := filepath.Join(dir, "lc.jsonc")
	writeProfile := func(consoleLevel, codecTag, inbDecTag, upDecTag, dpDecTag string) {
		content := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": { "console": { "level": %q } },
  "networks": [
    {
      "id": "main",
      "auth": { "type": "auth.noise", "config": { "key_file": "./node.cwmkey" } },
      "inbounds": [
        {
          "id": "in1",
          "transport": { "type": "transport.tcp", "config": { "listen": "127.0.0.1:0" } },
          "decorators": [
            { "type": "decorator.test_lc", "config": { "tag": %q } }
          ]
        }
      ],
      "upstreams": [
        {
          "id": "up1",
          "bootstrap_candidates": [
            {
              "id": "b1",
              "handler_type": "transport.tcp",
              "spec": { "address": "198.51.100.1:443" },
              "decorators": [
                { "type": "decorator.test_lc", "config": { "tag": %q } }
              ]
            }
          ]
        }
      ],
      "connection": {
        "candidate_policy": {
          "dial_profiles": [
            {
              "id": "dp1",
              "match_handler_types": ["transport.tcp"],
              "decorators": [
                { "type": "decorator.test_lc", "config": { "tag": %q } }
              ]
            }
          ]
        }
      },
      "services": [
        {
          "id": "svc1",
          "service": { "type": "service.test_lc", "config": { "tag": "s1" } },
          "codecs": [
            { "type": "codec.test_lc", "config": { "asset_path": "./dummy.wasm", "tag": %q } }
          ]
        }
      ]
    }
  ]
}
`, consoleLevel, inbDecTag, upDecTag, dpDecTag, codecTag)
		if err := os.WriteFile(profilePath, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	writeProfile("info", "c1", "inb1", "up1", "dp1")
	eng, err := runtime.NewEngine(loadConfigForTest(t, reg, profilePath), reg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Verify codec started BEFORE service, and all 3 decorator mounts started!
	if tracker.indexOf("codec.start:c1") < 0 || tracker.indexOf("svc.start:s1") < 0 {
		t.Fatalf("missing start events: %v", tracker.events)
	}
	if tracker.indexOf("codec.start:c1") > tracker.indexOf("svc.start:s1") {
		t.Fatalf("codec must start BEFORE service; events=%v", tracker.events)
	}
	for _, tag := range []string{"inb1", "up1", "dp1"} {
		if tracker.count("dec.start:"+tag) != 1 {
			t.Fatalf("expected dec.start:%s == 1, got events=%v", tag, tracker.events)
		}
	}

	// Unrelated reload (only console.level changes): non-Reloadable codec with FilePath & unchanged decorators MUST NOT be restarted!
	writeProfile("debug", "c1", "inb1", "up1", "dp1")
	if _, err := eng.Reload(ctx, loadConfigForTest(t, reg, profilePath), "api"); err != nil {
		t.Fatalf("unrelated Reload: %v", err)
	}
	if tracker.count("codec.stop:c1") != 0 || tracker.count("codec.start:c1") != 1 {
		t.Fatalf("non-Reloadable codec with FilePath was needlessly restarted on unrelated reload: %v", tracker.events)
	}
	for _, tag := range []string{"inb1", "up1", "dp1"} {
		if tracker.count("dec.stop:"+tag) != 0 {
			t.Fatalf("unchanged decorator %s was needlessly stopped: %v", tag, tracker.events)
		}
	}

	// Reload replacing codec and all 3 decorators -> old ones MUST be Stopped and new ones Started!
	writeProfile("debug", "c2", "inb2", "up2", "dp2")
	if _, err := eng.Reload(ctx, loadConfigForTest(t, reg, profilePath), "api"); err != nil {
		t.Fatalf("replacement Reload: %v", err)
	}
	for _, want := range []string{"codec.stop:c1", "codec.start:c2", "dec.stop:inb1", "dec.start:inb2", "dec.stop:up1", "dec.start:up2", "dec.stop:dp1", "dec.start:dp2"} {
		if tracker.count(want) != 1 {
			t.Fatalf("expected %s count == 1 after replacement reload; events=%v", want, tracker.events)
		}
	}

	// Engine Stop -> all v2 codecs & decorators stopped cleanly (zero leaks!).
	if err := eng.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	for _, want := range []string{"codec.stop:c2", "dec.stop:inb2", "dec.stop:up2", "dec.stop:dp2"} {
		if tracker.count(want) != 1 {
			t.Fatalf("expected %s count == 1 after engine Stop; events=%v", want, tracker.events)
		}
	}
	// s1 was started twice (initial + codec replacement) and stopped twice (replacement + engine Stop).
	if tracker.count("svc.start:s1") != 2 || tracker.count("svc.stop:s1") != 2 {
		t.Fatalf("expected svc.start:s1 == 2 and svc.stop:s1 == 2; events=%v", tracker.events)
	}
}

// ============================================================================
// 3. ConfigWatcher Unit Tests (Debounce, Atomic Rename, Revert-Skip, Update)
// ============================================================================

func TestPhase6_ConfigWatcher_Debounce_AtomicRename_Revert_Update(t *testing.T) {
	dir := t.TempDir()
	f1 := filepath.Join(dir, "profile.jsonc")
	f2 := filepath.Join(dir, "peers.jsonc")
	if err := os.WriteFile(f1, []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	w := runtime.NewConfigWatcher([]string{f1}, 35*time.Millisecond, 90*time.Millisecond, nil, func() {
		calls.Add(1)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.Start(ctx)
	defer w.Stop()

	// 1. Rapid back-to-back writes (including atomic rename!) coalesce into ONE callback.
	if err := os.WriteFile(f1, []byte("v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	time.Sleep(45 * time.Millisecond)
	tmp := filepath.Join(dir, "profile.jsonc.tmp")
	if err := os.WriteFile(tmp, []byte("v3-atomic"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, f1); err != nil {
		t.Fatal(err)
	}

	waitUntil(t, 2*time.Second, "coalesced watcher callback", func() bool {
		return calls.Load() >= 1
	})
	time.Sleep(150 * time.Millisecond)
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected rapid edits to coalesce into 1 callback, got %d", got)
	}

	// 2. Modify and revert before debounce elapses -> NO callback.
	if err := os.WriteFile(f1, []byte("temp-edit"), 0o644); err != nil {
		t.Fatal(err)
	}
	time.Sleep(45 * time.Millisecond)
	if err := os.WriteFile(f1, []byte("v3-atomic"), 0o644); err != nil {
		t.Fatal(err)
	}
	time.Sleep(220 * time.Millisecond)
	if got := calls.Load(); got != 1 {
		t.Fatalf("reverted edit should not trigger callback; got %d", got)
	}

	// 3. Update() adds f2 -> modifying f2 triggers callback.
	if err := os.WriteFile(f2, []byte("peers-v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	w.Update([]string{f1, f2}, 35*time.Millisecond, 70*time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	if err := os.WriteFile(f2, []byte("peers-v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 2*time.Second, "watcher callback on newly tracked f2", func() bool {
		return calls.Load() >= 2
	})
}

// ============================================================================
// 4. Suite 11: Immediate Peer Revocation + Zero-Drop Surviving Peer + Grant Purge + Zero Secret Logs
// ============================================================================

func TestPhase6_Suite11_ImmediatePeerRevocation_GrantPurge_ZeroDrop(t *testing.T) {
	dir := t.TempDir()

	hostPriv, hostPub, hostID := writeKeyForTest(t, filepath.Join(dir, "host.cwmkey"), "Host")
	_, pubA, idA := writeKeyForTest(t, filepath.Join(dir, "clientA.cwmkey"), "ClientA")
	_, pubB, idB := writeKeyForTest(t, filepath.Join(dir, "clientB.cwmkey"), "ClientB")

	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	peersPath := filepath.Join(dir, "peers.jsonc")
	writePeers := func(entries []noiseauth.PeerEntry) {
		raw, err := json.MarshalIndent(entries, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(peersPath, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writePeers([]noiseauth.PeerEntry{
		{Name: "ClientA", PublicKey: noiseauth.EncodeKey(pubA), PublishServices: []string{"svc_*"}},
		{Name: "ClientB", PublicKey: noiseauth.EncodeKey(pubB), PublishServices: []string{"svc_*"}},
	})

	hostProfile := filepath.Join(dir, "host.jsonc")
	hostConfigJSON := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": "./host.cwmkey",
          "authorized_peers_file": "./peers.jsonc",
          "share_roster": true
        }
      },
      "inbounds": [
        {
          "id": "tcp_in",
          "transport": { "type": "transport.tcp", "config": { "listen": "127.0.0.1:0" } }
        }
      ],
      "services": [
        {
          "id": "echo_export",
          "service": {
            "type": "service.tcp_export",
            "config": {
              "service_id": "echo",
              "target": %q
            }
          }
        }
      ]
    }
  ]
}
`, echoAddr)
	if err := os.WriteFile(hostProfile, []byte(hostConfigJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	var hostLogBuf syncLogBuf
	hostLogger := slog.New(slog.NewJSONHandler(&hostLogBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	hostEng, err := runtime.NewEngine(loadConfigForTest(t, nil, hostProfile), registry.Default(), runtime.WithLogger(hostLogger))
	if err != nil {
		t.Fatalf("host NewEngine: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := hostEng.Start(ctx); err != nil {
		t.Fatalf("host Start: %v", err)
	}
	defer func() { _ = hostEng.Stop(context.Background()) }()

	hostRT := hostEng.Networks["main"]
	hostListenAddr := firstInboundAddr(t, hostRT)

	makeClient := func(name, keyFile string, withEchoImport bool) *runtime.EngineRuntime {
		servicesJSON := `[]`
		if withEchoImport {
			servicesJSON = `[
        {
          "id": "echo_import",
          "service": {
            "type": "service.tcp_import",
            "config": {
              "service_id": "echo",
              "listen": "127.0.0.1:0",
              "wait_for_catalog": true
            }
          }
        },
        {
          "id": "extra_export",
          "service": {
            "type": "service.tcp_export",
            "config": {
              "service_id": "svc_extra",
              "target": "` + echoAddr + `"
            }
          }
        }
      ]`
		}
		pPath := filepath.Join(dir, name+".jsonc")
		cfgStr := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": %q,
          "trusted_hosts": [
            { "name": "Host", "public_key": %q }
          ],
          "accept_roster": true
        }
      },
      "connection": {
        "candidate_policy": { "deny_remote_cidrs": [] }
      },
      "upstreams": [
        {
          "id": "to_host",
          "target_node": %q,
          "reconnect_backoff_min": "100ms",
          "reconnect_backoff_max": "300ms",
          "bootstrap_candidates": [
            {
              "id": "b_tcp",
              "handler_type": "transport.tcp",
              "spec": { "address": %q }
            }
          ]
        }
      ],
      "services": %s
    }
  ]
}
`, keyFile, noiseauth.EncodeKey(hostPub), string(hostID), hostListenAddr, servicesJSON)
		if err := os.WriteFile(pPath, []byte(cfgStr), 0o644); err != nil {
			t.Fatal(err)
		}
		eng, err := runtime.NewEngine(loadConfigForTest(t, nil, pPath), registry.Default())
		if err != nil {
			t.Fatalf("%s NewEngine: %v", name, err)
		}
		if err := eng.Start(ctx); err != nil {
			t.Fatalf("%s Start: %v", name, err)
		}
		t.Cleanup(func() { _ = eng.Stop(context.Background()) })
		return eng
	}

	clientA := makeClient("clientA", "./clientA.cwmkey", false)
	clientB := makeClient("clientB", "./clientB.cwmkey", true)

	// Wait until both ClientA and ClientB have Active sessions on Host, and ClientB's svc_extra is synced.
	waitUntil(t, 5*time.Second, "both ClientA and ClientB active on Host", func() bool {
		aUp, bUp := false, false
		for _, si := range hostRT.Host.Sessions() {
			if si.Peer.NodeID == idA && si.State == contract.SessionActive {
				aUp = true
			}
			if si.Peer.NodeID == idB && si.State == contract.SessionActive {
				bUp = true
			}
		}
		_, hasExtra := hostRT.Catalog.Lookup(idB, "svc_extra")
		return aUp && bUp && hasExtra
	})

	// Capture ClientB's SessionID on Host and open a persistent TCP stream via ClientB's echo_import listener!
	var bSessionIDBefore model.SessionID
	for _, si := range hostRT.Host.Sessions() {
		if si.Peer.NodeID == idB {
			bSessionIDBefore = si.SessionID
		}
	}

	var importAddr string
	waitUntil(t, 5*time.Second, "ClientB echo_import local endpoint", func() bool {
		for _, n := range clientB.Snapshot().Networks {
			for _, ep := range n.LocalEndpoints {
				if ep.Endpoint.Value != "" {
					importAddr = ep.Endpoint.Value
					return true
				}
			}
		}
		return false
	})

	tcpConn, err := net.DialTimeout("tcp", importAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial ClientB echo_import %s: %v", importAddr, err)
	}
	defer tcpConn.Close()
	reader := bufio.NewReader(tcpConn)

	sendAndExpectEcho := func(msg string) {
		t.Helper()
		_ = tcpConn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := fmt.Fprintf(tcpConn, "%s\n", msg); err != nil {
			t.Fatalf("write %q: %v", msg, err)
		}
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read echo for %q: %v", msg, err)
		}
		if strings.TrimSpace(line) != msg {
			t.Fatalf("echo mismatch: got %q, want %q", strings.TrimSpace(line), msg)
		}
	}
	sendAndExpectEcho("before-reload-1")

	// 1. Invalid reload (corrupt authorized_peers_file) -> ErrReloadRejected, zero disruption!
	if err := os.WriteFile(peersPath, []byte(`[{"name":"bad","public_key":"invalid"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	failEvCh, unsubFail := hostEng.Events.Subscribe("", contract.EventConfigReloadFailed)
	defer unsubFail()
	if _, err := hostEng.Reload(ctx, loadConfigForTest(t, nil, hostProfile), "api"); !errors.Is(err, runtime.ErrReloadRejected) {
		t.Fatalf("expected ErrReloadRejected on corrupt peers file, got %v", err)
	}
	select {
	case ev := <-failEvCh:
		if ev.Type != contract.EventConfigReloadFailed {
			t.Fatalf("unexpected event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("expected EventConfigReloadFailed")
	}
	if hostEng.ReloadGeneration() != 0 {
		t.Fatalf("ReloadGeneration should stay 0 after rejected reload, got %d", hostEng.ReloadGeneration())
	}
	sendAndExpectEcho("after-rejected-reload-still-alive")

	// 2. Disable ClientA & narrow ClientB publish_services to exclude "svc_extra" -> Reload!
	clientAEvCh, unsubA := clientA.Events.Subscribe("", contract.EventSessionDown, contract.EventAuthRejected)
	defer unsubA()

	writePeers([]noiseauth.PeerEntry{
		{Name: "ClientA", PublicKey: noiseauth.EncodeKey(pubA), Disabled: true, PublishServices: []string{"svc_*"}},
		{Name: "ClientB", PublicKey: noiseauth.EncodeKey(pubB), PublishServices: []string{"other_only"}},
	})

	reloadedCfg := loadConfigForTest(t, nil, hostProfile)
	reloadStart := time.Now()
	summary, err := hostEng.Reload(ctx, reloadedCfg, "api")
	if err != nil {
		t.Fatalf("Host Reload: %v", err)
	}
	if summary.Generation != 1 {
		t.Fatalf("Generation = %d, want 1", summary.Generation)
	}
	if !slices.Contains(summary.RevokedPeers, string(idA)) {
		t.Fatalf("RevokedPeers = %v, want to contain %s", summary.RevokedPeers, idA)
	}

	// ClientA must be immediately kicked (< 1s) and stay disconnected!
	waitUntil(t, 1*time.Second, "ClientA removed from Host sessions", func() bool {
		for _, si := range hostRT.Host.Sessions() {
			if si.Peer.NodeID == idA {
				return false
			}
		}
		return true
	})
	if elapsed := time.Since(reloadStart); elapsed > 1*time.Second {
		t.Errorf("revocation took %v, expected < 1s", elapsed)
	}

	// ClientA should observe SessionDown / AuthRejected.
	gotDownOrReject := false
	deadlineA := time.After(3 * time.Second)
	for !gotDownOrReject {
		select {
		case ev := <-clientAEvCh:
			if ev.Type == contract.EventSessionDown || ev.Type == contract.EventAuthRejected {
				gotDownOrReject = true
			}
		case <-deadlineA:
			t.Fatal("ClientA did not observe SessionDown/AuthRejected after revocation")
		}
	}

	// ClientB's session MUST remain SessionActive with the SAME SessionID and ZERO-DROP TCP stream!
	var bSessionIDAfter model.SessionID
	bActive := false
	for _, si := range hostRT.Host.Sessions() {
		if si.Peer.NodeID == idB && si.State == contract.SessionActive {
			bActive = true
			bSessionIDAfter = si.SessionID
		}
	}
	if !bActive || bSessionIDAfter != bSessionIDBefore {
		t.Fatalf("ClientB session disrupted! active=%v before=%s after=%s", bActive, bSessionIDBefore, bSessionIDAfter)
	}
	for i := 0; i < 5; i++ {
		sendAndExpectEcho(fmt.Sprintf("surviving-stream-packet-%d", i))
	}

	// ClientB's newly unauthorized "svc_extra" MUST be purged from Host's ServiceCatalog!
	if _, stillExists := hostRT.Catalog.Lookup(idB, "svc_extra"); stillExists {
		t.Fatal("newly unauthorized remote service svc_extra should have been purged from Host Catalog")
	}

	// Verify Suite 12 red lines on captured Debug logs:
	// (1) No duplicate network_id keys anywhere.
	// (2) Zero private key base64 in logs.
	logs := hostLogBuf.String()
	assertNoDuplicateNetworkIDInJSONLogs(t, logs)
	hostPrivB64 := base64.StdEncoding.EncodeToString(hostPriv[:])
	if strings.Contains(logs, hostPrivB64) {
		t.Fatalf("SECURITY VIOLATION: host private key leaked into runtime Debug logs!")
	}
}

// ============================================================================
// 5. Suite 11: Live Reload of IP ACL, Static Discovery, Services, Networks, LogLevel
// ============================================================================

func TestPhase6_Suite11_LiveReload_IPACL_StaticDiscovery_Services_Networks_LogLevel(t *testing.T) {
	dir := t.TempDir()
	_, hostPub1, hostID1 := writeKeyForTest(t, filepath.Join(dir, "host1.cwmkey"), "Host1")
	_, hostPub2, hostID2 := writeKeyForTest(t, filepath.Join(dir, "host2.cwmkey"), "Host2")
	_, _, net2ID := writeKeyForTest(t, filepath.Join(dir, "net2.cwmkey"), "Net2")
	_ = hostPub2
	_ = net2ID
	_, clientPub, _ := writeKeyForTest(t, filepath.Join(dir, "client.cwmkey"), "Client")

	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	hostProfile := filepath.Join(dir, "host.jsonc")
	writeHostProfile := func(consoleLevel, keyFile, denyCIDRs, staticCands, servicesJSON, extraNet string) {
		content := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": {
    "console": { "level": %q }
  },
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": %q,
          "authorized_peers": [
            { "name": "Client", "public_key": %q }
          ]
        }
      },
      "inbounds": [
        {
          "id": "tcp_in",
          "transport": { "type": "transport.tcp", "config": { "listen": "127.0.0.1:0" } },
          "decorators": [
            {
              "id": "acl0",
              "type": "decorator.ip_acl",
              "config": {
                "allow_cidrs": ["127.0.0.0/8"],
                "deny_cidrs": %s
              }
            }
          ]
        }
      ],
      "discovery": [
        {
          "id": "static0",
          "type": "discovery.static",
          "config": { "candidates": %s }
        }
      ],
      "services": %s
    }%s
  ]
}
`, consoleLevel, keyFile, noiseauth.EncodeKey(clientPub), denyCIDRs, staticCands, servicesJSON, extraNet)
		if err := os.WriteFile(hostProfile, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	candsV1 := `[
		{"id":"c_keep","handler_type":"transport.tcp","priority":10,"spec":{"address":"203.0.113.10:443"}},
		{"id":"c_old","handler_type":"transport.tcp","priority":20,"spec":{"address":"203.0.113.20:443"}}
	]`
	svcsV1 := fmt.Sprintf(`[
		{"id":"svc_a","service":{"type":"service.tcp_export","config":{"service_id":"svc_a","target":%q}}}
	]`, echoAddr)
	writeHostProfile("info", "./host1.cwmkey", `[]`, candsV1, svcsV1, "")

	curLevel := "info"
	hostEng, err := runtime.NewEngine(
		loadConfigForTest(t, nil, hostProfile),
		registry.Default(),
		runtime.WithLogLevelUpdater(func(consoleLevel, _ string) bool {
			if consoleLevel != "" && consoleLevel != curLevel {
				curLevel = consoleLevel
				return true
			}
			return false
		}),
	)
	if err != nil {
		t.Fatalf("host NewEngine: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := hostEng.Start(ctx); err != nil {
		t.Fatalf("host Start: %v", err)
	}
	defer func() { _ = hostEng.Stop(context.Background()) }()

	hostRT := hostEng.Networks["main"]
	listenAddrBefore := firstInboundAddr(t, hostRT)

	// Start Client connected to Host.
	clientProfile := filepath.Join(dir, "client.jsonc")
	clientCfg := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": "./client.cwmkey",
          "trusted_hosts": [
            { "name": "Host", "public_key": %q }
          ]
        }
      },
      "connection": { "candidate_policy": { "deny_remote_cidrs": [] } },
      "upstreams": [
        {
          "id": "to_host",
          "target_node": %q,
          "bootstrap_candidates": [
            { "id": "b0", "handler_type": "transport.tcp", "spec": { "address": %q } }
          ]
        }
      ]
    }
  ]
}
`, noiseauth.EncodeKey(hostPub1), string(hostID1), listenAddrBefore)
	if err := os.WriteFile(clientProfile, []byte(clientCfg), 0o644); err != nil {
		t.Fatal(err)
	}
	clientEng, err := runtime.NewEngine(loadConfigForTest(t, nil, clientProfile), registry.Default())
	if err != nil {
		t.Fatalf("client NewEngine: %v", err)
	}
	if err := clientEng.Start(ctx); err != nil {
		t.Fatalf("client Start: %v", err)
	}
	defer func() { _ = clientEng.Stop(context.Background()) }()
	clientRT := clientEng.Networks["main"]

	// Wait for Client session up and initial candidates + svc_a synced.
	waitUntil(t, 5*time.Second, "client initial sync", func() bool {
		sessions := clientRT.Host.Sessions()
		if len(sessions) == 0 || sessions[0].State != contract.SessionActive {
			return false
		}
		_, hasSvcA := clientRT.Catalog.Lookup(hostID1, "svc_a")
		cands := clientRT.Candidates.RemoteCandidates(hostID1)
		hasKeep, hasOld := false, false
		for _, c := range cands {
			if c.ID == "c_keep" {
				hasKeep = true
			}
			if c.ID == "c_old" {
				hasOld = true
			}
		}
		return hasSvcA && hasKeep && hasOld
	})
	sessBefore := clientRT.Host.Sessions()[0].SessionID

	// Reload 1: live IP ACL deny 127.0.0.1/32, static discovery diff, service replace (svc_a -> svc_b), add net2, log level debug!
	candsV2 := `[
		{"id":"c_keep","handler_type":"transport.tcp","priority":10,"spec":{"address":"203.0.113.10:443"}},
		{"id":"c_new","handler_type":"transport.tcp","priority":30,"spec":{"address":"203.0.113.30:443"}}
	]`
	svcsV2 := fmt.Sprintf(`[
		{"id":"svc_b","service":{"type":"service.tcp_export","config":{"service_id":"svc_b","target":%q}}}
	]`, echoAddr)
	extraNet := `,
    {
      "id": "net2",
      "auth": { "type": "auth.noise", "config": { "key_file": "./net2.cwmkey" } }
    }`
	writeHostProfile("debug", "./host1.cwmkey", `["127.0.0.1/32"]`, candsV2, svcsV2, extraNet)

	sum1, err := hostEng.Reload(ctx, loadConfigForTest(t, nil, hostProfile), "api")
	if err != nil {
		t.Fatalf("Reload 1: %v", err)
	}
	if !sum1.LogLevelChanged || curLevel != "debug" {
		t.Fatalf("expected LogLevelChanged=true and curLevel=debug, got %+v (%s)", sum1, curLevel)
	}
	if !slices.Equal(sum1.NetworksAdded, []string{"net2"}) {
		t.Fatalf("NetworksAdded = %v, want [net2]", sum1.NetworksAdded)
	}
	if hostEng.Networks["net2"] == nil {
		t.Fatal("net2 should exist in EngineRuntime.Networks")
	}

	// Listener MUST NOT have restarted (same bound address)!
	if gotAddr := firstInboundAddr(t, hostRT); gotAddr != listenAddrBefore {
		t.Fatalf("inbound listener restarted unexpectedly: before=%s after=%s", listenAddrBefore, gotAddr)
	}

	// Existing session MUST remain intact with SAME SessionID!
	if gotSess := clientRT.Host.Sessions()[0].SessionID; gotSess != sessBefore {
		t.Fatalf("existing client session reset unexpectedly: before=%s after=%s", sessBefore, gotSess)
	}

	// New inbound TCP connection from 127.0.0.1 MUST be immediately rejected (EOF) by live-reloaded ip_acl!
	probeConn, err := net.DialTimeout("tcp", listenAddrBefore, 2*time.Second)
	if err == nil {
		_ = probeConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		one := make([]byte, 1)
		_, readErr := probeConn.Read(one)
		_ = probeConn.Close()
		if readErr == nil {
			t.Fatal("expected ip_acl live reload to close new inbound connection from 127.0.0.1")
		}
	}

	// Incremental static discovery & service updates MUST propagate to surviving Client!
	waitUntil(t, 5*time.Second, "client observes updated discovery & services", func() bool {
		_, hasA := clientRT.Catalog.Lookup(hostID1, "svc_a")
		_, hasB := clientRT.Catalog.Lookup(hostID1, "svc_b")
		hasKeep, hasOld, hasNew := false, false, false
		for _, c := range clientRT.Candidates.RemoteCandidates(hostID1) {
			switch c.ID {
			case "c_keep":
				hasKeep = true
			case "c_old":
				hasOld = true
			case "c_new":
				hasNew = true
			}
		}
		return !hasA && hasB && hasKeep && !hasOld && hasNew
	})

	// Reload 2: remove net2 AND change main's key_file to host2.cwmkey -> network restart!
	writeHostProfile("debug", "./host2.cwmkey", `[]`, candsV2, svcsV2, "")
	sum2, err := hostEng.Reload(ctx, loadConfigForTest(t, nil, hostProfile), "api")
	if err != nil {
		t.Fatalf("Reload 2: %v", err)
	}
	if !slices.Equal(sum2.NetworksRemoved, []string{"net2"}) {
		t.Fatalf("NetworksRemoved = %v, want [net2]", sum2.NetworksRemoved)
	}
	if !slices.Equal(sum2.NetworksRestarted, []string{"main"}) {
		t.Fatalf("NetworksRestarted = %v, want [main]", sum2.NetworksRestarted)
	}
	if hostEng.Networks["net2"] != nil {
		t.Fatal("net2 should have been removed")
	}
	if gotID := hostEng.Networks["main"].Auth.LocalIdentity().NodeID; gotID != hostID2 {
		t.Fatalf("restarted main network NodeID = %s, want %s", gotID, hostID2)
	}
}

func firstInboundAddr(t *testing.T, rt *runtime.NetworkRuntime) string {
	t.Helper()
	lns := rt.InboundListeners()
	if len(lns) == 0 {
		t.Fatal("network has no inbound listeners")
	}
	ap, ok := lns[0].(interface{ Addr() net.Addr })
	if !ok || ap.Addr() == nil {
		t.Fatalf("inbound listener %T does not expose bound Addr()", lns[0])
	}
	return ap.Addr().String()
}

// ============================================================================
// 6. Regression tests for audit findings (#43)
// ============================================================================

func TestPhase6_ConfigWatcher_ConcurrentStartStopRace(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "cfg.jsonc")
	if err := os.WriteFile(f, []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}

	w := runtime.NewConfigWatcher([]string{f}, 15*time.Millisecond, 20*time.Millisecond, nil, func() {})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if (id+j)%3 == 0 {
					w.Start(context.Background())
				} else if (id+j)%3 == 1 {
					w.Stop()
				} else {
					w.Update([]string{f}, 15*time.Millisecond, 20*time.Millisecond)
				}
			}
		}(i)
	}
	wg.Wait()
	w.Stop()
}

func TestPhase6_AutoResolvedUpstreamSwitchesAnchorOnReload(t *testing.T) {
	dir := t.TempDir()
	_, pubH1, idH1 := writeKeyForTest(t, filepath.Join(dir, "h1.cwmkey"), "Host1")
	_, pubH2, idH2 := writeKeyForTest(t, filepath.Join(dir, "h2.cwmkey"), "Host2")
	_, pubCli, _ := writeKeyForTest(t, filepath.Join(dir, "cli.cwmkey"), "Client")

	startHost := func(name, keyFile string) (*runtime.EngineRuntime, string) {
		pPath := filepath.Join(dir, name+".jsonc")
		cfgStr := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": %q,
          "authorized_peers": [{ "name": "Client", "public_key": %q }]
        }
      },
      "inbounds": [
        {
          "id": "tcp_in",
          "transport": { "type": "transport.tcp", "config": { "listen": "127.0.0.1:0" } }
        }
      ]
    }
  ]
}`, keyFile, noiseauth.EncodeKey(pubCli))
		if err := os.WriteFile(pPath, []byte(cfgStr), 0o644); err != nil {
			t.Fatal(err)
		}
		eng, err := runtime.NewEngine(loadConfigForTest(t, nil, pPath), registry.Default())
		if err != nil {
			t.Fatalf("%s NewEngine: %v", name, err)
		}
		if err := eng.Start(context.Background()); err != nil {
			t.Fatalf("%s Start: %v", name, err)
		}
		t.Cleanup(func() { _ = eng.Stop(context.Background()) })
		return eng, firstInboundAddr(t, eng.Networks["main"])
	}

	_, addrH1 := startHost("h1", "./h1.cwmkey")
	_, addrH2 := startHost("h2", "./h2.cwmkey")

	// Client uses auto-resolved upstream (target_node omitted) pointing to Host1 first.
	cliProfile := filepath.Join(dir, "cli.jsonc")
	writeCliProfile := func(hostName string, hostPub [32]byte, addr string) {
		cfgStr := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": "./cli.cwmkey",
          "trusted_hosts": [{ "name": %q, "public_key": %q }]
        }
      },
      "connection": { "candidate_policy": { "deny_remote_cidrs": [] } },
      "upstreams": [
        {
          "id": "primary_host",
          "reconnect_backoff_min": "50ms",
          "reconnect_backoff_max": "200ms",
          "bootstrap_candidates": [
            { "id": "b0", "handler_type": "transport.tcp", "spec": { "address": %q } }
          ]
        }
      ]
    }
  ]
}`, hostName, noiseauth.EncodeKey(hostPub), addr)
		if err := os.WriteFile(cliProfile, []byte(cfgStr), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	writeCliProfile("Host1", pubH1, addrH1)
	cliEng, err := runtime.NewEngine(loadConfigForTest(t, nil, cliProfile), registry.Default())
	if err != nil {
		t.Fatalf("cli NewEngine: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := cliEng.Start(ctx); err != nil {
		t.Fatalf("cli Start: %v", err)
	}
	defer func() { _ = cliEng.Stop(context.Background()) }()
	cliRT := cliEng.Networks["main"]

	waitUntil(t, 5*time.Second, "client active session to Host1", func() bool {
		for _, s := range cliRT.Host.Sessions() {
			if s.Peer.NodeID == idH1 && s.State == contract.SessionActive {
				return true
			}
		}
		return false
	})

	// Hot-reload Client to switch trusted_hosts from Host1 to Host2 (keeping same upstream ID "primary_host" with target_node="").
	writeCliProfile("Host2", pubH2, addrH2)
	sum, err := cliEng.Reload(ctx, loadConfigForTest(t, nil, cliProfile), "api")
	if err != nil {
		t.Fatalf("cli Reload to Host2: %v", err)
	}
	if !slices.Contains(sum.RevokedPeers, string(idH1)) {
		t.Fatalf("expected Host1 %s in RevokedPeers, got %v", idH1, sum.RevokedPeers)
	}

	waitUntil(t, 5*time.Second, "client auto-resolves and connects to Host2", func() bool {
		for _, s := range cliRT.Host.Sessions() {
			if s.Peer.NodeID == idH2 && s.State == contract.SessionActive {
				return true
			}
		}
		return false
	})
}

type sockRefDiscConfig struct {
	Socket string `json:"socket" jsonschema:"required,description=referenced packet socket id"`
}

func (c *sockRefDiscConfig) ReferencedSockets() []string {
	if c == nil || c.Socket == "" {
		return nil
	}
	return []string{c.Socket}
}

type sockRefDiscState struct {
	mu           sync.Mutex
	boundSockets []contract.SharedPacketSocket
	stopCount    int
}

type sockRefDiscPlugin struct {
	cfg   sockRefDiscConfig
	host  contract.NetworkHost
	state *sockRefDiscState
	sub   contract.PacketSubscription
}

func (p *sockRefDiscPlugin) Type() string { return "discovery.test_sockref" }
func (p *sockRefDiscPlugin) Provision(_ contract.ProvisionContext, raw any) error {
	if v, ok := raw.(*sockRefDiscConfig); ok && v != nil {
		p.cfg = *v
	}
	return nil
}
func (p *sockRefDiscPlugin) BindNetworkHost(h contract.NetworkHost) { p.host = h }
func (p *sockRefDiscPlugin) Start(context.Context) error {
	sock, ok := p.host.PacketSocket(p.cfg.Socket)
	if !ok {
		return fmt.Errorf("missing socket %q", p.cfg.Socket)
	}
	sub, err := sock.Subscribe("d0", 50, func([]byte, contract.PacketAddr) bool { return false })
	if err != nil {
		return err
	}
	p.sub = sub
	p.state.mu.Lock()
	p.state.boundSockets = append(p.state.boundSockets, sock)
	p.state.mu.Unlock()
	return nil
}
func (p *sockRefDiscPlugin) Stop(context.Context) error {
	if p.sub != nil {
		_ = p.sub.Close()
		p.sub = nil
	}
	p.state.mu.Lock()
	p.state.stopCount++
	p.state.mu.Unlock()
	return nil
}

func TestPhase6_PacketSocketRebuildRestartsReferencingDiscovery(t *testing.T) {
	state := &sockRefDiscState{}
	reg := registry.New()
	for _, spec := range registry.Default().All() {
		reg.Register(spec)
	}
	reg.Register(contract.PluginSpec{
		Type:      "discovery.test_sockref",
		Category:  contract.CategoryDiscovery,
		NewConfig: func() any { return &sockRefDiscConfig{} },
		NewPlugin: func() contract.Plugin { return &sockRefDiscPlugin{state: state} },
	})

	dir := t.TempDir()
	writeKeyForTest(t, filepath.Join(dir, "node.cwmkey"), "socknode")

	// Allocate two distinct ephemeral UDP ports to force a packet_socket bind change.
	getFreeUDP := func() string {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := pc.LocalAddr().String()
		_ = pc.Close()
		return addr
	}
	bind1 := getFreeUDP()
	bind2 := getFreeUDP()

	profilePath := filepath.Join(dir, "sock.jsonc")
	writeProfile := func(bind string) {
		content := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [
    {
      "id": "main",
      "auth": { "type": "auth.noise", "config": { "key_file": "./node.cwmkey" } },
      "packet_sockets": [
        { "id": "udp0", "bind": %q }
      ],
      "discovery": [
        { "id": "d0", "type": "discovery.test_sockref", "config": { "socket": "udp0" } }
      ]
    }
  ]
}`, bind)
		if err := os.WriteFile(profilePath, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	writeProfile(bind1)
	eng, err := runtime.NewEngine(loadConfigForTest(t, reg, profilePath), reg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = eng.Stop(context.Background()) }()

	state.mu.Lock()
	if len(state.boundSockets) != 1 {
		state.mu.Unlock()
		t.Fatalf("expected 1 bound socket initially, got %d", len(state.boundSockets))
	}
	sock1 := state.boundSockets[0]
	state.mu.Unlock()

	// Rebuild packet_socket udp0 with a different bind address (discovery config unchanged!).
	writeProfile(bind2)
	if _, err := eng.Reload(ctx, loadConfigForTest(t, reg, profilePath), "api"); err != nil {
		t.Fatalf("Reload rebuilding packet_socket: %v", err)
	}

	state.mu.Lock()
	boundCount := len(state.boundSockets)
	stopCount := state.stopCount
	var sock2 contract.SharedPacketSocket
	if boundCount >= 2 {
		sock2 = state.boundSockets[1]
	}
	state.mu.Unlock()

	if stopCount != 1 || boundCount != 2 {
		t.Fatalf("expected old discovery stopped (1) and replacement started (2), got stopCount=%d boundCount=%d", stopCount, boundCount)
	}
	if sock2 == sock1 {
		t.Fatal("replacement discovery plugin must bind to the newly rebuilt SharedPacketSocket, not the old closed one")
	}
	if sock2.LocalEndpoint().Value != bind2 {
		t.Fatalf("replacement discovery bound socket addr = %s, want %s", sock2.LocalEndpoint().Value, bind2)
	}
}
