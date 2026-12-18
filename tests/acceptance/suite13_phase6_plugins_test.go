package acceptance_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/cmd/cwm/commands"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/internal/testsim"
	"ConnectWithMe/plugins/bridge/protocol"
	"ConnectWithMe/plugins/discovery/stun"
	"ConnectWithMe/plugins/discovery/udppunch"
	"ConnectWithMe/plugins/service/tun"

	// Wire ALL 33 standard plugins (Phase 1-5 + Phase 6).
	_ "ConnectWithMe/plugins/standard"
)

// TestSuite13_ProcessBridgeHelper acts as the external subprocess binary for Suite 13's
// process bridge end-to-end test when CWM_S13_BRIDGE_HELPER=1 is set.
func TestSuite13_ProcessBridgeHelper(t *testing.T) {
	if os.Getenv("CWM_S13_BRIDGE_HELPER") != "1" {
		return
	}
	os.Exit(runSuite13ProcessHelper())
}

func runSuite13ProcessHelper() int {
	writeResp := func(id uint64, result any, rpcErr *protocol.RPCError) error {
		var rawRes json.RawMessage
		if result != nil {
			b, err := json.Marshal(result)
			if err != nil {
				return err
			}
			rawRes = b
		}
		respBytes, err := json.Marshal(protocol.Response{
			V:      protocol.ProtocolVersion,
			ID:     id,
			Result: rawRes,
			Error:  rpcErr,
		})
		if err != nil {
			return err
		}
		return protocol.WriteFrame(os.Stdout, respBytes, protocol.DefaultMaxPayloadBytes)
	}

	for {
		raw, err := protocol.ReadFrame(os.Stdin, protocol.DefaultMaxPayloadBytes)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return 0
			}
			return 1
		}
		var req protocol.Request
		if err := json.Unmarshal(raw, &req); err != nil {
			_ = writeResp(0, nil, &protocol.RPCError{Code: protocol.ErrCodeInvalidRequest, Message: err.Error()})
			continue
		}
		if req.ID == 0 {
			continue
		}
		switch req.Method {
		case protocol.MethodBridgeInit:
			var p protocol.InitParams
			_ = json.Unmarshal(req.Params, &p)
			if len(p.Config) > 0 {
				var cfgMap map[string]any
				if json.Unmarshal(p.Config, &cfgMap) == nil {
					if pf, ok := cfgMap["pid_file"].(string); ok && pf != "" {
						_ = os.WriteFile(pf, []byte(strconv.Itoa(os.Getpid())), 0o600)
					}
				}
			}
			_ = writeResp(req.ID, protocol.InitResult{
				ProtocolVersion: protocol.ProtocolVersion,
				PluginName:      "suite13-proc-helper",
				PluginVersion:   "1.0.0",
			}, nil)

		case protocol.MethodBridgeShutdown:
			_ = writeResp(req.ID, map[string]any{"ok": true}, nil)
			return 0

		case protocol.MethodDecoratorDecorate:
			_ = writeResp(req.ID, protocol.DecorateResult{
				Allow:     true,
				SetClaims: map[string]any{"s13_proc_checked": "ok"},
			}, nil)

		case protocol.MethodCodecOpen, protocol.MethodCodecClose:
			_ = writeResp(req.ID, map[string]any{"ok": true}, nil)

		case protocol.MethodCodecEncode:
			var p protocol.CodecTransformParams
			_ = json.Unmarshal(req.Params, &p)
			out := make([]byte, len(p.Data))
			for i, b := range p.Data {
				out[i] = b ^ 0x5A
			}
			_ = writeResp(req.ID, protocol.CodecTransformResult{
				Frames: []protocol.FrameDTO{{Proto: "codec/external-process-v1", Headers: p.Headers, Data: out}},
			}, nil)

		case protocol.MethodCodecDecode:
			var p protocol.CodecTransformParams
			_ = json.Unmarshal(req.Params, &p)
			out := make([]byte, len(p.Data))
			for i, b := range p.Data {
				out[i] = b ^ 0x5A
			}
			_ = writeResp(req.ID, protocol.CodecTransformResult{
				Frames: []protocol.FrameDTO{{Proto: "raw/bytes", Headers: p.Headers, Data: out}},
			}, nil)

		case protocol.MethodServiceOpen:
			_ = writeResp(req.ID, protocol.ServiceOpenResult{Accept: true}, nil)

		case protocol.MethodServiceWrite:
			var p protocol.ServiceWriteParams
			_ = json.Unmarshal(req.Params, &p)
			var writes []protocol.ServiceWriteDTO
			if len(p.Data) > 0 {
				writes = append(writes, protocol.ServiceWriteDTO{
					Proto: p.Proto,
					Data:  append([]byte("PROC:"), p.Data...),
				})
			}
			_ = writeResp(req.ID, protocol.ServiceWriteResult{
				Writes:     writes,
				CloseWrite: p.EOF,
				Close:      p.EOF,
			}, nil)

		case protocol.MethodServiceClose:
			_ = writeResp(req.ID, map[string]any{"ok": true}, nil)

		default:
			_ = writeResp(req.ID, nil, &protocol.RPCError{Code: protocol.ErrCodeMethodNotFound, Message: req.Method})
		}
	}
}

func TestSuite13_GoModZeroLegacyKCPDeps(t *testing.T) {
	root := findRepoRoot(t)
	forbidden := []string{
		"github.com/xtaci/kcp-go/v5",
		"kcp-go/v5",
		"klauspost/reedsolomon",
		"tjfoc/gmsm",
	}
	for _, fn := range []string{"go.mod", "go.sum"} {
		data, err := os.ReadFile(filepath.Join(root, fn))
		if err != nil {
			t.Fatalf("read %s: %v", fn, err)
		}
		text := string(data)
		for _, dep := range forbidden {
			if strings.Contains(text, dep) {
				t.Fatalf("%s still contains forbidden legacy dependency %q", fn, dep)
			}
		}
	}
}

func TestSuite13_SchemaDumpDraft202012_All33PluginsAndReload(t *testing.T) {
	all := registry.Default().All()
	if len(all) != 33 {
		t.Fatalf("registered plugin count = %d, want 33", len(all))
	}

	dir := t.TempDir()
	var stdout, stderr bytes.Buffer
	code := commands.ExecuteArgs([]string{"--format", "json", "schema", "dump", "-o", dir}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("cwm schema dump -o exit=%d, stderr=%s stdout=%s", code, stderr.String(), stdout.String())
	}

	profileSchemaBytes, err := os.ReadFile(filepath.Join(dir, "cwm.schema.json"))
	if err != nil {
		t.Fatalf("read cwm.schema.json: %v", err)
	}
	templateSchemaBytes, err := os.ReadFile(filepath.Join(dir, "cwm.template.schema.json"))
	if err != nil {
		t.Fatalf("read cwm.template.schema.json: %v", err)
	}

	// Validate BOTH dumped schemas against Draft 2020-12 meta-schema.
	if _, err := compileDraft202012FromBytes(t, profileSchemaBytes); err != nil {
		t.Fatalf("cwm.schema.json failed Draft 2020-12 meta-validation: %v", err)
	}
	if _, err := compileDraft202012FromBytes(t, templateSchemaBytes); err != nil {
		t.Fatalf("cwm.template.schema.json failed Draft 2020-12 meta-validation: %v", err)
	}

	// Verify all 33 plugins (including all 11 new Phase 6 plugins) and runtime.reload exist in the schema.
	var doc map[string]any
	if err := json.Unmarshal(profileSchemaBytes, &doc); err != nil {
		t.Fatalf("unmarshal cwm.schema.json: %v", err)
	}
	defs, _ := doc["$defs"].(map[string]any)
	if defs == nil {
		t.Fatal("cwm.schema.json missing $defs")
	}

	phase6Plugins := []string{
		"discovery.stun",
		"discovery.udp_punch",
		"service.dynamic_probe",
		"service.lan_beacon",
		"service.tun",
		"codec.external_process",
		"decorator.external_process",
		"service.external_process",
		"codec.wasm",
		"decorator.wasm",
		"service.wasm",
	}
	for _, spec := range all {
		defKey := "plugin." + spec.Type
		if _, ok := defs[defKey]; !ok {
			t.Errorf("cwm.schema.json $defs missing %q", defKey)
		}
		slotKey := "slot." + string(spec.Category)
		slotObj, _ := defs[slotKey].(map[string]any)
		props, _ := slotObj["properties"].(map[string]any)
		typeProp, _ := props["type"].(map[string]any)
		enumRaw, _ := typeProp["enum"].([]any)
		found := false
		for _, v := range enumRaw {
			if s, _ := v.(string); s == spec.Type {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("cwm.schema.json %s.properties.type.enum missing %q", slotKey, spec.Type)
		}
	}
	for _, ptype := range phase6Plugins {
		if _, ok := registry.Default().Lookup(ptype); !ok {
			t.Fatalf("Phase 6 plugin %q not registered in registry.Default()", ptype)
		}
		var psOut, psErr bytes.Buffer
		if c := commands.ExecuteArgs([]string{"schema", "dump", "--plugin", ptype}, strings.NewReader(""), &psOut, &psErr); c != 0 {
			t.Fatalf("cwm schema dump --plugin %s exit=%d, stderr=%s", ptype, c, psErr.String())
		}
		var m map[string]any
		if err := json.Unmarshal(psOut.Bytes(), &m); err != nil {
			t.Fatalf("plugin schema JSON invalid for %s: %v", ptype, err)
		}
	}

	// Verify runtime.reload fields are present in exported schema.
	schemaStr := string(profileSchemaBytes)
	for _, wantField := range []string{`"reload"`, `"watch"`, `"watch_interval"`, `"debounce"`} {
		if !strings.Contains(schemaStr, wantField) {
			t.Fatalf("cwm.schema.json missing runtime.reload field %s", wantField)
		}
	}
}

// --- In-process RFC 5389 STUN test server for Suite 13 ---

func startSuite13STUNServer(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen STUN server: %v", err)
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
			udpAddr, ok := from.(*net.UDPAddr)
			if !ok {
				continue
			}
			ap := udpAddr.AddrPort()
			ip4 := ap.Addr().Unmap().As4()
			port := ap.Port()

			// Build RFC 5389 Binding Success Response with XOR-MAPPED-ADDRESS (IPv4 = 8 bytes value).
			resp := make([]byte, 20+12)
			binary.BigEndian.PutUint16(resp[0:2], stun.MsgTypeBindingSuccess)
			binary.BigEndian.PutUint16(resp[2:4], 12)
			binary.BigEndian.PutUint32(resp[4:8], stun.MagicCookie)
			copy(resp[8:20], txID[:])
			binary.BigEndian.PutUint16(resp[20:22], stun.AttrXORMappedAddress)
			binary.BigEndian.PutUint16(resp[22:24], 8)
			resp[24] = 0
			resp[25] = 0x01 // IPv4
			xPort := port ^ uint16(stun.MagicCookie>>16)
			binary.BigEndian.PutUint16(resp[26:28], xPort)
			var cookieBytes [4]byte
			binary.BigEndian.PutUint32(cookieBytes[:], stun.MagicCookie)
			for i := 0; i < 4; i++ {
				resp[28+i] = ip4[i] ^ cookieBytes[i]
			}
			_, _ = pc.WriteTo(resp, from)
		}
	}()
	t.Cleanup(func() {
		_ = pc.Close()
		wg.Wait()
	})
	return pc.LocalAddr().String()
}

func TestSuite13_DiscoverySTUN_DirectAndSOCKS5(t *testing.T) {
	stunAddr := startSuite13STUNServer(t)
	socksSrv, err := testsim.StartSOCKS5Server(testsim.SOCKS5Config{})
	if err != nil {
		t.Fatalf("StartSOCKS5Server: %v", err)
	}
	t.Cleanup(func() { _ = socksSrv.Close() })

	nodeID := newNoiseNodeIdentity(t, "s13-stun-node", false)
	dir := t.TempDir()

	profile := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": { "admin_ipc": { "enabled": false } },
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": { "key_file": %q }
      },
      "outbounds": [
        { "id": "direct", "type": "outbound.direct" },
        { "id": "socks", "type": "outbound.socks5", "config": { "server": %q, "upstream": "direct" } }
      ],
      "default_outbound": "direct",
      "packet_sockets": [
        { "id": "udp_direct", "outbound": "direct", "bind": "127.0.0.1:0" },
        { "id": "udp_socks5", "outbound": "socks", "bind": "127.0.0.1:0" }
      ],
      "discovery": [
        {
          "id": "stun_direct",
          "type": "discovery.stun",
          "config": {
            "socket": "udp_direct",
            "servers": [%q],
            "refresh_interval": "5s",
            "request_timeout": "2s"
          }
        },
        {
          "id": "stun_socks5",
          "type": "discovery.stun",
          "config": {
            "socket": "udp_socks5",
            "servers": [%q],
            "refresh_interval": "5s",
            "request_timeout": "2s"
          }
        }
      ]
    }
  ]
}`, nodeID.KeyPath, socksSrv.Addr(), stunAddr, stunAddr)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	eng, _ := loadEngineFromJSONC(t, dir, "stun.jsonc", profile)
	startEngine(t, ctx, eng)
	rt := eng.Networks["main"]

	deadline := time.Now().Add(8 * time.Second)
	var gotDirect, gotSocks bool
	for time.Now().Before(deadline) {
		for _, c := range rt.Candidates.LocalCandidates() {
			if c.HandlerType != "transport.udp" {
				continue
			}
			if slices.Contains(c.Tags, "socket:udp_direct") {
				gotDirect = true
			}
			if slices.Contains(c.Tags, "socket:udp_socks5") {
				gotSocks = true
			}
		}
		if gotDirect && gotSocks {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !gotDirect || !gotSocks {
		t.Fatalf("expected STUN candidates on both direct (%v) and socks5 (%v); local=%+v", gotDirect, gotSocks, rt.Candidates.LocalCandidates())
	}
	if socksSrv.Stats().UDPAssociateCount.Load() == 0 || socksSrv.Stats().UDPRelayedPackets.Load() == 0 {
		t.Fatalf("expected SOCKS5 UDP ASSOCIATE traffic, stats=%+v", socksSrv.Stats())
	}
}

func TestSuite13_DiscoveryUDPPunch_EndToEndBindSessionUpgrade(t *testing.T) {
	dir := t.TempDir()
	hostID := newNoiseNodeIdentity(t, "s13-punch-anchor", true)
	nodeAID := newNoiseNodeIdentity(t, "s13-punch-a", true)
	nodeBID := newNoiseNodeIdentity(t, "s13-punch-b", false)

	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	anchorTCP := allocFreeTCPAddr(t)
	udpAddrA := allocFreeUDPAddr(t)
	udpAddrB := allocFreeUDPAddr(t)

	anchorProfile := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": { "admin_ipc": { "enabled": false } },
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": %q,
          "share_roster": true,
          "authorized_peers": [
            { "name": "nodeA", "public_key": %q, "publish_services": ["*"], "allow_relay": true },
            { "name": "nodeB", "public_key": %q, "allow_relay": true }
          ]
        }
      },
      "inbounds": [
        { "id": "tcp_in", "transport": { "type": "transport.tcp", "config": { "listen": %q } } }
      ],
      "discovery": [
        { "id": "relay", "type": "discovery.host_relay", "config": { "enable_relay_server": true, "enable_relay_client": false } }
      ]
    }
  ]
}`, hostID.KeyPath, nodeAID.Entry.PublicKey, nodeBID.Entry.PublicKey, anchorTCP)

	nodeAProfile := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": { "admin_ipc": { "enabled": false } },
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": %q,
          "accept_roster": true,
          "trusted_hosts": [ { "name": "anchor", "public_key": %q } ]
        }
      },
      "packet_sockets": [ { "id": "udp_main", "bind": %q } ],
      "inbounds": [
        { "id": "udp_in", "transport": { "type": "transport.udp", "config": { "socket": "udp_main" } } }
      ],
      "upstreams": [
        {
          "id": "up_anchor",
          "bootstrap_candidates": [
            { "id": "bc_h", "handler_type": "transport.tcp", "priority": 100, "spec": { "address": %q } }
          ]
        }
      ],
      "connection": {
        "candidate_policy": { "deny_remote_cidrs": [] }
      },
      "discovery": [
        { "id": "relay", "type": "discovery.host_relay", "config": { "enable_relay_server": false, "enable_relay_client": true } },
        {
          "id": "punch",
          "type": "discovery.udp_punch",
          "config": {
            "socket": "udp_main",
            "announce_addresses": [%q],
            "deny_remote_cidrs": [],
            "prime_burst_count": 3,
            "prime_burst_interval": "20ms",
            "sync_delay": "30ms",
            "priority": 120
          }
        }
      ],
      "services": [
        {
          "id": "echo_exp",
          "service": { "type": "service.tcp_export", "config": { "service_id": "punch-echo", "target": %q } }
        }
      ]
    }
  ]
}`, nodeAID.KeyPath, hostID.Entry.PublicKey, udpAddrA, anchorTCP, udpAddrA, echoAddr)

	nodeBProfile := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": { "admin_ipc": { "enabled": false } },
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": %q,
          "accept_roster": true,
          "trusted_hosts": [ { "name": "anchor", "public_key": %q } ]
        }
      },
      "packet_sockets": [ { "id": "udp_main", "bind": %q } ],
      "inbounds": [
        { "id": "udp_in", "transport": { "type": "transport.udp", "config": { "socket": "udp_main" } } }
      ],
      "upstreams": [
        {
          "id": "up_anchor",
          "bootstrap_candidates": [
            { "id": "bc_h", "handler_type": "transport.tcp", "priority": 100, "spec": { "address": %q } }
          ]
        }
      ],
      "connection": {
        "candidate_policy": { "deny_remote_cidrs": [] }
      },
      "discovery": [
        { "id": "relay", "type": "discovery.host_relay", "config": { "enable_relay_server": false, "enable_relay_client": true } },
        {
          "id": "punch",
          "type": "discovery.udp_punch",
          "config": {
            "socket": "udp_main",
            "announce_addresses": [%q],
            "deny_remote_cidrs": [],
            "prime_burst_count": 3,
            "prime_burst_interval": "20ms",
            "sync_delay": "30ms",
            "priority": 120
          }
        }
      ],
      "services": [
        {
          "id": "echo_imp",
          "service": { "type": "service.tcp_import", "config": { "service_id": "punch-echo", "listen": "127.0.0.1:0", "wait_for_catalog": true } }
        }
      ]
    }
  ]
}`, nodeBID.KeyPath, hostID.Entry.PublicKey, udpAddrB, anchorTCP, udpAddrB)

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	anchorEng, _ := loadEngineFromJSONC(t, dir, "anchor.jsonc", anchorProfile)
	engA, _ := loadEngineFromJSONC(t, dir, "node_a.jsonc", nodeAProfile)
	engB, _ := loadEngineFromJSONC(t, dir, "node_b.jsonc", nodeBProfile)
	startEngine(t, ctx, anchorEng)
	startEngine(t, ctx, engA)
	startEngine(t, ctx, engB)

	rtA := engA.Networks["main"]
	rtB := engB.Networks["main"]

	// Verify runtime NetworkHost implements contract.JSONConnectorDialer and SharedPacketSocket implements contract.PacketSocketWriter.
	if _, ok := rtA.Host.(contract.JSONConnectorDialer); !ok {
		t.Fatal("NetworkRuntime.Host must implement contract.JSONConnectorDialer")
	}
	sockA, ok := rtA.Host.PacketSocket("udp_main")
	if !ok {
		t.Fatal("udp_main packet socket missing on nodeA")
	}
	if _, ok := sockA.(contract.PacketSocketWriter); !ok {
		t.Fatal("SharedPacketSocket must implement contract.PacketSocketWriter")
	}

	waitSessionActive(t, ctx, rtA, hostID.NodeID)
	waitSessionActive(t, ctx, rtB, hostID.NodeID)
	waitCatalogService(t, ctx, rtB, "punch-echo", nodeAID.NodeID)
	impAddr := waitLocalEndpoint(t, ctx, rtB, "listen")

	// Open a TCP connection from B -> A; this triggers EnsureSession(A) which dials host_relay + udp_punch!
	conn, err := net.DialTimeout("tcp", impAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial punch-echo via B: %v", err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("hello-udp-punch")); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len("hello-udp-punch"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != "hello-udp-punch" {
		t.Fatalf("echo = %q, want hello-udp-punch", string(got))
	}

	// Verify a direct non-relay UDP link (established via discovery.udp_punch) is bound into the A <-> B session!
	deadline := time.Now().Add(10 * time.Second)
	hasDirectUDP := false
	for time.Now().Before(deadline) {
		for _, s := range rtB.Sessions() {
			if s.Peer.NodeID == nodeAID.NodeID {
				for _, l := range s.Links {
					if l.Meta != nil && !l.Meta.Capabilities().IsRelay && l.Meta.Local().Transport == "udp" {
						hasDirectUDP = true
						break
					}
				}
			}
		}
		if hasDirectUDP {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !hasDirectUDP {
		t.Fatalf("expected discovery.udp_punch to establish a direct non-relay UDP link in A<->B session; B sessions=%+v, B remote cands for A=%+v, punch type=%s",
			rtB.Sessions(), rtB.Candidates.RemoteCandidates(nodeAID.NodeID), udppunch.PluginType)
	}
}

func TestSuite13_ServiceDynamicProbe_And_LANBeacon(t *testing.T) {
	dir := t.TempDir()
	hostID := newNoiseNodeIdentity(t, "s13-host-dyn", true)
	clientID := newNoiseNodeIdentity(t, "s13-client-beacon", false)

	// Start a local TCP echo server on an ephemeral port that service.dynamic_probe will probe.
	echoAddr, stopEcho := startTCPEchoServer(t)
	_, portStr, err := net.SplitHostPort(echoAddr)
	if err != nil {
		t.Fatalf("split echo addr: %v", err)
	}
	echoPort, _ := strconv.Atoi(portStr)

	// Start a local UDP listener to receive beacons emitted by service.lan_beacon.
	beaconPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen beacon receiver: %v", err)
	}
	t.Cleanup(func() { _ = beaconPC.Close() })
	beaconTarget := beaconPC.LocalAddr().String()

	hostTCP := allocFreeTCPAddr(t)

	hostProfile := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": { "admin_ipc": { "enabled": false } },
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": %q,
          "authorized_peers": [ { "name": "client", "public_key": %q } ]
        }
      },
      "inbounds": [
        { "id": "tcp_in", "transport": { "type": "transport.tcp", "config": { "listen": %q } } }
      ],
      "services": [
        {
          "id": "dyn_probe",
          "service": {
            "type": "service.dynamic_probe",
            "config": {
              "service_id": "dyn-s13",
              "strategy": "tcp_connect",
              "host": "127.0.0.1",
              "port": %d,
              "probe_interval": "100ms",
              "probe_timeout": "200ms",
              "failure_threshold": 2,
              "metadata": { "room": "s13-room" }
            }
          }
        }
      ]
    }
  ]
}`, hostID.KeyPath, clientID.Entry.PublicKey, hostTCP, echoPort)

	clientProfile := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": { "admin_ipc": { "enabled": false } },
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": %q,
          "trusted_hosts": [ { "name": "host", "public_key": %q } ]
        }
      },
      "upstreams": [
        {
          "id": "up_host",
          "bootstrap_candidates": [
            { "id": "bc_tcp", "handler_type": "transport.tcp", "priority": 100, "spec": { "address": %q } }
          ]
        }
      ],
      "services": [
        {
          "id": "beacon",
          "service": {
            "type": "service.lan_beacon",
            "config": {
              "service_id": "dyn-s13",
              "bind_address": "127.0.0.1:0",
              "beacon_target": %q,
              "beacon_interval": "100ms",
              "payload_template": "BEACON|{{service_id}}|{{addr}}|{{meta.room}}"
            }
          }
        }
      ]
    }
  ]
}`, clientID.KeyPath, hostID.Entry.PublicKey, hostTCP, beaconTarget)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	hostEng, _ := loadEngineFromJSONC(t, dir, "host.jsonc", hostProfile)
	clientEng, _ := loadEngineFromJSONC(t, dir, "client.jsonc", clientProfile)
	startEngine(t, ctx, hostEng)
	startEngine(t, ctx, clientEng)

	clientRT := clientEng.Networks["main"]
	waitCatalogService(t, ctx, clientRT, "dyn-s13", hostID.NodeID)

	// Wait for UDP LAN beacon payload and extract advertised local forwarding address.
	_ = beaconPC.SetReadDeadline(time.Now().Add(5 * time.Second))
	pkt := make([]byte, 1024)
	n, _, err := beaconPC.ReadFrom(pkt)
	if err != nil {
		t.Fatalf("read LAN beacon UDP packet: %v", err)
	}
	beaconMsg := string(pkt[:n])
	parts := strings.Split(beaconMsg, "|")
	if len(parts) != 4 || parts[0] != "BEACON" || parts[1] != "dyn-s13" || parts[3] != "s13-room" {
		t.Fatalf("unexpected LAN beacon payload: %q", beaconMsg)
	}
	advertisedAddr := parts[2]

	// Verify advertised local endpoint is announced in Client snapshot AND forwards TCP echo end-to-end!
	if snap := clientRT.Snapshot(); len(snap.LocalEndpoints) == 0 {
		t.Fatal("expected service.lan_beacon to announce local endpoint in NetworkSnapshot")
	}
	conn, err := net.DialTimeout("tcp", advertisedAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial advertised LAN beacon TCP addr %s: %v", advertisedAddr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("via-dynprobe-lanbeacon")); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len("via-dynprobe-lanbeacon"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	_ = conn.Close()
	if string(got) != "via-dynprobe-lanbeacon" {
		t.Fatalf("echo = %q, want via-dynprobe-lanbeacon", string(got))
	}

	// Stop the local TCP server -> dynamic_probe withdraws dyn-s13 -> lan_beacon revokes LocalEndpoint!
	stopEcho()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, stillInCat := clientRT.Catalog.Lookup(hostID.NodeID, "dyn-s13")
		if !stillInCat && len(clientRT.Snapshot().LocalEndpoints) == 0 {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if _, stillInCat := clientRT.Catalog.Lookup(hostID.NodeID, "dyn-s13"); stillInCat {
		t.Fatal("expected service.dynamic_probe to withdraw dyn-s13 after target stopped")
	}
	if eps := clientRT.Snapshot().LocalEndpoints; len(eps) != 0 {
		t.Fatalf("expected service.lan_beacon to revoke local endpoints after service down, remaining=%+v", eps)
	}
}

// buildTestIPv4Packet constructs a valid minimal IPv4 UDP packet with checksum for MemoryTUNDevice tests.
func buildTestIPv4Packet(srcIP, dstIP string, payload []byte) []byte {
	src := netip.MustParseAddr(srcIP).As4()
	dst := netip.MustParseAddr(dstIP).As4()
	totalLen := 20 + 8 + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45 // IPv4, IHL=5
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64 // TTL
	pkt[9] = 17 // UDP
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	// Compute IPv4 header checksum.
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(pkt[10:12], ^uint16(sum))
	// Minimal UDP header
	binary.BigEndian.PutUint16(pkt[20:22], 12345)
	binary.BigEndian.PutUint16(pkt[22:24], 54321)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
	copy(pkt[28:], payload)
	return pkt
}

func TestSuite13_ServiceTUN_MemoryTUN_AndAntiSpoofing(t *testing.T) {
	dir := t.TempDir()
	nodeAID := newNoiseNodeIdentity(t, "s13-tun-a", true)
	nodeBID := newNoiseNodeIdentity(t, "s13-tun-b", true)
	tcpAddrA := allocFreeTCPAddr(t)

	// Start two NetworkRuntimes (without service.tun in JSONC so we can attach rootless MemoryTUNDevice instances).
	profA := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": { "admin_ipc": { "enabled": false } },
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": %q,
          "authorized_peers": [
            { "name": "nodeB", "public_key": %q, "publish_services": ["*"] }
          ]
        }
      },
      "inbounds": [
        { "id": "tcp_in", "transport": { "type": "transport.tcp", "config": { "listen": %q } } }
      ]
    }
  ]
}`, nodeAID.KeyPath, nodeBID.Entry.PublicKey, tcpAddrA)

	profB := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": { "admin_ipc": { "enabled": false } },
  "networks": [
    {
      "id": "main",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": %q,
          "trusted_hosts": [
            { "name": "nodeA", "public_key": %q }
          ]
        }
      },
      "upstreams": [
        {
          "id": "up_a",
          "bootstrap_candidates": [
            { "id": "bc_a", "handler_type": "transport.tcp", "priority": 100, "spec": { "address": %q } }
          ]
        }
      ]
    }
  ]
}`, nodeBID.KeyPath, nodeAID.Entry.PublicKey, tcpAddrA)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	engA, _ := loadEngineFromJSONC(t, dir, "tun_a.jsonc", profA)
	engB, _ := loadEngineFromJSONC(t, dir, "tun_b.jsonc", profB)
	startEngine(t, ctx, engA)
	startEngine(t, ctx, engB)

	rtA := engA.Networks["main"]
	rtB := engB.Networks["main"]
	waitSessionActive(t, ctx, rtA, nodeBID.NodeID)
	waitSessionActive(t, ctx, rtB, nodeAID.NodeID)

	memA := tun.NewMemoryTUNDevice("memtunA", 1280)
	memB := tun.NewMemoryTUNDevice("memtunB", 1280)
	tunA := tun.NewWithDeviceFactory(func(_ tun.DeviceOptions) (tun.TUNDevice, error) { return memA, nil })
	tunB := tun.NewWithDeviceFactory(func(_ tun.DeviceOptions) (tun.TUNDevice, error) { return memB, nil })

	autoFalse := false
	cfgA := &tun.Config{
		ServiceID: "tun.s13",
		Addresses: mustCIDRList(t, "10.77.0.1/24"),
		MTU:       1280,
		AutoSetup: &autoFalse,
		Peers: []tun.PeerRouteConfig{
			{NodeID: nodeBID.NodeID, AllowedCIDRs: mustCIDRList(t, "10.77.0.2/32")},
		},
	}
	cfgB := &tun.Config{
		ServiceID: "tun.s13",
		Addresses: mustCIDRList(t, "10.77.0.2/24"),
		MTU:       1280,
		AutoSetup: &autoFalse,
		Peers: []tun.PeerRouteConfig{
			{NodeID: nodeAID.NodeID, AllowedCIDRs: mustCIDRList(t, "10.77.0.1/32")},
		},
	}

	if err := tunA.Provision(contract.ProvisionContext{Context: ctx, NetworkID: "main", InstanceID: "tunA"}, cfgA); err != nil {
		t.Fatalf("tunA.Provision: %v", err)
	}
	if err := tunB.Provision(contract.ProvisionContext{Context: ctx, NetworkID: "main", InstanceID: "tunB"}, cfgB); err != nil {
		t.Fatalf("tunB.Provision: %v", err)
	}
	tunA.BindNetworkHost(rtA.Host)
	tunB.BindNetworkHost(rtB.Host)
	if err := tunA.Start(ctx); err != nil {
		t.Fatalf("tunA.Start: %v", err)
	}
	t.Cleanup(func() { _ = tunA.Stop(context.Background()) })
	if err := tunB.Start(ctx); err != nil {
		t.Fatalf("tunB.Start: %v", err)
	}
	t.Cleanup(func() { _ = tunB.Stop(context.Background()) })

	waitCatalogService(t, ctx, rtA, "tun.s13", nodeBID.NodeID)
	waitCatalogService(t, ctx, rtB, "tun.s13", nodeAID.NodeID)

	// 1. Valid bidirectional IPv4 packet forwarding A -> B and B -> A.
	pktAB := buildTestIPv4Packet("10.77.0.1", "10.77.0.2", []byte("l3-a-to-b"))
	if err := memA.InjectInbound(pktAB); err != nil {
		t.Fatalf("memA.InjectInbound: %v", err)
	}
	rxB, err := memB.ReceiveOutbound(ctx)
	if err != nil {
		t.Fatalf("memB.ReceiveOutbound: %v", err)
	}
	if !bytes.Equal(rxB, pktAB) {
		t.Fatalf("B received unexpected IPv4 packet: len=%d want=%d", len(rxB), len(pktAB))
	}

	pktBA := buildTestIPv4Packet("10.77.0.2", "10.77.0.1", []byte("l3-b-to-a"))
	if err := memB.InjectInbound(pktBA); err != nil {
		t.Fatalf("memB.InjectInbound: %v", err)
	}
	rxA, err := memA.ReceiveOutbound(ctx)
	if err != nil {
		t.Fatalf("memA.ReceiveOutbound: %v", err)
	}
	if !bytes.Equal(rxA, pktBA) {
		t.Fatalf("A received unexpected IPv4 packet: len=%d want=%d", len(rxA), len(pktBA))
	}

	// 2. Source IP anti-spoofing: NodeA injects a packet claiming source 10.77.0.99 (NOT in A's allowed_cidrs 10.77.0.1/32)!
	spoofPkt := buildTestIPv4Packet("10.77.0.99", "10.77.0.2", []byte("spoofed-src"))
	if err := memA.InjectInbound(spoofPkt); err != nil {
		t.Fatalf("memA.InjectInbound spoof: %v", err)
	}

	// Wait for tunB to drop the spoofed packet and confirm it NEVER reaches memB.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if tunB.Stats().DroppedSpoofed > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if tunB.Stats().DroppedSpoofed == 0 {
		t.Fatalf("expected tunB to drop spoofed source IP packet (stats=%+v)", tunB.Stats())
	}
	shortCtx, shortCancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer shortCancel()
	if leaked, err := memB.ReceiveOutbound(shortCtx); err == nil {
		t.Fatalf("spoofed packet leaked into memB: %x", leaked)
	}
}

func compileSuite13WasmGuest(t *testing.T) string {
	t.Helper()
	root := findRepoRoot(t)
	outPath := filepath.Join(t.TempDir(), "guest.wasm")
	cmd := exec.Command("go", "build", "-ldflags=-s -w", "-buildmode=c-shared", "-o", outPath, "./plugins/bridge/wasm/testdata/guest")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build wasip1 guest: %v\n%s", err, string(out))
	}
	return outPath
}

func TestSuite13_BridgeProcessAndWASM_EndToEndAndZeroLeakOnStop(t *testing.T) {
	wasmPath := compileSuite13WasmGuest(t)
	testBin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	dir := t.TempDir()
	hostID := newNoiseNodeIdentity(t, "s13-bridge-host", true)
	clientID := newNoiseNodeIdentity(t, "s13-bridge-client", false)
	hostTCP := allocFreeTCPAddr(t)

	pidDecFile := filepath.Join(dir, "pid_dec.txt")
	pidCodecFile := filepath.Join(dir, "pid_codec.txt")
	pidSvcFile := filepath.Join(dir, "pid_svc.txt")

	// Mount Host (net_host) and Client (net_client) in a single multi-network EngineRuntime so
	// wazero's EngineAttachment compilation cache compiles guest.wasm once across all 4 WASM plugin instances,
	// while exercising full real TCP + Noise + Multipath + Process/WASM bridges end-to-end.
	combinedProfile := fmt.Sprintf(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "runtime": { "admin_ipc": { "enabled": false } },
  "networks": [
    {
      "id": "net_host",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": %q,
          "authorized_peers": [ { "name": "client", "public_key": %q } ]
        }
      },
      "inbounds": [
        {
          "id": "tcp_in",
          "transport": { "type": "transport.tcp", "config": { "listen": %q } },
          "decorators": [
            {
              "id": "proc_dec",
              "type": "decorator.external_process",
              "config": {
                "command": %q,
                "args": ["-test.run=^TestSuite13_ProcessBridgeHelper$"],
                "env": { "CWM_S13_BRIDGE_HELPER": "1" },
                "config_json": { "pid_file": %q }
              }
            },
            {
              "id": "wasm_dec",
              "type": "decorator.wasm",
              "config": {
                "wasm_file": %q
              }
            }
          ]
        }
      ],
      "services": [
        {
          "id": "proc_svc_mount",
          "service": {
            "type": "service.external_process",
            "config": {
              "command": %q,
              "args": ["-test.run=^TestSuite13_ProcessBridgeHelper$"],
              "env": { "CWM_S13_BRIDGE_HELPER": "1" },
              "config_json": { "pid_file": %q },
              "service_id": "svc-proc"
            }
          },
          "codecs": [
            {
              "id": "proc_codec",
              "type": "codec.external_process",
              "config": {
                "command": %q,
                "args": ["-test.run=^TestSuite13_ProcessBridgeHelper$"],
                "env": { "CWM_S13_BRIDGE_HELPER": "1" },
                "config_json": { "pid_file": %q }
              }
            }
          ]
        },
        {
          "id": "wasm_svc_mount",
          "service": {
            "type": "service.wasm",
            "config": {
              "wasm_file": %q,
              "service_id": "svc-wasm",
              "config_json": { "prefix": "WASM:" }
            }
          },
          "codecs": [
            {
              "id": "wasm_codec",
              "type": "codec.wasm",
              "config": {
                "wasm_file": %q
              }
            }
          ]
        }
      ]
    },
    {
      "id": "net_client",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": %q,
          "trusted_hosts": [ { "name": "host", "public_key": %q } ]
        }
      },
      "upstreams": [
        {
          "id": "up_host",
          "bootstrap_candidates": [
            { "id": "bc_tcp", "handler_type": "transport.tcp", "priority": 100, "spec": { "address": %q } }
          ]
        }
      ],
      "services": [
        {
          "id": "imp_proc",
          "service": {
            "type": "service.tcp_import",
            "config": { "service_id": "svc-proc", "listen": "127.0.0.1:0", "wait_for_catalog": true }
          },
          "codecs": [
            {
              "id": "cli_proc_codec",
              "type": "codec.external_process",
              "config": {
                "command": %q,
                "args": ["-test.run=^TestSuite13_ProcessBridgeHelper$"],
                "env": { "CWM_S13_BRIDGE_HELPER": "1" }
              }
            }
          ]
        },
        {
          "id": "imp_wasm",
          "service": {
            "type": "service.tcp_import",
            "config": { "service_id": "svc-wasm", "listen": "127.0.0.1:0", "wait_for_catalog": true }
          },
          "codecs": [
            {
              "id": "cli_wasm_codec",
              "type": "codec.wasm",
              "config": { "wasm_file": %q }
            }
          ]
        }
      ]
    }
  ]
}`,
		hostID.KeyPath, clientID.Entry.PublicKey, hostTCP,
		testBin, pidDecFile,
		wasmPath,
		testBin, pidSvcFile,
		testBin, pidCodecFile,
		wasmPath,
		wasmPath,
		clientID.KeyPath, hostID.Entry.PublicKey, hostTCP,
		testBin,
		wasmPath,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	eng, _ := loadEngineFromJSONC(t, dir, "bridge_combined.jsonc", combinedProfile)
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("eng.Start: %v", err)
	}

	clientRT := eng.Networks["net_client"]
	waitCatalogService(t, ctx, clientRT, "svc-proc", hostID.NodeID)
	waitCatalogService(t, ctx, clientRT, "svc-wasm", hostID.NodeID)

	// Find both announced local tcp_import addresses on client.
	findEndpointByPlugin := func(pluginID string) string {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			for _, ep := range clientRT.Snapshot().LocalEndpoints {
				if ep.PluginID == pluginID && ep.Endpoint.Value != "" {
					return ep.Endpoint.Value
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for local endpoint for plugin %q; got=%+v", pluginID, clientRT.Snapshot().LocalEndpoints)
		return ""
	}
	procImpAddr := findEndpointByPlugin("service.tcp_import#0")
	wasmImpAddr := findEndpointByPlugin("service.tcp_import#1")

	roundTrip := func(addr, send, want string) {
		t.Helper()
		c, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial %s: %v", addr, err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := c.Write([]byte(send)); err != nil {
			t.Fatalf("write %s: %v", addr, err)
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		got, err := io.ReadAll(c)
		if err != nil {
			t.Fatalf("readAll %s: %v", addr, err)
		}
		if string(got) != want {
			t.Fatalf("roundTrip(%s) = %q, want %q", addr, string(got), want)
		}
	}

	// 1. Verify end-to-end external_process decorator + codec + service!
	roundTrip(procImpAddr, "hello-proc", "PROC:hello-proc")
	// 2. Verify end-to-end wazero WASM decorator + codec + service!
	roundTrip(wasmImpAddr, "hello-wasm", "WASM:hello-wasm")

	// Read child PIDs recorded by all 3 Host external_process plugins before Stop.
	readPID := func(p string) int {
		t.Helper()
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read pid file %s: %v", p, err)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
		if err != nil || pid <= 0 {
			t.Fatalf("invalid pid in %s: %q", p, string(raw))
		}
		return pid
	}
	pids := []int{readPID(pidDecFile), readPID(pidCodecFile), readPID(pidSvcFile)}

	// Stop the engine cleanly and verify ZERO subprocess leaks!
	stopCtx, stopCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer stopCancel()
	if err := eng.Stop(stopCtx); err != nil {
		t.Fatalf("eng.Stop: %v", err)
	}

	for _, pid := range pids {
		deadline := time.Now().Add(3 * time.Second)
		alive := true
		for time.Now().Before(deadline) {
			if !isProcessAlive(pid) {
				alive = false
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if alive {
			t.Fatalf("LEAKED EXTERNAL BRIDGE SUBPROCESS: pid %d still alive after NetworkRuntime.Stop!", pid)
		}
	}
}
