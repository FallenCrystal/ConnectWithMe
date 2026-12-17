package acceptance_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/runtime"
	noiseauth "ConnectWithMe/plugins/auth/noise"
)

func TestSuite5_RelayUpgrade_LoopbackAndSeparated(t *testing.T) {
	runScenario := func(t *testing.T, useLoopbackForAH bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		echoAddr, stopEcho := startTCPEchoServer(t)
		defer stopEcho()

		dir := t.TempDir()
		hID := newNoiseNodeIdentity(t, "s5-H", true)
		aID := newNoiseNodeIdentity(t, "s5-A", false)
		bID := newNoiseNodeIdentity(t, "s5-B", false)

		allowRelay := true
		aEntry := noiseauth.PeerEntry{
			Name:            "A",
			PublicKey:       noiseauth.EncodeKey(aID.Pub),
			PublishServices: []string{"*"},
			AllowRelay:      &allowRelay,
		}
		bEntry := noiseauth.PeerEntry{
			Name:       "B",
			PublicKey:  noiseauth.EncodeKey(bID.Pub),
			AllowRelay: &allowRelay,
		}

		hTCPAddr := allocFreeTCPAddr(t)
		hUDPAddr := allocFreeUDPAddr(t)
		aDirectUDPAddr := allocFreeUDPAddr(t)

		loopInbound := ""
		if useLoopbackForAH {
			loopInbound = `,
        {
          "id": "h_loop_in",
          "transport": {"type": "transport.loopback", "config": {"channel_name": "ah-loopback"}}
        }`
		}
		hNetJSON := `{
      "id": "net_h",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": ` + mustJSON(t, hID.KeyPath) + `,
          "authorized_peers": [` + mustJSON(t, aEntry) + `, ` + mustJSON(t, bEntry) + `],
          "share_roster": true
        }
      },
      "packet_sockets": [{
        "id": "h_udp",
        "bind": ` + mustJSON(t, hUDPAddr) + `
      }],
      "inbounds": [
        {
          "id": "h_tcp_in",
          "transport": {"type": "transport.tcp", "config": {"listen": ` + mustJSON(t, hTCPAddr) + `, "no_delay": true}}
        },
        {
          "id": "h_udp_in",
          "transport": {"type": "transport.udp", "config": {"socket": "h_udp"}}
        }` + loopInbound + `
      ],
      "discovery": [{
        "type": "discovery.host_relay",
        "config": {"enable_relay_server": true, "enable_relay_client": false}
      }]
    }`

		aBootstrap := `{
        "id": "ah-tcp",
        "handler_type": "transport.tcp",
        "priority": 100,
        "spec": {"address": ` + mustJSON(t, hTCPAddr) + `}
      }`
		if useLoopbackForAH {
			aBootstrap = `{
        "id": "ah-loop",
        "handler_type": "transport.loopback",
        "priority": 100,
        "spec": {"channel_name": "ah-loopback"}
      }`
		}

		aNetJSON := `{
      "id": "net_a",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": ` + mustJSON(t, aID.KeyPath) + `,
          "trusted_hosts": [` + mustJSON(t, hID.Entry) + `],
          "accept_roster": true
        }
      },
      "packet_sockets": [{
        "id": "a_direct_udp",
        "bind": ` + mustJSON(t, aDirectUDPAddr) + `
      }],
      "inbounds": [{
        "id": "a_udp_in",
        "transport": {"type": "transport.udp", "config": {"socket": "a_direct_udp"}}
      }],
      "upstreams": [{
        "id": "anchor",
        "target_node": ` + mustJSON(t, string(hID.NodeID)) + `,
        "reconnect_backoff_min": "50ms",
        "reconnect_backoff_max": "250ms",
        "bootstrap_candidates": [` + aBootstrap + `]
      }],
      "connection": {
        "candidate_policy": {"deny_remote_cidrs": []}
      },
      "discovery": [{
        "type": "discovery.host_relay",
        "config": {"enable_relay_server": false, "enable_relay_client": true}
      }],
      "services": [{
        "id": "exp_a",
        "service": {
          "type": "service.tcp_export",
          "config": {
            "service_id": "svc-relay",
            "target": ` + mustJSON(t, echoAddr) + `,
            "metadata": {"role": "publisher"}
          }
        }
      }]
    }`

		bBootstrapHandler := "transport.udp"
		bBootstrapSpec := `{"address": ` + mustJSON(t, hUDPAddr) + `}`
		if useLoopbackForAH {
			bBootstrapHandler = "transport.tcp"
			bBootstrapSpec = `{"address": ` + mustJSON(t, hTCPAddr) + `}`
		}

		bProfileJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [{
    "id": "net_b",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, bID.KeyPath) + `,
        "trusted_hosts": [` + mustJSON(t, hID.Entry) + `],
        "accept_roster": true
      }
    },
    "mux": {
      "type": "mux.multipath",
      "config": {
        "probe_warmup_interval": "50ms",
        "probe_warmup_count": 3,
        "probe_interval": "200ms",
        "drain_timeout": "400ms"
      }
    },
    "path_policy": {
      "type": "path.quality_hysteresis",
      "config": {
        "min_probe_samples": 2,
        "keep_standby_links": 0
      }
    },
    "upstreams": [{
      "id": "anchor",
      "target_node": ` + mustJSON(t, string(hID.NodeID)) + `,
      "reconnect_backoff_min": "50ms",
      "reconnect_backoff_max": "250ms",
      "bootstrap_candidates": [{
        "id": "bh",
        "handler_type": ` + mustJSON(t, bBootstrapHandler) + `,
        "priority": 100,
        "spec": ` + bBootstrapSpec + `
      }]
    }],
    "connection": {
      "dial_stagger": "50ms",
      "candidate_policy": {"deny_remote_cidrs": []}
    },
    "discovery": [{
      "type": "discovery.host_relay",
      "config": {"enable_relay_server": false, "enable_relay_client": true}
    }],
    "services": [{
      "id": "imp_b",
      "service": {
        "type": "service.tcp_import",
        "config": {"service_id": "svc-relay", "listen": "127.0.0.1:0", "wait_for_catalog": true}
      }
    }]
  }]
}`

		var aRT *runtime.NetworkRuntime
		if useLoopbackForAH {
			ahProfile := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [` + hNetJSON + `, ` + aNetJSON + `]
}`
			ahEng, _ := loadEngineFromJSONC(t, dir, "ah.jsonc", ahProfile)
			startEngine(t, ctx, ahEng)
			aRT = ahEng.Networks["net_a"]
		} else {
			hEng, _ := loadEngineFromJSONC(t, dir, "h.jsonc", `{"schema_version":"cwm.config/v1","kind":"profile","networks":[`+hNetJSON+`]}`)
			aEng, _ := loadEngineFromJSONC(t, dir, "a.jsonc", `{"schema_version":"cwm.config/v1","kind":"profile","networks":[`+aNetJSON+`]}`)
			startEngine(t, ctx, hEng)
			startEngine(t, ctx, aEng)
			aRT = aEng.Networks["net_a"]
		}

		bEng, _ := loadEngineFromJSONC(t, dir, "b.jsonc", bProfileJSONC)
		startEngine(t, ctx, bEng)
		bRT := bEng.Networks["net_b"]

		// 1. B discovers A's ServiceDescriptor (including Metadata) via H.
		desc := waitCatalogService(t, ctx, bRT, "svc-relay", aID.NodeID)
		if desc.Metadata["role"] != "publisher" {
			t.Fatalf("unexpected ServiceDescriptor metadata on B: %+v", desc.Metadata)
		}
		importAddr := waitLocalEndpoint(t, ctx, bRT, "listen")

		// 2. B opens TCP connection -> triggers EnsureSession(A) over RelayLink with roster auth.
		conn, err := net.Dial("tcp", importAddr)
		if err != nil {
			t.Fatalf("net.Dial tcp_import: %v", err)
		}
		defer conn.Close()

		part1 := make([]byte, 128*1024)
		part2 := make([]byte, 256*1024)
		_, _ = rand.Read(part1)
		_, _ = rand.Read(part2)
		full := append(append([]byte(nil), part1...), part2...)
		wantSHA := sha256.Sum256(full)

		if _, err := conn.Write(part1); err != nil {
			t.Fatalf("Write part1 over relay: %v", err)
		}
		got1 := make([]byte, len(part1))
		if _, err := io.ReadFull(conn, got1); err != nil {
			t.Fatalf("ReadFull part1 over relay: %v", err)
		}

		// Verify B <-> A session is active over RelayLink (EndpointKindRelay).
		sessBA := waitSessionActive(t, ctx, bRT, aID.NodeID)
		relaySID := sessBA.SessionID
		if len(sessBA.Links) != 1 || sessBA.Links[0].Meta == nil || !sessBA.Links[0].Meta.Capabilities().IsRelay {
			t.Fatalf("expected 1 active RelayLink before direct upgrade, got %+v", sessBA.Links)
		}

		// 3. Inject direct B <-> A candidate -> bind_session into the SAME SessionID,
		//    switch primary to direct, and prune RelayLink (keep_standby_links=0).
		aRT.Host.PublishCandidate(model.Candidate{
			ID:          "a-direct-udp",
			TargetNode:  aID.NodeID,
			HandlerType: "transport.udp",
			Priority:    200,
			CostWeight:  100,
			Scope:       model.ScopeNetwork,
			Spec:        json.RawMessage(`{"address":` + mustJSON(t, aDirectUDPAddr) + `}`),
		})

		upgraded := false
		for !upgraded {
			s := bRT.GetSession(aID.NodeID)
			if s != nil {
				info := s.SnapshotInfo()
				if len(info.Links) == 1 && info.Links[0].State == contract.LinkActive &&
					info.Links[0].Meta != nil && !info.Links[0].Meta.Capabilities().IsRelay {
					if info.SessionID != relaySID {
						t.Fatalf("direct upgrade changed SessionID: got %s, want %s", info.SessionID, relaySID)
					}
					upgraded = true
					break
				}
			}
			select {
			case <-ctx.Done():
				t.Fatalf("timed out waiting for relay->direct upgrade & prune; last=%+v", bRT.GetSession(aID.NodeID).SnapshotInfo().Links)
			case <-time.After(30 * time.Millisecond):
			}
		}

		// 4. Stream Part 2 over the EXACT SAME TCP connection after direct upgrade.
		if _, err := conn.Write(part2); err != nil {
			t.Fatalf("Write part2 after direct upgrade: %v", err)
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		got2, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("ReadAll part2 after direct upgrade: %v", err)
		}
		gotFull := append(got1, got2...)
		if len(gotFull) != len(full) || sha256.Sum256(gotFull) != wantSHA {
			t.Fatalf("relay->direct upgraded payload mismatch: len=%d want=%d", len(gotFull), len(full))
		}
	}

	t.Run("A_and_H_Loopback_B_TCP", func(t *testing.T) {
		runScenario(t, true)
	})
	t.Run("Three_Separated_Runtimes_TCP_UDP", func(t *testing.T) {
		runScenario(t, false)
	})
}
