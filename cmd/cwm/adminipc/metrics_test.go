package adminipc

import (
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/runtime"
)

func TestMetricsEndpoint_AuthMethodAndContent(t *testing.T) {
	runDir := t.TempDir()
	now := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	sid1, _ := model.ParseSessionID("0123456789abcdef0123456789abcdef")
	sid2, _ := model.ParseSessionID("fedcba9876543210fedcba9876543210")

	meta1 := model.NewLinkMeta(
		model.DirectionOutbound,
		"udp-1",
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:17001", Transport: "udp"},
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "10.0.0.99:9999", Transport: "udp"},
		model.LinkCapabilities{NativeReliability: model.ReliabilityUnreliablePacket, MaxFrameBytes: 1227, CostWeight: 100},
	)
	meta1.AppendObservation(model.ObservedEndpoint{
		Endpoint:       model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.10:17000", Transport: "udp"},
		Verified:       true,
		VerifierPlugin: "decorator.proxy_protocol",
		ObservedAt:     now,
	})
	// Unverified observation and claims must NEVER appear in /v1/metrics.
	meta1.AppendObservation(model.ObservedEndpoint{
		Endpoint:       model.EndpointDesc{Kind: model.EndpointKindIP, Value: "192.0.2.77:7777", Transport: "udp"},
		Verified:       false,
		VerifierPlugin: "decorator.http_forwarded",
		ObservedAt:     now,
	})
	meta1.SetClaim("auth.noise.private_key", "SUPER_SECRET_PRIVATE_KEY_DATA")

	meta2 := model.NewLinkMeta(
		model.DirectionInbound,
		"tcp-in",
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:17002", Transport: "tcp"},
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "198.51.100.5:44000", Transport: "tcp"},
		model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535, CostWeight: 100},
	)

	snap := runtime.EngineSnapshot{
		Version:   "0.2.0",
		StartedAt: now,
		Profile:   "/secret/local/path/host.jsonc",
		Networks: []runtime.NetworkSnapshot{
			{
				ID: "net-b",
				Local: model.PeerIdentity{
					NodeID:      "n_local_b00000000000000000",
					DisplayName: "NodeB",
				},
				Sessions: []contract.SessionInfo{
					{
						Peer: model.PeerIdentity{
							NodeID:      "n_peer_2000000000000000000",
							DisplayName: "Peer Two",
						},
						SessionID:      sid2,
						State:          contract.SessionOrphaned,
						ActiveChannels: 1,
						Migrations:     5,
						DatagramDrops:  9,
						Links: []contract.LinkMetricsSnapshot{
							{
								LinkID:         2,
								Meta:           meta2,
								State:          contract.LinkSuspect,
								SmoothedRTT:    250 * time.Millisecond,
								RTTJitter:      30 * time.Millisecond,
								LossRate:       0.125,
								InFlightFrames: 4,
								Score:          math.NaN(),
								TxBytes:        4096,
								RxBytes:        8192,
								TxFrames:       40,
								RxFrames:       80,
							},
						},
					},
				},
			},
			{
				ID: "net-a",
				Local: model.PeerIdentity{
					NodeID:      "n_local_a00000000000000000",
					DisplayName: "NodeA",
				},
				Catalog: []model.ServiceDescriptor{
					{ServiceID: "svc-1", OwnerNode: "n_local_a00000000000000000", Kind: "tcp.forward", Delivery: model.DeliveryReliableOrdered},
				},
				Sessions: []contract.SessionInfo{
					{
						Peer: model.PeerIdentity{
							NodeID:      "n_peer_1000000000000000000",
							DisplayName: "Player \"Quoted\" \\ Line1\nLine2",
						},
						SessionID:       sid1,
						State:           contract.SessionActive,
						StreamPrimary:   7,
						DatagramPrimary: 7,
						ActiveChannels:  3,
						Migrations:      2,
						DatagramDrops:   4,
						Links: []contract.LinkMetricsSnapshot{
							{
								LinkID:         7,
								Meta:           meta1,
								State:          contract.LinkActive,
								ConnectedAt:    now,
								LastRecvAt:     now.Add(time.Second),
								ProbeSamples:   10,
								SmoothedRTT:    17 * time.Millisecond,
								RTTJitter:      2 * time.Millisecond,
								LossRate:       0.025,
								InFlightFrames: 1,
								Score:          23.5,
								TxBytes:        1048576,
								RxBytes:        2097152,
								TxFrames:       1000,
								RxFrames:       1500,
							},
							{
								LinkID:   8,
								Meta:     nil, // nil Meta must be handled gracefully
								State:    contract.LinkWarmingUp,
								LossRate: math.Inf(1),
								TxBytes:  32,
								RxBytes:  0,
								TxFrames: 1,
								RxFrames: 0,
							},
						},
					},
				},
				PacketSockets: []runtime.PacketSocketSnapshot{
					{
						ID:               "udp_main",
						Local:            model.EndpointDesc{Kind: model.EndpointKindIP, Value: "0.0.0.0:17002", Transport: "udp"},
						DroppedUnmatched: 13,
						DroppedOverflow:  7,
					},
				},
				ServiceStats: []runtime.ServiceStatsSnapshot{
					{
						PluginID:   "tun-0",
						PluginType: "service.tun",
						Stats: map[string]uint64{
							"tx_packets":      500,
							"dropped_spoofed": 2,
						},
					},
				},
			},
		},
	}

	srv, err := startWithRunDir(&staticProvider{snap: snap}, snap.Profile, runDir)
	if err != nil {
		t.Fatalf("startWithRunDir: %v", err)
	}
	defer func() { _ = srv.Close(context.Background()) }()

	rawRec, err := os.ReadFile(srv.DiscoveryPath())
	if err != nil {
		t.Fatal(err)
	}
	var rec InstanceRecord
	if err := json.Unmarshal(rawRec, &rec); err != nil {
		t.Fatal(err)
	}

	client := &http.Client{Timeout: 3 * time.Second}
	baseURL := "http://" + srv.Addr()

	// 1. Missing Authorization -> 401
	resp, err := client.Get(baseURL + "/v1/metrics")
	if err != nil {
		t.Fatalf("GET /v1/metrics unauth: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", resp.StatusCode)
	}

	// 2. Wrong Bearer token -> 401
	reqBad, _ := http.NewRequest(http.MethodGet, baseURL+"/v1/metrics", nil)
	reqBad.Header.Set("Authorization", "Bearer "+strings.Repeat("0", 64))
	resp, err = client.Do(reqBad)
	if err != nil {
		t.Fatalf("GET /v1/metrics wrong token: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", resp.StatusCode)
	}

	// 3. Non-GET methods -> 405
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodHead} {
		reqM, _ := http.NewRequest(method, baseURL+"/v1/metrics", nil)
		reqM.Header.Set("Authorization", "Bearer "+rec.Token)
		resp, err = client.Do(reqM)
		if err != nil {
			t.Fatalf("%s /v1/metrics: %v", method, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s /v1/metrics status = %d, want 405", method, resp.StatusCode)
		}
	}

	// 4. Authenticated GET /v1/metrics -> 200 + Prometheus Content-Type
	reqOK, _ := http.NewRequest(http.MethodGet, baseURL+"/v1/metrics", nil)
	reqOK.Header.Set("Authorization", "Bearer "+rec.Token)
	resp, err = client.Do(reqOK)
	if err != nil {
		t.Fatalf("GET /v1/metrics: %v", err)
	}
	rawBody, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Fatalf("Content-Type = %q, want prefix text/plain; version=0.0.4", ct)
	}

	body := string(rawBody)

	// Verify FetchMetrics helper matches exact response.
	fetched, err := FetchMetrics(context.Background(), rec)
	if err != nil {
		t.Fatalf("FetchMetrics: %v", err)
	}
	if fetched != body {
		t.Fatalf("FetchMetrics body mismatch")
	}

	// 5. Security red lines: no token, no LinkMeta claim, no unverified observation, no immediate remote leak, no profile path.
	for _, forbidden := range []string{
		rec.Token,
		"SUPER_SECRET_PRIVATE_KEY_DATA",
		"192.0.2.77",
		"10.0.0.99",
		"/secret/local/path/host.jsonc",
	} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("SECURITY VIOLATION: /v1/metrics leaked forbidden string %q:\n%s", forbidden, body)
		}
	}

	// 6. Verify proper label escaping (quotes, backslashes, newlines escaped; no raw newline split).
	wantEscapedName := `peer_name="Player \"Quoted\" \\ Line1\nLine2"`
	if !strings.Contains(body, wantEscapedName) {
		t.Fatalf("expected properly escaped peer_name %s in:\n%s", wantEscapedName, body)
	}

	// 7. Verify all required Prometheus metrics and exact values are present.
	requiredSubstrings := []string{
		`cwm_info{version="0.2.0"} 1`,
		`cwm_network_sessions{network="net-a"} 1`,
		`cwm_network_sessions{network="net-b"} 1`,
		`cwm_network_catalog_services{network="net-a"} 1`,
		`cwm_session_active_channels{network="net-a",peer="n_peer_1000000000000000000",peer_name="Player \"Quoted\" \\ Line1\nLine2",session_id="0123456789abcdef0123456789abcdef"} 3`,
		`cwm_session_migrations_total{network="net-a",peer="n_peer_1000000000000000000",peer_name="Player \"Quoted\" \\ Line1\nLine2",session_id="0123456789abcdef0123456789abcdef"} 2`,
		`cwm_session_datagram_drops_total{network="net-a",peer="n_peer_1000000000000000000",peer_name="Player \"Quoted\" \\ Line1\nLine2",session_id="0123456789abcdef0123456789abcdef"} 4`,
		`cwm_link_rtt_seconds{network="net-a",peer="n_peer_1000000000000000000",link_id="7",transport="udp",direction="outbound",remote="udp:203.0.113.10:17000"} 0.017`,
		`cwm_link_loss_ratio{network="net-a",peer="n_peer_1000000000000000000",link_id="7",transport="udp",direction="outbound",remote="udp:203.0.113.10:17000"} 0.025`,
		`cwm_link_tx_bytes_total{network="net-a",peer="n_peer_1000000000000000000",link_id="7",transport="udp",direction="outbound",remote="udp:203.0.113.10:17000"} 1048576`,
		`cwm_link_rx_bytes_total{network="net-a",peer="n_peer_1000000000000000000",link_id="7",transport="udp",direction="outbound",remote="udp:203.0.113.10:17000"} 2097152`,
		`cwm_link_tx_frames_total{network="net-a",peer="n_peer_1000000000000000000",link_id="7",transport="udp",direction="outbound",remote="udp:203.0.113.10:17000"} 1000`,
		`cwm_link_rx_frames_total{network="net-a",peer="n_peer_1000000000000000000",link_id="7",transport="udp",direction="outbound",remote="udp:203.0.113.10:17000"} 1500`,
		`cwm_link_score{network="net-b",peer="n_peer_2000000000000000000",link_id="2",transport="tcp",direction="inbound",remote="tcp:198.51.100.5:44000"} NaN`,
		`cwm_link_loss_ratio{network="net-a",peer="n_peer_1000000000000000000",link_id="8",transport="unknown",direction="unknown",remote=""} +Inf`,
		`cwm_packet_socket_dropped_unmatched_total{network="net-a",socket_id="udp_main",local="udp:0.0.0.0:17002"} 13`,
		`cwm_packet_socket_dropped_overflow_total{network="net-a",socket_id="udp_main",local="udp:0.0.0.0:17002"} 7`,
		`cwm_service_plugin_stat{network="net-a",plugin_id="tun-0",plugin_type="service.tun",stat="dropped_spoofed"} 2`,
		`cwm_service_plugin_stat{network="net-a",plugin_id="tun-0",plugin_type="service.tun",stat="tx_packets"} 500`,
	}
	for _, want := range requiredSubstrings {
		if !strings.Contains(body, want) {
			t.Errorf("missing expected metric line %q in:\n%s", want, body)
		}
	}

	// 8. Validate Prometheus exposition structure:
	// - No duplicate # HELP or # TYPE headers for any metric family across multiple networks/sessions/links.
	// - Every non-comment non-empty line matches `<metric_name>[{...}] <value>`.
	seenHelp := make(map[string]int)
	seenType := make(map[string]int)
	for lineNo, line := range strings.Split(body, "\n") {
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "# HELP ") {
			parts := strings.Fields(line)
			if len(parts) < 4 {
				t.Fatalf("line %d: malformed HELP: %q", lineNo+1, line)
			}
			seenHelp[parts[2]]++
			if seenHelp[parts[2]] > 1 {
				t.Fatalf("line %d: duplicate # HELP for %q", lineNo+1, parts[2])
			}
			continue
		}
		if strings.HasPrefix(line, "# TYPE ") {
			parts := strings.Fields(line)
			if len(parts) != 4 || (parts[3] != "counter" && parts[3] != "gauge") {
				t.Fatalf("line %d: malformed TYPE: %q", lineNo+1, line)
			}
			seenType[parts[2]]++
			if seenType[parts[2]] > 1 {
				t.Fatalf("line %d: duplicate # TYPE for %q", lineNo+1, parts[2])
			}
			continue
		}
		// Sample line: must have matching metric name declared in seenType.
		nameEnd := strings.IndexAny(line, "{ ")
		if nameEnd <= 0 {
			t.Fatalf("line %d: malformed sample line: %q", lineNo+1, line)
		}
		metricName := line[:nameEnd]
		if seenType[metricName] != 1 {
			t.Fatalf("line %d: sample metric %q missing preceding # TYPE", lineNo+1, metricName)
		}
		if seenHelp[metricName] != 1 {
			t.Fatalf("line %d: sample metric %q missing preceding # HELP", lineNo+1, metricName)
		}
	}
}

func TestFormatPrometheusMetrics_EmptySnapshot(t *testing.T) {
	out := FormatPrometheusMetrics(runtime.EngineSnapshot{Version: "0.1.0"})
	if !strings.Contains(out, `cwm_info{version="0.1.0"} 1`) {
		t.Fatalf("unexpected empty snapshot metrics:\n%s", out)
	}
	if strings.Contains(out, "cwm_session_") || strings.Contains(out, "cwm_link_") || strings.Contains(out, "cwm_packet_socket_") {
		t.Fatalf("empty snapshot should not emit empty vector families:\n%s", out)
	}
}
