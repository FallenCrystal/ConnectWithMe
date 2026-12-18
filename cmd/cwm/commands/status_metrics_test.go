package commands

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"ConnectWithMe/cmd/cwm/adminipc"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

func TestFormatHumanBytes(t *testing.T) {
	cases := []struct {
		in   uint64
		want string
	}{
		{0, "0 B"},
		{512, "512 B"},
		{1023, "1023 B"},
		{1024, "1.0 KiB"},
		{1536, "1.5 KiB"},
		{1024 * 1024, "1.0 MiB"},
		{5*1024*1024 + 512*1024, "5.5 MiB"},
		{2 * 1024 * 1024 * 1024, "2.0 GiB"},
		{3 * 1024 * 1024 * 1024 * 1024, "3.0 TiB"},
	}
	for _, tc := range cases {
		if got := formatHumanBytes(tc.in); got != tc.want {
			t.Errorf("formatHumanBytes(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRenderStatusText_TelemetryAndPacketSockets(t *testing.T) {
	now := time.Date(2026, 12, 18, 9, 30, 0, 0, time.UTC)
	sid, err := model.ParseSessionID("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}

	inst := adminipc.InstanceRecord{
		PID:       4242,
		Addr:      "127.0.0.1:54321",
		Token:     "must-never-appear-in-status-text",
		Profile:   "/abs/host.jsonc",
		StartedAt: now,
	}
	snap := &adminipc.StatusSnapshot{
		Version:   "0.2.0",
		StartedAt: now,
		Profile:   "/abs/host.jsonc",
		Networks: []adminipc.NetworkStatus{
			{
				ID: "main",
				Local: adminipc.PeerIdentityStatus{
					NodeID:      "n_local0000000000000000000",
					DisplayName: "Host",
				},
				LocalEndpoints: []adminipc.LocalEndpointStatus{
					{
						PluginID: "tcp-in",
						Name:     "listen",
						Endpoint: model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:18080", Transport: "tcp"},
					},
				},
				PacketSockets: []adminipc.PacketSocketStatus{
					{
						ID:               "udp_main",
						Local:            model.EndpointDesc{Kind: model.EndpointKindIP, Value: "0.0.0.0:17002", Transport: "udp"},
						DroppedUnmatched: 14,
						DroppedOverflow:  3,
					},
				},
				ServiceStats: []adminipc.ServiceStatsStatus{
					{
						PluginID:   "tun-0",
						PluginType: "service.tun",
						Stats: map[string]uint64{
							"tx_packets": 100,
							"rx_packets": 200,
						},
					},
				},
				Sessions: []adminipc.SessionStatus{
					{
						Peer: adminipc.PeerIdentityStatus{
							NodeID:      "n_peer00000000000000000000",
							DisplayName: "PlayerB",
						},
						SessionID:       sid,
						State:           contract.SessionActive,
						StreamPrimary:   7,
						DatagramPrimary: 8,
						Standby:         []model.LinkID{9},
						ActiveChannels:  5,
						Migrations:      12,
						DatagramDrops:   3,
						Links: []adminipc.LinkMetricsStatus{
							{
								LinkID:      7,
								State:       contract.LinkActive,
								SmoothedRTT: 18 * time.Millisecond,
								RTTJitter:   3 * time.Millisecond,
								LossRate:    0.015,
								Score:       24.5,
								TxBytes:     1536 * 1024, // 1.5 MiB
								RxBytes:     2048,        // 2.0 KiB
								TxFrames:    300,
								RxFrames:    42,
								Meta: &adminipc.LinkMetaStatus{
									EffectiveRemote: model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.5:17000", Transport: "udp"},
								},
							},
						},
					},
				},
			},
		},
	}

	var buf bytes.Buffer
	renderStatusText(&buf, inst, snap)
	out := buf.String()

	if strings.Contains(out, inst.Token) {
		t.Fatalf("SECURITY VIOLATION: token leaked in status text:\n%s", out)
	}

	wants := []string{
		"LocalEndpoints:",
		"PacketSockets:",
		"- udp_main (udp:0.0.0.0:17002) dropped_unmatched=14 dropped_overflow=3",
		"ServiceStats:",
		"- tun-0 (service.tun): rx_packets=200 tx_packets=100",
		"Paths: StreamPrimary=#7  DatagramPrimary=#8  Standby=[#9]",
		"Stats: ActiveChannels=5  Migrations=12  DatagramDrops=3",
		"Link #7 [active] transport=udp remote=udp:203.0.113.5:17000 srtt=18ms jitter=3ms loss=1.50% score=24.5 tx=1.5 MiB (300 frames) rx=2.0 KiB (42 frames)",
	}
	for _, want := range wants {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in renderStatusText output:\n%s", want, out)
		}
	}

	// Verify JSON serialization keeps clean snake_case and backward-compatible structure.
	rawJSON, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("json.Marshal(snap): %v", err)
	}
	for _, key := range []string{
		`"packet_sockets"`,
		`"dropped_unmatched":14`,
		`"dropped_overflow":3`,
		`"active_channels":5`,
		`"migrations":12`,
		`"datagram_drops":3`,
		`"tx_bytes":1572864`,
		`"rx_bytes":2048`,
		`"tx_frames":300`,
		`"rx_frames":42`,
	} {
		if !strings.Contains(string(rawJSON), key) {
			t.Errorf("missing JSON fragment %s in:\n%s", key, string(rawJSON))
		}
	}

	// When PacketSockets and ServiceStats are empty, those sections are omitted in text and JSON.
	snapEmpty := &adminipc.StatusSnapshot{
		Version: "0.2.0",
		Networks: []adminipc.NetworkStatus{
			{
				ID:    "empty",
				Local: adminipc.PeerIdentityStatus{NodeID: "n_empty0000000000000000000"},
			},
		},
	}
	var emptyBuf bytes.Buffer
	renderStatusText(&emptyBuf, inst, snapEmpty)
	if strings.Contains(emptyBuf.String(), "PacketSockets:") || strings.Contains(emptyBuf.String(), "ServiceStats:") {
		t.Fatalf("unexpected empty sections in:\n%s", emptyBuf.String())
	}
	emptyJSON, err := json.Marshal(snapEmpty)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(emptyJSON), "packet_sockets") || strings.Contains(string(emptyJSON), "service_stats") {
		t.Fatalf("expected packet_sockets and service_stats omitted when empty:\n%s", string(emptyJSON))
	}
}
