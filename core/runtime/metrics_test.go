package runtime

import (
	"context"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

type metricsMockMux struct {
	links          []contract.LinkMetricsSnapshot
	decision       contract.PathDecision
	activeChannels int
	metrics        contract.SessionMetricsSnapshot
}

func (m *metricsMockMux) Type() string     { return "mux.mock_metrics" }
func (m *metricsMockMux) Protocol() string { return "mux.mock_metrics/1" }
func (m *metricsMockMux) BindSession(contract.SessionBinding) (contract.Channel, error) {
	return nil, nil
}
func (m *metricsMockMux) AddLink(contract.MuxLinkHandle) error          { return nil }
func (m *metricsMockMux) RemoveLink(model.LinkID, error)                {}
func (m *metricsMockMux) SnapshotLinks() []contract.LinkMetricsSnapshot { return m.links }
func (m *metricsMockMux) OpenChannel(context.Context, contract.ChannelOpenSpec) (contract.Channel, error) {
	return nil, contract.ErrNotSupported
}
func (m *metricsMockMux) SendExtDatagram(model.ExtFrameID, *model.Buffer) error { return nil }
func (m *metricsMockMux) Close(error) error                                     { return nil }
func (m *metricsMockMux) CurrentPathDecision() contract.PathDecision            { return m.decision }
func (m *metricsMockMux) ActiveChannelCount() int                               { return m.activeChannels }
func (m *metricsMockMux) SessionMetrics() contract.SessionMetricsSnapshot       { return m.metrics }

type plainMockMux struct {
	links []contract.LinkMetricsSnapshot
}

func (m *plainMockMux) Type() string     { return "mux.plain" }
func (m *plainMockMux) Protocol() string { return "mux.plain/1" }
func (m *plainMockMux) BindSession(contract.SessionBinding) (contract.Channel, error) {
	return nil, nil
}
func (m *plainMockMux) AddLink(contract.MuxLinkHandle) error          { return nil }
func (m *plainMockMux) RemoveLink(model.LinkID, error)                {}
func (m *plainMockMux) SnapshotLinks() []contract.LinkMetricsSnapshot { return m.links }
func (m *plainMockMux) OpenChannel(context.Context, contract.ChannelOpenSpec) (contract.Channel, error) {
	return nil, contract.ErrNotSupported
}
func (m *plainMockMux) SendExtDatagram(model.ExtFrameID, *model.Buffer) error { return nil }
func (m *plainMockMux) Close(error) error                                     { return nil }

type mockStatsService struct {
	stats map[string]uint64
}

func (s *mockStatsService) Type() string                { return "service.mock_stats" }
func (s *mockStatsService) StatsMap() map[string]uint64 { return s.stats }

type mockPlainService struct{}

func (s *mockPlainService) Type() string { return "service.plain" }

func TestNetworkSnapshot_SessionSocketAndServiceMetrics(t *testing.T) {
	rt := NewNetworkRuntime(NetworkRuntimeConfig{ID: "net-metrics"})

	// Attach two SharedPacketSockets with synthetic unmatched + overflow drops.
	rawSockB := newMockRawPacketSocket("127.0.0.1:20002")
	sockB, err := rt.AddPacketSocket("sock-b", rawSockB)
	if err != nil {
		t.Fatalf("AddPacketSocket sock-b: %v", err)
	}
	defer func() { _ = sockB.Close() }()

	rawSockA := newMockRawPacketSocket("127.0.0.1:20001")
	sockA, err := rt.AddPacketSocket("sock-a", rawSockA)
	if err != nil {
		t.Fatalf("AddPacketSocket sock-a: %v", err)
	}
	defer func() { _ = sockA.Close() }()

	// Inject 2 unmatched packets on sock-a.
	from := mockPacketAddr("198.51.100.10:5000")
	rawSockA.inject([]byte("unmatched-1"), from)
	rawSockA.inject([]byte("unmatched-2"), from)

	// Subscribe on sock-b and overflow its queue by 3 packets.
	subB, err := sockB.Subscribe("slow-sub", 10, func(pkt []byte, _ contract.PacketAddr) bool {
		return len(pkt) > 0 && pkt[0] == 0xAA
	})
	if err != nil {
		t.Fatalf("Subscribe sock-b: %v", err)
	}
	defer func() { _ = subB.Close() }()
	for i := 0; i < DefaultSubscriptionQueueDepth+3; i++ {
		rawSockB.inject([]byte{0xAA, byte(i)}, from)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if sockA.DroppedUnmatched() == 2 && sockB.DroppedOverflow() == 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if sockA.DroppedUnmatched() != 2 {
		t.Fatalf("sockA DroppedUnmatched = %d, want 2", sockA.DroppedUnmatched())
	}
	if sockB.DroppedOverflow() != 3 {
		t.Fatalf("sockB DroppedOverflow = %d, want 3", sockB.DroppedOverflow())
	}

	// Add two sessions: one with optional telemetry providers, one without.
	sid1, _ := model.ParseSessionID("11111111111111111111111111111111")
	sid2, _ := model.ParseSessionID("22222222222222222222222222222222")
	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.9:17000", Transport: "udp"}
	meta := model.NewLinkMeta(model.DirectionOutbound, "udp-1", ep, ep, model.LinkCapabilities{
		NativeReliability: model.ReliabilityUnreliablePacket,
		MaxFrameBytes:     1227,
		CostWeight:        100,
	})
	meta.SetClaim("secret.key", "do-not-leak-in-snapshot")

	rt.sessionsMu.Lock()
	rt.sessions["n_peer_b"] = &PeerSession{
		SessionID: sid2,
		Peer:      model.PeerIdentity{NodeID: "n_peer_b", DisplayName: "PlainPeer"},
		State:     contract.SessionActive,
		Links:     NewLinkSet(),
		Mux: &plainMockMux{
			links: []contract.LinkMetricsSnapshot{{LinkID: 9, Meta: meta, State: contract.LinkActive}},
		},
	}
	rt.sessions["n_peer_a"] = &PeerSession{
		SessionID: sid1,
		Peer:      model.PeerIdentity{NodeID: "n_peer_a", DisplayName: "TelemetryPeer"},
		State:     contract.SessionActive,
		Links:     NewLinkSet(),
		Mux: &metricsMockMux{
			activeChannels: 4,
			metrics: contract.SessionMetricsSnapshot{
				Migrations:    7,
				DatagramDrops: 11,
			},
			decision: contract.PathDecision{
				StreamPrimary:   3,
				DatagramPrimary: 3,
			},
			links: []contract.LinkMetricsSnapshot{
				{
					LinkID:      3,
					Meta:        meta,
					State:       contract.LinkActive,
					SmoothedRTT: 15 * time.Millisecond,
					TxBytes:     123456,
					RxBytes:     654321,
					TxFrames:    900,
					RxFrames:    850,
				},
			},
		},
	}
	rt.sessionsMu.Unlock()

	// Mount one stats-providing service and one plain service.
	svcStatsSrc := map[string]uint64{
		"tx_packets": 42,
		"dropped":    3,
	}
	rt.mu.Lock()
	rt.Services = []mountedService{
		{id: "plain-svc", pluginID: "plain-svc", service: &mockPlainService{}},
		{id: "stats-svc", pluginID: "stats-svc", service: &mockStatsService{stats: svcStatsSrc}},
	}
	rt.mu.Unlock()

	snap := rt.Snapshot()

	// Verify deterministic sorted Sessions and optional interface population.
	if len(snap.Sessions) != 2 {
		t.Fatalf("len(Sessions) = %d, want 2", len(snap.Sessions))
	}
	sA := snap.Sessions[0]
	if sA.Peer.NodeID != "n_peer_a" || sA.ActiveChannels != 4 || sA.Migrations != 7 || sA.DatagramDrops != 11 {
		t.Fatalf("unexpected sA telemetry: %+v", sA)
	}
	if len(sA.Links) != 1 || sA.Links[0].TxBytes != 123456 || sA.Links[0].RxBytes != 654321 || sA.Links[0].TxFrames != 900 || sA.Links[0].RxFrames != 850 {
		t.Fatalf("unexpected sA link metrics: %+v", sA.Links)
	}
	sB := snap.Sessions[1]
	if sB.Peer.NodeID != "n_peer_b" || sB.ActiveChannels != 0 || sB.Migrations != 0 || sB.DatagramDrops != 0 {
		t.Fatalf("unexpected sB fallback telemetry: %+v", sB)
	}

	// Verify deterministic sorted PacketSockets.
	if len(snap.PacketSockets) != 2 {
		t.Fatalf("len(PacketSockets) = %d, want 2", len(snap.PacketSockets))
	}
	if snap.PacketSockets[0].ID != "sock-a" || snap.PacketSockets[0].DroppedUnmatched != 2 || snap.PacketSockets[0].DroppedOverflow != 0 {
		t.Fatalf("unexpected sock-a snapshot: %+v", snap.PacketSockets[0])
	}
	if snap.PacketSockets[0].Local.Value != "127.0.0.1:20001" {
		t.Fatalf("unexpected sock-a local: %+v", snap.PacketSockets[0].Local)
	}
	if snap.PacketSockets[1].ID != "sock-b" || snap.PacketSockets[1].DroppedUnmatched != 0 || snap.PacketSockets[1].DroppedOverflow != 3 {
		t.Fatalf("unexpected sock-b snapshot: %+v", snap.PacketSockets[1])
	}

	// Verify ServiceStats and defensive cloning.
	if len(snap.ServiceStats) != 1 {
		t.Fatalf("len(ServiceStats) = %d, want 1", len(snap.ServiceStats))
	}
	if snap.ServiceStats[0].PluginID != "stats-svc" || snap.ServiceStats[0].PluginType != "service.mock_stats" {
		t.Fatalf("unexpected ServiceStats header: %+v", snap.ServiceStats[0])
	}
	if snap.ServiceStats[0].Stats["tx_packets"] != 42 || snap.ServiceStats[0].Stats["dropped"] != 3 {
		t.Fatalf("unexpected ServiceStats values: %+v", snap.ServiceStats[0].Stats)
	}
	// Mutating source map must not mutate already-returned snapshot.
	svcStatsSrc["tx_packets"] = 999
	if snap.ServiceStats[0].Stats["tx_packets"] != 42 {
		t.Fatal("ServiceStats map was not defensively cloned")
	}
}
