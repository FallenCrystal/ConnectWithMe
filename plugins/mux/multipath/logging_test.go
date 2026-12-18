package multipath_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/events"
	"ConnectWithMe/core/model"
	"ConnectWithMe/plugins/mux/multipath"
)

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) Lines() []map[string]any {
	b.mu.Lock()
	raw := b.buf.String()
	b.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err == nil {
			out = append(out, m)
		}
	}
	return out
}

func (b *syncLogBuffer) Raw() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestMultipathMux_StructuredLoggingAndRateLimiting(t *testing.T) {
	var buf syncLogBuffer
	baseHandler := events.NewRedactingHandler(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	netLogger := events.NetworkLogger(slog.New(baseHandler), "net_mux_log")
	muxLoggerA := events.WithPlugin(netLogger, multipath.PluginType, "mux.multipath@peer_b")
	muxLoggerB := events.WithPlugin(netLogger, multipath.PluginType, "mux.multipath@peer_a")

	mA := multipath.New()
	mB := multipath.New()

	cfgA := multipath.NewConfig()
	cfgA.ProbeWarmupInterval = 20 * 1e6 // 20ms
	cfgA.ProbeWarmupCount = 3
	cfgA.ProbeInterval = 200 * 1e6 // 200ms (05 §0.1 minimum)
	cfgA.DatagramQueueLimit = 2

	if err := mA.Provision(contract.ProvisionContext{
		Context:    context.Background(),
		NetworkID:  "net_mux_log",
		InstanceID: "mux.multipath@peer_b",
		Logger:     muxLoggerA,
	}, cfgA); err != nil {
		t.Fatalf("Provision A: %v", err)
	}
	if err := mB.Provision(contract.ProvisionContext{
		Context:    context.Background(),
		NetworkID:  "net_mux_log",
		InstanceID: "mux.multipath@peer_a",
		Logger:     muxLoggerB,
	}, cfgA); err != nil {
		t.Fatalf("Provision B: %v", err)
	}

	policyA := &testPathPolicy{minSamples: 2}
	policyB := &testPathPolicy{minSamples: 2}

	peerA := model.PeerIdentity{NodeID: "n_aaaaaaaaaaaaaaaaaaaaaaaa"}
	peerB := model.PeerIdentity{NodeID: "n_bbbbbbbbbbbbbbbbbbbbbbbb"}

	acceptedCh := make(chan contract.Channel, 4)
	if _, err := mA.BindSession(contract.SessionBinding{
		IsInitiator: true,
		Peer:        peerB,
		Policy:      policyA,
	}); err != nil {
		t.Fatalf("BindSession A: %v", err)
	}
	if _, err := mB.BindSession(contract.SessionBinding{
		IsInitiator: false,
		Peer:        peerA,
		Policy:      policyB,
		OnAcceptChannel: func(ch contract.Channel) {
			acceptedCh <- ch
		},
	}); err != nil {
		t.Fatalf("BindSession B: %v", err)
	}

	// Attach reliable link #1.
	c1A, c1B := newChanCarrierPair(65510)
	meta1A := model.NewLinkMeta(model.DirectionOutbound, "tcp-1",
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:40001", Transport: "tcp"},
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:50001", Transport: "tcp"},
		model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65510},
	)
	meta1B := model.NewLinkMeta(model.DirectionInbound, "tcp-1",
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:50001", Transport: "tcp"},
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:40001", Transport: "tcp"},
		model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65510},
	)
	if err := mA.AddLink(contract.MuxLinkHandle{ID: 1, Meta: meta1A, Carrier: c1A}); err != nil {
		t.Fatalf("AddLink 1 A: %v", err)
	}
	if err := mB.AddLink(contract.MuxLinkHandle{ID: 1, Meta: meta1B, Carrier: c1B}); err != nil {
		t.Fatalf("AddLink 1 B: %v", err)
	}

	// Attach unreliable UDP/KCP link #2 so KCP ARQ initialization & switch logs fire.
	c2A, c2B := newChanCarrierPair(1202)
	meta2A := model.NewLinkMeta(model.DirectionOutbound, "udp-2",
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:40002", Transport: "udp"},
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:50002", Transport: "udp"},
		model.LinkCapabilities{NativeReliability: model.ReliabilityUnreliablePacket, MaxFrameBytes: 1202},
	)
	meta2B := model.NewLinkMeta(model.DirectionInbound, "udp-2",
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:50002", Transport: "udp"},
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:40002", Transport: "udp"},
		model.LinkCapabilities{NativeReliability: model.ReliabilityUnreliablePacket, MaxFrameBytes: 1202},
	)
	if err := mA.AddLink(contract.MuxLinkHandle{ID: 2, Meta: meta2A, Carrier: c2A}); err != nil {
		t.Fatalf("AddLink 2 A: %v", err)
	}
	if err := mB.AddLink(contract.MuxLinkHandle{ID: 2, Meta: meta2B, Carrier: c2B}); err != nil {
		t.Fatalf("AddLink 2 B: %v", err)
	}

	// Wait until link 2 warms up, then force primary switch to link 2.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snaps := mA.SnapshotLinks()
		active := 0
		for _, s := range snaps {
			if s.State == contract.LinkActive {
				active++
			}
		}
		if active == 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	policyA.setForced(2, 2, nil)
	time.Sleep(300 * time.Millisecond)

	// Open a channel and exchange a small payload containing a fake secret value to verify payload never leaks into logs.
	secretPayload := "TOP_SECRET_PAYLOAD_DO_NOT_LOG_987654321"
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	chA, err := mA.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   peerB.NodeID,
		ServiceID:    "svc-log-test",
		Delivery:     model.DeliveryReliableOrdered,
		PayloadProto: model.ProtoRawBytes,
	})
	if err != nil {
		t.Fatalf("OpenChannel: %v", err)
	}
	chB := <-acceptedCh
	stA, _ := chA.AsStream()
	stB, _ := chB.AsStream()
	if _, err := stA.Write([]byte(secretPayload)); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	got := make([]byte, len(secretPayload))
	if _, err := stB.Read(got); err != nil {
		t.Fatalf("read payload: %v", err)
	}

	// Inject burst of 20 malformed frames on link 1 to verify 10s rate limiter suppresses hot-path drops.
	for i := 0; i < 20; i++ {
		bad := model.AcquireBuffer(1)
		bad.Bytes()[0] = 0xFF // invalid version
		_ = c1B.SendFrame(context.Background(), bad)
	}
	// Inject malformed KCP ARQ segment on link 2 to verify KCP ARQ debug logging.
	for i := 0; i < 5; i++ {
		badKCP := model.AcquireBuffer(3)
		badKCP.Bytes()[0] = 0x1F // ver=1, type=ARQ_SEGMENT
		badKCP.Bytes()[1] = 0xAA
		badKCP.Bytes()[2] = 0xBB
		_ = c2B.SendFrame(context.Background(), badKCP)
	}
	time.Sleep(150 * time.Millisecond)

	// Detach link 2 and close sessions.
	mA.RemoveLink(2, errors.New("test detach"))
	_ = mA.Close(errors.New("test session close"))
	_ = mB.Close(errors.New("test session close"))

	raw := buf.Raw()
	if strings.Contains(raw, secretPayload) {
		t.Fatalf("application payload leaked into mux logs:\n%s", raw)
	}

	lines := buf.Lines()
	if len(lines) == 0 {
		t.Fatal("expected structured JSON log records from mux.multipath, got 0")
	}

	var (
		hasSessionOpened  bool
		hasSessionClosed  bool
		hasLinkAttached   bool
		hasLinkDetached   bool
		hasPrimarySwitch  bool
		hasKCPInit        bool
		hasKCPInputReject bool
		dropLogCount      int
	)
	for _, rec := range lines {
		if rec["network_id"] != "net_mux_log" {
			t.Errorf("record missing expected network_id: %v", rec)
		}
		if rec["plugin_type"] != multipath.PluginType {
			t.Errorf("record missing expected plugin_type: %v", rec)
		}
		if rec["plugin_id"] == nil || rec["plugin_id"] == "" {
			t.Errorf("record missing plugin_id: %v", rec)
		}
		msg, _ := rec["msg"].(string)
		switch msg {
		case "multipath session opened":
			hasSessionOpened = true
		case "multipath session closed":
			hasSessionClosed = true
		case "multipath link attached":
			hasLinkAttached = true
		case "multipath link detached":
			hasLinkDetached = true
		case "multipath primary path switched":
			if _, ok := rec["rtt_ms"]; !ok {
				t.Errorf("primary path switched record missing rtt_ms: %v", rec)
			}
			if _, ok := rec["loss_rate"]; !ok {
				t.Errorf("primary path switched record missing loss_rate: %v", rec)
			}
			hasPrimarySwitch = true
		case "multipath kcp arq initialized":
			hasKCPInit = true
		case "multipath kcp arq input rejected":
			hasKCPInputReject = true
		case "multipath dropped frame":
			dropLogCount++
		}
	}

	if !hasSessionOpened {
		t.Errorf("missing 'multipath session opened' log\n%s", raw)
	}
	if !hasSessionClosed {
		t.Errorf("missing 'multipath session closed' log\n%s", raw)
	}
	if !hasLinkAttached {
		t.Errorf("missing 'multipath link attached' log\n%s", raw)
	}
	if !hasLinkDetached {
		t.Errorf("missing 'multipath link detached' log\n%s", raw)
	}
	if !hasPrimarySwitch {
		t.Errorf("missing 'multipath primary path switched' log with rtt_ms/loss_rate\n%s", raw)
	}
	if !hasKCPInit {
		t.Errorf("missing 'multipath kcp arq initialized' log\n%s", raw)
	}
	if !hasKCPInputReject {
		t.Errorf("missing 'multipath kcp arq input rejected' log\n%s", raw)
	}
	if dropLogCount == 0 || dropLogCount > 2 {
		t.Errorf("expected rate-limited drop log count in [1,2] for burst of 20 malformed frames, got %d\n%s", dropLogCount, raw)
	}
}
