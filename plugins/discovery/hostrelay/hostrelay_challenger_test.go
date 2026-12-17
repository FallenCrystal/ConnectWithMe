package hostrelay_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/plugins/discovery/hostrelay"
)

func isBufReleased(b *model.Buffer) (released bool) {
	if b == nil {
		return true
	}
	defer func() {
		if recover() != nil {
			released = true
		}
	}()
	b.Retain()
	b.Release()
	return false
}

func TestChallenger_HostRelay_ExtDatagramBeforeAcceptDynamicInboundFinishes(t *testing.T) {
	h := newMockRelayHost("n_peer_a")
	defer h.bus.Close()

	acceptEntered := make(chan contract.RawLink, 1)
	releaseAccept := make(chan struct{})
	h.onAcceptInb = func(ctx context.Context, link contract.RawLink, _ []contract.LinkDecoratorPlugin) error {
		acceptEntered <- link
		<-releaseAccept
		return nil
	}

	p := hostrelay.New()
	if err := p.Provision(contract.ProvisionContext{InstanceID: "hr"}, hostrelay.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	p.BindNetworkHost(h)
	if err := p.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer p.Stop(context.Background())

	h.mu.Lock()
	sigFn := h.sigHandlers[hostrelay.RelayNamespace]
	extFn := h.extHandlers[hostrelay.RelayExtFrameID]
	h.mu.Unlock()

	// Deliver relay_incoming -> synchronously registers circuit, then spawns goroutine blocked in AcceptDynamicInbound.
	inSig, _ := json.Marshal(map[string]any{
		"type": "relay_incoming",
		"cid":  42,
		"from": "n_peer_b",
		"mtu":  1150,
	})
	sigFn(context.Background(), contract.SignalMessage{
		From:      "n_anchor_h",
		To:        "n_peer_a",
		Namespace: hostrelay.RelayNamespace,
		Payload:   inSig,
	})

	var gotLink contract.RawLink
	select {
	case gotLink = <-acceptEntered:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for AcceptDynamicInbound")
	}

	// Send EXT_DATAGRAM BEFORE AcceptDynamicInbound returns!
	buf := model.AcquireBuffer(4 + 5)
	binary.BigEndian.PutUint32(buf.Bytes()[:4], 42)
	copy(buf.Bytes()[4:], "HELLO")
	extFn("n_anchor_h", buf)

	close(releaseAccept)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	recv, err := gotLink.Packet().RecvFrame(ctx)
	if err != nil {
		t.Fatalf("RecvFrame: %v", err)
	}
	defer recv.Release()
	if !bytes.Equal(recv.Bytes(), []byte("HELLO")) {
		t.Fatalf("expected HELLO, got %q", recv.Bytes())
	}
	_ = gotLink.Close()
}

type relayLeakMarker struct {
	pad [32]byte
}

//go:noinline
func attachCleanupMarker(b *model.Buffer) *atomic.Bool {
	var cleaned atomic.Bool
	marker := new(relayLeakMarker)
	runtime.AddCleanup(marker, func(done *atomic.Bool) { done.Store(true) }, &cleaned)
	b.SetOrigin(marker)
	return &cleaned
}

func TestChallenger_HostRelay_MalformedAndUnknownCIDExtDatagramBufferRelease(t *testing.T) {
	h := newMockRelayHost("n_anchor_h")
	defer h.bus.Close()

	p := hostrelay.New()
	if err := p.Provision(contract.ProvisionContext{InstanceID: "hr"}, hostrelay.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	p.BindNetworkHost(h)
	if err := p.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer p.Stop(context.Background())

	h.mu.Lock()
	extFn := h.extHandlers[hostrelay.RelayExtFrameID]
	h.mu.Unlock()

	for _, sz := range []int{0, 1, 2, 3} {
		b := model.AcquireBuffer(sz)
		for i := range b.Bytes() {
			b.Bytes()[i] = byte(i + 1)
		}
		cleaned := attachCleanupMarker(b)

		extFn("n_peer_b", b)
		if !isBufReleased(b) {
			t.Fatalf("malformed %dB EXT_DATAGRAM buffer was NOT released", sz)
		}
		if b.Origin() != nil {
			t.Fatalf("expected b.Origin() == nil after release for %dB EXT_DATAGRAM", sz)
		}
		deadline := time.Now().Add(time.Second)
		for !cleaned.Load() && time.Now().Before(deadline) {
			runtime.GC()
			runtime.Gosched()
			time.Sleep(5 * time.Millisecond)
		}
		if !cleaned.Load() {
			t.Fatalf("AddCleanup marker not collected for %dB EXT_DATAGRAM", sz)
		}
	}

	// Unknown CID (>= 4B)
	unk := model.AcquireBuffer(16)
	binary.BigEndian.PutUint32(unk.Bytes()[:4], 99999)
	extFn("n_peer_b", unk)
	if !isBufReleased(unk) {
		t.Fatal("unknown CID EXT_DATAGRAM buffer was NOT released")
	}

	h.mu.Lock()
	if len(h.sentDatagrams) != 0 {
		t.Fatalf("expected 0 forwarded datagrams for malformed/unknown CID, got %d", len(h.sentDatagrams))
	}
	h.mu.Unlock()
}

func TestChallenger_HostRelay_AllowRelayFalseAndExactMTUBoundary(t *testing.T) {
	makeLink := func(maxFrame int) contract.LinkMetricsSnapshot {
		ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.1:1234", Transport: "udp"}
		meta := model.NewLinkMeta(model.DirectionInbound, "udp", ep, ep, model.LinkCapabilities{
			NativeReliability: model.ReliabilityUnreliablePacket,
			MaxFrameBytes:     maxFrame,
		})
		return contract.LinkMetricsSnapshot{LinkID: 1, Meta: meta, State: contract.LinkActive}
	}

	t.Run("allow_relay_false_requester_and_target", func(t *testing.T) {
		h := newMockRelayHost("n_anchor_h")
		defer h.bus.Close()

		h.mu.Lock()
		h.sessions = []contract.SessionInfo{
			{Peer: model.PeerIdentity{NodeID: "n_allow", Grants: model.PeerGrants{AllowRelay: true}}, State: contract.SessionActive, Links: []contract.LinkMetricsSnapshot{makeLink(1227)}},
			{Peer: model.PeerIdentity{NodeID: "n_deny", Grants: model.PeerGrants{AllowRelay: false}}, State: contract.SessionActive, Links: []contract.LinkMetricsSnapshot{makeLink(1227)}},
		}
		h.mu.Unlock()

		p := hostrelay.New()
		_ = p.Provision(contract.ProvisionContext{InstanceID: "hr"}, hostrelay.DefaultConfig())
		p.BindNetworkHost(h)
		_ = p.Start(context.Background())
		defer p.Stop(context.Background())

		// Verify relay candidate is published ONLY for n_allow, NOT n_deny.
		h.mu.Lock()
		for _, c := range h.published {
			if c.TargetNode == "n_deny" {
				t.Fatalf("published relay candidate for AllowRelay=false peer: %+v", c)
			}
		}
		sigFn := h.sigHandlers[hostrelay.RelayNamespace]
		h.mu.Unlock()

		// 1. Target has AllowRelay=false
		req1, _ := json.Marshal(map[string]any{"type": "relay_open", "req_id": 1, "target": "n_deny"})
		sigFn(context.Background(), contract.SignalMessage{From: "n_allow", To: "n_anchor_h", Namespace: hostrelay.RelayNamespace, Payload: req1})

		// 2. Requester has AllowRelay=false
		req2, _ := json.Marshal(map[string]any{"type": "relay_open", "req_id": 2, "target": "n_allow"})
		sigFn(context.Background(), contract.SignalMessage{From: "n_deny", To: "n_anchor_h", Namespace: hostrelay.RelayNamespace, Payload: req2})

		h.mu.Lock()
		defer h.mu.Unlock()
		if len(h.sentSignals) != 2 {
			t.Fatalf("expected 2 error responses, got %d", len(h.sentSignals))
		}
		for _, sm := range h.sentSignals {
			var resp struct {
				Type string `json:"type"`
				Code string `json:"code"`
			}
			_ = json.Unmarshal(sm.Payload, &resp)
			if resp.Type != "relay_open_err" || resp.Code != "forbidden" {
				t.Fatalf("expected relay_open_err/forbidden, got %+v", resp)
			}
		}
	})

	t.Run("rawMaxFrame_minus_33_equals_relay_mtu_minus_1_rejected", func(t *testing.T) {
		for _, tc := range []struct {
			relayMTU int
			badRaw   int
			goodRaw  int
		}{
			{1150, 1150 + 33 - 1, 1150 + 33},
			{1194, 1194 + 33 - 1, 1194 + 33},
		} {
			h := newMockRelayHost("n_anchor_h")
			cfg := hostrelay.DefaultConfig()
			cfg.RelayMTU = tc.relayMTU

			h.mu.Lock()
			h.sessions = []contract.SessionInfo{
				{Peer: model.PeerIdentity{NodeID: "n_b", Grants: model.PeerGrants{AllowRelay: true}}, State: contract.SessionActive, Links: []contract.LinkMetricsSnapshot{makeLink(tc.goodRaw)}},
				{Peer: model.PeerIdentity{NodeID: "n_a", Grants: model.PeerGrants{AllowRelay: true}}, State: contract.SessionActive, Links: []contract.LinkMetricsSnapshot{makeLink(tc.badRaw)}},
			}
			h.mu.Unlock()

			p := hostrelay.New()
			_ = p.Provision(contract.ProvisionContext{InstanceID: "hr"}, cfg)
			p.BindNetworkHost(h)
			_ = p.Start(context.Background())

			h.mu.Lock()
			sigFn := h.sigHandlers[hostrelay.RelayNamespace]
			h.mu.Unlock()

			reqBad, _ := json.Marshal(map[string]any{"type": "relay_open", "req_id": 10, "target": "n_a"})
			sigFn(context.Background(), contract.SignalMessage{From: "n_b", To: "n_anchor_h", Namespace: hostrelay.RelayNamespace, Payload: reqBad})

			h.mu.Lock()
			if len(h.sentSignals) != 1 {
				t.Fatalf("mtu=%d expected 1 response, got %d", tc.relayMTU, len(h.sentSignals))
			}
			var respBad struct {
				Type string `json:"type"`
				Code string `json:"code"`
			}
			_ = json.Unmarshal(h.sentSignals[0].Payload, &respBad)
			h.sentSignals = nil
			h.sessions[1].Links = []contract.LinkMetricsSnapshot{makeLink(tc.goodRaw)}
			h.mu.Unlock()

			if respBad.Type != "relay_open_err" || respBad.Code != "insufficient_mtu" {
				t.Fatalf("mtu=%d raw=%d: expected insufficient_mtu, got %+v", tc.relayMTU, tc.badRaw, respBad)
			}

			// Exact boundary rawMaxFrame - 33 == relay_mtu MUST succeed.
			reqGood, _ := json.Marshal(map[string]any{"type": "relay_open", "req_id": 11, "target": "n_a"})
			sigFn(context.Background(), contract.SignalMessage{From: "n_b", To: "n_anchor_h", Namespace: hostrelay.RelayNamespace, Payload: reqGood})

			h.mu.Lock()
			nSent := len(h.sentSignals)
			h.mu.Unlock()
			if nSent != 2 { // relay_incoming to A + relay_open_ok to B
				t.Fatalf("mtu=%d raw=%d: expected 2 success signals, got %d", tc.relayMTU, tc.goodRaw, nSent)
			}

			_ = p.Stop(context.Background())
			h.bus.Close()
		}
	})
}

// Security Probe: Third-party peer Z sending spoofed relay_open_ok with guessed req_id
// for B's pending relay_open to anchor H must NOT hijack Connect().
func TestChallenger_HostRelay_ThirdPartyRelayOpenOKHijack(t *testing.T) {
	hB := newMockRelayHost("n_peer_b")
	defer hB.bus.Close()

	pB := hostrelay.New()
	_ = pB.Provision(contract.ProvisionContext{InstanceID: "hr"}, hostrelay.DefaultConfig())
	pB.BindNetworkHost(hB)
	_ = pB.Start(context.Background())
	defer pB.Stop(context.Background())

	conn, ok := pB.Connector(hostrelay.PluginType)
	if !ok {
		t.Fatal("missing connector")
	}

	sentToAnchor := make(chan struct{}, 1)
	hB.mu.Lock()
	hB.onSendSignal = func(_ context.Context, target model.NodeID, _ string, payload []byte) error {
		if target == "n_anchor_h" {
			select {
			case sentToAnchor <- struct{}{}:
			default:
			}
		}
		return nil
	}
	sigFn := hB.sigHandlers[hostrelay.RelayNamespace]
	hB.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	type res struct {
		link contract.RawLink
		err  error
	}
	resCh := make(chan res, 1)
	go func() {
		l, err := conn.Connect(ctx, "n_peer_a", &hostrelay.DialSpec{Via: "n_anchor_h"}, nil)
		resCh <- res{l, err}
	}()

	<-sentToAnchor

	// Evil peer Z sends relay_open_ok claiming req_id=1!
	spoof, _ := json.Marshal(map[string]any{
		"type":   "relay_open_ok",
		"req_id": 1,
		"cid":    777,
		"mtu":    1150,
	})
	sigFn(context.Background(), contract.SignalMessage{
		From:      "n_evil_z",
		To:        "n_peer_b",
		Namespace: hostrelay.RelayNamespace,
		Payload:   spoof,
	})

	r := <-resCh
	if r.link != nil {
		_ = r.link.Close()
	}
	if r.err == nil || !errors.Is(r.err, context.DeadlineExceeded) {
		t.Fatalf("SECURITY BUG: third-party n_evil_z hijacked B's pending relay_open to n_anchor_h! got link=%v err=%v", r.link, r.err)
	}
}
