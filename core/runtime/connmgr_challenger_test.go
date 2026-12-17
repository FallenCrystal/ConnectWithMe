package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/plugins/discovery/hostrelay"
	"ConnectWithMe/plugins/transport/tcp"
	"ConnectWithMe/plugins/transport/udp"
	"ConnectWithMe/plugins/transport/ws"
)

func TestChallenger_CandidateFilter_EdgeCasesAndNonIPAllow(t *testing.T) {
	rt := NewNetworkRuntime(NetworkRuntimeConfig{
		ID: "cf_challenger",
		ConnectionCfg: config.ConnectionConfig{
			CandidatePolicy: config.CandidatePolicy{
				DenyRemoteCIDRs: config.DefaultDenyRemoteCIDRs(),
			},
		},
		DecodeDialSpec: func(ht string, raw json.RawMessage) (any, error) {
			switch ht {
			case tcp.PluginType:
				var d tcp.DialSpec
				if err := json.Unmarshal(raw, &d); err != nil {
					return nil, err
				}
				return d, d.Validate()
			case udp.PluginType:
				var d udp.DialSpec
				if err := json.Unmarshal(raw, &d); err != nil {
					return nil, err
				}
				return d, d.Validate()
			case ws.PluginType:
				var d ws.DialSpec
				if err := json.Unmarshal(raw, &d); err != nil {
					return nil, err
				}
				return d, d.Validate()
			case hostrelay.PluginType:
				var d hostrelay.DialSpec
				if err := json.Unmarshal(raw, &d); err != nil {
					return nil, err
				}
				return d, d.Validate()
			default:
				return nil, errors.New("unknown handler")
			}
		},
	})

	noop := func(context.Context, model.NodeID, any, any) (contract.RawLink, error) {
		return nil, errors.New("noop")
	}
	rt.RegisterConnector(tcp.PluginType, funcConnector{noop})
	rt.RegisterConnector(udp.PluginType, funcConnector{noop})
	rt.RegisterConnector(ws.PluginType, funcConnector{noop})
	rt.RegisterConnector(hostrelay.PluginType, funcConnector{noop})

	target := model.NodeID("n_target_node_1")
	anchor := model.NodeID("n_anchor_host_1")

	// Denied candidates:
	// - IPv4-mapped IPv6 loopback (both TCP and WS URL, uppercase too)
	// - IPv6 link-local with zone ID (TCP and percent-encoded / unencoded WS URL)
	// - Uppercase/weird URL hosts (WSS://LOCALHOST:8443/cwm, wss://user@127.0.0.1/cwm, WSS://EVIL.EXAMPLE/cwm)
	// - Unspecified 0.0.0.0 / multicast 224.0.0.1 / link-local 169.254.169.254
	// - Expired TTLMs even with future IssuedAt
	denied := []model.Candidate{
		{ID: "d_v4map_tcp", TargetNode: target, HandlerType: tcp.PluginType, Spec: json.RawMessage(`{"address":"[::ffff:127.0.0.1]:7001"}`)},
		{ID: "d_v4map_udp", TargetNode: target, HandlerType: udp.PluginType, Spec: json.RawMessage(`{"address":"[::FFFF:127.0.0.1]:7001"}`)},
		{ID: "d_v4map_ws", TargetNode: target, HandlerType: ws.PluginType, Spec: json.RawMessage(`{"url":"WSS://[::FFFF:127.0.0.1]:8443/cwm"}`)},
		{ID: "d_zone_tcp", TargetNode: target, HandlerType: tcp.PluginType, Spec: json.RawMessage(`{"address":"[fe80::1%eth0]:7001"}`)},
		{ID: "d_zone_ws_pct", TargetNode: target, HandlerType: ws.PluginType, Spec: json.RawMessage(`{"url":"wss://[fe80::1%25eth0]:8443/cwm"}`)},
		{ID: "d_zone_ws_raw", TargetNode: target, HandlerType: ws.PluginType, Spec: json.RawMessage(`{"url":"wss://[fe80::1%eth0]:8443/cwm"}`)},
		{ID: "d_upper_lo", TargetNode: target, HandlerType: ws.PluginType, Spec: json.RawMessage(`{"url":"WSS://LOCALHOST:8443/cwm"}`)},
		{ID: "d_userinfo_lo", TargetNode: target, HandlerType: ws.PluginType, Spec: json.RawMessage(`{"url":"wss://user:pass@127.0.0.1:8443/cwm"}`)},
		{ID: "d_upper_dns_bad", TargetNode: target, HandlerType: ws.PluginType, Spec: json.RawMessage(`{"url":"WSS://BAD.HOST.EXAMPLE:8443/cwm"}`)},
		{ID: "d_meta_169", TargetNode: target, HandlerType: tcp.PluginType, Spec: json.RawMessage(`{"address":"169.254.169.254:80"}`)},
		{ID: "d_mcast", TargetNode: target, HandlerType: udp.PluginType, Spec: json.RawMessage(`{"address":"224.0.0.1:17000"}`)},
		{ID: "d_unspec", TargetNode: target, HandlerType: tcp.PluginType, Spec: json.RawMessage(`{"address":"0.0.0.0:7001"}`)},
		{ID: "d_expired", TargetNode: target, HandlerType: tcp.PluginType, TTLMs: 1, IssuedAt: time.Now().Add(24 * time.Hour), Spec: json.RawMessage(`{"address":"203.0.113.55:7001"}`)},
	}
	for _, c := range denied {
		rt.Candidates.UpsertRemoteFrom(anchor, model.SessionID{}, c)
	}

	// Allowed candidates:
	// - Non-IP relay:// candidate (discovery.host_relay) MUST NOT be blocked by DenyRemoteCIDRs
	// - Public IPv4/IPv6 & uppercase public URL host resolving to public IP
	allowed := []model.Candidate{
		{ID: "ok_relay", TargetNode: target, HandlerType: hostrelay.PluginType, IsRelay: true, Spec: json.RawMessage(`{"via":"` + string(anchor) + `"}`)},
		{ID: "ok_ws_upper", TargetNode: target, HandlerType: ws.PluginType, Spec: json.RawMessage(`{"url":"WSS://GOOD.HOST.EXAMPLE:8443/cwm"}`)},
		{ID: "ok_tcp_pub", TargetNode: target, HandlerType: tcp.PluginType, Spec: json.RawMessage(`{"address":"203.0.113.10:7001"}`)},
	}
	for _, c := range allowed {
		rt.Candidates.UpsertRemoteFrom(anchor, model.SessionID{}, c)
	}

	time.Sleep(15 * time.Millisecond)

	lookup := func(_ context.Context, host string) ([]net.IP, error) {
		switch host {
		case "LOCALHOST", "localhost", "BAD.HOST.EXAMPLE":
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		case "GOOD.HOST.EXAMPLE":
			return []net.IP{net.ParseIP("198.51.100.44")}, nil
		default:
			return nil, errors.New("nxdomain")
		}
	}

	got := filterRemoteCandidates(context.Background(), rt, target, lookup)
	gotIDs := map[string]bool{}
	for _, g := range got {
		gotIDs[g.ID] = true
	}
	if len(gotIDs) != len(allowed) {
		t.Fatalf("expected %d allowed candidates, got %d: %+v", len(allowed), len(gotIDs), gotIDs)
	}
	for _, c := range allowed {
		if !gotIDs[c.ID] {
			t.Fatalf("expected allowed candidate %q to survive filter", c.ID)
		}
	}
}

// Probe: Simultaneous dial race where responder (A, larger NodeID) receives session_exists(exSID) from B,
// binds S_A1(exSID, isInitiator=false) BEFORE B's original new_session link L1 completes ConfirmTimeout on A!
func TestChallenger_SimultaneousDialBindBeforeInboundConfirmRace(t *testing.T) {
	nodeB := model.PeerIdentity{NodeID: "n_aaaaaaaaaaaaaaaaaaaaaaaa", DisplayName: "B"} // smaller -> wins
	nodeA := model.PeerIdentity{NodeID: "n_bbbbbbbbbbbbbbbbbbbbbbbb", DisplayName: "A"} // larger -> loses

	muxFactory := func() contract.Plugin {
		m := newCountMockMux()
		m.onAddLink = func(gm *graceMockMux, link contract.MuxLinkHandle) error {
			gm.mu.Lock()
			gm.links[link.ID] = link
			gm.mu.Unlock()
			b := model.AcquireBuffer(4)
			copy(b.Bytes(), "PING")
			return link.Carrier.SendFrame(context.Background(), b)
		}
		return m
	}

	rtA := NewNetworkRuntime(NetworkRuntimeConfig{
		ID: "A",
		Auth: &mockAuthPlugin{
			typ:   "auth.mock",
			local: nodeA,
			peers: map[model.NodeID]model.PeerIdentity{nodeB.NodeID: nodeB},
		},
		MuxSpec:        contract.PluginSpec{Type: "mux.simrace", Category: contract.CategoryMux, NewPlugin: muxFactory},
		ConfirmTimeout: 2 * time.Second,
	})
	rtB := NewNetworkRuntime(NetworkRuntimeConfig{
		ID: "B",
		Auth: &mockAuthPlugin{
			typ:   "auth.mock",
			local: nodeB,
			peers: map[model.NodeID]model.PeerIdentity{nodeA.NodeID: nodeA},
		},
		MuxSpec:        contract.PluginSpec{Type: "mux.simrace", Category: contract.CategoryMux, NewPlugin: muxFactory},
		ConfirmTimeout: 2 * time.Second,
	})

	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "198.51.100.1:7001", Transport: "tcp"}

	// B initiates L1 -> A generates exSID, sends HS_RESP(exSID), waits for PING on cA1.
	// Hold PING on B's cB1 until A has already bound L3 (session_exists -> bind_session(exSID))!
	cB1, cA1 := newChanCarrierPair(65535)
	holdPing := make(chan struct{})
	pingBlocked := make(chan struct{})
	gatedB1 := &gateSecondSendCarrier{inner: cB1, hold: holdPing, reached: pingBlocked}

	l1InDone := make(chan error, 1)
	go func() {
		_, _, err := rtA.AcceptInbound(context.Background(), &mockRawLink{
			meta:   model.NewLinkMeta(model.DirectionInbound, "in", ep, ep, caps),
			packet: cA1,
		}, nil, nil)
		l1InDone <- err
	}()

	l1OutDone := make(chan error, 1)
	go func() {
		_, _, err := rtB.EstablishOutbound(context.Background(), nodeA.NodeID, "b1", &mockRawLink{
			meta:   model.NewLinkMeta(model.DirectionOutbound, "out", ep, ep, caps),
			packet: gatedB1,
		}, nil, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
		l1OutDone <- err
	}()

	<-pingBlocked
	var sessB *PeerSession
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sessB = rtB.GetSession(nodeA.NodeID)
		if sessB != nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if sessB == nil {
		t.Fatal("expected rtB initiator session")
	}
	exSID := sessB.SessionID

	// A dials L2 (new_session) -> B returns session_exists(exSID).
	cA2, cB2 := newChanCarrierPair(65535)
	go func() {
		_, _, _ = rtB.AcceptInbound(context.Background(), &mockRawLink{
			meta:   model.NewLinkMeta(model.DirectionInbound, "in", ep, ep, caps),
			packet: cB2,
		}, nil, nil)
	}()
	_, _, err := rtA.EstablishOutbound(context.Background(), nodeB.NodeID, "a2", &mockRawLink{
		meta:   model.NewLinkMeta(model.DirectionOutbound, "out", ep, ep, caps),
		packet: cA2,
	}, nil, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	var hsErr *HandshakeError
	if !errors.As(err, &hsErr) || hsErr.Code != HandshakeCodeSessionExists || hsErr.SessionID != exSID {
		t.Fatalf("expected session_exists(%s), got %v", exSID, err)
	}

	// A dials L3 bind_session(exSID, isInitiator=false) and commits S_A1 on A BEFORE L1's PING arrives at A!
	cA3, cB3 := newChanCarrierPair(65535)
	l3InDone := make(chan error, 1)
	go func() {
		_, _, err := rtB.AcceptInbound(context.Background(), &mockRawLink{
			meta:   model.NewLinkMeta(model.DirectionInbound, "in", ep, ep, caps),
			packet: cB3,
		}, nil, nil)
		l3InDone <- err
	}()
	l3PL, sessA1, err := rtA.establishOutboundWithBind(context.Background(), nodeB.NodeID, "a3", &mockRawLink{
		meta:   model.NewLinkMeta(model.DirectionOutbound, "out", ep, ep, caps),
		packet: cA3,
	}, nil, "", exSID, false)
	if err != nil {
		t.Fatalf("establishOutboundWithBind L3: %v", err)
	}
	if err := <-l3InDone; err != nil {
		t.Fatalf("L3 AcceptInbound on B: %v", err)
	}

	// Populate candidate/service scoped to (B, exSID) on A before L1 confirms!
	rtA.Candidates.UpsertRemoteFrom(nodeB.NodeID, exSID, model.Candidate{
		ID: "cand_b", TargetNode: nodeB.NodeID, HandlerType: "transport.tcp", Spec: json.RawMessage(`{"address":"203.0.113.9:7001"}`),
	})
	rtA.Catalog.UpsertFrom(nodeB.NodeID, exSID, model.ServiceDescriptor{
		ServiceID: "svc_b", OwnerNode: nodeB.NodeID, Delivery: model.DeliveryReliableOrdered, Version: 1,
	})

	// Now release L1's PING! L1 arrives at A with (Mode=new_session, SessionNonce=bbbb..., stagedSID=exSID)!
	close(holdPing)
	if err := <-l1OutDone; err != nil {
		t.Fatalf("L1 EstablishOutbound on B: %v", err)
	}
	if err := <-l1InDone; err != nil {
		t.Fatalf("L1 AcceptInbound on A: %v", err)
	}

	// Check if S_A1 / L3 and (B, exSID)'s entries survived L1's commitInboundSession!
	curA := rtA.GetSession(nodeB.NodeID)
	if curA == nil || curA.SessionID != exSID {
		t.Fatalf("expected active session %s on A, got %v", exSID, curA)
	}
	if sessA1.Mux.(*countMockMux).closed.Load() || curA != sessA1 {
		t.Fatalf("RACE BUG: L1 commitInboundSession destroyed existing bind_session session S_A1 (links=%d, l3Closed=%v)!",
			curA.Links.Count(), sessA1.Mux.(*countMockMux).closed.Load())
	}
	if got := rtA.Candidates.RemoteCandidates(nodeB.NodeID); len(got) != 1 {
		t.Fatalf("RACE BUG: L1 commitInboundSession wiped (B, exSID) candidates: %+v", got)
	}
	if _, ok := rtA.Catalog.Lookup(nodeB.NodeID, "svc_b"); !ok {
		t.Fatal("RACE BUG: L1 commitInboundSession wiped (B, exSID) service svc_b")
	}
	_ = l3PL
	rtA.CloseSession(nodeB.NodeID, errors.New("done"))
	rtB.CloseSession(nodeA.NodeID, errors.New("done"))
}

// Probe: Simultaneous EnsureSession + CloseSessionGoingAway + session_exists + >3 unauthorized rounds
// (verifying non-unauthorized failure resets consecutiveUnauthorized counter, while >3 consecutive
// unauthorized rounds triggers OnFatalAuthRejected).
func TestChallenger_ConnMgr_ConcurrentEnsureGoingAwayAndUnauthorizedReset(t *testing.T) {
	nodeA := model.PeerIdentity{NodeID: "n_aaaaaaaaaaaaaaaaaaaaaaaa"}
	nodeH := model.PeerIdentity{NodeID: "n_bbbbbbbbbbbbbbbbbbbbbbbb", Grants: model.PeerGrants{IsAnchor: true}}

	muxFactory := func() contract.Plugin {
		m := newCountMockMux()
		m.onAddLink = func(gm *graceMockMux, link contract.MuxLinkHandle) error {
			gm.mu.Lock()
			gm.links[link.ID] = link
			gm.mu.Unlock()
			b := model.AcquireBuffer(4)
			copy(b.Bytes(), "PING")
			return link.Carrier.SendFrame(context.Background(), b)
		}
		return m
	}

	var mode atomic.Int32 // 0=unauthorized, 1=dial error (resets counter), 2=ok
	var attempts atomic.Int32
	fatalCh := make(chan error, 1)

	rtH := NewNetworkRuntime(NetworkRuntimeConfig{
		ID: "H",
		Auth: &mockAuthPlugin{
			typ:   "auth.mock",
			local: nodeH,
			peers: map[model.NodeID]model.PeerIdentity{nodeA.NodeID: nodeA},
		},
		MuxSpec:        contract.PluginSpec{Type: "mux.cm_chal", Category: contract.CategoryMux, NewPlugin: muxFactory},
		ConfirmTimeout: time.Second,
	})

	rtReject := NewNetworkRuntime(NetworkRuntimeConfig{
		ID: "H_rej",
		Auth: &mockAuthPlugin{
			typ:   "auth.mock",
			local: nodeH,
			peers: map[model.NodeID]model.PeerIdentity{}, // unauthorized
		},
	})

	rtA := NewNetworkRuntime(NetworkRuntimeConfig{
		ID: "A",
		Auth: &mockAuthPlugin{
			typ:   "auth.mock",
			local: nodeA,
			peers: map[model.NodeID]model.PeerIdentity{nodeH.NodeID: nodeH},
		},
		MuxSpec:        contract.PluginSpec{Type: "mux.cm_chal", Category: contract.CategoryMux, NewPlugin: muxFactory},
		ConfirmTimeout: time.Second,
		OnFatalAuthRejected: func(_ model.NetworkID, err error) {
			select {
			case fatalCh <- err:
			default:
			}
		},
		Upstreams: []provisionedUpstream{
			{
				ID:                  "h",
				TargetNode:          nodeH.NodeID,
				ReconnectBackoffMin: 10 * time.Millisecond,
				ReconnectBackoffMax: 20 * time.Millisecond,
				Bootstrap:           []provisionedCandidate{{ID: "c1", HandlerType: "transport.mock", Priority: 100}},
			},
		},
	})

	rtA.RegisterConnector("transport.mock", funcConnector{
		fn: func(ctx context.Context, _ model.NodeID, _ any, _ any) (contract.RawLink, error) {
			n := attempts.Add(1)
			// Rounds 1-3: unauthorized; Round 4: dial error (must reset consecutiveUnauthorized to 0!);
			// Rounds 5-8 (4 consecutive): unauthorized -> MUST trigger OnFatalAuthRejected on round 8!
			if n == 4 {
				return nil, errors.New("transient network error")
			}
			if mode.Load() == 2 {
				c1, c2 := newChanCarrierPair(65535)
				caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
				ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:7001", Transport: "tcp"}
				go func() {
					_, _, _ = rtH.AcceptInbound(context.Background(), &mockRawLink{
						meta:   model.NewLinkMeta(model.DirectionInbound, "in", ep, ep, caps),
						packet: c2,
					}, nil, nil)
				}()
				return &mockRawLink{meta: model.NewLinkMeta(model.DirectionOutbound, "out", ep, ep, caps), packet: c1}, nil
			}
			c1, c2 := newChanCarrierPair(65535)
			caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
			ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:7001", Transport: "tcp"}
			go func() {
				_, _, _ = rtReject.AcceptInbound(context.Background(), &mockRawLink{
					meta:   model.NewLinkMeta(model.DirectionInbound, "in", ep, ep, caps),
					packet: c2,
				}, nil, nil)
			}()
			return &mockRawLink{meta: model.NewLinkMeta(model.DirectionOutbound, "out", ep, ep, caps), packet: c1}, nil
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := rtA.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer rtA.Stop(context.Background())

	select {
	case <-fatalCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for fatal auth")
	}
	if got := attempts.Load(); got < 8 {
		t.Fatalf("expected non-unauthorized round 4 to reset counter so fatal triggers at >=8 attempts, got %d", got)
	}

	// Also stress concurrent EnsureSession + CloseSessionGoingAway under -race on a live runtime.
	rt2 := NewNetworkRuntime(NetworkRuntimeConfig{
		ID: "A2",
		Auth: &mockAuthPlugin{
			typ:   "auth.mock",
			local: nodeA,
			peers: map[model.NodeID]model.PeerIdentity{nodeH.NodeID: nodeH},
		},
		MuxSpec:        contract.PluginSpec{Type: "mux.cm_chal", Category: contract.CategoryMux, NewPlugin: muxFactory},
		ConfirmTimeout: time.Second,
		ConnectionCfg: config.ConnectionConfig{
			DialStagger: schema.Duration(10 * time.Millisecond),
		},
		Upstreams: []provisionedUpstream{
			{
				ID:                  "h",
				TargetNode:          nodeH.NodeID,
				ReconnectBackoffMin: 15 * time.Millisecond,
				ReconnectBackoffMax: 30 * time.Millisecond,
				Bootstrap:           []provisionedCandidate{{ID: "c1", HandlerType: "transport.mock", Priority: 100}},
			},
		},
	})
	rt2.RegisterConnector("transport.mock", funcConnector{
		fn: func(ctx context.Context, _ model.NodeID, _ any, _ any) (contract.RawLink, error) {
			c1, c2 := newChanCarrierPair(65535)
			caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
			ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:7002", Transport: "tcp"}
			go func() {
				_, _, _ = rtH.AcceptInbound(context.Background(), &mockRawLink{
					meta:   model.NewLinkMeta(model.DirectionInbound, "in", ep, ep, caps),
					packet: c2,
				}, nil, nil)
			}()
			return &mockRawLink{meta: model.NewLinkMeta(model.DirectionOutbound, "out", ep, ep, caps), packet: c1}, nil
		},
	})
	if err := rt2.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer rt2.Stop(context.Background())

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				eCtx, eCancel := context.WithTimeout(ctx, 150*time.Millisecond)
				_ = rt2.EnsureSession(eCtx, nodeH.NodeID)
				eCancel()
				if idx%2 == 0 {
					rt2.CloseSessionGoingAway(nodeH.NodeID, model.SessionID{}, "churn")
				}
				time.Sleep(10 * time.Millisecond)
			}
		}(i)
	}
	wg.Wait()
}

type gateSecondSendCarrier struct {
	inner   contract.FrameCarrier
	hold    chan struct{}
	reached chan struct{}
	cnt     atomic.Int32
}

func (g *gateSecondSendCarrier) MaxFrameBytes() int          { return g.inner.MaxFrameBytes() }
func (g *gateSecondSendCarrier) SetDeadline(t time.Time) error { return g.inner.SetDeadline(t) }
func (g *gateSecondSendCarrier) Close() error                { return g.inner.Close() }
func (g *gateSecondSendCarrier) RecvFrame(ctx context.Context) (*model.Buffer, error) {
	return g.inner.RecvFrame(ctx)
}
func (g *gateSecondSendCarrier) SendFrame(ctx context.Context, frame *model.Buffer) error {
	if g.cnt.Add(1) == 2 {
		close(g.reached)
		<-g.hold
	}
	return g.inner.SendFrame(ctx, frame)
}
