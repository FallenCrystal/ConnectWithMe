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
)

type testDialSpec struct {
	Address string `json:"address,omitempty"`
	URL     string `json:"url,omitempty"`
	Relay   string `json:"relay,omitempty"`
}

func (d testDialSpec) TargetEndpoints() []model.EndpointDesc {
	if d.Address != "" {
		kind := model.EndpointKindHostPort
		if _, _, err := net.SplitHostPort(d.Address); err == nil {
			if addr, _, _ := net.SplitHostPort(d.Address); net.ParseIP(addr) != nil {
				kind = model.EndpointKindIP
			}
		}
		return []model.EndpointDesc{{Kind: kind, Value: d.Address, Transport: "tcp"}}
	}
	if d.URL != "" {
		return []model.EndpointDesc{{Kind: model.EndpointKindURL, Value: d.URL, Transport: "ws"}}
	}
	if d.Relay != "" {
		return []model.EndpointDesc{{Kind: model.EndpointKindRelay, Value: d.Relay, Transport: "relay"}}
	}
	return nil
}

type testLocalOpts struct {
	Socket string `json:"socket,omitempty"`
}

type testDialProfileDec struct{}

func (d *testDialProfileDec) Type() string { return "decorator.test_profile" }
func (d *testDialProfileDec) Decorate(_ context.Context, link contract.RawLink) (contract.RawLink, error) {
	return link, nil
}

type funcConnector struct {
	fn func(ctx context.Context, target model.NodeID, spec any, local any) (contract.RawLink, error)
}

func (c funcConnector) Connect(ctx context.Context, target model.NodeID, spec any, local any) (contract.RawLink, error) {
	return c.fn(ctx, target, spec, local)
}

type countMockMux struct {
	graceMockMux
	activeChans atomic.Int32
}

func newCountMockMux() *countMockMux {
	return &countMockMux{graceMockMux: *newGraceMockMux()}
}

func (m *countMockMux) BindSession(b contract.SessionBinding) (contract.Channel, error) {
	_, _ = m.graceMockMux.BindSession(b)
	return nil, nil
}

func (m *countMockMux) ActiveChannelCount() int {
	return int(m.activeChans.Load())
}

func TestCandidateFilter_PolicyDNSNormalizationAndDialProfiles(t *testing.T) {
	rt := NewNetworkRuntime(NetworkRuntimeConfig{
		ID: "filter_net",
		ConnectionCfg: config.ConnectionConfig{
			CandidatePolicy: config.CandidatePolicy{
				AllowHandlerTypes: []string{"transport.tcp", "transport.ws", "discovery.relay"},
				DenyRemoteCIDRs:   config.DefaultDenyRemoteCIDRs(),
			},
		},
		DialProfiles: []provisionedDialProfile{
			{
				Profile: config.DialProfile{
					MatchHandlerTypes: []string{"transport.tcp", "transport.ws"}, // len != 1 -> raw LocalOptions!
					MatchTags:         []string{"tagged"},
					LocalOptions:      json.RawMessage(`{"socket":"sock_raw"}`),
				},
				Decorators: []contract.LinkDecoratorPlugin{&testDialProfileDec{}},
			},
		},
		DecodeDialSpec: func(ht string, raw json.RawMessage) (any, error) {
			var ds testDialSpec
			if err := json.Unmarshal(raw, &ds); err != nil {
				return nil, err
			}
			return ds, nil
		},
		DecodeLocalOptions: func(ht string, raw json.RawMessage) (any, error) {
			var lo testLocalOpts
			if len(raw) > 0 {
				if err := json.Unmarshal(raw, &lo); err != nil {
					return nil, err
				}
			}
			return lo, nil
		},
	})

	noop := func(context.Context, model.NodeID, any, any) (contract.RawLink, error) {
		return nil, errors.New("not dialed")
	}
	rt.RegisterConnector("transport.tcp", funcConnector{noop})
	rt.RegisterConnector("transport.ws", funcConnector{noop})
	rt.RegisterConnector("transport.udp", funcConnector{noop})
	rt.RegisterConnector("discovery.relay", funcConnector{noop})

	target := model.NodeID("n_target")

	// Denied: loopback IPv4, IPv4-mapped IPv6, zone-scoped link-local, disallowed handler_type, DNS -> 127.0.0.1, DNS fail, URL -> localhost
	rt.Candidates.UpsertRemoteFrom("n_h", model.SessionID{}, model.Candidate{ID: "deny_lo", TargetNode: target, HandlerType: "transport.tcp", Spec: json.RawMessage(`{"address":"127.0.0.1:7001"}`)})
	rt.Candidates.UpsertRemoteFrom("n_h", model.SessionID{}, model.Candidate{ID: "deny_v4mapped", TargetNode: target, HandlerType: "transport.tcp", Spec: json.RawMessage(`{"address":"[::ffff:127.0.0.1]:7001"}`)})
	rt.Candidates.UpsertRemoteFrom("n_h", model.SessionID{}, model.Candidate{ID: "deny_zone", TargetNode: target, HandlerType: "transport.tcp", Spec: json.RawMessage(`{"address":"[fe80::1%eth0]:7001"}`)})
	rt.Candidates.UpsertRemoteFrom("n_h", model.SessionID{}, model.Candidate{ID: "deny_udp", TargetNode: target, HandlerType: "transport.udp", Spec: json.RawMessage(`{"address":"203.0.113.10:7001"}`)})
	rt.Candidates.UpsertRemoteFrom("n_h", model.SessionID{}, model.Candidate{ID: "deny_dns_lo", TargetNode: target, HandlerType: "transport.tcp", Spec: json.RawMessage(`{"address":"evil.example:7001"}`)})
	rt.Candidates.UpsertRemoteFrom("n_h", model.SessionID{}, model.Candidate{ID: "deny_dns_err", TargetNode: target, HandlerType: "transport.tcp", Spec: json.RawMessage(`{"address":"nxdomain.example:7001"}`)})
	rt.Candidates.UpsertRemoteFrom("n_h", model.SessionID{}, model.Candidate{ID: "deny_url_lo", TargetNode: target, HandlerType: "transport.ws", Spec: json.RawMessage(`{"url":"wss://evil.example/cwm"}`)})

	// Allowed: public IP (tagged -> matches DialProfile!), private LAN IP (192.168.x allowed by default), DNS -> public IP, relay kind (bypasses CIDR)
	rt.Candidates.UpsertRemoteFrom("n_h", model.SessionID{}, model.Candidate{ID: "ok_pub", TargetNode: target, HandlerType: "transport.tcp", Tags: []string{"tagged"}, Spec: json.RawMessage(`{"address":"203.0.113.10:7001"}`)})
	rt.Candidates.UpsertRemoteFrom("n_h", model.SessionID{}, model.Candidate{ID: "ok_lan", TargetNode: target, HandlerType: "transport.tcp", Spec: json.RawMessage(`{"address":"192.168.1.50:7001"}`)})
	rt.Candidates.UpsertRemoteFrom("n_h", model.SessionID{}, model.Candidate{ID: "ok_dns", TargetNode: target, HandlerType: "transport.tcp", Spec: json.RawMessage(`{"address":"good.example:7001"}`)})
	rt.Candidates.UpsertRemoteFrom("n_h", model.SessionID{}, model.Candidate{ID: "ok_relay", TargetNode: target, HandlerType: "discovery.relay", Spec: json.RawMessage(`{"relay":"relay://n_h/n_target"}`)})

	// Expired TTL candidate (even with IssuedAt in the future, local receivedAt triggers expiry!)
	rt.Candidates.UpsertRemoteFrom("n_h", model.SessionID{}, model.Candidate{ID: "expired", TargetNode: target, HandlerType: "transport.tcp", TTLMs: 1, IssuedAt: time.Now().Add(time.Hour), Spec: json.RawMessage(`{"address":"203.0.113.11:7001"}`)})
	time.Sleep(15 * time.Millisecond)

	lookup := func(_ context.Context, host string) ([]net.IP, error) {
		switch host {
		case "evil.example":
			return []net.IP{net.ParseIP("203.0.113.10"), net.ParseIP("127.0.0.1")}, nil
		case "good.example":
			return []net.IP{net.ParseIP("198.51.100.20")}, nil
		default:
			return nil, errors.New("dns failed")
		}
	}

	got := filterRemoteCandidates(context.Background(), rt, target, lookup)
	gotMap := make(map[string]resolvedDialCandidate)
	for _, g := range got {
		gotMap[g.ID] = g
	}
	if len(gotMap) != 4 {
		t.Fatalf("expected 4 allowed candidates, got %d: %+v", len(gotMap), gotMap)
	}
	for _, id := range []string{"ok_pub", "ok_lan", "ok_dns", "ok_relay"} {
		if _, ok := gotMap[id]; !ok {
			t.Fatalf("missing expected allowed candidate %q", id)
		}
	}
	// Verify raw DialProfile matched ok_pub and decoded LocalOptions + attached Decorator
	pubCand := gotMap["ok_pub"]
	lo, ok := pubCand.LocalOptions.(testLocalOpts)
	if !ok || lo.Socket != "sock_raw" || len(pubCand.Decorators) != 1 {
		t.Fatalf("expected DialProfile LocalOptions & Decorators on ok_pub, got lo=%+v decs=%d", pubCand.LocalOptions, len(pubCand.Decorators))
	}
}

func TestConnectionManager_BootstrapAutoResolveAndGoingAway(t *testing.T) {
	nodeA := model.PeerIdentity{NodeID: "n_aaaaaaaaaaaaaaaaaaaaaaaa", DisplayName: "cli"}
	nodeH := model.PeerIdentity{NodeID: "n_bbbbbbbbbbbbbbbbbbbbbbbb", DisplayName: "host", Grants: model.PeerGrants{IsAnchor: true}}

	muxSpec := contract.PluginSpec{
		Type:      "mux.cm_test",
		Category:  contract.CategoryMux,
		NewPlugin: func() contract.Plugin { return newCountMockMux() },
	}

	rtH := NewNetworkRuntime(NetworkRuntimeConfig{
		ID: "host",
		Auth: &mockAuthPlugin{
			typ:   "auth.mock",
			local: nodeH,
			peers: map[model.NodeID]model.PeerIdentity{nodeA.NodeID: nodeA},
		},
		MuxSpec:        muxSpec,
		ConfirmTimeout: time.Second,
	})

	rtA := NewNetworkRuntime(NetworkRuntimeConfig{
		ID: "cli",
		Auth: &mockAuthPlugin{
			typ:   "auth.mock",
			local: nodeA,
			peers: map[model.NodeID]model.PeerIdentity{nodeH.NodeID: nodeH},
		},
		MuxSpec:        muxSpec,
		ConfirmTimeout: time.Second,
		ConnectionCfg: config.ConnectionConfig{
			MaxConcurrentDials: 2,
			DialStagger:        schema.Duration(30 * time.Millisecond),
			CandidatePolicy: config.CandidatePolicy{
				DenyRemoteCIDRs: config.DefaultDenyRemoteCIDRs(), // 127.0.0.1 is in deny_remote_cidrs, but bootstrap MUST NOT be blocked!
			},
		},
		Upstreams: []provisionedUpstream{
			{
				ID:                  "main",
				TargetNode:          "", // omitted -> auto-resolved from handshake!
				ReconnectBackoffMin: 80 * time.Millisecond,
				ReconnectBackoffMax: 300 * time.Millisecond,
				Bootstrap: []provisionedCandidate{
					{ID: "b1", HandlerType: "transport.mock", Priority: 100, DialSpec: testDialSpec{Address: "127.0.0.1:7001"}},
					{ID: "b2", HandlerType: "transport.mock", Priority: 50, DialSpec: testDialSpec{Address: "127.0.0.1:7002"}},
				},
			},
		},
	})

	var dialCount atomic.Int32
	rtA.RegisterConnector("transport.mock", funcConnector{
		fn: func(ctx context.Context, _ model.NodeID, _ any, _ any) (contract.RawLink, error) {
			dialCount.Add(1)
			c1, c2 := newChanCarrierPair(65535)
			caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
			ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:7001", Transport: "tcp"}
			go func() {
				_, _, _ = rtH.AcceptInbound(context.Background(), &mockRawLink{
					meta:   model.NewLinkMeta(model.DirectionInbound, "in", ep, ep, caps),
					packet: c2,
				}, nil, nil)
			}()
			// Since countMockMux doesn't send a PROBE_PING automatically, we send a confirmation frame right after EstablishOutbound?
			// Actually AcceptInbound waits for 1st frame on Secured! Let's send one from a goroutine on c1?
			// Easier: use a wrapper or let's wait until after handshake via wrapper? Wait: auth.mock uses raw directly!
			// Let's wrap c2 in a mockRawLink whose RecvFrame sends nothing — wait, AcceptInbound reads 1st frame on Secured!
			// In mockAuthPlugin, Secured == raw (c2). So sending a dummy frame on c1 right after handshake? No, mux.AddLink sends PING in real multipath;
			// here we can hook AddLink on countMockMux to send a frame!
			return &mockRawLink{
				meta:   model.NewLinkMeta(model.DirectionOutbound, "out", ep, ep, caps),
				packet: c1,
			}, nil
		},
	})

	// Make rtA's mux send a confirmation frame in AddLink so rtH's AcceptInbound confirms!
	rtA.MuxSpec = contract.PluginSpec{
		Type:     "mux.cm_test",
		Category: contract.CategoryMux,
		NewPlugin: func() contract.Plugin {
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
		},
	}

	evCh, unsub := rtA.Host.SubscribeEvents(contract.EventSessionUp, contract.EventSessionDown)
	defer unsub()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := rtA.Start(ctx); err != nil {
		t.Fatalf("rtA.Start: %v", err)
	}
	defer rtA.Stop(context.Background())

	evUp1 := waitRuntimeEvent(t, evCh, contract.EventSessionUp, 2*time.Second)

	sess := rtA.GetSession(nodeH.NodeID)
	if sess == nil {
		t.Fatal("expected session with auto-resolved upstream nodeH")
	}
	// Verify both bootstrap links eventually bound to the same session.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if sess.Links.Count() == 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if sess.Links.Count() != 2 {
		t.Fatalf("expected 2 links bound on upstream session, got %d", sess.Links.Count())
	}

	// Simulate going_away -> session closes immediately, waits >= reconnect_backoff_min (80ms), then rebuilds!
	beforeGA := time.Now()
	rtA.CloseSessionGoingAway(nodeH.NodeID, sess.SessionID, "shutdown")
	evDown := waitRuntimeEvent(t, evCh, contract.EventSessionDown, time.Second)

	evUp2 := waitRuntimeEvent(t, evCh, contract.EventSessionUp, 2*time.Second)
	if elapsed := evUp2.Time.Sub(beforeGA); elapsed < 60*time.Millisecond {
		t.Fatalf("going_away rebuilt too early (%v < reconnect_backoff_min); up1=%v down=%v up2=%v", elapsed, evUp1.Data, evDown.Data, evUp2.Data)
	}
}

func TestConnectionManager_SimultaneousDialSessionExistsParityAndSessionNotFound(t *testing.T) {
	// local (B) > remote (A), so when both dial simultaneously, A wins and returns session_exists(sidA).
	// B must re-dial a fresh RawLink and bind_session with IsInitiator == false!
	nodeA := model.PeerIdentity{NodeID: "n_aaaaaaaaaaaaaaaaaaaaaaaa", DisplayName: "A"}
	nodeB := model.PeerIdentity{NodeID: "n_bbbbbbbbbbbbbbbbbbbbbbbb", DisplayName: "B"}

	var sidA model.SessionID
	sidA[0] = 0xAA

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
		MuxSpec:        contract.PluginSpec{Type: "mux.sim", Category: contract.CategoryMux, NewPlugin: muxFactory},
		ConfirmTimeout: time.Second,
	})
	// Pre-populate initiator session on A so A responds with session_exists(sidA) to new_session!
	rtA.sessionsMu.Lock()
	sessA, err := rtA.newPeerSessionLocked(nodeB, true, "a-nonce", sidA)
	rtA.sessionsMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	sessA.mu.Lock()
	sessA.State = contract.SessionActive
	sessA.mu.Unlock()

	rtB := NewNetworkRuntime(NetworkRuntimeConfig{
		ID: "B",
		Auth: &mockAuthPlugin{
			typ:   "auth.mock",
			local: nodeB,
			peers: map[model.NodeID]model.PeerIdentity{nodeA.NodeID: nodeA},
		},
		MuxSpec:        contract.PluginSpec{Type: "mux.sim", Category: contract.CategoryMux, NewPlugin: muxFactory},
		ConfirmTimeout: time.Second,
		Upstreams: []provisionedUpstream{
			{
				ID:         "toA",
				TargetNode: nodeA.NodeID,
				Bootstrap: []provisionedCandidate{
					{ID: "c1", HandlerType: "transport.mock", Priority: 100},
				},
			},
		},
	})

	var connectCalls atomic.Int32
	rtB.RegisterConnector("transport.mock", funcConnector{
		fn: func(ctx context.Context, _ model.NodeID, _ any, _ any) (contract.RawLink, error) {
			connectCalls.Add(1)
			c1, c2 := newChanCarrierPair(65535)
			caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
			ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:7001", Transport: "tcp"}
			go func() {
				_, _, _ = rtA.AcceptInbound(context.Background(), &mockRawLink{
					meta:   model.NewLinkMeta(model.DirectionInbound, "in", ep, ep, caps),
					packet: c2,
				}, nil, nil)
			}()
			return &mockRawLink{
				meta:   model.NewLinkMeta(model.DirectionOutbound, "out", ep, ep, caps),
				packet: c1,
			}, nil
		},
	})

	evCh, unsub := rtB.Host.SubscribeEvents(contract.EventSessionUp)
	defer unsub()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := rtB.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer rtB.Stop(context.Background())

	waitRuntimeEvent(t, evCh, contract.EventSessionUp, 2*time.Second)

	sessB := rtB.GetSession(nodeA.NodeID)
	if sessB == nil {
		t.Fatal("expected session on B after session_exists bind_session retry")
	}
	sessB.mu.RLock()
	gotSID := sessB.SessionID
	gotInit := sessB.IsInitiator
	sessB.mu.RUnlock()

	if gotSID != sidA {
		t.Fatalf("SessionID mismatch: got %s, want %s", gotSID, sidA)
	}
	if gotInit {
		t.Fatal("expected sessB.IsInitiator == false after binding to responder-won session_exists")
	}
	if connectCalls.Load() < 2 {
		t.Fatalf("expected fresh Connector.Connect retry on session_exists, got %d calls", connectCalls.Load())
	}

	// Now test session_not_found on Orphaned: put sessB into Orphaned and evict sessA on A!
	rtA.CloseSession(nodeB.NodeID, errors.New("restarted"))
	for _, l := range sessB.Links.Snapshot() {
		sessB.Mux.RemoveLink(l.ID, errors.New("dropped"))
		sessB.Links.Remove(l.ID)
	}
	sessB.mu.Lock()
	sessB.State = contract.SessionOrphaned
	sessB.OrphanedSince = time.Now()
	sessB.mu.Unlock()
	rtB.emitEvent(contract.EventSessionOrphaned, nodeA.NodeID, 0, sessB.SessionID)

	// Next session up on B should have a brand new SessionID via new_session!
	evUp2 := waitRuntimeEvent(t, evCh, contract.EventSessionUp, 3*time.Second)
	newSID := evUp2.Data.(model.SessionID)
	if newSID == sidA {
		t.Fatalf("expected new SessionID after Orphaned session_not_found, got same %s", newSID)
	}
}

func TestConnectionManager_OnDemandEnsureSessionAndIdleTimeout(t *testing.T) {
	nodeA := model.PeerIdentity{NodeID: "n_aaaaaaaaaaaaaaaaaaaaaaaa", DisplayName: "A"}
	nodeB := model.PeerIdentity{NodeID: "n_bbbbbbbbbbbbbbbbbbbbbbbb", DisplayName: "B"}

	var muxA *countMockMux
	var muxMu sync.Mutex
	muxFactoryA := func() contract.Plugin {
		m := newCountMockMux()
		m.onAddLink = func(gm *graceMockMux, link contract.MuxLinkHandle) error {
			gm.mu.Lock()
			gm.links[link.ID] = link
			gm.mu.Unlock()
			b := model.AcquireBuffer(4)
			copy(b.Bytes(), "PING")
			return link.Carrier.SendFrame(context.Background(), b)
		}
		muxMu.Lock()
		muxA = m
		muxMu.Unlock()
		return m
	}
	muxFactoryB := func() contract.Plugin {
		return newCountMockMux()
	}

	rtB := NewNetworkRuntime(NetworkRuntimeConfig{
		ID: "B",
		Auth: &mockAuthPlugin{
			typ:   "auth.mock",
			local: nodeB,
			peers: map[model.NodeID]model.PeerIdentity{nodeA.NodeID: nodeA},
		},
		MuxSpec:        contract.PluginSpec{Type: "mux.idle", Category: contract.CategoryMux, NewPlugin: muxFactoryB},
		ConfirmTimeout: time.Second,
	})

	rtA := NewNetworkRuntime(NetworkRuntimeConfig{
		ID: "A",
		Auth: &mockAuthPlugin{
			typ:   "auth.mock",
			local: nodeA,
			peers: map[model.NodeID]model.PeerIdentity{nodeB.NodeID: nodeB},
		},
		MuxSpec:        contract.PluginSpec{Type: "mux.idle", Category: contract.CategoryMux, NewPlugin: muxFactoryA},
		ConfirmTimeout: time.Second,
		ConnectionCfg: config.ConnectionConfig{
			PeerSessionIdleTimeout: schema.Duration(120 * time.Millisecond),
		},
	})

	rtA.RegisterConnector("transport.mock", funcConnector{
		fn: func(ctx context.Context, _ model.NodeID, _ any, _ any) (contract.RawLink, error) {
			c1, c2 := newChanCarrierPair(65535)
			caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
			ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "198.51.100.1:7001", Transport: "tcp"}
			go func() {
				_, _, _ = rtB.AcceptInbound(context.Background(), &mockRawLink{
					meta:   model.NewLinkMeta(model.DirectionInbound, "in", ep, ep, caps),
					packet: c2,
				}, nil, nil)
			}()
			return &mockRawLink{
				meta:   model.NewLinkMeta(model.DirectionOutbound, "out", ep, ep, caps),
				packet: c1,
			}, nil
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := rtA.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer rtA.Stop(context.Background())

	// Publish candidate after EnsureSession is already waiting -> immediate wakeup!
	go func() {
		time.Sleep(40 * time.Millisecond)
		rtA.Candidates.UpsertRemoteFrom("n_anchor", model.SessionID{}, model.Candidate{
			ID:          "rem1",
			TargetNode:  nodeB.NodeID,
			HandlerType: "transport.mock",
			Priority:    100,
			Spec:        json.RawMessage(`{}`),
		})
		rtA.emitEvent(contract.EventCandidates, nodeB.NodeID, 0, nil)
	}()

	if err := rtA.Host.EnsureSession(ctx, nodeB.NodeID); err != nil {
		t.Fatalf("EnsureSession: %v", err)
	}

	// Simulate active channel preventing idle timeout for 180ms
	muxMu.Lock()
	m := muxA
	muxMu.Unlock()
	m.activeChans.Store(1)
	time.Sleep(180 * time.Millisecond)
	if rtA.GetSession(nodeB.NodeID) == nil {
		t.Fatal("on-demand session closed while ActiveChannelCount == 1")
	}

	// Drop active channels to 0 -> must close after peer_session_idle_timeout (120ms)!
	evCh, unsub := rtA.Host.SubscribeEvents(contract.EventSessionDown)
	defer unsub()
	m.activeChans.Store(0)
	waitRuntimeEvent(t, evCh, contract.EventSessionDown, 2*time.Second)
	if rtA.GetSession(nodeB.NodeID) != nil {
		t.Fatal("expected on-demand session to be closed after peer_session_idle_timeout")
	}
}

func TestConnectionManager_FatalAuthRejectedThreshold(t *testing.T) {
	nodeA := model.PeerIdentity{NodeID: "n_aaaaaaaaaaaaaaaaaaaaaaaa"}
	nodeH1 := model.PeerIdentity{NodeID: "n_bbbbbbbbbbbbbbbbbbbbbbbb", Grants: model.PeerGrants{IsAnchor: true}}
	nodeH2 := model.PeerIdentity{NodeID: "n_cccccccccccccccccccccccc", Grants: model.PeerGrants{IsAnchor: true}}

	fatalCh := make(chan error, 1)
	rt := NewNetworkRuntime(NetworkRuntimeConfig{
		ID: "unauth_net",
		Auth: &mockAuthPlugin{
			typ:   "auth.mock",
			local: nodeA,
			peers: map[model.NodeID]model.PeerIdentity{nodeH1.NodeID: nodeH1, nodeH2.NodeID: nodeH2},
		},
		OnFatalAuthRejected: func(_ model.NetworkID, err error) {
			select {
			case fatalCh <- err:
			default:
			}
		},
		Upstreams: []provisionedUpstream{
			{
				ID:                  "h1",
				TargetNode:          nodeH1.NodeID,
				ReconnectBackoffMin: 15 * time.Millisecond,
				ReconnectBackoffMax: 30 * time.Millisecond,
				Bootstrap:           []provisionedCandidate{{ID: "c1", HandlerType: "transport.unauth", Priority: 100}},
			},
			{
				ID:                  "h2",
				TargetNode:          nodeH2.NodeID,
				ReconnectBackoffMin: 15 * time.Millisecond,
				ReconnectBackoffMax: 30 * time.Millisecond,
				Bootstrap:           []provisionedCandidate{{ID: "c2", HandlerType: "transport.unauth", Priority: 100}},
			},
		},
	})

	// Responder rejects all inbound handshakes as unauthorized.
	rtReject := NewNetworkRuntime(NetworkRuntimeConfig{
		ID: "rejector",
		Auth: &mockAuthPlugin{
			typ:   "auth.mock",
			local: nodeH1,
			peers: map[model.NodeID]model.PeerIdentity{}, // nodeA is NOT authorized!
		},
	})

	rt.RegisterConnector("transport.unauth", funcConnector{
		fn: func(ctx context.Context, _ model.NodeID, _ any, _ any) (contract.RawLink, error) {
			c1, c2 := newChanCarrierPair(65535)
			caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
			ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:7001", Transport: "tcp"}
			go func() {
				_, _, _ = rtReject.AcceptInbound(context.Background(), &mockRawLink{
					meta:   model.NewLinkMeta(model.DirectionInbound, "in", ep, ep, caps),
					packet: c2,
				}, nil, nil)
			}()
			return &mockRawLink{
				meta:   model.NewLinkMeta(model.DirectionOutbound, "out", ep, ep, caps),
				packet: c1,
			}, nil
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := rt.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer rt.Stop(context.Background())

	select {
	case err := <-fatalCh:
		if !errors.Is(err, contract.ErrUnauthorized) {
			t.Fatalf("expected ErrUnauthorized, got %v", err)
		}
		if rt.FatalAuthError() == nil {
			t.Fatal("expected rt.FatalAuthError() to be recorded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for OnFatalAuthRejected after >3 consecutive unauthorized failures on all upstreams")
	}
}

func TestConnMgr_CooldownFailuresPreservedOnExpiry(t *testing.T) {
	nodeLocal := model.PeerIdentity{NodeID: "n_aaaaaaaaaaaaaaaaaaaaaaaa"}
	nodePeer := model.PeerIdentity{NodeID: "n_bbbbbbbbbbbbbbbbbbbbbbbb"}
	rt := NewNetworkRuntime(NetworkRuntimeConfig{
		ID:   "n",
		Auth: &mockAuthPlugin{typ: "auth.mock", local: nodeLocal},
		ConnectionCfg: config.ConnectionConfig{
			CandidateRecheckInterval: schema.Duration(10 * time.Millisecond),
		},
		Upstreams: []provisionedUpstream{{
			ID:         "up1",
			TargetNode: nodePeer.NodeID,
			Bootstrap: []provisionedCandidate{{
				ID:          "boot-active",
				HandlerType: "transport.mock",
				DialSpec:    testDialSpec{Address: "127.0.0.1:7001"},
			}},
		}},
	})
	cm := NewConnectionManager(rt)
	cm.ctx, cm.cancel = context.WithCancel(context.Background())
	cm.mu.Lock()
	cm.running = true
	cm.mu.Unlock()
	defer cm.cancel()

	// Seed an active session so scheduleOnce runs in dialModeActiveSupp.
	rt.sessionsMu.Lock()
	s, err := rt.newPeerSessionLocked(nodePeer, true, "n1", model.SessionID{1, 2, 3})
	rt.sessionsMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.State = contract.SessionActive
	s.mu.Unlock()

	ts := cm.getOrCreateTargetLocked("up:up1")
	ts.lastSessionID = s.SessionID
	ts.lastState = contract.SessionActive
	now := time.Now()
	ts.candCooldown["supp-1"] = cooldownState{
		failures:    2,
		nextRetryAt: now.Add(-time.Millisecond), // expired
	}
	ts.triedOnSession["supp-1"] = true

	cm.scheduleOnce(now)

	cm.mu.Lock()
	cd, ok := ts.candCooldown["supp-1"]
	tried := ts.triedOnSession["supp-1"]
	cm.mu.Unlock()
	if !ok {
		t.Fatal("expected candCooldown entry to remain after expiry so failures count is preserved")
	}
	if cd.failures != 2 {
		t.Fatalf("expected failures=2 preserved, got %d", cd.failures)
	}
	if !cd.nextRetryAt.IsZero() {
		t.Fatalf("expected nextRetryAt to be zeroed after expiry, got %v", cd.nextRetryAt)
	}
	if tried {
		t.Fatal("expected triedOnSession entry to be cleared on cooldown expiry")
	}
	if got := cm.cooldownDelay(cd.failures + 1); got != 40*time.Millisecond {
		t.Fatalf("expected 3rd failure cooldown delay to be 4x recheck (40ms), got %v", got)
	}
}

func TestConnMgr_DNSCacheAvoidsRepeatedLookups(t *testing.T) {
	now := time.Unix(1000, 0)
	cache := newDNSCache(15 * time.Second)
	cache.nowFn = func() time.Time { return now }

	var calls atomic.Int32
	base := func(ctx context.Context, host string) ([]net.IP, error) {
		calls.Add(1)
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	}

	for i := 0; i < 5; i++ {
		ips, err := cache.lookup(context.Background(), "example.com", base)
		if err != nil || len(ips) != 1 {
			t.Fatalf("lookup failed: %v %v", ips, err)
		}
		now = now.Add(250 * time.Millisecond)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 1 underlying DNS lookup within 15s TTL, got %d", got)
	}

	now = now.Add(15 * time.Second)
	_, err := cache.lookup(context.Background(), "example.com", base)
	if err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected cache refresh after TTL expiry (2 calls), got %d", got)
	}
}

func TestConnMgr_EnsureSessionCancelCleansOnDemandAndSessionDownCleansLinkCands(t *testing.T) {
	nodeLocal := model.PeerIdentity{NodeID: "n_aaaaaaaaaaaaaaaaaaaaaaaa"}
	idPeer := model.NodeID("n_bbbbbbbbbbbbbbbbbbbbbbbb")
	rt := NewNetworkRuntime(NetworkRuntimeConfig{
		ID:   "n",
		Auth: &mockAuthPlugin{typ: "auth.mock", local: nodeLocal},
	})
	cm := NewConnectionManager(rt)
	cm.Start(context.Background())
	defer cm.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	err := cm.EnsureSession(ctx, idPeer)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}

	cm.mu.Lock()
	_, stillOnDemand := cm.onDemand[idPeer]
	_, stillWaiters := cm.waiters[idPeer]
	cm.mu.Unlock()
	if stillOnDemand || stillWaiters {
		t.Fatalf("expected onDemand and waiters cleaned on EnsureSession cancellation (onDemand=%v waiters=%v)", stillOnDemand, stillWaiters)
	}

	// Verify EventSessionDown prunes linkCands for links belonging to that session.
	sid := model.SessionID{1, 2, 3, 4}
	lid := model.LinkID(5)
	cm.mu.Lock()
	cm.linkCands[lid] = "cand-1"
	cm.linkSessions[lid] = sid
	cm.sessionLinks[sid] = []model.LinkID{lid}
	cm.mu.Unlock()

	cm.handleEvent(contract.RuntimeEvent{
		Type: contract.EventSessionDown,
		Peer: idPeer,
		Data: sid,
	})

	cm.mu.Lock()
	_, hasLink := cm.linkCands[lid]
	_, hasLinkSess := cm.linkSessions[lid]
	_, hasSessLinks := cm.sessionLinks[sid]
	cm.mu.Unlock()
	if hasLink || hasLinkSess || hasSessLinks {
		t.Fatalf("expected linkCands/linkSessions/sessionLinks cleaned on EventSessionDown")
	}
}

func TestConnMgr_EventLinkDownPrunedVsDeadCooldown(t *testing.T) {
	nodeLocal := model.PeerIdentity{NodeID: "n_aaaaaaaaaaaaaaaaaaaaaaaa"}
	nodePeer := model.PeerIdentity{NodeID: "n_bbbbbbbbbbbbbbbbbbbbbbbb"}
	recheck := 50 * time.Millisecond

	rt := NewNetworkRuntime(NetworkRuntimeConfig{
		ID:   "cooldown_net",
		Auth: &mockAuthPlugin{typ: "auth.mock", local: nodeLocal},
		ConnectionCfg: config.ConnectionConfig{
			CandidateRecheckInterval: schema.Duration(recheck),
		},
		Upstreams: []provisionedUpstream{{
			ID:         "up1",
			TargetNode: nodePeer.NodeID,
			Bootstrap: []provisionedCandidate{
				{ID: "cand-pruned", HandlerType: "transport.mock", Priority: 100},
				{ID: "cand-dead", HandlerType: "transport.mock", Priority: 90},
			},
		}},
	})
	cm := NewConnectionManager(rt)
	cm.ctx, cm.cancel = context.WithCancel(context.Background())
	cm.mu.Lock()
	cm.running = true
	cm.mu.Unlock()
	defer cm.cancel()

	rt.sessionsMu.Lock()
	sess, err := rt.newPeerSessionLocked(nodePeer, true, "nonce1", model.SessionID{9, 8, 7})
	rt.sessionsMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	sess.mu.Lock()
	sess.State = contract.SessionActive
	sess.mu.Unlock()

	ts := cm.getOrCreateTargetLocked("up:up1")
	ts.lastSessionID = sess.SessionID
	ts.lastState = contract.SessionActive

	// Repeated "pruned" events must apply flat recheckInterval with failures == 0 (no exponential backoff).
	for i := 1; i <= 3; i++ {
		lid := model.LinkID(100 + i)
		cm.mu.Lock()
		cm.linkCands[lid] = "cand-pruned"
		cm.linkSessions[lid] = sess.SessionID
		cm.sessionLinks[sess.SessionID] = append(cm.sessionLinks[sess.SessionID], lid)
		ts.triedOnSession["cand-pruned"] = true
		cm.mu.Unlock()

		before := time.Now()
		cm.handleEvent(contract.RuntimeEvent{
			Type:   contract.EventLinkDown,
			Peer:   nodePeer.NodeID,
			LinkID: lid,
			Data:   "pruned",
		})
		after := time.Now()

		cm.mu.Lock()
		cd := ts.candCooldown["cand-pruned"]
		tried := ts.triedOnSession["cand-pruned"]
		cm.mu.Unlock()

		if cd.failures != 0 {
			t.Fatalf("prune #%d: expected failures=0, got %d", i, cd.failures)
		}
		if tried {
			t.Fatalf("prune #%d: expected triedOnSession cleared", i)
		}
		if cd.nextRetryAt.Before(before.Add(recheck)) || cd.nextRetryAt.After(after.Add(recheck+5*time.Millisecond)) {
			t.Fatalf("prune #%d: expected flat cooldown ~%v, got %v", i, recheck, cd.nextRetryAt.Sub(before))
		}
	}

	// After the pruned cooldown expires, scheduleOnce removes the zero-failure entry cleanly.
	cm.mu.Lock()
	expiredAt := ts.candCooldown["cand-pruned"].nextRetryAt.Add(time.Millisecond)
	ts.nextStaggerAt = expiredAt.Add(time.Hour) // prevent actual dial launch during check
	cm.mu.Unlock()
	cm.scheduleOnce(expiredAt)

	cm.mu.Lock()
	_, stillPresent := ts.candCooldown["cand-pruned"]
	cm.mu.Unlock()
	if stillPresent {
		t.Fatal("expected zero-failure pruned cooldown entry to be removed after expiry")
	}

	// Repeated "dead" events MUST escalate failures and exponential backoff (1x, 2x, 4x).
	wantMult := []int{1, 2, 4}
	for i, mult := range wantMult {
		lid := model.LinkID(200 + i)
		cm.mu.Lock()
		cm.linkCands[lid] = "cand-dead"
		cm.linkSessions[lid] = sess.SessionID
		cm.sessionLinks[sess.SessionID] = append(cm.sessionLinks[sess.SessionID], lid)
		ts.triedOnSession["cand-dead"] = true
		cm.mu.Unlock()

		before := time.Now()
		cm.handleEvent(contract.RuntimeEvent{
			Type:   contract.EventLinkDown,
			Peer:   nodePeer.NodeID,
			LinkID: lid,
			Data:   "dead",
		})
		after := time.Now()

		cm.mu.Lock()
		cd := ts.candCooldown["cand-dead"]
		cm.mu.Unlock()

		if cd.failures != i+1 {
			t.Fatalf("dead #%d: expected failures=%d, got %d", i+1, i+1, cd.failures)
		}
		wantDelay := recheck * time.Duration(mult)
		if cd.nextRetryAt.Before(before.Add(wantDelay)) || cd.nextRetryAt.After(after.Add(wantDelay+5*time.Millisecond)) {
			t.Fatalf("dead #%d: expected backoff ~%v, got %v", i+1, wantDelay, cd.nextRetryAt.Sub(before))
		}
	}
}

func TestConnMgr_ActiveSuppInitialStaggerOnEnterActive(t *testing.T) {
	nodeLocal := model.PeerIdentity{NodeID: "n_aaaaaaaaaaaaaaaaaaaaaaaa"}
	nodePeer := model.PeerIdentity{NodeID: "n_bbbbbbbbbbbbbbbbbbbbbbbb"}
	stagger := 80 * time.Millisecond

	rt := NewNetworkRuntime(NetworkRuntimeConfig{
		ID:   "stagger_net",
		Auth: &mockAuthPlugin{typ: "auth.mock", local: nodeLocal},
		ConnectionCfg: config.ConnectionConfig{
			MaxConcurrentDials: 4,
			DialStagger:        schema.Duration(stagger),
		},
		Upstreams: []provisionedUpstream{{
			ID:         "up1",
			TargetNode: nodePeer.NodeID,
			Bootstrap: []provisionedCandidate{
				{ID: "supp-1", HandlerType: "transport.mock", Priority: 100},
				{ID: "supp-2", HandlerType: "transport.mock", Priority: 90},
			},
		}},
	})

	cm := NewConnectionManager(rt)
	cm.ctx, cm.cancel = context.WithCancel(context.Background())
	cm.mu.Lock()
	cm.running = true
	cm.mu.Unlock()
	defer func() {
		cm.cancel()
		cm.wg.Wait()
	}()

	// Seed a newly Active session (ts has not seen this SessionID/SessionActive yet).
	rt.sessionsMu.Lock()
	sess, err := rt.newPeerSessionLocked(nodePeer, true, "nonce-stagger", model.SessionID{4, 5, 6})
	rt.sessionsMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	sess.mu.Lock()
	sess.State = contract.SessionActive
	sess.mu.Unlock()

	var callMu sync.Mutex
	var calls []time.Time
	rt.RegisterConnector("transport.mock", funcConnector{
		fn: func(_ context.Context, _ model.NodeID, _ any, _ any) (contract.RawLink, error) {
			callMu.Lock()
			calls = append(calls, time.Now())
			callMu.Unlock()
			return nil, errors.New("intentional stub failure")
		},
	})

	t0 := time.Now()

	// 1. Entering SessionActive at t0 must NOT dial immediately; must wait dial_stagger.
	wake0 := cm.scheduleOnce(t0)
	cm.wg.Wait()
	if !wake0.Equal(t0.Add(stagger)) {
		t.Fatalf("wake0 = %v, want %v", wake0, t0.Add(stagger))
	}
	callMu.Lock()
	n0 := len(calls)
	callMu.Unlock()
	if n0 != 0 {
		t.Fatalf("expected 0 supplementary dials immediately upon entering SessionActive, got %d", n0)
	}

	// 2. Halfway through dial_stagger: still 0 dials.
	wakeHalf := cm.scheduleOnce(t0.Add(stagger / 2))
	cm.wg.Wait()
	if !wakeHalf.Equal(t0.Add(stagger)) {
		t.Fatalf("wakeHalf = %v, want %v", wakeHalf, t0.Add(stagger))
	}
	callMu.Lock()
	nHalf := len(calls)
	callMu.Unlock()
	if nHalf != 0 {
		t.Fatalf("expected 0 supplementary dials before dial_stagger elapsed, got %d", nHalf)
	}

	// 3. At t0 + stagger: exactly 1 supplementary dial (supp-1) launches; next stagger is t0 + 2*stagger.
	wake1 := cm.scheduleOnce(t0.Add(stagger))
	cm.wg.Wait()
	if !wake1.Equal(t0.Add(2 * stagger)) {
		t.Fatalf("wake1 = %v, want %v", wake1, t0.Add(2*stagger))
	}
	callMu.Lock()
	n1 := len(calls)
	callMu.Unlock()
	if n1 != 1 {
		t.Fatalf("expected 1 supplementary dial at t0+stagger, got %d", n1)
	}

	// 4. At t0 + 2*stagger: 2nd supplementary dial (supp-2) launches.
	cm.scheduleOnce(t0.Add(2 * stagger))
	cm.wg.Wait()
	callMu.Lock()
	n2 := len(calls)
	callMu.Unlock()
	if n2 != 2 {
		t.Fatalf("expected 2 supplementary dials at t0+2*stagger, got %d", n2)
	}

	// 5. Transitioning to SessionOrphaned must dial ALL candidates IMMEDIATELY without stagger!
	sess.mu.Lock()
	sess.State = contract.SessionOrphaned
	sess.mu.Unlock()
	cm.scheduleOnce(t0.Add(2*stagger + time.Millisecond))
	cm.wg.Wait()
	callMu.Lock()
	nOrph := len(calls)
	callMu.Unlock()
	if nOrph != 4 {
		t.Fatalf("expected SessionOrphaned to immediately dial both candidates (total 4), got %d", nOrph)
	}
}
