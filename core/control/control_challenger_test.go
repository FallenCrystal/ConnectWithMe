package control_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/control"
	"ConnectWithMe/core/model"
)

func TestChallenger_Control_SignalSpoofAndRelayBoundaries(t *testing.T) {
	localID := model.PeerIdentity{NodeID: "n_local"}
	peerA := model.PeerIdentity{NodeID: "n_peer_a"}
	peerB := model.PeerIdentity{NodeID: "n_peer_b"}
	anchorH := model.PeerIdentity{NodeID: "n_anchor_h", Grants: model.PeerGrants{IsAnchor: true}}

	host := newFakeRuntimeHost(localID)
	host.peers[peerA.NodeID] = peerA
	host.peers[peerB.NodeID] = peerB
	host.peers[anchorH.NodeID] = anchorH

	chA := newFakeControlChannel(peerA)
	chB := newFakeControlChannel(peerB)
	chH := newFakeControlChannel(anchorH)
	var sidA, sidB, sidH model.SessionID
	sidA[0], sidB[0], sidH[0] = 1, 2, 3

	sessA := control.ActiveSession{Peer: peerA, SessionID: sidA, Control: chA}
	sessB := control.ActiveSession{Peer: peerB, SessionID: sidB, Control: chB}
	sessH := control.ActiveSession{Peer: anchorH, SessionID: sidH, Control: chH}
	host.sessions[peerA.NodeID] = sessA
	host.sessions[peerB.NodeID] = sessB
	host.sessions[anchorH.NodeID] = sessH

	ctrl := control.NewController(host, nil)
	defer ctrl.Close()

	// 1. Non-anchor claiming From == "" or From == anchorH or From == peerB on local-destined signal -> rejected.
	for _, claimed := range []model.NodeID{"", anchorH.NodeID, peerB.NodeID, localID.NodeID} {
		env, _ := control.EncodeEnvelope(control.TypeSignal, control.SignalPayload{
			From:      claimed,
			To:        localID.NodeID,
			Namespace: "test.ns",
			DataB64:   base64.StdEncoding.EncodeToString([]byte("spoof")),
			TTL:       2,
		})
		ctrl.HandleInboundEnvelope(context.Background(), sessA, env)
	}
	select {
	case msg := <-host.signalCh:
		t.Fatalf("expected all spoofed signals from non-anchor to be dropped, got %+v", msg)
	case <-time.After(60 * time.Millisecond):
	}

	// 2. Non-anchor A sending signal with To == peerB and spoofed From == anchorH -> forwarded with From rewritten to A.
	envFwd, _ := control.EncodeEnvelope(control.TypeSignal, control.SignalPayload{
		From:      anchorH.NodeID,
		To:        peerB.NodeID,
		Namespace: "relay.v1",
		DataB64:   base64.StdEncoding.EncodeToString([]byte("hi")),
		TTL:       2,
	})
	ctrl.HandleInboundEnvelope(context.Background(), sessA, envFwd)
	ce, ok := chB.popSent(t)
	if !ok || ce.Type != control.TypeSignal {
		t.Fatalf("expected forwarded signal to B, got (%v, %v)", ce, ok)
	}
	var sp control.SignalPayload
	if err := json.Unmarshal(ce.Payload, &sp); err != nil {
		t.Fatal(err)
	}
	if sp.From != peerA.NodeID || sp.TTL != 1 {
		t.Fatalf("expected rewritten From=%s TTL=1, got %+v", peerA.NodeID, sp)
	}

	// 3. Even if dynamic peer lookup downgrades an anchor to non-anchor after session established,
	//    spoofed From must be rejected.
	host.mu.Lock()
	host.peers[anchorH.NodeID] = model.PeerIdentity{NodeID: anchorH.NodeID, Grants: model.PeerGrants{IsAnchor: false}}
	host.mu.Unlock()

	envDowngraded, _ := control.EncodeEnvelope(control.TypeSignal, control.SignalPayload{
		From:      peerB.NodeID,
		To:        localID.NodeID,
		Namespace: "test.ns",
		DataB64:   base64.StdEncoding.EncodeToString([]byte("after-downgrade")),
		TTL:       2,
	})
	ctrl.HandleInboundEnvelope(context.Background(), sessH, envDowngraded)
	select {
	case msg := <-host.signalCh:
		t.Fatalf("expected downgraded anchor spoofed From to be rejected, got %+v", msg)
	case <-time.After(60 * time.Millisecond):
	}
}

func TestChallenger_Control_PublishServicesGlobBypassProbes(t *testing.T) {
	cases := []struct {
		name     string
		patterns []string
		svcID    model.ServiceID
		want     bool
	}{
		{"exact_match", []string{"svc-public"}, "svc-public", true},
		{"wildcard_match", []string{"svc-*"}, "svc-game", true},
		{"slash_traversal_star", []string{"svc/*"}, "svc/../admin", false},
		{"slash_traversal_prefix", []string{"svc-*"}, "svc-/../admin", false},
		{"wildcard_all_rejects_slash", []string{"*"}, "svc/../admin", false},
		{"prefix_without_glob_no_match", []string{"svc-a"}, "svc-admin", false},
		{"empty_pattern_ignored", []string{""}, "svc-a", false},
		{"empty_patterns", nil, "svc-a", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := control.MatchesPublishServices(tc.svcID, tc.patterns); got != tc.want {
				t.Fatalf("MatchesPublishServices(%q, %v) = %v, want %v", tc.svcID, tc.patterns, got, tc.want)
			}
		})
	}

	// End-to-end service_sync check with path traversal and prefix tricks.
	localID := model.PeerIdentity{NodeID: "n_host"}
	peerA := model.PeerIdentity{
		NodeID: "n_peer_a",
		Grants: model.PeerGrants{PublishServices: []string{"svc/*", "room-1"}},
	}
	peerB := model.PeerIdentity{NodeID: "n_peer_b"}
	peerWild := model.PeerIdentity{
		NodeID: "n_peer_wild",
		Grants: model.PeerGrants{PublishServices: []string{"*"}},
	}

	host := newFakeRuntimeHost(localID)
	host.peers[peerA.NodeID] = peerA
	host.peers[peerB.NodeID] = peerB
	host.peers[peerWild.NodeID] = peerWild

	chA := newFakeControlChannel(peerA)
	chB := newFakeControlChannel(peerB)
	chWild := newFakeControlChannel(peerWild)
	var sidA, sidB, sidWild model.SessionID
	sidA[0], sidB[0], sidWild[0] = 1, 2, 3
	sessA := control.ActiveSession{Peer: peerA, SessionID: sidA, Control: chA}
	sessB := control.ActiveSession{Peer: peerB, SessionID: sidB, Control: chB}
	sessWild := control.ActiveSession{Peer: peerWild, SessionID: sidWild, Control: chWild}
	host.sessions[peerA.NodeID] = sessA
	host.sessions[peerB.NodeID] = sessB
	host.sessions[peerWild.NodeID] = sessWild

	ctrl := control.NewController(host, nil)
	defer ctrl.Close()

	// Even with PublishServices: ["*"], empty ServiceID and slash traversal ("svc/../admin") must be rejected!
	envWild, _ := control.EncodeEnvelope(control.TypeServiceSync, control.ServiceSyncPayload{
		Upserts: []model.ServiceDescriptor{
			{ServiceID: "", OwnerNode: peerWild.NodeID},
			{ServiceID: "svc/../admin", OwnerNode: peerWild.NodeID},
		},
	})
	ctrl.HandleInboundEnvelope(context.Background(), sessWild, envWild)
	host.mu.Lock()
	if len(host.remoteSvcs) != 0 {
		t.Fatalf("expected empty/traversal services from wildcard peer to be rejected, got %+v", host.remoteSvcs)
	}
	host.mu.Unlock()

	env, _ := control.EncodeEnvelope(control.TypeServiceSync, control.ServiceSyncPayload{
		Upserts: []model.ServiceDescriptor{
			{ServiceID: "svc/../admin", OwnerNode: peerA.NodeID},
			{ServiceID: "room-10", OwnerNode: peerA.NodeID}, // prefix trick vs "room-1"
			{ServiceID: "svc/ok", OwnerNode: peerB.NodeID},  // wrong owner
			{ServiceID: "svc/ok", OwnerNode: peerA.NodeID},  // valid
		},
	})
	ctrl.HandleInboundEnvelope(context.Background(), sessA, env)

	host.mu.Lock()
	if len(host.remoteSvcs) != 1 || host.remoteSvcs[0].desc.ServiceID != "svc/ok" {
		t.Fatalf("expected only svc/ok accepted, got %+v", host.remoteSvcs)
	}
	host.mu.Unlock()

	ceB, ok := chB.popSent(t)
	if !ok || ceB.Type != control.TypeServiceSync {
		t.Fatalf("expected relayed service_sync to B, got (%v, %v)", ceB, ok)
	}
	var pB control.ServiceSyncPayload
	if err := json.Unmarshal(ceB.Payload, &pB); err != nil {
		t.Fatal(err)
	}
	if len(pB.Upserts) != 1 || pB.Upserts[0].ServiceID != "svc/ok" {
		t.Fatalf("unexpected relayed services to B: %+v", pB.Upserts)
	}
}

func TestChallenger_Control_AnchorToAnchorNoReRelayLoop(t *testing.T) {
	localID := model.PeerIdentity{NodeID: "n_anchor_local"}
	anchor1 := model.PeerIdentity{NodeID: "n_anchor_1", Grants: model.PeerGrants{IsAnchor: true}}
	anchor2 := model.PeerIdentity{NodeID: "n_anchor_2", Grants: model.PeerGrants{IsAnchor: true}}
	peerB := model.PeerIdentity{NodeID: "n_peer_b"}

	host := newFakeRuntimeHost(localID)
	host.peers[anchor1.NodeID] = anchor1
	host.peers[anchor2.NodeID] = anchor2
	host.peers[peerB.NodeID] = peerB

	ch1 := newFakeControlChannel(anchor1)
	ch2 := newFakeControlChannel(anchor2)
	chB := newFakeControlChannel(peerB)
	var sid1, sid2, sidB model.SessionID
	sid1[0], sid2[0], sidB[0] = 1, 2, 3

	sess1 := control.ActiveSession{Peer: anchor1, SessionID: sid1, Control: ch1}
	sess2 := control.ActiveSession{Peer: anchor2, SessionID: sid2, Control: ch2}
	sessB := control.ActiveSession{Peer: peerB, SessionID: sidB, Control: chB}
	host.sessions[anchor1.NodeID] = sess1
	host.sessions[anchor2.NodeID] = sess2
	host.sessions[peerB.NodeID] = sessB

	ctrl := control.NewController(host, nil)
	defer ctrl.Close()

	// Anchor 1 sends third-party and anchor-1-owned candidates & services.
	// Local node is acting as anchor (has non-anchor peerB), but MUST NOT re-relay anchor1's
	// third-party OR anchor-owned entries to anchor2 or peerB!
	cEnv, _ := control.EncodeEnvelope(control.TypeCandidateSync, control.CandidateSyncPayload{
		Upserts: []model.Candidate{
			{ID: "c_third", TargetNode: "n_remote_x", Scope: model.ScopeNetwork, HandlerType: "transport.tcp"},
			{ID: "c_a1", TargetNode: anchor1.NodeID, Scope: model.ScopeNetwork, HandlerType: "transport.tcp"},
		},
	})
	ctrl.HandleInboundEnvelope(context.Background(), sess1, cEnv)

	sEnv, _ := control.EncodeEnvelope(control.TypeServiceSync, control.ServiceSyncPayload{
		Upserts: []model.ServiceDescriptor{
			{ServiceID: "svc-third", OwnerNode: "n_remote_x", Delivery: model.DeliveryReliableOrdered},
			{ServiceID: "svc-a1", OwnerNode: anchor1.NodeID, Delivery: model.DeliveryReliableOrdered},
		},
	})
	ctrl.HandleInboundEnvelope(context.Background(), sess1, sEnv)

	if ce, ok := ch2.popSent(t); ok {
		t.Fatalf("anchor-to-anchor re-relay occurred on ch2: %+v", ce)
	}
	if ce, ok := chB.popSent(t); ok {
		t.Fatalf("anchor1 candidate/service re-relayed to peerB: %+v", ce)
	}

	// Verify initial sync to a newly connected peerC also does NOT re-relay anchor1's entries!
	peerC := model.PeerIdentity{NodeID: "n_peer_c"}
	host.peers[peerC.NodeID] = peerC
	chC := newFakeControlChannel(peerC)
	var sidC model.SessionID
	sidC[0] = 4
	sessC := control.ActiveSession{Peer: peerC, SessionID: sidC, Control: chC}
	host.sessions[peerC.NodeID] = sessC

	ctx, cancel := context.WithCancel(context.Background())
	ctrl.OnSessionActive(ctx, sessC)
	time.Sleep(30 * time.Millisecond)
	cancel()

	for {
		ce, ok := chC.popSent(t)
		if !ok {
			break
		}
		t.Fatalf("initial sync re-relayed anchor1 entries to peerC: %+v", ce)
	}
}

func TestChallenger_Control_NonAnchorWithdrawOtherPeerCandidateSameID(t *testing.T) {
	localID := model.PeerIdentity{NodeID: "n_host"}
	peerA := model.PeerIdentity{NodeID: "n_peer_a"}
	peerB := model.PeerIdentity{NodeID: "n_peer_b"}

	host := newFakeRuntimeHost(localID)
	host.peers[peerA.NodeID] = peerA
	host.peers[peerB.NodeID] = peerB

	chA := newFakeControlChannel(peerA)
	chB := newFakeControlChannel(peerB)
	var sidA, sidB model.SessionID
	sidA[0], sidB[0] = 1, 2
	sessA := control.ActiveSession{Peer: peerA, SessionID: sidA, Control: chA}
	sessB := control.ActiveSession{Peer: peerB, SessionID: sidB, Control: chB}
	host.sessions[peerA.NodeID] = sessA
	host.sessions[peerB.NodeID] = sessB

	ctrl := control.NewController(host, nil)
	defer ctrl.Close()

	// Peer A publishes candidate "shared_cand"
	upA, _ := control.EncodeEnvelope(control.TypeCandidateSync, control.CandidateSyncPayload{
		Upserts: []model.Candidate{
			{ID: "shared_cand", TargetNode: peerA.NodeID, Scope: model.ScopeNetwork, HandlerType: "transport.tcp"},
		},
	})
	ctrl.HandleInboundEnvelope(context.Background(), sessA, upA)
	_, _ = chB.popSent(t)

	// Peer B attempts to withdraw "shared_cand" (never published by B) -> must be ignored and NOT relayed!
	wdB, _ := control.EncodeEnvelope(control.TypeCandidateSync, control.CandidateSyncPayload{
		WithdrawIDs: []string{"shared_cand"},
	})
	ctrl.HandleInboundEnvelope(context.Background(), sessB, wdB)

	if ce, ok := chA.popSent(t); ok {
		t.Fatalf("unexpected withdraw relay to A from non-owner B: %+v", ce)
	}
	host.mu.Lock()
	if len(host.remoteCands) != 1 || host.remoteCands[0].cand.TargetNode != peerA.NodeID {
		t.Fatalf("A's candidate was altered/withdrawn by B: %+v", host.remoteCands)
	}
	host.mu.Unlock()
}

// Probe: Concurrent HandleInboundEnvelope(TypeSignal) / OnSessionActive vs Close() under -race.
func TestChallenger_Control_ConcurrentSignalAndCloseRace(t *testing.T) {
	for iter := 0; iter < 500; iter++ {
		localID := model.PeerIdentity{NodeID: "n_host"}
		peerA := model.PeerIdentity{NodeID: "n_peer_a"}
		host := newFakeRuntimeHost(localID)
		host.peers[peerA.NodeID] = peerA
		chA := newFakeControlChannel(peerA)
		var sidA model.SessionID
		sidA[0] = byte(iter + 1)
		sessA := control.ActiveSession{Peer: peerA, SessionID: sidA, Control: chA}
		host.sessions[peerA.NodeID] = sessA

		ctrl := control.NewController(host, nil)

		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			env, _ := control.EncodeEnvelope(control.TypeSignal, control.SignalPayload{
				From:      peerA.NodeID,
				To:        localID.NodeID,
				Namespace: "race.ns",
				DataB64:   base64.StdEncoding.EncodeToString([]byte("x")),
				TTL:       2,
			})
			ctrl.HandleInboundEnvelope(context.Background(), sessA, env)
		}()
		go func() {
			defer wg.Done()
			ctrl.OnSessionActive(nil, sessA)
		}()
		go func() {
			defer wg.Done()
			ctrl.Close()
		}()
		wg.Wait()
	}
}
