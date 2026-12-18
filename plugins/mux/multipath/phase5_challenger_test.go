package multipath_test

import (
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/plugins/mux/multipath"
)

func TestChallenger_CurrentPathDecisionAndOnPrimaryChanged(t *testing.T) {
	mux := multipath.New()
	if err := mux.Provision(contract.ProvisionContext{}, &multipath.Config{
		ProbeInterval:       schema.Duration(200 * time.Millisecond),
		ProbeWarmupInterval: schema.Duration(10 * time.Millisecond),
		ProbeWarmupCount:    1,
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	var mu sync.Mutex
	var events []contract.PathDecision
	policy := &testPathPolicy{minSamples: 1}

	_, err := mux.BindSession(contract.SessionBinding{
		IsInitiator: true,
		Peer:        model.PeerIdentity{NodeID: "n_peer"},
		Policy:      policy,
		OnPrimaryChanged: func(d contract.PathDecision) {
			// Verify m.mu is NOT held during OnPrimaryChanged by calling CurrentPathDecision().
			snap := mux.CurrentPathDecision()
			if snap.StreamPrimary != d.StreamPrimary || snap.DatagramPrimary != d.DatagramPrimary {
				t.Errorf("CurrentPathDecision mismatch inside callback: snap=%+v ev=%+v", snap, d)
			}
			mu.Lock()
			events = append(events, d)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("BindSession: %v", err)
	}
	defer func() { _ = mux.Close(nil) }()

	ca, cb := newChanCarrierPair(65535)
	defer ca.Close()
	defer cb.Close()

	// Drain peer-side frames so AddLink probe doesn't block.
	go func() {
		for {
			b, err := cb.RecvFrame(t.Context())
			if err != nil {
				return
			}
			b.Release()
		}
	}()

	meta1 := model.NewLinkMeta(
		model.DirectionOutbound,
		"c1",
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:1001", Transport: "tcp"},
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:2001", Transport: "tcp"},
		model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535},
	)
	if err := mux.AddLink(contract.MuxLinkHandle{ID: 1, Meta: meta1, Carrier: ca}); err != nil {
		t.Fatalf("AddLink(1): %v", err)
	}

	// Verify CurrentPathDecision deep-clone isolation.
	d := mux.CurrentPathDecision()
	if d.StreamPrimary != 1 || d.DatagramPrimary != 1 {
		t.Fatalf("expected primary=1, got %+v", d)
	}
	if d.Scores != nil {
		d.Scores[1] = 999999
	}
	d.Standby = append(d.Standby, 777)
	d2 := mux.CurrentPathDecision()
	if d2.Scores[1] == 999999 || len(d2.Standby) != 0 {
		t.Fatalf("CurrentPathDecision did not deep-clone decision: %+v", d2)
	}

	// RemoveLink(1) clears primaries to 0 and fires OnPrimaryChanged.
	mux.RemoveLink(1, nil)
	d3 := mux.CurrentPathDecision()
	if d3.StreamPrimary != 0 || d3.DatagramPrimary != 0 {
		t.Fatalf("expected primaries cleared after RemoveLink, got %+v", d3)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) < 2 {
		t.Fatalf("expected at least 2 OnPrimaryChanged events (0->1 and 1->0), got %+v", events)
	}
	if events[0].StreamPrimary != 1 || events[len(events)-1].StreamPrimary != 0 {
		t.Fatalf("unexpected OnPrimaryChanged sequence: %+v", events)
	}
}
