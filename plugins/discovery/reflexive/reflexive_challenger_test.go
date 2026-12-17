package reflexive_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/plugins/discovery/reflexive"
)

func TestChallenger_Reflexive_FilterUpdateAndStopWithdraw(t *testing.T) {
	h := newStubHost("n_local")
	defer h.bus.Close()

	h.setSessions([]contract.SessionInfo{
		{Peer: model.PeerIdentity{NodeID: "n_anchor", Grants: model.PeerGrants{IsAnchor: true}}, State: contract.SessionActive},
		{Peer: model.PeerIdentity{NodeID: "n_peer", Grants: model.PeerGrants{IsAnchor: false}}, State: contract.SessionActive},
	})

	p := reflexive.New()
	if err := p.Provision(contract.ProvisionContext{InstanceID: "ref"}, reflexive.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	p.BindNetworkHost(h)
	if err := p.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	publishObs := func(oe contract.ObservedEndpointEvent) {
		h.bus.Publish(contract.RuntimeEvent{
			Type:    contract.EventObservedEndpoint,
			Time:    time.Now(),
			Network: h.netID,
			Peer:    oe.Reporter,
			Data:    oe,
		})
	}

	// Ignored cases: non-anchor, tcp, empty socket_id, unspecified 0.0.0.0, port 0, invalid IP
	publishObs(contract.ObservedEndpointEvent{Reporter: "n_peer", Transport: "udp", SocketID: "u1", Endpoint: model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.1:5000"}})
	publishObs(contract.ObservedEndpointEvent{Reporter: "n_anchor", Transport: "tcp", SocketID: "u1", Endpoint: model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.1:5000"}})
	publishObs(contract.ObservedEndpointEvent{Reporter: "n_anchor", Transport: "udp", SocketID: "", Endpoint: model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.1:5000"}})
	publishObs(contract.ObservedEndpointEvent{Reporter: "n_anchor", Transport: "udp", SocketID: "u1", Endpoint: model.EndpointDesc{Kind: model.EndpointKindIP, Value: "0.0.0.0:5000"}})
	publishObs(contract.ObservedEndpointEvent{Reporter: "n_anchor", Transport: "udp", SocketID: "u1", Endpoint: model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.1:0"}})
	publishObs(contract.ObservedEndpointEvent{Reporter: "n_anchor", Transport: "udp", SocketID: "u1", Endpoint: model.EndpointDesc{Kind: model.EndpointKindHostPort, Value: "example.com:5000"}})

	time.Sleep(50 * time.Millisecond)
	h.mu.Lock()
	if len(h.published) != 0 {
		t.Fatalf("expected 0 published candidates for ignored observations, got %+v", h.published)
	}
	h.mu.Unlock()

	// Valid UDP anchor observation -> publishes candidate
	publishObs(contract.ObservedEndpointEvent{Reporter: "n_anchor", Transport: "udp", SocketID: "u1", Endpoint: model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.5:17000"}})
	select {
	case <-h.notifyCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for reflexive candidate publish")
	}

	h.mu.Lock()
	if len(h.published) != 1 {
		t.Fatalf("expected 1 reflexive candidate, got %+v", h.published)
	}
	var firstID string
	for id := range h.published {
		firstID = id
	}
	h.mu.Unlock()

	// Reflexive port change on same SocketID -> withdraws firstID and publishes new candidate
	publishObs(contract.ObservedEndpointEvent{Reporter: "n_anchor", Transport: "udp", SocketID: "u1", Endpoint: model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.5:17001"}})
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		h.mu.Lock()
		_, hasOld := h.published[firstID]
		cnt := len(h.published)
		h.mu.Unlock()
		if !hasOld && cnt == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	h.mu.Lock()
	if _, hasOld := h.published[firstID]; hasOld || len(h.published) != 1 {
		t.Fatalf("expected old candidate %q replaced, got %+v", firstID, h.published)
	}
	h.mu.Unlock()

	// Concurrent idempotent Stop withdraws remaining candidate
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = p.Stop(context.Background())
		}()
	}
	wg.Wait()

	h.mu.Lock()
	if len(h.published) != 0 {
		t.Fatalf("expected all reflexive candidates withdrawn on Stop, got %+v", h.published)
	}
	h.mu.Unlock()
}
