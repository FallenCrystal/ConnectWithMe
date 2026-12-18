package model_test

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/model"
)

func TestChallenger_LinkMetaMarshalJSON_EdgeAndRace(t *testing.T) {
	var nilMeta *model.LinkMeta
	b, err := json.Marshal(nilMeta)
	if err != nil || string(b) != "null" {
		t.Fatalf("nil LinkMeta MarshalJSON = (%q, %v), want (\"null\", nil)", string(b), err)
	}

	meta := model.NewLinkMeta(
		model.DirectionInbound,
		"in-1",
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:7001", Transport: "tcp"},
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "10.0.0.1:44444", Transport: "tcp"},
		model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535},
	)
	meta.SetClaim("decorator.http_forwarded.secret", "top-secret-claim-value")

	// Unverified observation must NOT change effective_remote.
	meta.AppendObservation(model.ObservedEndpoint{
		Endpoint:       model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.9:1111", Transport: "tcp"},
		Verified:       false,
		VerifierPlugin: "decorator.http_forwarded",
		ObservedAt:     time.Now(),
	})

	raw1, err := json.Marshal(meta)
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}
	if strings.Contains(string(raw1), "top-secret-claim-value") || strings.Contains(string(raw1), "claims") {
		t.Fatalf("MarshalJSON leaked claims: %s", raw1)
	}
	var doc1 map[string]any
	if err := json.Unmarshal(raw1, &doc1); err != nil {
		t.Fatal(err)
	}
	eff1 := doc1["effective_remote"].(map[string]any)
	if eff1["value"] != "10.0.0.1:44444" {
		t.Fatalf("effective_remote with only unverified obs = %v, want 10.0.0.1:44444", eff1["value"])
	}

	// Verified observation updates effective_remote.
	meta.AppendObservation(model.ObservedEndpoint{
		Endpoint:       model.EndpointDesc{Kind: model.EndpointKindIP, Value: "198.51.100.77:55555", Transport: "tcp"},
		Verified:       true,
		VerifierPlugin: "decorator.proxy_protocol",
		ObservedAt:     time.Now(),
	})
	raw2, err := json.Marshal(meta)
	if err != nil {
		t.Fatalf("MarshalJSON after verified obs: %v", err)
	}
	var doc2 map[string]any
	_ = json.Unmarshal(raw2, &doc2)
	eff2 := doc2["effective_remote"].(map[string]any)
	if eff2["value"] != "198.51.100.77:55555" {
		t.Fatalf("effective_remote after verified obs = %v, want 198.51.100.77:55555", eff2["value"])
	}

	// Concurrent mutations + MarshalJSON under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				meta.SetClaim("k", idx*100+j)
				meta.AppendObservation(model.ObservedEndpoint{
					Endpoint: model.EndpointDesc{Kind: model.EndpointKindIP, Value: "198.51.100.88:1234", Transport: "tcp"},
					Verified: j%2 == 0,
				})
				if _, err := json.Marshal(meta); err != nil {
					t.Errorf("concurrent MarshalJSON: %v", err)
				}
			}
		}(i)
	}
	wg.Wait()
}
