package control

import (
	"bytes"
	"context"
	"encoding/base64"
	"log/slog"
	"strings"
	"testing"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

type logTestHost struct {
	local       model.PeerIdentity
	goingAway   bool
	goingReason string
}

func (h *logTestHost) Local() model.PeerIdentity                                       { return h.local }
func (h *logTestHost) LookupPeer(model.NodeID) (model.PeerIdentity, bool)              { return model.PeerIdentity{}, false }
func (h *logTestHost) LocalCandidates() []model.Candidate                              { return nil }
func (h *logTestHost) OwnerOriginatedRemoteCandidates() []model.Candidate              { return nil }
func (h *logTestHost) UpsertRemoteCandidate(model.NodeID, model.SessionID, model.Candidate) {}
func (h *logTestHost) WithdrawRemoteCandidate(model.NodeID, model.SessionID, string) (model.Candidate, bool) {
	return model.Candidate{}, false
}
func (h *logTestHost) LocalServices() []model.ServiceDescriptor                 { return nil }
func (h *logTestHost) OwnerOriginatedRemoteServices() []model.ServiceDescriptor { return nil }
func (h *logTestHost) UpsertRemoteService(model.NodeID, model.SessionID, model.ServiceDescriptor) {
}
func (h *logTestHost) RemoveRemoteService(model.NodeID, model.SessionID, model.NodeID, model.ServiceID) (model.ServiceDescriptor, bool) {
	return model.ServiceDescriptor{}, false
}
func (h *logTestHost) ActiveSessions() []ActiveSession                { return nil }
func (h *logTestHost) GetActiveSession(model.NodeID) (ActiveSession, bool) { return ActiveSession{}, false }
func (h *logTestHost) DispatchSignal(context.Context, contract.SignalMessage) {}
func (h *logTestHost) CloseSessionGoingAway(_ model.NodeID, _ model.SessionID, reason string) {
	h.goingAway = true
	h.goingReason = reason
}

func TestControl_WarnLogsOnSecurityViolationsAndGoingAway(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	host := &logTestHost{local: model.PeerIdentity{NodeID: "n_local"}}
	ctrl := NewController(host, logger)
	defer ctrl.Close()

	nonAnchorSess := ActiveSession{
		Peer: model.PeerIdentity{
			NodeID: "n_peer_a",
			Grants: model.PeerGrants{IsAnchor: false, PublishServices: []string{"allowed-*"}},
		},
		SessionID: model.SessionID{1, 2, 3, 4},
	}

	// 1. Unauthorized service_sync
	env1, err := EncodeEnvelope(TypeServiceSync, ServiceSyncPayload{
		Upserts: []model.ServiceDescriptor{{OwnerNode: "n_peer_a", ServiceID: "forbidden-svc"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.HandleInboundEnvelope(context.Background(), nonAnchorSess, env1)

	// 2. Spoofed signal from non-anchor
	env2, err := EncodeEnvelope(TypeSignal, SignalPayload{
		From:      "n_victim",
		To:        "n_local",
		Namespace: "test.v1",
		DataB64:   base64.StdEncoding.EncodeToString([]byte("hi")),
		TTL:       2,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.HandleInboundEnvelope(context.Background(), nonAnchorSess, env2)

	// 3. Third-party candidate_sync from non-anchor
	env3, err := EncodeEnvelope(TypeCandidateSync, CandidateSyncPayload{
		Upserts: []model.Candidate{{ID: "cand1", TargetNode: "n_other"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.HandleInboundEnvelope(context.Background(), nonAnchorSess, env3)

	// 4. going_away
	env4, err := EncodeEnvelope(TypeGoingAway, GoingAwayPayload{Reason: "revoked"})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.HandleInboundEnvelope(context.Background(), nonAnchorSess, env4)

	if !host.goingAway || host.goingReason != "revoked" {
		t.Fatalf("expected CloseSessionGoingAway(revoked), got (%v, %q)", host.goingAway, host.goingReason)
	}

	logs := logBuf.String()
	for _, want := range []string{
		"rejected unauthorized service_sync",
		"rejected spoofed signal from non-anchor",
		"rejected candidate_sync from non-anchor",
		"received going_away",
		`"reason":"revoked"`,
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("expected WARN log containing %q, got:\n%s", want, logs)
		}
	}
}
