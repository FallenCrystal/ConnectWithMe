package contract_test

import (
	"encoding/json"
	"errors"
	"testing"

	"ConnectWithMe/core/contract"
)

func TestSessionStateString(t *testing.T) {
	cases := []struct {
		state contract.SessionState
		want  string
	}{
		{contract.SessionEstablishing, "establishing"},
		{contract.SessionActive, "active"},
		{contract.SessionOrphaned, "orphaned"},
		{contract.SessionClosed, "closed"},
		{contract.SessionState(99), "unknown(99)"},
	}
	for _, tc := range cases {
		if got := tc.state.String(); got != tc.want {
			t.Errorf("SessionState(%d).String() = %q, want %q", tc.state, got, tc.want)
		}
	}
}

func TestLinkStateString(t *testing.T) {
	cases := []struct {
		state contract.LinkState
		want  string
	}{
		{contract.LinkWarmingUp, "warming_up"},
		{contract.LinkActive, "active"},
		{contract.LinkSuspect, "suspect"},
		{contract.LinkDraining, "draining"},
		{contract.LinkDead, "dead"},
		{contract.LinkState(99), "unknown(99)"},
	}
	for _, tc := range cases {
		if got := tc.state.String(); got != tc.want {
			t.Errorf("LinkState(%d).String() = %q, want %q", tc.state, got, tc.want)
		}
	}
}

func TestReloadSentinelAndEventDTOs(t *testing.T) {
	if contract.ErrReloadRequiresRestart == nil {
		t.Fatal("ErrReloadRequiresRestart is nil")
	}
	wrapped := errors.Join(contract.ErrReloadRequiresRestart, errors.New("key changed"))
	if !errors.Is(wrapped, contract.ErrReloadRequiresRestart) {
		t.Fatal("errors.Is failed for ErrReloadRequiresRestart")
	}

	if contract.EventConfigReloaded != "config.reloaded" {
		t.Fatalf("EventConfigReloaded = %q", contract.EventConfigReloaded)
	}
	if contract.EventConfigReloadFailed != "config.reload_failed" {
		t.Fatalf("EventConfigReloadFailed = %q", contract.EventConfigReloadFailed)
	}

	ev := contract.ConfigReloadedEvent{
		Generation:        3,
		Reason:            "ipc",
		NetworksAdded:     []string{"n2"},
		NetworksRemoved:   []string{"n0"},
		NetworksRestarted: []string{"n3"},
		NetworksUpdated:   []string{"n1"},
		RevokedPeers:      []string{"n_deadbeef"},
		LogLevelChanged:   true,
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal ConfigReloadedEvent: %v", err)
	}
	var got contract.ConfigReloadedEvent
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal ConfigReloadedEvent: %v", err)
	}
	if got.Generation != 3 || got.Reason != "ipc" || !got.LogLevelChanged || len(got.RevokedPeers) != 1 {
		t.Fatalf("round-trip mismatch: %+v", got)
	}

	fev := contract.ConfigReloadFailedEvent{Reason: "watch", Error: "syntax error"}
	rawF, err := json.Marshal(fev)
	if err != nil {
		t.Fatalf("marshal ConfigReloadFailedEvent: %v", err)
	}
	var gotF contract.ConfigReloadFailedEvent
	if err := json.Unmarshal(rawF, &gotF); err != nil {
		t.Fatalf("unmarshal ConfigReloadFailedEvent: %v", err)
	}
	if gotF != fev {
		t.Fatalf("failed event round-trip mismatch: %+v vs %+v", gotF, fev)
	}
}
