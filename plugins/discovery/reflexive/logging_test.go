package reflexive

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

type reflLogBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *reflLogBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *reflLogBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type reflLogHost struct {
	contract.NetworkHost
	local     model.PeerIdentity
	sessions  []contract.SessionInfo
	evCh      chan contract.RuntimeEvent
	published []model.Candidate
	withdrawn []string
}

func (h *reflLogHost) Local() model.PeerIdentity  { return h.local }
func (h *reflLogHost) Logger() *slog.Logger       { return slog.Default() }
func (h *reflLogHost) Sessions() []contract.SessionInfo { return h.sessions }
func (h *reflLogHost) SubscribeEvents(...contract.EventType) (<-chan contract.RuntimeEvent, func()) {
	return h.evCh, func() {}
}
func (h *reflLogHost) PublishCandidate(c model.Candidate) { h.published = append(h.published, c) }
func (h *reflLogHost) WithdrawCandidate(id string)        { h.withdrawn = append(h.withdrawn, id) }

func TestReflexive_InfoLogsOnPublishAndChange(t *testing.T) {
	var logBuf reflLogBuf
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	host := &reflLogHost{
		local: model.PeerIdentity{NodeID: "n_cli"},
		evCh:  make(chan contract.RuntimeEvent, 4),
		sessions: []contract.SessionInfo{
			{Peer: model.PeerIdentity{NodeID: "n_anchor", Grants: model.PeerGrants{IsAnchor: true}}},
		},
	}

	p := New()
	if err := p.Provision(contract.ProvisionContext{InstanceID: "refl", Logger: logger}, DefaultConfig()); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	p.BindNetworkHost(host)
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Stop(context.Background())

	// 1. Initial publish -> Info log
	p.handleObserved(context.Background(), contract.ObservedEndpointEvent{
		Reporter:  "n_anchor",
		Endpoint:  model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.10:50001", Transport: "udp"},
		Transport: "udp",
		SocketID:  "udp_main",
	})

	// 2. Address change -> Info log + previous withdrawn
	p.handleObserved(context.Background(), contract.ObservedEndpointEvent{
		Reporter:  "n_anchor",
		Endpoint:  model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.10:50002", Transport: "udp"},
		Transport: "udp",
		SocketID:  "udp_main",
	})

	logs := logBuf.String()
	for _, want := range []string{
		"published reflexive UDP candidate",
		"reflexive UDP endpoint changed",
		"203.0.113.10:50001",
		"203.0.113.10:50002",
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("expected log substring %q, got:\n%s", want, logs)
		}
	}
}
