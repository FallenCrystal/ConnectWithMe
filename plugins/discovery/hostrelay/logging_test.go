package hostrelay

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
)

type relayLogBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *relayLogBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *relayLogBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type relayLogHost struct {
	contract.NetworkHost
	local    model.PeerIdentity
	sessions []contract.SessionInfo
	mu       sync.Mutex
	signals  []contract.SignalMessage
	evCh     chan contract.RuntimeEvent
}

func (h *relayLogHost) Local() model.PeerIdentity  { return h.local }
func (h *relayLogHost) Logger() *slog.Logger       { return slog.Default() }
func (h *relayLogHost) Sessions() []contract.SessionInfo {
	return h.sessions
}
func (h *relayLogHost) PublishCandidate(model.Candidate) {}
func (h *relayLogHost) WithdrawCandidate(string)         {}
func (h *relayLogHost) RegisterSignalHandler(string, contract.SignalHandler) func() {
	return func() {}
}
func (h *relayLogHost) RegisterExtDatagramHandler(model.ExtFrameID, contract.ExtDatagramHandler) func() {
	return func() {}
}
func (h *relayLogHost) SubscribeEvents(...contract.EventType) (<-chan contract.RuntimeEvent, func()) {
	return h.evCh, func() {}
}
func (h *relayLogHost) SendSignal(_ context.Context, target model.NodeID, ns string, payload []byte) error {
	h.mu.Lock()
	h.signals = append(h.signals, contract.SignalMessage{To: target, Namespace: ns, Payload: append([]byte(nil), payload...)})
	h.mu.Unlock()
	return nil
}

func TestHostRelay_LogsRejectOpenAndIdleReap(t *testing.T) {
	var logBuf relayLogBuf
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityUnreliablePacket, MaxFrameBytes: 1227}
	meta := model.NewLinkMeta(model.DirectionInbound, "udp", model.EndpointDesc{}, model.EndpointDesc{}, caps)
	host := &relayLogHost{
		local: model.PeerIdentity{NodeID: "n_host"},
		evCh:  make(chan contract.RuntimeEvent, 4),
		sessions: []contract.SessionInfo{
			{
				Peer:  model.PeerIdentity{NodeID: "n_peer_b", Grants: model.PeerGrants{AllowRelay: true}},
				State: contract.SessionActive,
				Links: []contract.LinkMetricsSnapshot{{LinkID: 1, State: contract.LinkActive, Meta: meta}},
			},
			{
				Peer:  model.PeerIdentity{NodeID: "n_peer_a", Grants: model.PeerGrants{AllowRelay: true}},
				State: contract.SessionActive,
				Links: []contract.LinkMetricsSnapshot{{LinkID: 2, State: contract.LinkActive, Meta: meta}},
			},
			{
				Peer:  model.PeerIdentity{NodeID: "n_peer_denied", Grants: model.PeerGrants{AllowRelay: false}},
				State: contract.SessionActive,
				Links: []contract.LinkMetricsSnapshot{{LinkID: 3, State: contract.LinkActive, Meta: meta}},
			},
		},
	}

	p := New()
	if err := p.Provision(contract.ProvisionContext{InstanceID: "hr", Logger: logger}, &Config{
		EnableRelayServer: true,
		EnableRelayClient: true,
		RelayMTU:          1150,
		RelayIdleTimeout:  schema.Duration(50 * time.Millisecond),
		RelayCostWeight:   250,
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	p.BindNetworkHost(host)
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Stop(context.Background())

	// 1. Forbidden relay_open -> Warn log
	bDenied, _ := json.Marshal(relaySignal{Type: sigRelayOpen, ReqID: 1, Target: "n_peer_a"})
	p.handleSignal(context.Background(), contract.SignalMessage{From: "n_peer_denied", To: "n_host", Namespace: RelayNamespace, Payload: bDenied})

	// 2. Valid relay_open -> Debug established, then idle reap -> Debug reaped
	bOK, _ := json.Marshal(relaySignal{Type: sigRelayOpen, ReqID: 2, Target: "n_peer_a"})
	p.handleSignal(context.Background(), contract.SignalMessage{From: "n_peer_b", To: "n_host", Namespace: RelayNamespace, Payload: bOK})

	// Trigger idle eviction deterministically
	p.evictIdleCircuits(context.Background(), time.Now().Add(time.Second), 50*time.Millisecond)

	logs := logBuf.String()
	for _, want := range []string{
		"discovery.host_relay started",
		"rejected relay_open",
		`"code":"forbidden"`,
		"established relay circuit",
		"reaped idle relay circuit",
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("expected log substring %q, got:\n%s", want, logs)
		}
	}
}
