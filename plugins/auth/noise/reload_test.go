package noiseauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
)

type mockNoiseHost struct {
	local model.PeerIdentity

	mu       sync.Mutex
	sessions []contract.SessionInfo
	signals  []sentSignal
}

type sentSignal struct {
	to        model.NodeID
	namespace string
	payload   []byte
}

func (h *mockNoiseHost) NetworkID() model.NetworkID                                  { return "test-net" }
func (h *mockNoiseHost) Local() model.PeerIdentity                                   { return h.local }
func (h *mockNoiseHost) Logger() *slog.Logger                                        { return slog.Default() }
func (h *mockNoiseHost) Outbound(string) (contract.OutboundPlugin, bool)             { return nil, false }
func (h *mockNoiseHost) PacketSocket(string) (contract.SharedPacketSocket, bool)     { return nil, false }
func (h *mockNoiseHost) Connector(string) (contract.CandidateConnector, bool)        { return nil, false }
func (h *mockNoiseHost) EngineAttachment(_ string, c func() any) any                 { return c() }
func (h *mockNoiseHost) SubscribeEvents(...contract.EventType) (<-chan contract.RuntimeEvent, func()) {
	ch := make(chan contract.RuntimeEvent)
	return ch, func() { close(ch) }
}
func (h *mockNoiseHost) AnnounceLocalEndpoint(string, model.EndpointDesc) {}
func (h *mockNoiseHost) PublishCandidate(model.Candidate)                 {}
func (h *mockNoiseHost) WithdrawCandidate(string)                         {}
func (h *mockNoiseHost) RemoteCandidates(model.NodeID) []model.Candidate  { return nil }
func (h *mockNoiseHost) AcceptDynamicInbound(context.Context, contract.RawLink, []contract.LinkDecoratorPlugin) error {
	return nil
}
func (h *mockNoiseHost) AttachDynamicOutbound(context.Context, model.NodeID, string, contract.RawLink) error {
	return nil
}
func (h *mockNoiseHost) RegisterSignalHandler(string, contract.SignalHandler) func() { return func() {} }
func (h *mockNoiseHost) SendSignal(_ context.Context, to model.NodeID, ns string, payload []byte) error {
	h.mu.Lock()
	h.signals = append(h.signals, sentSignal{to: to, namespace: ns, payload: append([]byte(nil), payload...)})
	h.mu.Unlock()
	return nil
}
func (h *mockNoiseHost) RegisterExtDatagramHandler(model.ExtFrameID, contract.ExtDatagramHandler) func() {
	return func() {}
}
func (h *mockNoiseHost) SendExtDatagram(model.NodeID, model.ExtFrameID, *model.Buffer) error {
	return nil
}
func (h *mockNoiseHost) Sessions() []contract.SessionInfo {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]contract.SessionInfo(nil), h.sessions...)
}
func (h *mockNoiseHost) EnsureSession(context.Context, model.NodeID) error { return nil }
func (h *mockNoiseHost) PublishService(model.ServiceDescriptor, []contract.ProtocolCodecPlugin, contract.InboundServiceHandler) (func(), error) {
	return func() {}, nil
}
func (h *mockNoiseHost) WatchServices(contract.ServiceFilter) (<-chan contract.ServiceCatalogEvent, func()) {
	return nil, func() {}
}
func (h *mockNoiseHost) OpenServiceChannel(context.Context, contract.OpenServiceRequest) (contract.Channel, error) {
	return nil, nil
}

func TestNoiseReload_PeersFile_RestartEscalation_RosterBroadcast_ZeroKeyLeak(t *testing.T) {
	dir := t.TempDir()

	hostKeyPath := filepath.Join(dir, "host.cwmkey")
	otherKeyPath := filepath.Join(dir, "other.cwmkey")
	peersPath := filepath.Join(dir, "peers.jsonc")

	hostPriv, hostPub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteKeyFile(hostKeyPath, "host", hostPriv); err != nil {
		t.Fatal(err)
	}

	otherPriv, _, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteKeyFile(otherKeyPath, "other", otherPriv); err != nil {
		t.Fatal(err)
	}

	_, pubA, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, pubB, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	idA := DeriveNodeID(pubA)
	idB := DeriveNodeID(pubB)

	writePeers := func(entries []PeerEntry) {
		raw, err := json.MarshalIndent(entries, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(peersPath, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	writePeers([]PeerEntry{
		{Name: "peerA", PublicKey: EncodeKey(pubA), PublishServices: []string{"svc_*"}},
		{Name: "peerB", PublicKey: EncodeKey(pubB), PublishServices: []string{"svc_b"}},
	})

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	p := New()
	pctx := contract.ProvisionContext{
		Context: context.Background(),
		Logger:  logger,
	}
	cfg := &Config{
		KeyFile:             schema.FilePath(hostKeyPath),
		AuthorizedPeersFile: schema.FilePath(peersPath),
		ShareRoster:         true,
	}
	if err := p.Provision(pctx, cfg); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	host := &mockNoiseHost{
		local: p.LocalIdentity(),
		sessions: []contract.SessionInfo{
			{Peer: model.PeerIdentity{NodeID: idA}},
			{Peer: model.PeerIdentity{NodeID: idB}},
		},
	}
	p.BindNetworkHost(host)
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = p.Stop(context.Background()) }()

	if _, ok := p.LookupPeer(idA); !ok {
		t.Fatal("expected peerA authorized initially")
	}
	if _, ok := p.LookupPeer(idB); !ok {
		t.Fatal("expected peerB authorized initially")
	}

	// 1. Corrupt peers file must fail atomically and leave peerA/peerB intact.
	if err := os.WriteFile(peersPath, []byte(`[{"name":"broken","public_key":"not-a-key"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := p.Reload(pctx, cfg); err == nil {
		t.Fatal("expected Reload to fail on corrupt peers file")
	}
	if _, ok := p.LookupPeer(idA); !ok {
		t.Fatal("peerA must remain authorized after failed Reload")
	}

	// 2. Changing local key_file to a different keypair must return ErrReloadRequiresRestart without mutating state.
	writePeers([]PeerEntry{
		{Name: "peerA", PublicKey: EncodeKey(pubA)},
		{Name: "peerB", PublicKey: EncodeKey(pubB)},
	})
	cfgOtherKey := &Config{
		KeyFile:             schema.FilePath(otherKeyPath),
		AuthorizedPeersFile: schema.FilePath(peersPath),
		ShareRoster:         true,
	}
	if err := p.Reload(pctx, cfgOtherKey); !errors.Is(err, contract.ErrReloadRequiresRestart) {
		t.Fatalf("Reload with new key_file err = %v, want ErrReloadRequiresRestart", err)
	}
	if p.LocalIdentity().NodeID != DeriveNodeID(hostPub) {
		t.Fatal("LocalIdentity must remain unchanged on ErrReloadRequiresRestart")
	}

	// 3. Disable peerA in peers.jsonc and reload -> peerA unauthorized, peerB updated, roster broadcast ONLY to peerB!
	writePeers([]PeerEntry{
		{Name: "peerA", PublicKey: EncodeKey(pubA), Disabled: true},
		{Name: "peerB-renamed", PublicKey: EncodeKey(pubB), PublishServices: []string{"svc_only"}},
	})
	if err := p.Reload(pctx, cfg); err != nil {
		t.Fatalf("Reload after disabling peerA: %v", err)
	}

	if _, ok := p.LookupPeer(idA); ok {
		t.Fatal("peerA should be unauthorized after disabled:true reload")
	}
	identB, ok := p.LookupPeer(idB)
	if !ok || identB.DisplayName != "peerB-renamed" {
		t.Fatalf("unexpected peerB identity after reload: %+v (ok=%v)", identB, ok)
	}

	host.mu.Lock()
	sigs := append([]sentSignal(nil), host.signals...)
	host.mu.Unlock()

	sentToB := false
	for _, s := range sigs {
		if s.to == idA {
			t.Fatalf("revoked peerA must NOT receive roster broadcast: %+v", s)
		}
		if s.to == idB && s.namespace == RosterNamespace {
			var rm rosterMessage
			if err := json.Unmarshal(s.payload, &rm); err != nil {
				t.Fatalf("unmarshal roster payload: %v", err)
			}
			if rm.Version < 2 {
				t.Errorf("expected incremented roster version >= 2, got %d", rm.Version)
			}
			if len(rm.Peers) != 1 || rm.Peers[0].Name != "peerB-renamed" {
				t.Errorf("expected roster to exclude disabled peerA, got %+v", rm.Peers)
			}
			sentToB = true
		}
	}
	if !sentToB {
		t.Fatalf("expected surviving peerB to receive updated roster broadcast, got signals: %+v", sigs)
	}

	// 4. Security Red Line: zero private key leakage in Debug JSON logs!
	logs := logBuf.String()
	hostPrivB64 := base64.StdEncoding.EncodeToString(hostPriv[:])
	otherPrivB64 := base64.StdEncoding.EncodeToString(otherPriv[:])
	if strings.Contains(logs, hostPrivB64) || strings.Contains(logs, otherPrivB64) {
		t.Fatalf("SECURITY VIOLATION: private key leaked into slog output!\n%s", logs)
	}
}

func TestNoiseReload_AnchorRevocationPrunesRosterPeers(t *testing.T) {
	dir := t.TempDir()
	localKeyPath := filepath.Join(dir, "local.cwmkey")
	localPriv, _, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteKeyFile(localKeyPath, "client", localPriv); err != nil {
		t.Fatal(err)
	}

	_, pubAnchor1, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, pubAnchor2, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, pubPeerX, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, pubPeerY, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}

	idAnchor1 := DeriveNodeID(pubAnchor1)
	idAnchor2 := DeriveNodeID(pubAnchor2)
	idPeerX := DeriveNodeID(pubPeerX)
	idPeerY := DeriveNodeID(pubPeerY)

	p := New()
	pctx := contract.ProvisionContext{Context: context.Background()}
	cfg1 := &Config{
		KeyFile:      schema.FilePath(localKeyPath),
		AcceptRoster: true,
		TrustedHosts: []PeerEntry{
			{Name: "Anchor1", PublicKey: EncodeKey(pubAnchor1)},
			{Name: "Anchor2", PublicKey: EncodeKey(pubAnchor2)},
		},
	}
	if err := p.Provision(pctx, cfg1); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	sendRoster := func(from model.NodeID, ver uint64, entries []rosterEntry) {
		payload, err := json.Marshal(rosterMessage{Version: ver, Peers: entries})
		if err != nil {
			t.Fatal(err)
		}
		p.handleRosterSignal(context.Background(), contract.SignalMessage{
			From:      from,
			Namespace: RosterNamespace,
			Payload:   payload,
		})
	}

	// Anchor1 publishes PeerX; Anchor2 publishes PeerY. Both should be authorized.
	sendRoster(idAnchor1, 5, []rosterEntry{{Name: "PeerX", PublicKey: EncodeKey(pubPeerX)}})
	sendRoster(idAnchor2, 3, []rosterEntry{{Name: "PeerY", PublicKey: EncodeKey(pubPeerY)}})

	if _, ok := p.LookupPeer(idPeerX); !ok {
		t.Fatal("PeerX learned from Anchor1 should be authorized")
	}
	if _, ok := p.LookupPeer(idPeerY); !ok {
		t.Fatal("PeerY learned from Anchor2 should be authorized")
	}

	// Reload: disable Anchor1 while keeping AcceptRoster=true and Anchor2 active.
	cfg2 := &Config{
		KeyFile:      schema.FilePath(localKeyPath),
		AcceptRoster: true,
		TrustedHosts: []PeerEntry{
			{Name: "Anchor1", PublicKey: EncodeKey(pubAnchor1), Disabled: true},
			{Name: "Anchor2", PublicKey: EncodeKey(pubAnchor2)},
		},
	}
	if err := p.Reload(pctx, cfg2); err != nil {
		t.Fatalf("Reload disabling Anchor1: %v", err)
	}

	if _, ok := p.LookupPeer(idAnchor1); ok {
		t.Fatal("Anchor1 should be unauthorized after disabled:true")
	}
	if _, ok := p.LookupPeer(idPeerX); ok {
		t.Fatal("PeerX learned solely from revoked Anchor1 MUST be pruned immediately on Reload")
	}
	if _, ok := p.LookupPeer(idPeerY); !ok {
		t.Fatal("PeerY learned from surviving Anchor2 must remain authorized")
	}

	// Re-enabling Anchor1 later should have pruned its stale rosterVer (so version 1 is accepted).
	if err := p.Reload(pctx, cfg1); err != nil {
		t.Fatalf("Reload re-enabling Anchor1: %v", err)
	}
	sendRoster(idAnchor1, 1, []rosterEntry{{Name: "PeerX", PublicKey: EncodeKey(pubPeerX)}})
	if _, ok := p.LookupPeer(idPeerX); !ok {
		t.Fatal("PeerX should be accepted at version 1 after Anchor1's stale rosterVer was pruned")
	}
}
