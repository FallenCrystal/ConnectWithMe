package noiseauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
	"github.com/tailscale/hujson"
)

type simPacketCarrier struct {
	tx        chan pktFrame
	rx        chan pktFrame
	dropEvery atomic.Int32 // drop 1 in N sends if > 0
	sendCount atomic.Int32

	mu           sync.Mutex
	origin       contract.PacketAddr
	commitCount  atomic.Int32
	lastCommit   atomic.Value
	closed       atomic.Bool
	closeOnce    sync.Once
	closedCh     chan struct{}
	maxFrameSize int
}

type pktFrame struct {
	data   []byte
	origin contract.PacketAddr
}

type testAddr string

func (a testAddr) String() string              { return string(a) }
func (a testAddr) Endpoint() model.EndpointDesc { return model.EndpointDesc{Kind: model.EndpointKindIP, Value: string(a)} }

func newPacketCarrierPair(maxFrame int, originA, originB contract.PacketAddr) (*simPacketCarrier, *simPacketCarrier) {
	a2b := make(chan pktFrame, 64)
	b2a := make(chan pktFrame, 64)
	a := &simPacketCarrier{tx: a2b, rx: b2a, origin: originA, closedCh: make(chan struct{}), maxFrameSize: maxFrame}
	b := &simPacketCarrier{tx: b2a, rx: a2b, origin: originB, closedCh: make(chan struct{}), maxFrameSize: maxFrame}
	return a, b
}

func (c *simPacketCarrier) MaxFrameBytes() int           { return c.maxFrameSize }
func (c *simPacketCarrier) SetDeadline(time.Time) error  { return nil }
func (c *simPacketCarrier) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closedCh)
	})
	return nil
}
func (c *simPacketCarrier) CommitOrigin(origin any) {
	c.commitCount.Add(1)
	c.lastCommit.Store(origin)
}
func (c *simPacketCarrier) SendFrame(ctx context.Context, frame *model.Buffer) error {
	defer frame.Release()
	if c.closed.Load() {
		return contract.ErrClosed
	}
	n := int(c.sendCount.Add(1))
	if de := int(c.dropEvery.Load()); de > 0 && n%de == 0 {
		return nil
	}
	cp := make([]byte, frame.Len())
	copy(cp, frame.Bytes())
	c.mu.Lock()
	org := c.origin
	c.mu.Unlock()
	select {
	case c.tx <- pktFrame{data: cp, origin: org}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-c.closedCh:
		return contract.ErrClosed
	}
}
func (c *simPacketCarrier) RecvFrame(ctx context.Context) (*model.Buffer, error) {
	select {
	case pkt := <-c.rx:
		b := model.AcquireBuffer(len(pkt.data))
		copy(b.Bytes(), pkt.data)
		if pkt.origin != nil {
			b.SetOrigin(pkt.origin)
		}
		return b, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.closedCh:
		return nil, contract.ErrClosed
	}
}

func TestKeyDerivationAndKeyFile(t *testing.T) {
	spec, ok := registry.Default().Lookup(PluginType)
	if !ok {
		t.Fatalf("%s not registered", PluginType)
	}
	if len(spec.Tools) != 4 {
		t.Fatalf("expected 4 tools, got %d", len(spec.Tools))
	}

	priv, pub, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	nodeID := DeriveNodeID(pub)
	if len(nodeID) != 26 || !strings.HasPrefix(string(nodeID), "n_") {
		t.Fatalf("unexpected NodeID %q (len=%d)", nodeID, len(nodeID))
	}
	if err := model.ValidateNodeID(nodeID); err != nil {
		t.Fatalf("ValidateNodeID(%q): %v", nodeID, err)
	}

	dir := t.TempDir()
	kfPath := filepath.Join(dir, "node.cwmkey")
	if err := WriteKeyFile(kfPath, "alice", priv); err != nil {
		t.Fatalf("WriteKeyFile: %v", err)
	}
	gotPriv, gotPub, gotName, _, err := LoadKeyFile(kfPath)
	if err != nil {
		t.Fatalf("LoadKeyFile: %v", err)
	}
	if gotPriv != priv || gotPub != pub || gotName != "alice" {
		t.Fatalf("loaded keyfile mismatch")
	}

	// Missing keyfile -> bad_credentials
	p := New()
	err = p.Provision(contract.ProvisionContext{Logger: slog.Default()}, &Config{
		KeyFile: schema.FilePath(filepath.Join(dir, "missing.cwmkey")),
	})
	var ae contract.AuthError
	if !errors.As(err, &ae) || ae.AuthCode() != "bad_credentials" {
		t.Fatalf("expected bad_credentials error, got %v", err)
	}
}

func TestNoiseIK_StreamAndUnreliableRetransmitAndRoaming(t *testing.T) {
	dir := t.TempDir()
	hostPriv, hostPub, _ := GenerateKeypair()
	cliPriv, cliPub, _ := GenerateKeypair()
	hostKeyFile := filepath.Join(dir, "host.cwmkey")
	cliKeyFile := filepath.Join(dir, "cli.cwmkey")
	if err := WriteKeyFile(hostKeyFile, "host", hostPriv); err != nil {
		t.Fatal(err)
	}
	if err := WriteKeyFile(cliKeyFile, "cli", cliPriv); err != nil {
		t.Fatal(err)
	}

	hostAuth := New()
	if err := hostAuth.Provision(contract.ProvisionContext{}, &Config{
		KeyFile: schema.FilePath(hostKeyFile),
		AuthorizedPeers: []PeerEntry{
			{Name: "cli", PublicKey: EncodeKey(cliPub), PublishServices: []string{"svc-*"}},
		},
		HandshakeTimeout: schema.Duration(3 * time.Second),
	}); err != nil {
		t.Fatalf("host Provision: %v", err)
	}

	cliAuth := New()
	if err := cliAuth.Provision(contract.ProvisionContext{}, &Config{
		KeyFile: schema.FilePath(cliKeyFile),
		TrustedHosts: []PeerEntry{
			{Name: "host", PublicKey: EncodeKey(hostPub)},
		},
		HandshakeTimeout: schema.Duration(3 * time.Second),
	}); err != nil {
		t.Fatalf("cli Provision: %v", err)
	}

	// 1. Stream handshake + encrypted transport
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:1", Transport: "tcp"}
	streamCaps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
	fcCli := contract.NormalizeToFrameCarrier(&rawStreamLink{meta: model.NewLinkMeta(model.DirectionOutbound, "cli", ep, ep, streamCaps), s: c1})
	fcHost := contract.NormalizeToFrameCarrier(&rawStreamLink{meta: model.NewLinkMeta(model.DirectionInbound, "host", ep, ep, streamCaps), s: c2})

	var cliRes, hostRes *contract.HandshakeResult
	errCh := make(chan error, 2)
	go func() {
		var err error
		cliRes, err = cliAuth.Initiate(context.Background(), fcCli, model.NewLinkMeta(model.DirectionOutbound, "cli", ep, ep, streamCaps), contract.InitiatorRequest{
			Payload: []byte(`{"mode":"new_session"}`),
		})
		errCh <- err
	}()
	go func() {
		var err error
		hostRes, err = hostAuth.Respond(context.Background(), fcHost, model.NewLinkMeta(model.DirectionInbound, "host", ep, ep, streamCaps), contract.ResponderPolicy{
			Respond: func(peer model.PeerIdentity, initPayload []byte) ([]byte, error) {
				if string(initPayload) != `{"mode":"new_session"}` {
					return nil, errors.New("bad payload")
				}
				return []byte(`{"status":"ok"}`), nil
			},
		})
		errCh <- err
	}()
	for i := 0; i < 2; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("stream handshake failed: %v", err)
		}
	}

	if cliRes.Secured.MaxFrameBytes() != 65535-25 {
		t.Fatalf("secured MaxFrameBytes = %d, want %d", cliRes.Secured.MaxFrameBytes(), 65535-25)
	}
	if hostRes.Peer.NodeID != cliAuth.LocalIdentity().NodeID {
		t.Fatalf("responder peer NodeID mismatch")
	}

	msg := model.AcquireBuffer(11)
	copy(msg.Bytes(), "hello-noise")
	sendErrCh := make(chan error, 1)
	go func() {
		sendErrCh <- cliRes.Secured.SendFrame(context.Background(), msg)
	}()
	gotMsg, err := hostRes.Secured.RecvFrame(context.Background())
	if err != nil {
		t.Fatalf("RecvFrame: %v", err)
	}
	if err := <-sendErrCh; err != nil {
		t.Fatalf("SendFrame: %v", err)
	}
	if string(gotMsg.Bytes()) != "hello-noise" {
		t.Fatalf("got %q, want hello-noise", string(gotMsg.Bytes()))
	}
	gotMsg.Release()

	// 2. Unreliable packet handshake with dropped first HS_INIT (tests 400ms retransmission) + roaming CommitOrigin
	pktCli, pktHost := newPacketCarrierPair(1227, testAddr("1.1.1.1:1000"), testAddr("2.2.2.2:2000"))
	pktCli.dropEvery.Store(1) // drop first send, then allow
	pktCaps := model.LinkCapabilities{NativeReliability: model.ReliabilityUnreliablePacket, MaxFrameBytes: 1227, SupportsRoaming: true}
	cliMeta := model.NewLinkMeta(model.DirectionOutbound, "cli", ep, ep, pktCaps)
	hostMeta := model.NewLinkMeta(model.DirectionInbound, "host", ep, ep, pktCaps)

	go func() {
		time.Sleep(150 * time.Millisecond)
		pktCli.dropEvery.Store(0)
	}()

	var uCliRes, uHostRes *contract.HandshakeResult
	go func() {
		var err error
		uCliRes, err = cliAuth.Initiate(context.Background(), pktCli, cliMeta, contract.InitiatorRequest{Payload: []byte("init")})
		errCh <- err
	}()
	go func() {
		var err error
		uHostRes, err = hostAuth.Respond(context.Background(), pktHost, hostMeta, contract.ResponderPolicy{
			Respond: func(peer model.PeerIdentity, initPayload []byte) ([]byte, error) {
				return []byte("resp"), nil
			},
		})
		errCh <- err
	}()
	for i := 0; i < 2; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("unreliable handshake failed: %v", err)
		}
	}

	// Simulate tampered/forged packet on pktHost (must NOT trigger CommitOrigin!)
	beforeCommits := pktHost.commitCount.Load()
	pktCli.mu.Lock()
	pktCli.origin = testAddr("9.9.9.9:9999")
	pktCli.mu.Unlock()
	pktHost.rx <- pktFrame{data: []byte{0x04, 0, 0, 0, 0, 0, 0, 0, 5, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17}, origin: testAddr("6.6.6.6:6666")}

	// Now send genuine authenticated frame from roamed address
	roamBuf := model.AcquireBuffer(7)
	copy(roamBuf.Bytes(), "roamed!")
	if err := uCliRes.Secured.SendFrame(context.Background(), roamBuf); err != nil {
		t.Fatalf("SendFrame roamed: %v", err)
	}
	gotRoam, err := uHostRes.Secured.RecvFrame(context.Background())
	if err != nil {
		t.Fatalf("RecvFrame roamed: %v", err)
	}
	if string(gotRoam.Bytes()) != "roamed!" {
		t.Fatalf("got %q, want roamed!", string(gotRoam.Bytes()))
	}
	gotRoam.Release()

	if pktHost.commitCount.Load() != beforeCommits+1 {
		t.Fatalf("expected exactly 1 CommitOrigin from authentic frame, got %d", pktHost.commitCount.Load()-beforeCommits)
	}
	if got := pktHost.lastCommit.Load(); got != testAddr("9.9.9.9:9999") {
		t.Fatalf("committed origin = %v, want 9.9.9.9:9999", got)
	}
}

func TestNoiseIK_UnauthorizedAndReplayWindow(t *testing.T) {
	dir := t.TempDir()
	hostPriv, hostPub, _ := GenerateKeypair()
	roguePriv, _, _ := GenerateKeypair()
	hostKeyFile := filepath.Join(dir, "host.cwmkey")
	rogueKeyFile := filepath.Join(dir, "rogue.cwmkey")
	_ = WriteKeyFile(hostKeyFile, "host", hostPriv)
	_ = WriteKeyFile(rogueKeyFile, "rogue", roguePriv)

	hostAuth := New()
	_ = hostAuth.Provision(contract.ProvisionContext{}, &Config{
		KeyFile:          schema.FilePath(hostKeyFile),
		HandshakeTimeout: schema.Duration(2 * time.Second),
	})
	rogueAuth := New()
	_ = rogueAuth.Provision(contract.ProvisionContext{}, &Config{
		KeyFile:          schema.FilePath(rogueKeyFile),
		TrustedHosts:     []PeerEntry{{Name: "host", PublicKey: EncodeKey(hostPub)}},
		HandshakeTimeout: schema.Duration(2 * time.Second),
	})

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:1", Transport: "tcp"}
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
	fcCli := contract.NormalizeToFrameCarrier(&rawStreamLink{meta: model.NewLinkMeta(model.DirectionOutbound, "cli", ep, ep, caps), s: c1})
	fcHost := contract.NormalizeToFrameCarrier(&rawStreamLink{meta: model.NewLinkMeta(model.DirectionInbound, "host", ep, ep, caps), s: c2})

	errCh := make(chan error, 2)
	go func() {
		_, err := rogueAuth.Initiate(context.Background(), fcCli, model.NewLinkMeta(model.DirectionOutbound, "cli", ep, ep, caps), contract.InitiatorRequest{})
		errCh <- err
	}()
	go func() {
		_, err := hostAuth.Respond(context.Background(), fcHost, model.NewLinkMeta(model.DirectionInbound, "host", ep, ep, caps), contract.ResponderPolicy{})
		errCh <- err
	}()
	for i := 0; i < 2; i++ {
		err := <-errCh
		if !errors.Is(err, contract.ErrUnauthorized) {
			t.Fatalf("expected ErrUnauthorized, got %v", err)
		}
	}

	// Test 2048-bit RFC 6479 replay window
	var w replayWindow
	if !w.accept(0) || !w.accept(10) || !w.accept(5) {
		t.Fatal("expected 0, 10, 5 to be accepted")
	}
	if w.accept(5) || w.accept(10) || w.accept(0) {
		t.Fatal("expected replayed sequences to be rejected")
	}
	if !w.accept(2050) {
		t.Fatal("expected 2050 to advance window")
	}
	if w.accept(2) {
		t.Fatal("expected seq 2 (2050 - 2048 = 2) outside 2048-bit window to be rejected")
	}
	if !w.accept(3) {
		t.Fatal("expected seq 3 (diff 2047) inside 2048-bit window to be accepted")
	}

	// Test 2^60 Seq cap
	sc := &secureCarrier{raw: fcCli, maxFrame: 100, sendSeq: maxTransportSeq}
	b := model.AcquireBuffer(4)
	if err := sc.SendFrame(context.Background(), b); !errors.Is(err, contract.ErrClosed) {
		t.Fatalf("expected ErrClosed at Seq == 2^60, got %v", err)
	}
}

func TestReplayGuard_10sCacheAnd120sAntiReplay(t *testing.T) {
	now := time.Now()
	rg := newReplayGuard(func() time.Time { return now })
	var ephem [32]byte
	ephem[0] = 0x42
	resp := []byte{0x02, 0, 0, 0, 1, 0xAA}

	rg.record(1, ephem, resp)
	if got, drop := rg.check(1, ephem); drop || !bytes.Equal(got, resp) {
		t.Fatalf("expected cached resp within 10s, got (%v, drop=%v)", got, drop)
	}
	if _, drop := rg.check(2, ephem); !drop {
		t.Fatal("expected mismatched HandshakeID with same ephemPub to be dropped")
	}
	now = now.Add(11 * time.Second)
	if _, drop := rg.check(1, ephem); !drop {
		t.Fatal("expected stale replay after 10s and within 120s to be dropped")
	}
	now = now.Add(120 * time.Second)
	if got, drop := rg.check(1, ephem); drop || len(got) != 0 {
		t.Fatal("expected entry to expire after 120s")
	}
}

func TestTools_KeygenPubkeyAuthorizeRevoke(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "player_b.cwmkey")
	profilePath := filepath.Join(dir, "host.jsonc")
	originalProfile := `{
  // Host profile comment should be preserved
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [
    {
      "id": "default",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": "./host.cwmkey",
          "authorized_peers": []
        }
      }
    }
  ]
}
`
	if err := os.WriteFile(profilePath, []byte(originalProfile), 0o644); err != nil {
		t.Fatal(err)
	}

	spec, _ := registry.Default().Lookup(PluginType)
	toolMap := make(map[string]contract.ToolSpec)
	for _, ts := range spec.Tools {
		toolMap[ts.Name] = ts
	}

	var stdout, stderr bytes.Buffer
	tc := contract.ToolContext{
		Stdout:     &stdout,
		Stderr:     &stderr,
		WorkDir:    dir,
		PatchJSONC: config.PatchJSONC,
	}

	if code := toolMap["keygen"].Run(tc, []string{"--name", "PlayerB", "--out", keyPath}); code != 0 {
		t.Fatalf("keygen failed (%d): %s", code, stderr.String())
	}
	stdout.Reset()
	if code := toolMap["pubkey"].Run(tc, []string{keyPath}); code != 0 {
		t.Fatalf("pubkey failed (%d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "NodeID:") {
		t.Fatalf("unexpected pubkey output: %s", stdout.String())
	}

	stdout.Reset()
	if code := toolMap["authorize"].Run(tc, []string{"--profile", profilePath, "--name", "PlayerB", "--key", keyPath, "--publish", "room-*"}); code != 0 {
		t.Fatalf("authorize failed (%d): %s", code, stderr.String())
	}
	patched, _ := os.ReadFile(profilePath)
	if !strings.Contains(string(patched), "// Host profile comment should be preserved") || !strings.Contains(string(patched), `"PlayerB"`) {
		t.Fatalf("authorize did not preserve comment or add peer:\n%s", string(patched))
	}

	if code := toolMap["revoke"].Run(tc, []string{"--profile", profilePath, "--name", "PlayerB"}); code != 0 {
		t.Fatalf("revoke failed (%d): %s", code, stderr.String())
	}
	revoked, _ := os.ReadFile(profilePath)
	if !strings.Contains(string(revoked), `"disabled"`) || !strings.Contains(string(revoked), "true") {
		t.Fatalf("revoke did not set disabled: true:\n%s", string(revoked))
	}

	// Duplicate public key in inline authorized_peers MUST be rejected with exit code 2.
	stderr.Reset()
	if code := toolMap["authorize"].Run(tc, []string{"--profile", profilePath, "--name", "PlayerB_Dup", "--key", keyPath}); code != 2 {
		t.Fatalf("duplicate inline authorize exit=%d, want 2; stderr=%s", code, stderr.String())
	}
	if !strings.Contains(strings.ToLower(stderr.String()), "duplicate") {
		t.Fatalf("expected duplicate public key message, got: %s", stderr.String())
	}
}

func TestTools_AuthorizeRevoke_PeersFileAutoDetectExplicitAndDuplicates(t *testing.T) {
	dir := t.TempDir()
	spec, _ := registry.Default().Lookup(PluginType)
	toolMap := make(map[string]contract.ToolSpec)
	for _, ts := range spec.Tools {
		toolMap[ts.Name] = ts
	}

	runTool := func(name string, jsonOut bool, args ...string) (int, string, string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		tc := contract.ToolContext{
			Stdout:     &stdout,
			Stderr:     &stderr,
			JSON:       jsonOut,
			WorkDir:    dir,
			PatchJSONC: config.PatchJSONC,
		}
		code := toolMap[name].Run(tc, args)
		return code, stdout.String(), stderr.String()
	}

	hostPriv, hostPub, _ := GenerateKeypair()
	hostKeyPath := filepath.Join(dir, "sub", "host.cwmkey")
	if err := os.MkdirAll(filepath.Dir(hostKeyPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := WriteKeyFile(hostKeyPath, "Host", hostPriv); err != nil {
		t.Fatal(err)
	}

	_, pubA, _ := GenerateKeypair()
	privB, pubB, _ := GenerateKeypair()
	keyBPath := filepath.Join(dir, "player_b.cwmkey")
	if err := WriteKeyFile(keyBPath, "PlayerB", privB); err != nil {
		t.Fatal(err)
	}
	_, pubC, _ := GenerateKeypair()
	_, pubInline, _ := GenerateKeypair()

	// 1. Auto-detect authorized_peers_file resolved relative to profile directory (preserving comments!).
	peersDir := filepath.Join(dir, "peers")
	if err := os.MkdirAll(peersDir, 0o755); err != nil {
		t.Fatal(err)
	}
	peersPath := filepath.Join(peersDir, "allowed.jsonc")
	peersJSONC := `// Managed external peers list
[
  // PlayerA comment should stay intact
  {
    "name": "PlayerA",
    "public_key": "` + EncodeKey(pubA) + `",
  },
]
`
	if err := os.WriteFile(peersPath, []byte(peersJSONC), 0o644); err != nil {
		t.Fatal(err)
	}

	profilePath := filepath.Join(dir, "sub", "host.jsonc")
	profileJSONC := `{
  // Host profile comment
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [
    {
      "id": "default",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": "./host.cwmkey",
          "trusted_hosts": [
            { "name": "AnchorHost", "public_key": "` + EncodeKey(hostPub) + `" }
          ],
          "authorized_peers": [
            { "name": "InlinePeer", "public_key": "` + EncodeKey(pubInline) + `" }
          ],
          "authorized_peers_file": "../peers/allowed.jsonc"
        }
      }
    }
  ]
}
`
	if err := os.WriteFile(profilePath, []byte(profileJSONC), 0o644); err != nil {
		t.Fatal(err)
	}

	// Auto-detect authorize -> patches ../peers/allowed.jsonc, leaves profile unchanged.
	code, stdout, stderr := runTool("authorize", true, "--profile", profilePath, "--name", "PlayerB", "--key", keyBPath, "--publish", "game-*")
	if code != 0 {
		t.Fatalf("auto-detect authorize exit=%d stderr=%s", code, stderr)
	}
	var authRes struct {
		Authorized bool      `json:"authorized"`
		Profile    string    `json:"profile"`
		PeersFile  string    `json:"peers_file"`
		Peer       PeerEntry `json:"peer"`
	}
	if err := json.Unmarshal([]byte(stdout), &authRes); err != nil {
		t.Fatalf("decode authorize json: %v\n%s", err, stdout)
	}
	if !authRes.Authorized || filepath.Clean(authRes.PeersFile) != filepath.Clean(peersPath) || authRes.Peer.PublicKey != EncodeKey(pubB) {
		t.Fatalf("unexpected authorize json: %+v", authRes)
	}

	profAfter, _ := os.ReadFile(profilePath)
	if string(profAfter) != profileJSONC {
		t.Fatalf("profile.jsonc should not have been modified when authorized_peers_file is set:\n%s", string(profAfter))
	}

	peersAfter, _ := os.ReadFile(peersPath)
	if !strings.Contains(string(peersAfter), "// Managed external peers list") ||
		!strings.Contains(string(peersAfter), "// PlayerA comment should stay intact") ||
		!strings.Contains(string(peersAfter), EncodeKey(pubB)) {
		t.Fatalf("peers file comments or new peer missing:\n%s", string(peersAfter))
	}

	// Verify auth.noise loads the resulting profile + external peers file cleanly!
	p := New()
	if err := p.Provision(contract.ProvisionContext{
		ResolvePath: func(fp schema.FilePath) string {
			if filepath.IsAbs(string(fp)) {
				return string(fp)
			}
			return filepath.Join(filepath.Dir(profilePath), string(fp))
		},
	}, &Config{
		KeyFile:             "./host.cwmkey",
		TrustedHosts:        []PeerEntry{{Name: "AnchorHost", PublicKey: EncodeKey(hostPub)}},
		AuthorizedPeers:     []PeerEntry{{Name: "InlinePeer", PublicKey: EncodeKey(pubInline)}},
		AuthorizedPeersFile: "../peers/allowed.jsonc",
	}); err != nil {
		t.Fatalf("Provision with patched authorized_peers_file failed: %v", err)
	}
	if ident, ok := p.LookupPeer(DeriveNodeID(pubB)); !ok || ident.DisplayName != "PlayerB" {
		t.Fatalf("expected PlayerB authorized after patch, got (%+v, %v)", ident, ok)
	}

	// 2. Duplicate checks:
	// 2a. Duplicate already in external peers file.
	code, _, stderr = runTool("authorize", false, "--profile", profilePath, "--name", "PlayerB_Again", "--key", keyBPath)
	if code != 2 || !strings.Contains(strings.ToLower(stderr), "duplicate") {
		t.Fatalf("duplicate in peers file: exit=%d stderr=%s", code, stderr)
	}
	// 2b. Duplicate already in inline authorized_peers of profile.
	code, _, stderr = runTool("authorize", false, "--profile", profilePath, "--name", "InlineDup", "--public-key", EncodeKey(pubInline))
	if code != 2 || !strings.Contains(strings.ToLower(stderr), "duplicate") {
		t.Fatalf("duplicate in inline authorized_peers: exit=%d stderr=%s", code, stderr)
	}
	// 2c. Duplicate already in trusted_hosts of profile.
	code, _, stderr = runTool("authorize", false, "--profile", profilePath, "--name", "HostDup", "--public-key", EncodeKey(hostPub))
	if code != 2 || !strings.Contains(strings.ToLower(stderr), "duplicate") {
		t.Fatalf("duplicate in trusted_hosts: exit=%d stderr=%s", code, stderr)
	}

	// 3. Auto-detect revoke in external peers file (preserving comments!).
	code, stdout, stderr = runTool("revoke", true, "--profile", profilePath, "--name", "PlayerB")
	if code != 0 {
		t.Fatalf("auto-detect revoke exit=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, `"peers_file"`) {
		t.Fatalf("expected peers_file in revoke JSON output: %s", stdout)
	}
	peersRevoked, _ := os.ReadFile(peersPath)
	if !strings.Contains(string(peersRevoked), "// Managed external peers list") ||
		!strings.Contains(string(peersRevoked), "// PlayerA comment should stay intact") {
		t.Fatalf("revoke lost comments in peers file:\n%s", string(peersRevoked))
	}
	stdPeers, err := hujson.Standardize(peersRevoked)
	if err != nil {
		t.Fatalf("standardize revoked peers file: %v", err)
	}
	var entries []PeerEntry
	if err := json.Unmarshal(stdPeers, &entries); err != nil {
		t.Fatalf("unmarshal revoked peers file: %v", err)
	}
	if len(entries) != 2 || entries[0].Disabled || !entries[1].Disabled || entries[1].Name != "PlayerB" {
		t.Fatalf("unexpected peers after revoke: %+v", entries)
	}

	// 4. Hybrid revoke fallback: revoking InlinePeer still patches host.jsonc when not in peers file!
	code, _, stderr = runTool("revoke", false, "--profile", profilePath, "--name", "InlinePeer")
	if code != 0 {
		t.Fatalf("hybrid inline revoke exit=%d stderr=%s", code, stderr)
	}
	profRevoked, _ := os.ReadFile(profilePath)
	if !strings.Contains(string(profRevoked), "// Host profile comment") || !strings.Contains(string(profRevoked), `"disabled"`) {
		t.Fatalf("hybrid inline revoke failed:\n%s", string(profRevoked))
	}

	// 5. Explicit --peers-file standalone (no --profile) creating a new file on authorize, rejecting duplicate, and revoking.
	standalonePeers := filepath.Join(dir, "standalone", "new_peers.jsonc")
	code, stdout, stderr = runTool("authorize", true, "--peers-file", standalonePeers, "--name", "PlayerC", "--public-key", EncodeKey(pubC))
	if code != 0 {
		t.Fatalf("standalone --peers-file authorize exit=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, `"peers_file"`) {
		t.Fatalf("expected peers_file in standalone authorize json: %s", stdout)
	}

	// Duplicate in standalone --peers-file -> exit 2.
	code, _, stderr = runTool("authorize", false, "--peers-file", standalonePeers, "--name", "PlayerC_Dup", "--public-key", EncodeKey(pubC))
	if code != 2 || !strings.Contains(strings.ToLower(stderr), "duplicate") {
		t.Fatalf("standalone duplicate exit=%d stderr=%s", code, stderr)
	}

	// Revoke in standalone --peers-file -> exit 0.
	code, _, stderr = runTool("revoke", false, "--peers-file", standalonePeers, "--name", "PlayerC")
	if code != 0 {
		t.Fatalf("standalone revoke exit=%d stderr=%s", code, stderr)
	}
	rawStandalone, err := os.ReadFile(standalonePeers)
	if err != nil {
		t.Fatal(err)
	}
	stdStandalone, err := hujson.Standardize(rawStandalone)
	if err != nil {
		t.Fatal(err)
	}
	var standEntries []PeerEntry
	if err := json.Unmarshal(stdStandalone, &standEntries); err != nil || len(standEntries) != 1 || !standEntries[0].Disabled {
		t.Fatalf("unexpected standalone entries after revoke: err=%v entries=%+v", err, standEntries)
	}

	// Revoke missing peer in standalone --peers-file -> exit 2 with message.
	code, _, stderr = runTool("revoke", false, "--peers-file", standalonePeers, "--name", "NoSuchPeer")
	if code != 2 || !strings.Contains(stderr, "NoSuchPeer") {
		t.Fatalf("standalone missing revoke: exit=%d stderr=%s", code, stderr)
	}

	// 6. Placeholder authorized_peers_file in profile advises --peers-file cleanly.
	tmplProf := filepath.Join(dir, "placeholder.jsonc")
	if err := os.WriteFile(tmplProf, []byte(`{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [{
    "id": "default",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": "./host.cwmkey",
        "authorized_peers_file": "${param.peers_file}"
      }
    }
  }]
}`), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runTool("authorize", false, "--profile", tmplProf, "--name", "PlayerA", "--public-key", EncodeKey(pubA))
	if code != 2 || !strings.Contains(stderr, "--peers-file") {
		t.Fatalf("placeholder authorized_peers_file expected exit 2 advising --peers-file: exit=%d stderr=%s", code, stderr)
	}
}

type rawStreamLink struct {
	meta *model.LinkMeta
	s    contract.RawStream
}

func (l *rawStreamLink) Meta() *model.LinkMeta         { return l.meta }
func (l *rawStreamLink) Stream() contract.RawStream    { return l.s }
func (l *rawStreamLink) Packet() contract.FrameCarrier { return nil }
func (l *rawStreamLink) Close() error                  { return l.s.Close() }
