package noiseauth

import (
	"bytes"
	"context"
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
}

type rawStreamLink struct {
	meta *model.LinkMeta
	s    contract.RawStream
}

func (l *rawStreamLink) Meta() *model.LinkMeta         { return l.meta }
func (l *rawStreamLink) Stream() contract.RawStream    { return l.s }
func (l *rawStreamLink) Packet() contract.FrameCarrier { return nil }
func (l *rawStreamLink) Close() error                  { return l.s.Close() }
