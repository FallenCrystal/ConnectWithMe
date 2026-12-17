package noiseauth

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
)

func setupPair(t *testing.T, rel model.ReliabilityKind, authorize bool) (*Plugin, *Plugin, *simPacketCarrier, *simPacketCarrier, *model.LinkMeta, *model.LinkMeta) {
	t.Helper()
	dir := t.TempDir()
	sPriv, sPub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	cPriv, cPub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	sKey := filepath.Join(dir, "server.cwmkey")
	cKey := filepath.Join(dir, "client.cwmkey")
	if err := WriteKeyFile(sKey, "server", sPriv); err != nil {
		t.Fatal(err)
	}
	if err := WriteKeyFile(cKey, "client", cPriv); err != nil {
		t.Fatal(err)
	}

	sAuth := New()
	var authPeers []PeerEntry
	if authorize {
		authPeers = []PeerEntry{{Name: "client", PublicKey: EncodeKey(cPub)}}
	}
	if err := sAuth.Provision(contract.ProvisionContext{}, &Config{
		KeyFile:          schema.FilePath(sKey),
		AuthorizedPeers:  authPeers,
		HandshakeTimeout: schema.Duration(3 * time.Second),
	}); err != nil {
		t.Fatal(err)
	}

	cAuth := New()
	if err := cAuth.Provision(contract.ProvisionContext{}, &Config{
		KeyFile:          schema.FilePath(cKey),
		TrustedHosts:     []PeerEntry{{Name: "server", PublicKey: EncodeKey(sPub)}},
		HandshakeTimeout: schema.Duration(3 * time.Second),
	}); err != nil {
		t.Fatal(err)
	}

	cCarrier, sCarrier := newPacketCarrierPair(1227, testAddr("127.0.0.1:10001"), testAddr("127.0.0.1:10002"))
	epC := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:10001", Transport: "udp"}
	epS := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:10002", Transport: "udp"}
	caps := model.LinkCapabilities{NativeReliability: rel, MaxFrameBytes: 1227}
	cMeta := model.NewLinkMeta(model.DirectionOutbound, "c", epC, epS, caps)
	sMeta := model.NewLinkMeta(model.DirectionInbound, "s", epS, epC, caps)
	return cAuth, sAuth, cCarrier, sCarrier, cMeta, sMeta
}

func TestChallenger_ReplayWindowBoundaries(t *testing.T) {
	w := replayWindow{ordered: false}

	// Empty window accepts seq 0.
	if !w.accept(0) {
		t.Fatalf("expected seq 0 accepted initially")
	}
	// Duplicate seq 0 rejected.
	if w.accept(0) {
		t.Fatalf("expected duplicate seq 0 rejected")
	}

	// Advance to 2047: window covers [0..2047].
	if !w.accept(2047) {
		t.Fatalf("expected seq 2047 accepted")
	}
	// seq 0 was already seen -> rejected.
	if w.accept(0) {
		t.Fatalf("expected already-seen seq 0 rejected")
	}
	// seq 1 is at offset 2046 (< 2048) -> accepted.
	if !w.accept(1) {
		t.Fatalf("expected out-of-order seq 1 (lastSeq-2046) accepted")
	}

	// Advance to 2048: window covers [1..2048]; diff=2048 (seq 0) must be rejected, diff=2047 (seq 1) already seen.
	if !w.accept(2048) {
		t.Fatalf("expected seq 2048 accepted")
	}
	if w.accept(0) {
		t.Fatalf("expected seq 0 (lastSeq - 2048) rejected")
	}

	// Fresh window starting at 2048: seq 0 (seq - 2048) rejected, seq 1 (seq - 2047) accepted.
	w2 := replayWindow{ordered: false}
	if !w2.accept(2048) {
		t.Fatalf("expected seq 2048 accepted")
	}
	if w2.accept(0) {
		t.Fatalf("expected seq 0 (2048 - 2048) rejected")
	}
	if !w2.accept(1) {
		t.Fatalf("expected seq 1 (2048 - 2047) accepted")
	}
	if w2.accept(1) {
		t.Fatalf("expected duplicate seq 1 rejected")
	}
}

func TestChallenger_Seq2To60AndUnauthenticatedDoSGuard(t *testing.T) {
	cAuth, sAuth, cCarrier, sCarrier, cMeta, sMeta := setupPair(t, model.ReliabilityUnreliablePacket, true)
	defer cCarrier.Close()
	defer sCarrier.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var cRes, sRes *contract.HandshakeResult
	var cErr, sErr error
	done := make(chan struct{}, 2)
	go func() {
		cRes, cErr = cAuth.Initiate(ctx, cCarrier, cMeta, contract.InitiatorRequest{Payload: []byte("init")})
		done <- struct{}{}
	}()
	go func() {
		sRes, sErr = sAuth.Respond(ctx, sCarrier, sMeta, contract.ResponderPolicy{
			Respond: func(_ model.PeerIdentity, _ []byte) ([]byte, error) { return []byte("resp"), nil },
		})
		done <- struct{}{}
	}()
	<-done
	<-done
	if cErr != nil || sErr != nil {
		t.Fatalf("handshake failed: cErr=%v sErr=%v", cErr, sErr)
	}

	// 1. Unauthenticated forged packet with seq = 2^60 on unreliable link MUST NOT close the carrier!
	forged := model.AcquireBuffer(transportOverhead + 4)
	fb := forged.Bytes()
	fb[0] = frameTypeTransport
	binary.BigEndian.PutUint64(fb[1:9], maxTransportSeq)
	// leave ciphertext/tag zero (invalid AEAD)
	if err := cCarrier.SendFrame(ctx, forged); err != nil {
		t.Fatalf("inject forged frame: %v", err)
	}

	// Follow with a legitimate encrypted frame from client; server MUST drop the forged frame and receive the valid one.
	msg := model.AcquireBuffer(5)
	copy(msg.Bytes(), "valid")
	if err := cRes.Secured.SendFrame(ctx, msg); err != nil {
		t.Fatalf("SendFrame valid after forged seq>=2^60: %v", err)
	}
	got, err := sRes.Secured.RecvFrame(ctx)
	if err != nil {
		t.Fatalf("RecvFrame failed after unauthenticated seq>=2^60 packet (carrier was closed without AEAD!): %v", err)
	}
	if string(got.Bytes()) != "valid" {
		got.Release()
		t.Fatalf("got %q, want valid", got.Bytes())
	}
	got.Release()

	// 2. Send-side Seq >= 2^60 boundary closes link.
	sc := cRes.Secured.(*secureCarrier)
	sc.sendMu.Lock()
	sc.sendSeq = maxTransportSeq - 1
	sc.sendMu.Unlock()

	lastOK := model.AcquireBuffer(4)
	copy(lastOK.Bytes(), "last")
	if err := cRes.Secured.SendFrame(ctx, lastOK); err != nil {
		t.Fatalf("SendFrame at Seq=2^60-1 should succeed, got %v", err)
	}
	gotLast, err := sRes.Secured.RecvFrame(ctx)
	if err != nil {
		t.Fatalf("RecvFrame at Seq=2^60-1 failed: %v", err)
	}
	gotLast.Release()

	over := model.AcquireBuffer(4)
	copy(over.Bytes(), "over")
	if err := cRes.Secured.SendFrame(ctx, over); !errors.Is(err, contract.ErrClosed) {
		t.Fatalf("SendFrame at Seq=2^60 expected ErrClosed, got %v", err)
	}
}

func TestChallenger_HSInitRetransmitAndCrossHandshakeIDReplay(t *testing.T) {
	cAuth, sAuth, cCarrier, sCarrier, cMeta, sMeta := setupPair(t, model.ReliabilityUnreliablePacket, true)
	defer cCarrier.Close()
	defer sCarrier.Close()

	// Drop the first HS_RESP from server (send #1 on server carrier).
	sCarrier.dropEvery.Store(1)
	go func() {
		// Re-enable server sends after 50ms so the retransmitted HS_INIT (at 400ms) receives HS_RESP.
		time.Sleep(50 * time.Millisecond)
		sCarrier.dropEvery.Store(0)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var cRes, sRes *contract.HandshakeResult
	var cErr, sErr error
	done := make(chan struct{}, 2)
	go func() {
		cRes, cErr = cAuth.Initiate(ctx, cCarrier, cMeta, contract.InitiatorRequest{Payload: []byte("init")})
		done <- struct{}{}
	}()
	go func() {
		sRes, sErr = sAuth.Respond(ctx, sCarrier, sMeta, contract.ResponderPolicy{
			Respond: func(_ model.PeerIdentity, _ []byte) ([]byte, error) { return []byte("ok"), nil },
		})
		done <- struct{}{}
	}()

	// Wait for Respond() to finish (it sent HS_RESP #1 which was dropped), then start RecvFrame on server's Secured
	// so server's onHSInit handles the retransmitted HS_INIT while awaiting first transport frame!
	<-done
	if sErr != nil {
		t.Fatalf("server Respond failed: %v", sErr)
	}
	recvErrCh := make(chan error, 1)
	go func() {
		b, err := sRes.Secured.RecvFrame(ctx)
		if b != nil {
			b.Release()
		}
		recvErrCh <- err
	}()

	<-done
	if cErr != nil {
		t.Fatalf("client Initiate failed after HS_RESP drop + retransmit: %v", cErr)
	}
	msg := model.AcquireBuffer(4)
	copy(msg.Bytes(), "ping")
	if err := cRes.Secured.SendFrame(ctx, msg); err != nil {
		t.Fatalf("client SendFrame: %v", err)
	}
	if err := <-recvErrCh; err != nil {
		t.Fatalf("server RecvFrame after HS_RESP retransmit: %v", err)
	}

	// Test replayGuard cross-HandshakeID within 120s LRU window.
	now := time.Now()
	rg := newReplayGuard(func() time.Time { return now })
	var ephem [32]byte
	ephem[0] = 0x42
	rg.record(1001, ephem, []byte("resp-1001"))

	if cached, drop := rg.check(1001, ephem); drop || string(cached) != "resp-1001" {
		t.Fatalf("same HandshakeID within 10s should return cached resp, got (%q, %v)", cached, drop)
	}
	if cached, drop := rg.check(1002, ephem); !drop || cached != nil {
		t.Fatalf("different HandshakeID within 120s must be dropped, got (%q, %v)", cached, drop)
	}
	now = now.Add(11 * time.Second)
	if cached, drop := rg.check(1001, ephem); !drop || cached != nil {
		t.Fatalf("same HandshakeID after 10s resp TTL but within 120s LRU must be dropped, got (%q, %v)", cached, drop)
	}
	now = now.Add(110 * time.Second)
	if cached, drop := rg.check(1002, ephem); drop || cached != nil {
		t.Fatalf("after 120s LRU expiry, ephem should be evicted, got (%q, %v)", cached, drop)
	}
}

func TestChallenger_MalformedKeyFileAndDuplicateKeys(t *testing.T) {
	dir := t.TempDir()

	// Missing file
	if _, _, _, _, err := LoadKeyFile(filepath.Join(dir, "missing.cwmkey")); err == nil {
		t.Fatalf("expected error for missing key file")
	}

	// Malformed JSONC
	badJSON := filepath.Join(dir, "bad.cwmkey")
	_ = os.WriteFile(badJSON, []byte(`{not json`), 0600)
	if _, _, _, _, err := LoadKeyFile(badJSON); err == nil {
		t.Fatalf("expected error for bad JSONC")
	}

	// Wrong type / version / key length
	cases := []string{
		`{"type":"other","version":1,"private_key":"base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`,
		`{"type":"cwm.node_key","version":2,"private_key":"base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`,
		`{"type":"cwm.node_key","version":1,"private_key":"AAAA"}`,
		`{"type":"cwm.node_key","version":1,"private_key":"base64:AAAA"}`,
	}
	for i, c := range cases {
		p := filepath.Join(dir, "case.cwmkey")
		_ = os.WriteFile(p, []byte(c), 0600)
		if _, _, _, _, err := LoadKeyFile(p); err == nil {
			t.Fatalf("case %d: expected error for %s", i, c)
		}
	}

	// Duplicate keys across TrustedHosts, AuthorizedPeers, and AuthorizedPeersFile
	priv, pub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "node.cwmkey")
	if err := WriteKeyFile(keyPath, "node", priv); err != nil {
		t.Fatal(err)
	}
	_, peerPub, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	pubStr := EncodeKey(peerPub)
	_ = pub

	cfg := &Config{
		KeyFile:         schema.FilePath(keyPath),
		TrustedHosts:    []PeerEntry{{Name: "h", PublicKey: pubStr}},
		AuthorizedPeers: []PeerEntry{{Name: "p", PublicKey: pubStr}},
	}
	if err := cfg.Validate(); err == nil {
		t.Fatalf("expected Validate error for duplicate key across TrustedHosts and AuthorizedPeers")
	}

	peersFile := filepath.Join(dir, "peers.jsonc")
	_ = os.WriteFile(peersFile, []byte(`[{"name":"dup","public_key":"`+pubStr+`"}]`), 0600)
	p := New()
	err = p.Provision(contract.ProvisionContext{}, &Config{
		KeyFile:             schema.FilePath(keyPath),
		AuthorizedPeers:     []PeerEntry{{Name: "p", PublicKey: pubStr}},
		AuthorizedPeersFile: schema.FilePath(peersFile),
	})
	if err == nil {
		t.Fatalf("expected Provision error for duplicate key across AuthorizedPeers and AuthorizedPeersFile")
	}
}
