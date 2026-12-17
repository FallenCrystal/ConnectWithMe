package acceptance_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/runtime"
	noiseauth "ConnectWithMe/plugins/auth/noise"
	"ConnectWithMe/plugins/transport/tcp"
)

func TestSuite8_UnauthorizedAndRevokedPeers(t *testing.T) {
	hostID := newNoiseNodeIdentity(t, "s8-host", true)
	unauthID := newNoiseNodeIdentity(t, "s8-unauth", false)
	revokedID := newNoiseNodeIdentity(t, "s8-revoked", false)

	revokedEntry := revokedID.Entry
	revokedEntry.Disabled = true

	srvAuth := newNoiseAuth(t, "srv", hostID.KeyPath, nil, []noiseauth.PeerEntry{revokedEntry}, 3*time.Second)
	if _, ok := srvAuth.LookupPeer(revokedID.NodeID); ok {
		t.Fatal("LookupPeer returned true for disabled/revoked peer")
	}

	srvRT := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
		ID:             "srv",
		Auth:           srvAuth,
		ConfirmTimeout: 2 * time.Second,
	})
	defer srvRT.Stop(context.Background())

	srvEvCh, unsubSrv := srvRT.Host.SubscribeEvents(contract.EventAuthRejected)
	defer unsubSrv()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ln := tcp.New()
	if err := ln.Provision(contract.ProvisionContext{InstanceID: "s8-tcp"}, &tcp.ListenerConfig{Listen: "127.0.0.1:0"}); err != nil {
		t.Fatalf("tcp Provision: %v", err)
	}
	ln.BindNetworkHost(srvRT.Host)
	acceptCh := make(chan acceptResult, 4)
	if err := ln.Listen(ctx, func(lCtx context.Context, link contract.RawLink) {
		pl, sess, err := srvRT.AcceptInbound(lCtx, link, nil, nil)
		acceptCh <- acceptResult{pl: pl, sess: sess, err: err}
	}); err != nil {
		t.Fatalf("tcp Listen: %v", err)
	}
	defer ln.Close()
	srvAddr := ln.Addr().String()

	for _, tc := range []struct {
		name string
		id   noiseNodeIdentity
	}{
		{name: "unauthorized peer rejected with HS_REJECT unauthorized", id: unauthID},
		{name: "revoked disabled peer rejected with HS_REJECT unauthorized", id: revokedID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cliAuth := newNoiseAuth(t, "cli", tc.id.KeyPath, []noiseauth.PeerEntry{hostID.Entry}, nil, 2*time.Second)
			cliRT := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
				ID:             "cli",
				Auth:           cliAuth,
				ConfirmTimeout: 2 * time.Second,
			})
			cliRT.AddOutbound("direct", newDirectOutbound(t, "cli"))
			defer cliRT.Stop(context.Background())

			cliEvCh, unsubCli := cliRT.Host.SubscribeEvents(contract.EventAuthRejected)
			defer unsubCli()

			dialer := tcp.New()
			dialer.BindNetworkHost(cliRT.Host)
			conn, _ := dialer.Connector(tcp.PluginType)

			raw, err := conn.Connect(ctx, hostID.NodeID, &tcp.DialSpec{Address: srvAddr}, nil)
			if err != nil {
				t.Fatalf("Connect: %v", err)
			}
			_, _, outErr := cliRT.EstablishOutbound(ctx, hostID.NodeID, "c1", raw, nil, "")
			if !errors.Is(outErr, contract.ErrUnauthorized) {
				t.Fatalf("EstablishOutbound err = %v, want ErrUnauthorized", outErr)
			}
			var ae contract.AuthError
			if !errors.As(outErr, &ae) || ae.AuthCode() != "unauthorized" {
				t.Fatalf("AuthCode = %v, want unauthorized", outErr)
			}

			res := <-acceptCh
			if !errors.Is(res.err, contract.ErrUnauthorized) {
				t.Fatalf("AcceptInbound err = %v, want ErrUnauthorized", res.err)
			}

			// Verify EventAuthRejected emitted on both sides
			for side, ch := range map[string]<-chan contract.RuntimeEvent{"server": srvEvCh, "client": cliEvCh} {
				select {
				case ev := <-ch:
					rej := ev.Data.(contract.AuthRejectedEvent)
					if rej.Code != "unauthorized" {
						t.Fatalf("%s AuthRejectedEvent.Code = %q, want unauthorized", side, rej.Code)
					}
				case <-time.After(time.Second):
					t.Fatalf("timed out waiting for EventAuthRejected on %s", side)
				}
			}
		})
	}
}

func TestSuite8_IdentityIsKeyAntiImpersonation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	hostID := newNoiseNodeIdentity(t, "s8-id-host", true)
	victimID := newNoiseNodeIdentity(t, "s8-victim", false)
	attackerID := newNoiseNodeIdentity(t, "s8-attacker", false)

	srvAuth := newNoiseAuth(t, "srv", hostID.KeyPath, nil, []noiseauth.PeerEntry{victimID.Entry, attackerID.Entry}, 3*time.Second)
	victimAuth := newNoiseAuth(t, "victim", victimID.KeyPath, []noiseauth.PeerEntry{hostID.Entry}, nil, 3*time.Second)
	attackerAuth := newNoiseAuth(t, "attacker", attackerID.KeyPath, []noiseauth.PeerEntry{hostID.Entry}, nil, 3*time.Second)

	srvRT := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{ID: "srv", Auth: srvAuth, ConfirmTimeout: 3 * time.Second})
	victimRT := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{ID: "victim", Auth: victimAuth, ConfirmTimeout: 3 * time.Second})
	defer srvRT.Stop(context.Background())
	defer victimRT.Stop(context.Background())

	victimRT.AddOutbound("direct", newDirectOutbound(t, "victim"))

	ln := tcp.New()
	if err := ln.Provision(contract.ProvisionContext{InstanceID: "s8-id-tcp"}, &tcp.ListenerConfig{Listen: "127.0.0.1:0"}); err != nil {
		t.Fatalf("tcp Provision: %v", err)
	}
	ln.BindNetworkHost(srvRT.Host)
	acceptCh := make(chan acceptResult, 4)
	if err := ln.Listen(ctx, func(lCtx context.Context, link contract.RawLink) {
		pl, sess, err := srvRT.AcceptInbound(lCtx, link, nil, nil)
		acceptCh <- acceptResult{pl: pl, sess: sess, err: err}
	}); err != nil {
		t.Fatalf("tcp Listen: %v", err)
	}
	defer ln.Close()
	srvAddr := ln.Addr().String()

	// 1. Victim establishes an active session with server.
	vDialer := tcp.New()
	vDialer.BindNetworkHost(victimRT.Host)
	vConn, _ := vDialer.Connector(tcp.PluginType)
	vRaw, err := vConn.Connect(ctx, hostID.NodeID, &tcp.DialSpec{Address: srvAddr}, nil)
	if err != nil {
		t.Fatalf("victim Connect: %v", err)
	}
	vOutPL, vSess, err := victimRT.EstablishOutbound(ctx, hostID.NodeID, "v1", vRaw, nil, "")
	if err != nil {
		t.Fatalf("victim EstablishOutbound: %v", err)
	}
	defer vOutPL.Carrier.Close()

	vRes := acceptAndConfirmAndVerifyExchange(t, ctx, vOutPL, acceptCh)
	defer vRes.pl.Carrier.Close()

	if vRes.sess.Peer.NodeID != victimID.NodeID {
		t.Fatalf("victim session Peer.NodeID = %q, want %q", vRes.sess.Peer.NodeID, victimID.NodeID)
	}

	// 2. Attacker (with key A) attempts bind_session using Victim's SessionID.
	// Server derives NodeID from key A (cannot be spoofed), sees no session for A with Victim's SessionID,
	// and rejects with session_not_found.
	rawConn, err := net.Dial("tcp", srvAddr)
	if err != nil {
		t.Fatalf("net.Dial: %v", err)
	}
	defer rawConn.Close()

	meta := model.NewLinkMeta(
		model.DirectionOutbound,
		"attacker-tcp",
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: rawConn.LocalAddr().String(), Transport: "tcp"},
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: srvAddr, Transport: "tcp"},
		model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535},
	)
	carrier := contract.NormalizeToFrameCarrier(&streamRawLink{meta: meta, stream: rawConn})
	prefCarrier := &prefacedClientCarrier{inner: carrier, authType: noiseauth.PluginType}

	bindReq, _ := json.Marshal(runtime.HandshakeRequest{
		V:         runtime.HandshakeVersion,
		Mode:      runtime.HandshakeModeBind,
		SessionID: vSess.SessionID.String(),
		Mux:       "",
		Features:  []string{},
	})
	res, err := attackerAuth.Initiate(ctx, prefCarrier, meta, contract.InitiatorRequest{
		ExpectedPeer: hostID.NodeID,
		Payload:      bindReq,
	})
	if err != nil {
		t.Fatalf("attacker auth.Initiate failed unexpectedly: %v", err)
	}
	defer res.Secured.Close()

	var hsResp runtime.HandshakeResponse
	if err := json.Unmarshal(res.PeerPayload, &hsResp); err != nil {
		t.Fatalf("unmarshal HandshakeResponse: %v", err)
	}
	if hsResp.Status != runtime.HandshakeStatusError || hsResp.Code != runtime.HandshakeCodeSessionNotFound {
		t.Fatalf("expected session_not_found when attacker tries victim's SessionID, got %+v", hsResp)
	}

	srvRes := <-acceptCh
	if srvRes.err == nil {
		t.Fatal("expected server AcceptInbound to fail for cross-identity bind_session")
	}
	// Victim's session must remain untouched with only 1 link.
	if vRes.sess.Links.Count() != 1 {
		t.Fatalf("victim session link count = %d, want 1", vRes.sess.Links.Count())
	}
}

func TestSuite8_CapturedHSInitWireReplay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	hostID := newNoiseNodeIdentity(t, "s8-rep-host", true)
	cliID := newNoiseNodeIdentity(t, "s8-rep-cli", false)

	srvAuth := newNoiseAuth(t, "srv", hostID.KeyPath, nil, []noiseauth.PeerEntry{cliID.Entry}, 500*time.Millisecond)
	cliAuth := newNoiseAuth(t, "cli", cliID.KeyPath, []noiseauth.PeerEntry{hostID.Entry}, nil, 2*time.Second)

	srvRT := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
		ID:             "srv",
		Auth:           srvAuth,
		ConfirmTimeout: 300 * time.Millisecond,
	})
	cliRT := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
		ID:             "cli",
		Auth:           cliAuth,
		ConfirmTimeout: 2 * time.Second,
	})
	defer srvRT.Stop(context.Background())
	defer cliRT.Stop(context.Background())
	cliRT.AddOutbound("direct", newDirectOutbound(t, "cli"))

	ln := tcp.New()
	if err := ln.Provision(contract.ProvisionContext{InstanceID: "s8-rep-tcp"}, &tcp.ListenerConfig{Listen: "127.0.0.1:0"}); err != nil {
		t.Fatalf("tcp Provision: %v", err)
	}
	ln.BindNetworkHost(srvRT.Host)

	acceptCh := make(chan acceptResult, 8)
	if err := ln.Listen(ctx, func(lCtx context.Context, link contract.RawLink) {
		pl, sess, err := srvRT.AcceptInbound(lCtx, link, nil, nil)
		acceptCh <- acceptResult{pl: pl, sess: sess, err: err}
	}); err != nil {
		t.Fatalf("tcp Listen: %v", err)
	}
	defer ln.Close()
	srvAddr := ln.Addr().String()

	// Tap the client's raw TCP stream to capture the exact [2B len][CWM1 preface + HS_INIT] bytes on the wire.
	dialer := tcp.New()
	dialer.BindNetworkHost(cliRT.Host)
	conn, _ := dialer.Connector(tcp.PluginType)
	raw, err := conn.Connect(ctx, hostID.NodeID, &tcp.DialSpec{Address: srvAddr}, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	spyLink := &captureFirstWriteRawLink{RawLink: raw}

	outPL, outSess, err := cliRT.EstablishOutbound(ctx, hostID.NodeID, "c1", spyLink, nil, "")
	if err != nil {
		t.Fatalf("EstablishOutbound: %v", err)
	}
	defer outPL.Carrier.Close()

	liveRes := acceptAndConfirmAndVerifyExchange(t, ctx, outPL, acceptCh)
	defer liveRes.pl.Carrier.Close()

	capturedFrame := spyLink.firstFrame()
	if len(capturedFrame) < 2+5+10+32 {
		t.Fatalf("unexpectedly short captured HS_INIT wire bytes: %d", len(capturedFrame))
	}

	// Replay 1: Exact byte-for-byte replay of captured HS_INIT -> cannot complete confirmation (no confirmed link created).
	rConn1, err := net.Dial("tcp", srvAddr)
	if err != nil {
		t.Fatalf("replay1 net.Dial: %v", err)
	}
	defer rConn1.Close()
	if _, err := rConn1.Write(capturedFrame); err != nil {
		t.Fatalf("replay1 Write: %v", err)
	}
	// Drain any HS_RESP without confirming, wait for responder ConfirmTimeout failure.
	select {
	case rep1 := <-acceptCh:
		if rep1.err == nil {
			t.Fatal("exact HS_INIT replay unexpectedly produced a confirmed link!")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for exact replay rejection")
	}

	// Replay 2: Replay with same ephemeral key but modified HandshakeID -> replay guard rejects immediately.
	modifiedFrame := bytes.Clone(capturedFrame)
	// Wire layout: [2B len][4B "CWM1"][1B len][N bytes authType][1B 0x01][4B HandshakeID][ephemPub...]
	prefaceLen := 5 + int(modifiedFrame[2+4])
	hsIDOffset := 2 + prefaceLen + 1
	origHSID := binary.BigEndian.Uint32(modifiedFrame[hsIDOffset : hsIDOffset+4])
	binary.BigEndian.PutUint32(modifiedFrame[hsIDOffset:hsIDOffset+4], origHSID^0xdeadbeef)

	rConn2, err := net.Dial("tcp", srvAddr)
	if err != nil {
		t.Fatalf("replay2 net.Dial: %v", err)
	}
	defer rConn2.Close()
	if _, err := rConn2.Write(modifiedFrame); err != nil {
		t.Fatalf("replay2 Write: %v", err)
	}
	select {
	case rep2 := <-acceptCh:
		if rep2.err == nil {
			t.Fatal("modified-HandshakeID HS_INIT replay unexpectedly succeeded!")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for modified-HandshakeID replay rejection")
	}

	// Verify live session was NOT overwritten or disrupted by either replay!
	liveSessions := srvRT.Sessions()
	if len(liveSessions) != 1 || liveSessions[0].SessionID != outSess.SessionID {
		t.Fatalf("live session disrupted by HS_INIT replay: %+v", liveSessions)
	}
	checkMsg := model.AcquireBuffer(10)
	copy(checkMsg.Bytes(), "STILL_LIVE")
	if err := outPL.Carrier.SendFrame(ctx, checkMsg); err != nil {
		t.Fatalf("live SendFrame after replay: %v", err)
	}
	got, err := liveRes.pl.Carrier.RecvFrame(ctx)
	if err != nil || string(got.Bytes()) != "STILL_LIVE" {
		t.Fatalf("live RecvFrame after replay: (%v, %v)", got, err)
	}
	got.Release()
}

type streamRawLink struct {
	meta   *model.LinkMeta
	stream contract.RawStream
}

func (l *streamRawLink) Meta() *model.LinkMeta         { return l.meta }
func (l *streamRawLink) Stream() contract.RawStream    { return l.stream }
func (l *streamRawLink) Packet() contract.FrameCarrier { return nil }
func (l *streamRawLink) Close() error                  { return l.stream.Close() }

// prefacedClientCarrier prepends Link Preface "CWM1<len><authType>" to SendFrame during handshake.
type prefacedClientCarrier struct {
	inner    contract.FrameCarrier
	authType string
}

func (c *prefacedClientCarrier) MaxFrameBytes() int            { return c.inner.MaxFrameBytes() }
func (c *prefacedClientCarrier) SetDeadline(t time.Time) error { return c.inner.SetDeadline(t) }
func (c *prefacedClientCarrier) Close() error                  { return c.inner.Close() }
func (c *prefacedClientCarrier) RecvFrame(ctx context.Context) (*model.Buffer, error) {
	return c.inner.RecvFrame(ctx)
}
func (c *prefacedClientCarrier) SendFrame(ctx context.Context, frame *model.Buffer) error {
	defer frame.Release()
	pref := make([]byte, 5+len(c.authType)+frame.Len())
	copy(pref[:4], "CWM1")
	pref[4] = byte(len(c.authType))
	copy(pref[5:5+len(c.authType)], c.authType)
	copy(pref[5+len(c.authType):], frame.Bytes())
	out := model.AcquireBuffer(len(pref))
	copy(out.Bytes(), pref)
	return c.inner.SendFrame(ctx, out)
}

// captureFirstWriteRawLink records the first complete [2B len][frame] write on the stream.
type captureFirstWriteRawLink struct {
	contract.RawLink
	mu       sync.Mutex
	captured []byte
}

func (l *captureFirstWriteRawLink) Stream() contract.RawStream {
	return &captureFirstWriteStream{RawStream: l.RawLink.Stream(), owner: l}
}

func (l *captureFirstWriteRawLink) firstFrame() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return bytes.Clone(l.captured)
}

type captureFirstWriteStream struct {
	contract.RawStream
	owner *captureFirstWriteRawLink
}

func (s *captureFirstWriteStream) Write(p []byte) (int, error) {
	s.owner.mu.Lock()
	if s.owner.captured == nil && len(p) >= 2 {
		frameLen := int(binary.BigEndian.Uint16(p[:2]))
		if len(p) >= 2+frameLen {
			s.owner.captured = bytes.Clone(p[:2+frameLen])
		}
	}
	s.owner.mu.Unlock()
	return s.RawStream.Write(p)
}

var _ = io.EOF

func TestSuite8_PublishServicesGrantEnforcement(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	dir := t.TempDir()
	hostID := newNoiseNodeIdentity(t, "s8p-host", true)
	xID := newNoiseNodeIdentity(t, "s8p-x", false)
	yID := newNoiseNodeIdentity(t, "s8p-y", false)

	xEntry := xID.Entry
	xEntry.PublishServices = []string{"allowed.*"}
	yEntry := yID.Entry
	yEntry.PublishServices = nil

	hostTCPAddr := allocFreeTCPAddr(t)

	hostJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [{
    "id": "h_net",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, hostID.KeyPath) + `,
        "authorized_peers": [` + mustJSON(t, xEntry) + `, ` + mustJSON(t, yEntry) + `]
      }
    },
    "inbounds": [{
      "id": "tcp_in",
      "transport": {"type": "transport.tcp", "config": {"listen": ` + mustJSON(t, hostTCPAddr) + `}}
    }]
  }]
}`

	makePeerJSONC := func(netID string, id noiseNodeIdentity) string {
		return `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [{
    "id": ` + mustJSON(t, netID) + `,
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, id.KeyPath) + `,
        "trusted_hosts": [` + mustJSON(t, hostID.Entry) + `]
      }
    },
    "upstreams": [{
      "id": "host",
      "target_node": ` + mustJSON(t, string(hostID.NodeID)) + `,
      "bootstrap_candidates": [{
        "id": "tcp1",
        "handler_type": "transport.tcp",
        "priority": 100,
        "spec": {"address": ` + mustJSON(t, hostTCPAddr) + `}
      }]
    }]
  }]
}`
	}

	hEng, _ := loadEngineFromJSONC(t, dir, "h.jsonc", hostJSONC)
	xEng, _ := loadEngineFromJSONC(t, dir, "x.jsonc", makePeerJSONC("x_net", xID))
	yEng, _ := loadEngineFromJSONC(t, dir, "y.jsonc", makePeerJSONC("y_net", yID))

	startEngine(t, ctx, hEng)
	startEngine(t, ctx, xEng)
	startEngine(t, ctx, yEng)

	hRT := hEng.Networks["h_net"]
	xRT := xEng.Networks["x_net"]
	yRT := yEng.Networks["y_net"]

	waitSessionActive(t, ctx, xRT, hostID.NodeID)
	waitSessionActive(t, ctx, yRT, hostID.NodeID)

	// X publishes BOTH a disallowed service and an allowed service.
	if _, err := xRT.Host.PublishService(model.ServiceDescriptor{
		ServiceID: "forbidden.admin",
		Kind:      "tcp.forward",
		Delivery:  model.DeliveryReliableOrdered,
	}, nil, func(context.Context, contract.Channel) {}); err != nil {
		t.Fatalf("PublishService forbidden: %v", err)
	}
	if _, err := xRT.Host.PublishService(model.ServiceDescriptor{
		ServiceID: "allowed.echo",
		Kind:      "tcp.forward",
		Delivery:  model.DeliveryReliableOrdered,
	}, nil, func(context.Context, contract.Channel) {}); err != nil {
		t.Fatalf("PublishService allowed: %v", err)
	}

	// Both Host and Y must adopt "allowed.echo" and reject/ignore "forbidden.admin".
	waitCatalogService(t, ctx, hRT, "allowed.echo", xID.NodeID)
	waitCatalogService(t, ctx, yRT, "allowed.echo", xID.NodeID)

	time.Sleep(150 * time.Millisecond)
	for name, rt := range map[string]*runtime.NetworkRuntime{"host": hRT, "peerY": yRT} {
		for _, d := range rt.Catalog.Snapshot() {
			if d.ServiceID == "forbidden.admin" {
				t.Fatalf("%s adopted disallowed service %q from X", name, d.ServiceID)
			}
		}
	}
}

func TestSuite8_RevokeRejectsNewLinks(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	dir := t.TempDir()
	hostID := newNoiseNodeIdentity(t, "s8r-host", true)
	xID := newNoiseNodeIdentity(t, "s8r-x", false)
	yID := newNoiseNodeIdentity(t, "s8r-y", false)
	hostTCPAddr := allocFreeTCPAddr(t)

	hostJSONC := `{
  // Keep comment to verify JSONC Patch preserves comments
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [{
    "id": "rev_host",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, hostID.KeyPath) + `,
        "authorized_peers": [` + mustJSON(t, xID.Entry) + `, ` + mustJSON(t, yID.Entry) + `]
      }
    },
    "inbounds": [{
      "id": "tcp_in",
      "transport": {"type": "transport.tcp", "config": {"listen": ` + mustJSON(t, hostTCPAddr) + `}}
    }]
  }]
}`

	hEng1, hostPath := loadEngineFromJSONC(t, dir, "host.jsonc", hostJSONC)
	startEngine(t, ctx, hEng1)

	dialOnce := func(peerID noiseNodeIdentity) error {
		muxSpec, pathSpec := lookupPhase3Specs(t)
		cliAuth := newNoiseAuth(t, "cli", peerID.KeyPath, []noiseauth.PeerEntry{hostID.Entry}, nil, 2*time.Second)
		cliRT := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
			ID:             "cli",
			Auth:           cliAuth,
			MuxSpec:        muxSpec,
			PathSpec:       pathSpec,
			ConfirmTimeout: 2 * time.Second,
		})
		cliRT.AddOutbound("direct", newDirectOutbound(t, "cli"))
		defer cliRT.Stop(context.Background())

		dialer := tcp.New()
		dialer.BindNetworkHost(cliRT.Host)
		conn, _ := dialer.Connector(tcp.PluginType)
		raw, err := conn.Connect(ctx, hostID.NodeID, &tcp.DialSpec{Address: hostTCPAddr}, nil)
		if err != nil {
			return err
		}
		pl, _, err := cliRT.EstablishOutbound(ctx, hostID.NodeID, "c1", raw, nil, "")
		if err != nil {
			return err
		}
		_ = pl.Carrier.Close()
		return nil
	}

	// Before revoke: X connects cleanly.
	if err := dialOnce(xID); err != nil {
		t.Fatalf("X failed before revoke: %v", err)
	}
	_ = hEng1.Stop(context.Background())

	// Invoke auth.noise "revoke" tool on X -> writes disabled=true into host.jsonc.
	spec, ok := registry.Default().Lookup(noiseauth.PluginType)
	if !ok {
		t.Fatal("auth.noise not registered")
	}
	var revokeRun func(contract.ToolContext, []string) int
	for _, tl := range spec.Tools {
		if tl.Name == "revoke" {
			revokeRun = tl.Run
			break
		}
	}
	if revokeRun == nil {
		t.Fatal("auth.noise revoke tool not found")
	}
	var outBuf, errBuf strings.Builder
	code := revokeRun(contract.ToolContext{
		Stdout:     &outBuf,
		Stderr:     &errBuf,
		PatchJSONC: config.PatchJSONC,
	}, []string{"--profile", hostPath, "--name", xID.Name})
	if code != 0 {
		t.Fatalf("revoke tool exit=%d stderr=%s", code, errBuf.String())
	}

	// Reload Host from patched profile: X must be rejected with ErrUnauthorized, while Y succeeds.
	loadRes, err := config.Load(config.LoadOptions{ProfilePath: hostPath, Registry: registry.Default()})
	if err != nil {
		t.Fatalf("config.Load patched host: %v", err)
	}
	hEngRevoked, err := runtime.NewEngine(loadRes, registry.Default())
	if err != nil {
		t.Fatalf("NewEngine patched host: %v", err)
	}
	startEngine(t, ctx, hEngRevoked)

	if err := dialOnce(xID); !errors.Is(err, contract.ErrUnauthorized) {
		t.Fatalf("revoked peer X err = %v, want ErrUnauthorized", err)
	}
	if err := dialOnce(yID); err != nil {
		t.Fatalf("non-revoked peer Y failed after X revoked: %v", err)
	}
}

func TestSuite8_ConnectionManagerFatalUnauthorizedRetry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	dir := t.TempDir()
	hostID := newNoiseNodeIdentity(t, "s8f-host", true)
	unauthID := newNoiseNodeIdentity(t, "s8f-unauth", false)
	hostTCPAddr := allocFreeTCPAddr(t)

	hostJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [{
    "id": "h_net",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, hostID.KeyPath) + `,
        "authorized_peers": []
      }
    },
    "inbounds": [{
      "id": "tcp_in",
      "transport": {"type": "transport.tcp", "config": {"listen": ` + mustJSON(t, hostTCPAddr) + `}}
    }]
  }]
}`

	cliJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [{
    "id": "cli_net",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, unauthID.KeyPath) + `,
        "trusted_hosts": [` + mustJSON(t, hostID.Entry) + `]
      }
    },
    "upstreams": [{
      "id": "host",
      "target_node": ` + mustJSON(t, string(hostID.NodeID)) + `,
      "reconnect_backoff_min": "20ms",
      "reconnect_backoff_max": "40ms",
      "bootstrap_candidates": [{
        "id": "tcp1",
        "handler_type": "transport.tcp",
        "priority": 100,
        "spec": {"address": ` + mustJSON(t, hostTCPAddr) + `}
      }]
    }]
  }]
}`

	hEng, _ := loadEngineFromJSONC(t, dir, "h.jsonc", hostJSONC)
	startEngine(t, ctx, hEng)

	fatalCh := make(chan error, 1)
	cliEng, _ := loadEngineFromJSONC(t, dir, "cli.jsonc", cliJSONC, runtime.WithFatalAuthHandler(func(_ model.NetworkID, err error) {
		select {
		case fatalCh <- err:
		default:
		}
	}))
	startEngine(t, ctx, cliEng)

	cliRT := cliEng.Networks["cli_net"]

	select {
	case err := <-fatalCh:
		if !errors.Is(err, contract.ErrUnauthorized) {
			t.Fatalf("OnFatalAuthRejected err = %v, want ErrUnauthorized", err)
		}
		if cliRT.FatalAuthError() == nil {
			t.Fatal("expected cliRT.FatalAuthError() to be non-nil")
		}
		// Verify node's public key is available for the CLI exit-code-4 message.
		pubStr := noiseauth.EncodeKey(unauthID.Pub)
		if !strings.HasPrefix(pubStr, "base64:") {
			t.Fatalf("unexpected encoded public key %q", pubStr)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for ConnectionManager OnFatalAuthRejected after > 3 unauthorized retries")
	}
}
