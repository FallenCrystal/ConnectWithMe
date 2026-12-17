package acceptance_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/runtime"
	"ConnectWithMe/core/schema"
	noiseauth "ConnectWithMe/plugins/auth/noise"
	"ConnectWithMe/plugins/outbound/direct"
)

type noiseNodeIdentity struct {
	Name    string
	KeyPath string
	Priv    [32]byte
	Pub     [32]byte
	NodeID  model.NodeID
	Entry   noiseauth.PeerEntry
}

func newNoiseNodeIdentity(t *testing.T, name string, isAnchor bool) noiseNodeIdentity {
	t.Helper()
	priv, pub, err := noiseauth.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair(%s): %v", name, err)
	}
	keyPath := filepath.Join(t.TempDir(), name+".cwmkey")
	if err := noiseauth.WriteKeyFile(keyPath, name, priv); err != nil {
		t.Fatalf("WriteKeyFile(%s): %v", name, err)
	}
	nid := noiseauth.DeriveNodeID(pub)
	allowRelay := true
	entry := noiseauth.PeerEntry{
		Name:            name,
		PublicKey:       noiseauth.EncodeKey(pub),
		PublishServices: []string{"*"},
		AllowRelay:      &allowRelay,
	}
	if !isAnchor {
		entry.PublishServices = nil
	}
	return noiseNodeIdentity{
		Name:    name,
		KeyPath: keyPath,
		Priv:    priv,
		Pub:     pub,
		NodeID:  nid,
		Entry:   entry,
	}
}

func newNoiseAuth(
	t *testing.T,
	netID model.NetworkID,
	keyPath string,
	trustedHosts []noiseauth.PeerEntry,
	authorizedPeers []noiseauth.PeerEntry,
	timeout time.Duration,
) *noiseauth.Plugin {
	t.Helper()
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	p := noiseauth.New()
	cfg := &noiseauth.Config{
		KeyFile:          schema.FilePath(keyPath),
		TrustedHosts:     trustedHosts,
		AuthorizedPeers:  authorizedPeers,
		ShareRoster:      false,
		AcceptRoster:     false,
		HandshakeTimeout: schema.Duration(timeout),
	}
	err := p.Provision(contract.ProvisionContext{
		Context:    context.Background(),
		NetworkID:  netID,
		InstanceID: "auth.noise#0",
	}, cfg)
	if err != nil {
		t.Fatalf("auth.noise Provision: %v", err)
	}
	return p
}

func newDirectOutbound(t *testing.T, netID model.NetworkID) *direct.Plugin {
	t.Helper()
	ob := direct.New()
	if err := ob.Provision(contract.ProvisionContext{
		Context:    context.Background(),
		NetworkID:  netID,
		InstanceID: "direct",
	}, &direct.Config{}); err != nil {
		t.Fatalf("outbound.direct Provision: %v", err)
	}
	return ob
}

func mustCIDRList(t *testing.T, cidrs ...string) schema.CIDRList {
	t.Helper()
	out := make(schema.CIDRList, 0, len(cidrs))
	for _, s := range cidrs {
		c, err := schema.ParseCIDR(s)
		if err != nil {
			t.Fatalf("ParseCIDR(%q): %v", s, err)
		}
		out = append(out, c)
	}
	return out
}

func acceptAndConfirmAndVerifyExchange(t *testing.T, ctx context.Context, outPL *runtime.PhysicalLink, acceptCh <-chan acceptResult) acceptResult {
	t.Helper()
	confirmMsg := []byte("CWM_LINK_CONFIRM")
	b := model.AcquireBuffer(len(confirmMsg))
	copy(b.Bytes(), confirmMsg)
	if err := outPL.Carrier.SendFrame(ctx, b); err != nil {
		t.Fatalf("SendFrame confirm: %v", err)
	}
	var res acceptResult
	select {
	case res = <-acceptCh:
		if res.err != nil {
			t.Fatalf("AcceptInbound failed: %v", res.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for AcceptInbound")
	}

	gotConfirm, err := res.pl.Carrier.RecvFrame(ctx)
	if err != nil {
		t.Fatalf("RecvFrame confirm on responder: %v", err)
	}
	if !bytes.Equal(gotConfirm.Bytes(), confirmMsg) {
		gotConfirm.Release()
		t.Fatalf("confirm frame = %q, want %q", gotConfirm.Bytes(), confirmMsg)
	}
	gotConfirm.Release()

	// Also verify responder -> initiator direction works over the encrypted carrier.
	replyMsg := []byte("CWM_REPLY_OK")
	rb := model.AcquireBuffer(len(replyMsg))
	copy(rb.Bytes(), replyMsg)
	if err := res.pl.Carrier.SendFrame(ctx, rb); err != nil {
		t.Fatalf("SendFrame reply: %v", err)
	}
	gotReply, err := outPL.Carrier.RecvFrame(ctx)
	if err != nil {
		t.Fatalf("RecvFrame reply on initiator: %v", err)
	}
	if !bytes.Equal(gotReply.Bytes(), replyMsg) {
		gotReply.Release()
		t.Fatalf("reply frame = %q, want %q", gotReply.Bytes(), replyMsg)
	}
	gotReply.Release()
	return res
}

func buildHAProxyV1(proto, srcIP, dstIP string, srcPort, dstPort int) []byte {
	return []byte("PROXY " + proto + " " + srcIP + " " + dstIP + " " + itoa(srcPort) + " " + itoa(dstPort) + "\r\n")
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [16]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func buildHAProxyV2(src, dst netip.Addr, srcPort, dstPort uint16) []byte {
	sig := [12]byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}
	var hdr []byte
	hdr = append(hdr, sig[:]...)
	hdr = append(hdr, 0x21) // version=2, command=PROXY(1)
	if src.Is4() && dst.Is4() {
		hdr = append(hdr, 0x11) // AF_INET | STREAM
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], 12)
		hdr = append(hdr, lenBuf[:]...)
		s4 := src.As4()
		d4 := dst.As4()
		hdr = append(hdr, s4[:]...)
		hdr = append(hdr, d4[:]...)
	} else {
		hdr = append(hdr, 0x21) // AF_INET6 | STREAM
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], 36)
		hdr = append(hdr, lenBuf[:]...)
		s16 := src.As16()
		d16 := dst.As16()
		hdr = append(hdr, s16[:]...)
		hdr = append(hdr, d16[:]...)
	}
	var pBuf [4]byte
	binary.BigEndian.PutUint16(pBuf[0:2], srcPort)
	binary.BigEndian.PutUint16(pBuf[2:4], dstPort)
	hdr = append(hdr, pBuf[:]...)
	return hdr
}

type acceptResult struct {
	pl   *runtime.PhysicalLink
	sess *runtime.PeerSession
	err  error
}
