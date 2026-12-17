package proxyproto

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

type splitStream struct {
	data      []byte
	pos       int
	chunkSize int
}

func (s *splitStream) Read(p []byte) (int, error) {
	if s.pos >= len(s.data) {
		return 0, io.EOF
	}
	n := s.chunkSize
	if n <= 0 {
		n = 1
	}
	if n > len(p) {
		n = len(p)
	}
	if s.pos+n > len(s.data) {
		n = len(s.data) - s.pos
	}
	copy(p[:n], s.data[s.pos:s.pos+n])
	s.pos += n
	return n, nil
}
func (s *splitStream) Write(p []byte) (int, error)        { return len(p), nil }
func (s *splitStream) Close() error                       { return nil }
func (s *splitStream) SetDeadline(t time.Time) error      { return nil }
func (s *splitStream) SetReadDeadline(t time.Time) error  { return nil }
func (s *splitStream) SetWriteDeadline(t time.Time) error { return nil }

func newSplitInboundLink(remote string, payload []byte, chunkSize int) *memLink {
	localEP := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:17001", Transport: "tcp"}
	remoteEP := model.EndpointDesc{Kind: model.EndpointKindIP, Value: remote, Transport: "tcp"}
	meta := model.NewLinkMeta(model.DirectionInbound, "test", localEP, remoteEP, model.LinkCapabilities{
		NativeReliability: model.ReliabilityOrderedStream,
		MaxFrameBytes:     65535,
	})
	return &memLink{meta: meta, stream: &splitStream{data: payload, chunkSize: chunkSize}}
}

func TestChallenger_ProxyProtocol_SplitReadsIPv6AndCommands(t *testing.T) {
	p := New()
	if err := p.Provision(contract.ProvisionContext{}, &Config{
		TrustedCIDRs:    mustTrustedCIDRs(t, "127.0.0.0/8", "::1/128"),
		UntrustedAction: ActionReject,
		RequireHeader:   true,
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	// 1. Split-read (1 byte at a time) IPv6 v1 header + trailing payload
	trailing := []byte("HELLO_AFTER_PROXY")
	v1v6 := append([]byte("PROXY TCP6 2001:db8::1 2001:db8::2 44444 17001\r\n"), trailing...)
	out, err := p.Decorate(context.Background(), newSplitInboundLink("[::1]:50000", v1v6, 1))
	if err != nil {
		t.Fatalf("Decorate split v1 IPv6 failed: %v", err)
	}
	if got := out.Meta().EffectiveRemote().Value; got != "[2001:db8::1]:44444" {
		t.Fatalf("v1 IPv6 EffectiveRemote = %q, want [2001:db8::1]:44444", got)
	}
	gotTrailing, err := io.ReadAll(out.Stream())
	if err != nil || !bytes.Equal(gotTrailing, trailing) {
		t.Fatalf("v1 IPv6 trailing = %q (%v), want %q", gotTrailing, err, trailing)
	}

	// 2. Split-read (2 bytes at a time) IPv6 v2 header + TLVs + trailing payload
	src6 := netip.MustParseAddr("2001:db8:cafe::99").As16()
	dst6 := netip.MustParseAddr("::1").As16()
	var addrPayload []byte
	addrPayload = append(addrPayload, src6[:]...)
	addrPayload = append(addrPayload, dst6[:]...)
	addrPayload = binary.BigEndian.AppendUint16(addrPayload, 55555)
	addrPayload = binary.BigEndian.AppendUint16(addrPayload, 17001)
	addrPayload = append(addrPayload, 0x01, 0x00, 0x03, 't', 'l', 'v') // TLV extension
	v2v6 := append(buildV2Header(0x01, 0x02, addrPayload), trailing...)

	out2, err := p.Decorate(context.Background(), newSplitInboundLink("127.0.0.1:50001", v2v6, 2))
	if err != nil {
		t.Fatalf("Decorate split v2 IPv6 failed: %v", err)
	}
	if got := out2.Meta().EffectiveRemote().Value; got != "[2001:db8:cafe::99]:55555" {
		t.Fatalf("v2 IPv6 EffectiveRemote = %q, want [2001:db8:cafe::99]:55555", got)
	}
	gotTrailing2, err := io.ReadAll(out2.Stream())
	if err != nil || !bytes.Equal(gotTrailing2, trailing) {
		t.Fatalf("v2 IPv6 trailing = %q (%v), want %q", gotTrailing2, err, trailing)
	}

	// 3. v2 LOCAL command and UNKNOWN family must NOT append observation
	v2Local := append(buildV2Header(0x00, 0x00, []byte{1, 2, 3, 4}), trailing...)
	outLocal, err := p.Decorate(context.Background(), newSplitInboundLink("127.0.0.1:50002", v2Local, 3))
	if err != nil {
		t.Fatalf("Decorate v2 LOCAL failed: %v", err)
	}
	if len(outLocal.Meta().Observations()) != 0 {
		t.Fatalf("v2 LOCAL should not append observation, got %+v", outLocal.Meta().Observations())
	}
	gotLocalTrail, _ := io.ReadAll(outLocal.Stream())
	if !bytes.Equal(gotLocalTrail, trailing) {
		t.Fatalf("v2 LOCAL trailing = %q, want %q", gotLocalTrail, trailing)
	}

	// 4. v1 UNKNOWN must NOT append observation
	v1Unk := append([]byte("PROXY UNKNOWN 1.2.3.4 5.6.7.8 111 222\r\n"), trailing...)
	outUnk, err := p.Decorate(context.Background(), newSplitInboundLink("127.0.0.1:50003", v1Unk, 1))
	if err != nil {
		t.Fatalf("Decorate v1 UNKNOWN failed: %v", err)
	}
	if len(outUnk.Meta().Observations()) != 0 {
		t.Fatalf("v1 UNKNOWN should not append observation, got %+v", outUnk.Meta().Observations())
	}
}

func TestChallenger_ProxyProtocol_MalformedAndTruncatedHeaders(t *testing.T) {
	p := New()
	if err := p.Provision(contract.ProvisionContext{}, &Config{
		TrustedCIDRs:    mustTrustedCIDRs(t, "127.0.0.0/8"),
		UntrustedAction: ActionReject,
		RequireHeader:   true,
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	malformed := [][]byte{
		// Truncated v1 (no CRLF)
		[]byte("PROXY TCP4 198.51.100.1 127.0.0.1 1234 80"),
		// v1 missing CR before LF
		[]byte("PROXY TCP4 198.51.100.1 127.0.0.1 1234 80\n"),
		// v1 exceeds max length (108+ bytes without \n)
		append([]byte("PROXY TCP4 "), bytes.Repeat([]byte("1"), 120)...),
		// v1 TCP4 with IPv6 addr
		[]byte("PROXY TCP4 ::1 127.0.0.1 1234 80\r\n"),
		// v1 TCP6 with IPv4 addr
		[]byte("PROXY TCP6 198.51.100.1 ::1 1234 80\r\n"),
		// v1 bad port
		[]byte("PROXY TCP4 198.51.100.1 127.0.0.1 70000 80\r\n"),
		// Truncated v2 signature only (12 bytes + EOF)
		v2Sig[:],
		// Truncated v2 16-byte header missing addr payload
		buildV2Header(0x01, 0x01, make([]byte, 12))[:16],
		// Truncated v2 IPv4 addrLen < 12
		buildV2Header(0x01, 0x01, make([]byte, 8)),
		// Truncated v2 IPv6 addrLen < 36
		buildV2Header(0x01, 0x02, make([]byte, 20)),
		// Bad v2 version (v3)
		func() []byte {
			h := buildV2Header(0x01, 0x01, make([]byte, 12))
			h[12] = 0x31
			return h
		}(),
		// Bad v2 command (0x02)
		buildV2Header(0x02, 0x01, make([]byte, 12)),
		// Bad v2 family (0x04)
		buildV2Header(0x01, 0x04, make([]byte, 12)),
		// Partial v2 signature (11 bytes + EOF) when RequireHeader=true
		v2Sig[:11],
		// Empty stream
		{},
	}

	for i, wire := range malformed {
		link := newSplitInboundLink("127.0.0.1:40000", wire, 1)
		if _, err := p.Decorate(context.Background(), link); err == nil {
			t.Fatalf("case %d: expected error for malformed/truncated header %x, got nil", i, wire)
		}
	}

	// Untrusted source with valid header must be rejected with ErrUntrustedProxySource
	validWire := []byte("PROXY TCP4 198.51.100.1 127.0.0.1 1234 80\r\n")
	if _, err := p.Decorate(context.Background(), newInboundLink("203.0.113.5:1234", validWire)); !errors.Is(err, contract.ErrUntrustedProxySource) {
		t.Fatalf("expected ErrUntrustedProxySource, got %v", err)
	}
}
