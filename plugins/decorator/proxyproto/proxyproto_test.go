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
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
)

type memStream struct {
	r *bytes.Buffer
	w bytes.Buffer
}

func (m *memStream) Read(p []byte) (int, error)         { return m.r.Read(p) }
func (m *memStream) Write(p []byte) (int, error)        { return m.w.Write(p) }
func (m *memStream) Close() error                       { return nil }
func (m *memStream) SetDeadline(t time.Time) error      { return nil }
func (m *memStream) SetReadDeadline(t time.Time) error  { return nil }
func (m *memStream) SetWriteDeadline(t time.Time) error { return nil }

type memLink struct {
	meta   *model.LinkMeta
	stream contract.RawStream
}

func (l *memLink) Meta() *model.LinkMeta         { return l.meta }
func (l *memLink) Stream() contract.RawStream    { return l.stream }
func (l *memLink) Packet() contract.FrameCarrier { return nil }
func (l *memLink) Close() error                  { return l.stream.Close() }

func mustTrustedCIDRs(t *testing.T, s ...string) schema.CIDRList {
	t.Helper()
	var out schema.CIDRList
	for _, item := range s {
		c, err := schema.ParseCIDR(item)
		if err != nil {
			t.Fatalf("ParseCIDR(%q): %v", item, err)
		}
		out = append(out, c)
	}
	return out
}

func newInboundLink(remote string, payload []byte) *memLink {
	localEP := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:17001", Transport: "tcp"}
	remoteEP := model.EndpointDesc{Kind: model.EndpointKindIP, Value: remote, Transport: "tcp"}
	meta := model.NewLinkMeta(model.DirectionInbound, "test", localEP, remoteEP, model.LinkCapabilities{
		NativeReliability: model.ReliabilityOrderedStream,
		MaxFrameBytes:     65535,
	})
	return &memLink{meta: meta, stream: &memStream{r: bytes.NewBuffer(payload)}}
}

func buildV2Header(cmd byte, fam byte, addrPayload []byte) []byte {
	var hdr [16]byte
	copy(hdr[:12], v2Sig[:])
	hdr[12] = 0x20 | (cmd & 0x0F)
	hdr[13] = (fam << 4) | 0x01
	binary.BigEndian.PutUint16(hdr[14:16], uint16(len(addrPayload)))
	return append(hdr[:], addrPayload...)
}

func TestRegistryAndDefaults(t *testing.T) {
	spec, ok := registry.Default().Lookup(PluginType)
	if !ok {
		t.Fatalf("plugin %q not registered", PluginType)
	}
	if spec.LinkKinds != contract.LinkKindStream {
		t.Fatalf("LinkKinds = %v, want LinkKindStream", spec.LinkKinds)
	}
	cfg := spec.NewConfig().(*Config)
	if cfg.UntrustedAction != ActionReject || !cfg.RequireHeader || cfg.ReadTimeout.AsDuration() != 3*time.Second {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestProxyProtocol_V1AndTrailingBytes(t *testing.T) {
	p := New()
	if err := p.Provision(contract.ProvisionContext{}, &Config{
		TrustedCIDRs:    mustTrustedCIDRs(t, "127.0.0.0/8"),
		UntrustedAction: ActionReject,
		RequireHeader:   true,
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	trailing := []byte("CWM1\x0aauth.noise")
	wire := append([]byte("PROXY TCP4 198.51.100.42 127.0.0.1 54321 17001\r\n"), trailing...)
	link := newInboundLink("127.0.0.1:40000", wire)

	out, err := p.Decorate(context.Background(), link)
	if err != nil {
		t.Fatalf("Decorate v1 failed: %v", err)
	}
	if got := out.Meta().EffectiveRemote().Value; got != "198.51.100.42:54321" {
		t.Fatalf("EffectiveRemote = %q, want 198.51.100.42:54321", got)
	}
	obs := out.Meta().Observations()
	if len(obs) != 1 || !obs[0].Verified || obs[0].VerifierPlugin != PluginType {
		t.Fatalf("unexpected observations: %+v", obs)
	}

	gotTrailing, err := io.ReadAll(out.Stream())
	if err != nil {
		t.Fatalf("ReadAll trailing: %v", err)
	}
	if !bytes.Equal(gotTrailing, trailing) {
		t.Fatalf("trailing bytes = %q, want %q", gotTrailing, trailing)
	}
}

func TestProxyProtocol_V2_IPv4_IPv6_Local_Unknown(t *testing.T) {
	p := New()
	if err := p.Provision(contract.ProvisionContext{}, &Config{
		TrustedCIDRs:    mustTrustedCIDRs(t, "10.0.0.0/8"),
		UntrustedAction: ActionReject,
		RequireHeader:   true,
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	// V2 IPv4
	var addr4 [12]byte
	copy(addr4[0:4], netip.MustParseAddr("203.0.113.77").AsSlice())
	copy(addr4[4:8], netip.MustParseAddr("10.0.0.1").AsSlice())
	binary.BigEndian.PutUint16(addr4[8:10], 60123)
	binary.BigEndian.PutUint16(addr4[10:12], 17001)
	trailing := []byte("HELLO_CWM")
	link4 := newInboundLink("10.0.0.2:9000", append(buildV2Header(0x01, 0x01, addr4[:]), trailing...))
	out4, err := p.Decorate(context.Background(), link4)
	if err != nil {
		t.Fatalf("Decorate v2 IPv4: %v", err)
	}
	if got := out4.Meta().EffectiveRemote().Value; got != "203.0.113.77:60123" {
		t.Fatalf("EffectiveRemote v2 IPv4 = %q", got)
	}
	got4, _ := io.ReadAll(out4.Stream())
	if !bytes.Equal(got4, trailing) {
		t.Fatalf("trailing v2 IPv4 = %q, want %q", got4, trailing)
	}

	// V2 IPv6
	var addr6 [36]byte
	copy(addr6[0:16], netip.MustParseAddr("2001:db8::99").AsSlice())
	copy(addr6[16:32], netip.MustParseAddr("::1").AsSlice())
	binary.BigEndian.PutUint16(addr6[32:34], 4444)
	binary.BigEndian.PutUint16(addr6[34:36], 17001)
	link6 := newInboundLink("10.0.0.2:9001", append(buildV2Header(0x01, 0x02, addr6[:]), trailing...))
	out6, err := p.Decorate(context.Background(), link6)
	if err != nil {
		t.Fatalf("Decorate v2 IPv6: %v", err)
	}
	if got := out6.Meta().EffectiveRemote().Value; got != "[2001:db8::99]:4444" {
		t.Fatalf("EffectiveRemote v2 IPv6 = %q", got)
	}

	// V2 LOCAL must not append observation
	linkLocal := newInboundLink("10.0.0.2:9002", append(buildV2Header(0x00, 0x00, nil), trailing...))
	outLocal, err := p.Decorate(context.Background(), linkLocal)
	if err != nil {
		t.Fatalf("Decorate v2 LOCAL: %v", err)
	}
	if len(outLocal.Meta().Observations()) != 0 {
		t.Fatalf("LOCAL must not append observation")
	}
	if got := outLocal.Meta().EffectiveRemote().Value; got != "10.0.0.2:9002" {
		t.Fatalf("EffectiveRemote after LOCAL = %q", got)
	}

	// V1 UNKNOWN must not append observation
	linkUnknown := newInboundLink("10.0.0.2:9003", append([]byte("PROXY UNKNOWN\r\n"), trailing...))
	outUnknown, err := p.Decorate(context.Background(), linkUnknown)
	if err != nil {
		t.Fatalf("Decorate v1 UNKNOWN: %v", err)
	}
	if len(outUnknown.Meta().Observations()) != 0 {
		t.Fatalf("UNKNOWN must not append observation")
	}
}

func TestProxyProtocol_UntrustedAndMissingHeader(t *testing.T) {
	// Reject untrusted
	pReject := New()
	if err := pReject.Provision(contract.ProvisionContext{}, &Config{
		TrustedCIDRs:    mustTrustedCIDRs(t, "127.0.0.0/8"),
		UntrustedAction: ActionReject,
		RequireHeader:   true,
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	forged := []byte("PROXY TCP4 1.2.3.4 127.0.0.1 1111 17001\r\nCWM1")
	_, err := pReject.Decorate(context.Background(), newInboundLink("192.0.2.50:3000", forged))
	if !errors.Is(err, contract.ErrUntrustedProxySource) {
		t.Fatalf("expected ErrUntrustedProxySource, got %v", err)
	}

	// Ignore untrusted: untouched, no verified observation
	pIgnore := New()
	if err := pIgnore.Provision(contract.ProvisionContext{}, &Config{
		TrustedCIDRs:    mustTrustedCIDRs(t, "127.0.0.0/8"),
		UntrustedAction: ActionIgnore,
		RequireHeader:   true,
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	lIgn := newInboundLink("192.0.2.50:3000", forged)
	outIgn, err := pIgnore.Decorate(context.Background(), lIgn)
	if err != nil {
		t.Fatalf("ignore untrusted unexpected err: %v", err)
	}
	if len(outIgn.Meta().Observations()) != 0 {
		t.Fatalf("untrusted ignore must not append observation")
	}
	if got := outIgn.Meta().EffectiveRemote().Value; got != "192.0.2.50:3000" {
		t.Fatalf("EffectiveRemote changed on ignore: %q", got)
	}
	rawBytes, _ := io.ReadAll(outIgn.Stream())
	if !bytes.Equal(rawBytes, forged) {
		t.Fatalf("ignore must leave stream untouched")
	}

	// Missing header when trusted and require_header=true -> error
	_, err = pReject.Decorate(context.Background(), newInboundLink("127.0.0.1:3001", []byte("CWM1\x0aauth.noise")))
	if err == nil {
		t.Fatal("expected error on missing PROXY header when require_header=true")
	}

	// Missing header when require_header=false -> passthrough without losing bytes
	pOptional := New()
	if err := pOptional.Provision(contract.ProvisionContext{}, &Config{
		TrustedCIDRs:    mustTrustedCIDRs(t, "127.0.0.0/8"),
		UntrustedAction: ActionReject,
		RequireHeader:   false,
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	orig := []byte("CWM1\x0aauth.noise")
	outOpt, err := pOptional.Decorate(context.Background(), newInboundLink("127.0.0.1:3002", orig))
	if err != nil {
		t.Fatalf("optional missing header failed: %v", err)
	}
	gotOpt, _ := io.ReadAll(outOpt.Stream())
	if !bytes.Equal(gotOpt, orig) {
		t.Fatalf("optional missing header lost bytes: got %q, want %q", gotOpt, orig)
	}
}
