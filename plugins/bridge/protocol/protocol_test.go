package protocol

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
)

func TestFramingRoundTripAndLimits(t *testing.T) {
	var buf bytes.Buffer
	payload := []byte(`{"v":1,"id":42,"method":"bridge.ping"}`)
	if err := WriteFrame(&buf, payload, 4096); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	got, err := ReadFrame(&buf, 4096)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %q, want %q", got, payload)
	}

	// Empty frame write rejected
	if err := WriteFrame(&buf, nil, 4096); err == nil {
		t.Fatal("expected error writing empty frame")
	}

	// Oversized write rejected
	large := make([]byte, 5000)
	if err := WriteFrame(&buf, large, 4096); !errors.Is(err, contract.ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}

	// Zero-length header rejected
	var zeroHdr bytes.Buffer
	_ = binary.Write(&zeroHdr, binary.BigEndian, uint32(0))
	if _, err := ReadFrame(&zeroHdr, 4096); err == nil {
		t.Fatal("expected error reading zero-length frame")
	}

	// Oversized header rejected BEFORE allocation
	var bigHdr bytes.Buffer
	_ = binary.Write(&bigHdr, binary.BigEndian, uint32(1024*1024))
	if _, err := ReadFrame(&bigHdr, 4096); !errors.Is(err, contract.ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge on oversized header, got %v", err)
	}
}

func TestRPCErrorUnwrap(t *testing.T) {
	cases := []struct {
		code string
		want error
	}{
		{ErrCodeNotSupported, contract.ErrNotSupported},
		{ErrCodeFrameTooLarge, contract.ErrFrameTooLarge},
		{ErrCodePayloadTooLarge, contract.ErrFrameTooLarge},
		{ErrCodeStreamNotSupported, contract.ErrStreamNotSupported},
		{ErrCodeUntrustedProxy, contract.ErrUntrustedProxySource},
		{ErrCodeClosed, contract.ErrClosed},
		{ErrCodeTimeout, context.DeadlineExceeded},
		{ErrCodeCancelled, context.Canceled},
	}
	for _, tc := range cases {
		err := &RPCError{Code: tc.code, Message: "test"}
		if !errors.Is(err, tc.want) {
			t.Errorf("code %q: errors.Is(%v, %v) = false", tc.code, err, tc.want)
		}
	}
}

func TestMarshalDecodeRequestResponse(t *testing.T) {
	raw, err := MarshalRequest(7, MethodBridgePing, map[string]string{"a": "b"}, time.Now().Add(2*time.Second), 4096)
	if err != nil {
		t.Fatalf("MarshalRequest: %v", err)
	}
	var req Request
	if err := json.Unmarshal(raw, &req); err != nil {
		t.Fatalf("unmarshal request: %v", err)
	}
	if req.V != ProtocolVersion || req.ID != 7 || req.Method != MethodBridgePing || req.DeadlineMs <= 0 {
		t.Fatalf("unexpected request: %+v", req)
	}

	respBytes, _ := json.Marshal(Response{V: ProtocolVersion, ID: 7, Result: json.RawMessage(`{"ok":true}`)})
	resp, err := DecodeResponse(respBytes, 7)
	if err != nil || resp.ID != 7 {
		t.Fatalf("DecodeResponse failed: resp=%+v err=%v", resp, err)
	}

	// Version mismatch
	badVer, _ := json.Marshal(Response{V: 99, ID: 7})
	if _, err := DecodeResponse(badVer, 7); err == nil {
		t.Fatal("expected error for version mismatch")
	}

	// ID mismatch
	badID, _ := json.Marshal(Response{V: ProtocolVersion, ID: 8})
	if _, err := DecodeResponse(badID, 7); err == nil {
		t.Fatal("expected error for id mismatch")
	}
}

func TestRedactionAndBuildLinkMetaDTO(t *testing.T) {
	meta := model.NewLinkMeta(
		model.DirectionInbound,
		"inb-1",
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:8080", Transport: "ws"},
		model.EndpointDesc{
			Kind:       model.EndpointKindIP,
			Value:      "10.0.0.1:44444",
			Transport:  "ws",
			Attributes: map[string]string{"sni": "example.com", "auth_token": "super-secret"},
		},
		model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535},
	)
	meta.AppendObservation(model.ObservedEndpoint{
		Endpoint:       model.EndpointDesc{Kind: model.EndpointKindIP, Value: "198.51.100.2:1234"},
		Verified:       false,
		VerifierPlugin: "fake",
	})
	meta.AppendObservation(model.ObservedEndpoint{
		Endpoint:       model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.5:5555"},
		Verified:       true,
		VerifierPlugin: "decorator.proxy_protocol",
	})

	hdr := http.Header{}
	hdr.Set("X-Forwarded-For", "203.0.113.5")
	hdr.Set("Authorization", "Bearer top-secret-jwt")
	hdr.Set("Cookie", "sid=abc")
	meta.SetClaim("transport.ws.http_headers", hdr)
	meta.SetClaim("custom.info", map[string]any{
		"ok":          "yes",
		"private_key": "raw-x25519-bytes",
		"secret_val":  schema.SecretString("never-leak"),
	})
	meta.SetClaim("auth.private_key", "MUST-NOT-LEAK")

	dto := BuildLinkMetaDTO(meta, []string{"custom.info", "auth.private_key"})
	if dto.EffectiveRemote.Value != "203.0.113.5:5555" {
		t.Fatalf("unexpected effective remote: %+v", dto.EffectiveRemote)
	}
	if len(dto.Observations) != 1 || !dto.Observations[0].Verified {
		t.Fatalf("expected only verified observation, got %+v", dto.Observations)
	}
	if dto.ImmediateRemote.Attributes["auth_token"] != "[REDACTED]" {
		t.Fatalf("expected attribute auth_token redacted, got %q", dto.ImmediateRemote.Attributes["auth_token"])
	}
	if _, exists := dto.Claims["auth.private_key"]; exists {
		t.Fatal("sensitive claim key auth.private_key should not be exported")
	}

	encoded, err := json.Marshal(dto)
	if err != nil {
		t.Fatalf("marshal dto: %v", err)
	}
	body := string(encoded)
	for _, secret := range []string{"super-secret", "top-secret-jwt", "sid=abc", "raw-x25519-bytes", "never-leak", "MUST-NOT-LEAK"} {
		if strings.Contains(body, secret) {
			t.Fatalf("leaked secret %q in serialized LinkMetaDTO: %s", secret, body)
		}
	}
}

type mockCaller func(ctx context.Context, method string, params any, out any) error

func (f mockCaller) Call(ctx context.Context, method string, params any, out any) error {
	return f(ctx, method, params, out)
}

type memRawStream struct {
	mu       sync.Mutex
	r        *bytes.Buffer
	w        *bytes.Buffer
	closed   bool
	deadline time.Time
}

func (s *memRawStream) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.r.Len() == 0 {
		return 0, io.EOF
	}
	return s.r.Read(p)
}
func (s *memRawStream) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}
func (s *memRawStream) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return nil
}
func (s *memRawStream) SetDeadline(t time.Time) error      { s.deadline = t; return nil }
func (s *memRawStream) SetReadDeadline(t time.Time) error  { s.deadline = t; return nil }
func (s *memRawStream) SetWriteDeadline(t time.Time) error { s.deadline = t; return nil }

type memRawLink struct {
	meta   *model.LinkMeta
	stream contract.RawStream
}

func (l *memRawLink) Meta() *model.LinkMeta         { return l.meta }
func (l *memRawLink) Stream() contract.RawStream    { return l.stream }
func (l *memRawLink) Packet() contract.FrameCarrier { return nil }
func (l *memRawLink) Close() error {
	if l.stream != nil {
		return l.stream.Close()
	}
	return nil
}

func TestDecorateLinkSecurityInvariantsAndPreamble(t *testing.T) {
	trustedPrefix := schema.CIDR(netip.MustParsePrefix("127.0.0.0/8"))

	// Case 1: Untrusted hop trying to claim Verified observation -> ErrUntrustedProxySource
	untrustedMeta := model.NewLinkMeta(
		model.DirectionInbound,
		"inb",
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:9000"},
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "198.51.100.77:5555"},
		model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream},
	)
	untrustedLink := &memRawLink{
		meta:   untrustedMeta,
		stream: &memRawStream{r: bytes.NewBufferString("HDR:1234PAYLOAD"), w: &bytes.Buffer{}},
	}
	caller := mockCaller(func(_ context.Context, method string, params any, out any) error {
		if method != MethodDecoratorDecorate {
			t.Fatalf("unexpected method %q", method)
		}
		res := out.(*DecorateResult)
		*res = DecorateResult{
			Allow: true,
			Observation: &ObservedEndpointInput{
				Endpoint:        model.EndpointDesc{Kind: model.EndpointKindIP, Value: "1.2.3.4:9999"},
				RequestVerified: true,
			},
		}
		return nil
	})
	_, err := DecorateLink(context.Background(), caller, untrustedLink, DecoratorAdapterOptions{
		PluginType:      "decorator.external_process",
		TrustedCIDRs:    schema.CIDRList{trustedPrefix},
		UntrustedAction: "reject",
	})
	if !errors.Is(err, contract.ErrUntrustedProxySource) {
		t.Fatalf("expected ErrUntrustedProxySource, got %v", err)
	}
	if untrustedMeta.EffectiveRemote().Value != "198.51.100.77:5555" {
		t.Fatalf("EffectiveRemote was mutated by untrusted hop: %+v", untrustedMeta.EffectiveRemote())
	}

	// Case 2: Trusted hop + stream preamble strip + prepend + write + claim prefixing
	trustedMeta := model.NewLinkMeta(
		model.DirectionInbound,
		"inb",
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:9000"},
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:5555"},
		model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream},
	)
	rawStream := &memRawStream{r: bytes.NewBufferString("HDR:1234PAYLOAD"), w: &bytes.Buffer{}}
	trustedLink := &memRawLink{meta: trustedMeta, stream: rawStream}
	caller2 := mockCaller(func(_ context.Context, _ string, params any, out any) error {
		dp := params.(DecorateParams)
		if string(dp.Preamble) != "HDR:1234" {
			t.Fatalf("unexpected peeked preamble: %q", string(dp.Preamble))
		}
		res := out.(*DecorateResult)
		*res = DecorateResult{
			Allow:           true,
			ConsumePreamble: 8,
			PrependInbound:  []byte("PRE:"),
			WritePreamble:   []byte("ACK\n"),
			Observation: &ObservedEndpointInput{
				Endpoint:        model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.9:4321"},
				RequestVerified: true,
				Note:            "parsed-hdr",
			},
			SetClaims: map[string]any{
				"client_tag":  "vip",
				"secret_pass": "drop-me",
			},
		}
		return nil
	})
	decLink, err := DecorateLink(context.Background(), caller2, trustedLink, DecoratorAdapterOptions{
		PluginType:      "decorator.external_process",
		TrustedCIDRs:    schema.CIDRList{trustedPrefix},
		UntrustedAction: "reject",
		PeekBytes:       8,
		PeekExact:       true,
	})
	if err != nil {
		t.Fatalf("DecorateLink trusted failed: %v", err)
	}
	if trustedMeta.EffectiveRemote().Value != "203.0.113.9:4321" {
		t.Fatalf("expected verified effective remote, got %+v", trustedMeta.EffectiveRemote())
	}
	if trustedMeta.ImmediateRemote().Value != "127.0.0.1:5555" {
		t.Fatalf("ImmediateRemote must be immutable, got %+v", trustedMeta.ImmediateRemote())
	}
	if v, ok := trustedMeta.Claim("decorator.external_process.client_tag"); !ok || v != "vip" {
		t.Fatalf("expected prefixed claim vip, got ok=%v v=%v", ok, v)
	}
	if _, ok := trustedMeta.Claim("decorator.external_process.secret_pass"); ok {
		t.Fatal("sensitive claim key should not have been set")
	}
	if rawStream.w.String() != "ACK\n" {
		t.Fatalf("expected WritePreamble ACK\\n, got %q", rawStream.w.String())
	}
	remaining, err := io.ReadAll(decLink.Stream())
	if err != nil {
		t.Fatalf("ReadAll decorated stream: %v", err)
	}
	if string(remaining) != "PRE:PAYLOAD" {
		t.Fatalf("expected PRE:PAYLOAD, got %q", string(remaining))
	}
}
