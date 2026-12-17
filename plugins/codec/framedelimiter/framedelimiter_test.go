package framedelimiter

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
	jv6 "github.com/santhosh-tekuri/jsonschema/v6"
)

// memMessageChannel implements a bidirectional in-memory reliable_message contract.Channel
// with accurate Buffer ownership, half-close (CloseWrite), and Reset code tracking.
type memMessageChannel struct {
	id   model.ChannelID
	spec contract.ChannelOpenSpec
	peer model.PeerIdentity

	peerSide *memMessageChannel

	mu          sync.Mutex
	cond        *sync.Cond
	inbox       []contract.Envelope
	remoteEOF   bool
	localClosed bool
	writeClosed bool
	resetCodes  []uint32
	sentProtos  []string
}

func newMemMessagePair(id model.ChannelID, spec contract.ChannelOpenSpec) (*memMessageChannel, *memMessageChannel) {
	a := &memMessageChannel{id: id, spec: spec}
	b := &memMessageChannel{id: id, spec: spec}
	a.cond = sync.NewCond(&a.mu)
	b.cond = sync.NewCond(&b.mu)
	a.peerSide = b
	b.peerSide = a
	return a, b
}

func (m *memMessageChannel) ID() model.ChannelID            { return m.id }
func (m *memMessageChannel) Spec() contract.ChannelOpenSpec { return m.spec }
func (m *memMessageChannel) Peer() model.PeerIdentity     { return m.peer }

func (m *memMessageChannel) SendEnvelope(ctx context.Context, env contract.Envelope) error {
	if err := ctx.Err(); err != nil {
		if env.Payload != nil {
			env.Payload.Release()
		}
		return err
	}
	m.mu.Lock()
	if m.localClosed || m.writeClosed {
		m.mu.Unlock()
		if env.Payload != nil {
			env.Payload.Release()
		}
		return contract.ErrClosed
	}
	m.sentProtos = append(m.sentProtos, env.Proto)
	m.mu.Unlock()

	p := m.peerSide
	p.mu.Lock()
	if p.localClosed || p.remoteEOF {
		p.mu.Unlock()
		if env.Payload != nil {
			env.Payload.Release()
		}
		return contract.ErrClosed
	}
	p.inbox = append(p.inbox, env)
	p.cond.Broadcast()
	p.mu.Unlock()
	return nil
}

func (m *memMessageChannel) RecvEnvelope(ctx context.Context) (contract.Envelope, error) {
	stop := context.AfterFunc(ctx, func() {
		m.mu.Lock()
		m.cond.Broadcast()
		m.mu.Unlock()
	})
	defer stop()

	m.mu.Lock()
	defer m.mu.Unlock()
	for len(m.inbox) == 0 {
		if m.localClosed {
			return contract.Envelope{}, contract.ErrClosed
		}
		if m.remoteEOF {
			return contract.Envelope{}, io.EOF
		}
		if err := ctx.Err(); err != nil {
			return contract.Envelope{}, err
		}
		m.cond.Wait()
	}
	env := m.inbox[0]
	m.inbox[0] = contract.Envelope{}
	m.inbox = m.inbox[1:]
	return env, nil
}

func (m *memMessageChannel) AsStream() (contract.HalfClosableStream, error) {
	if m.spec.Delivery == model.DeliveryUnreliableMessage {
		return nil, contract.ErrStreamNotSupported
	}
	return &memMessageStream{ch: m}, nil
}

func (m *memMessageChannel) Reset(code uint32) error {
	m.mu.Lock()
	m.resetCodes = append(m.resetCodes, code)
	m.mu.Unlock()
	m.closeLocalAndPeer()
	return nil
}

func (m *memMessageChannel) Close() error {
	m.closeLocalAndPeer()
	return nil
}

func (m *memMessageChannel) closeLocalAndPeer() {
	m.mu.Lock()
	m.localClosed = true
	m.writeClosed = true
	for i := range m.inbox {
		if m.inbox[i].Payload != nil {
			m.inbox[i].Payload.Release()
			m.inbox[i].Payload = nil
		}
	}
	m.inbox = nil
	m.cond.Broadcast()
	m.mu.Unlock()

	p := m.peerSide
	p.mu.Lock()
	p.remoteEOF = true
	p.cond.Broadcast()
	p.mu.Unlock()
}

func (m *memMessageChannel) closeWrite() error {
	m.mu.Lock()
	m.writeClosed = true
	m.mu.Unlock()

	p := m.peerSide
	p.mu.Lock()
	p.remoteEOF = true
	p.cond.Broadcast()
	p.mu.Unlock()
	return nil
}

func (m *memMessageChannel) getResetCodes() []uint32 {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]uint32, len(m.resetCodes))
	copy(out, m.resetCodes)
	return out
}

func (m *memMessageChannel) getSentProtos() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.sentProtos))
	copy(out, m.sentProtos)
	return out
}

type memMessageStream struct {
	ch *memMessageChannel
}

func (s *memMessageStream) Read([]byte) (int, error)  { return 0, contract.ErrNotSupported }
func (s *memMessageStream) Write([]byte) (int, error) { return 0, contract.ErrNotSupported }
func (s *memMessageStream) CloseWrite() error         { return s.ch.closeWrite() }
func (s *memMessageStream) Close() error              { return s.ch.Close() }

func newProvisionedCodec(t *testing.T, framing string, maxBytes int) *Plugin {
	t.Helper()
	p := New()
	cfg := NewConfig()
	cfg.ExternalFraming = framing
	if maxBytes != 0 {
		cfg.MaxFrameBytes = maxBytes
	}
	if err := p.Provision(contract.ProvisionContext{}, cfg); err != nil {
		t.Fatalf("Provision(%q, %d): %v", framing, maxBytes, err)
	}
	return p
}

func TestRegistrationDescriptorAndValidation(t *testing.T) {
	spec, ok := registry.Default().Lookup(PluginType)
	if !ok {
		t.Fatalf("%s not registered in default registry", PluginType)
	}
	if spec.Category != contract.CategoryCodec {
		t.Fatalf("expected CategoryCodec, got %q", spec.Category)
	}
	if spec.SlotDefault {
		t.Fatalf("codec.frame_delimiter must not set SlotDefault")
	}

	defCfg, ok := spec.NewConfig().(*Config)
	if !ok {
		t.Fatalf("NewConfig did not return *Config")
	}
	if defCfg.MaxFrameBytes != 32768 {
		t.Fatalf("expected default max_frame_bytes=32768, got %d", defCfg.MaxFrameBytes)
	}

	p := New()
	if p.Type() != PluginType {
		t.Fatalf("unexpected Type(): %q", p.Type())
	}
	desc := p.Descriptor()
	if desc.ExternalProto != model.ProtoRawBytes || desc.InternalProto != InternalProto || desc.RequiredDelivery != model.DeliveryReliableMessage {
		t.Fatalf("unexpected Descriptor: %+v", desc)
	}

	// Config validation failures
	for _, tc := range []Config{
		{ExternalFraming: "", MaxFrameBytes: 32768},
		{ExternalFraming: "invalid", MaxFrameBytes: 32768},
		{ExternalFraming: FramingLineLF, MaxFrameBytes: 63},
		{ExternalFraming: FramingU16BELen, MaxFrameBytes: 1048577},
	} {
		if err := tc.Validate(); err == nil {
			t.Fatalf("expected Validate() error for %+v", tc)
		}
	}
	for _, tc := range []Config{
		{ExternalFraming: FramingLineLF, MaxFrameBytes: 64},
		{ExternalFraming: FramingU16BELen, MaxFrameBytes: 32768},
		{ExternalFraming: FramingU32BELen, MaxFrameBytes: 1048576},
	} {
		if err := tc.Validate(); err != nil {
			t.Fatalf("unexpected Validate() error for %+v: %v", tc, err)
		}
	}
}

func TestFrameDelimiterDraft202012Schema(t *testing.T) {
	spec, ok := registry.Default().Lookup(PluginType)
	if !ok {
		t.Fatalf("%s not registered", PluginType)
	}
	bundle, err := schema.GenerateSchemas(&config.RootConfig{}, []schema.PluginSchemaInput{
		{
			Type:         spec.Type,
			Category:     string(spec.Category),
			Summary:      spec.Summary,
			ConfigSample: spec.NewConfig(),
		},
	})
	if err != nil {
		t.Fatalf("GenerateSchemas: %v", err)
	}
	compiled, err := schema.CompileAndValidateDraft202012(bundle.Strict)
	if err != nil {
		t.Fatalf("CompileAndValidateDraft202012: %v", err)
	}

	validateCfg := func(cfg any) error {
		doc := map[string]any{
			"schema_version": "cwm.config/v1",
			"kind":           "profile",
			"networks": []any{
				map[string]any{
					"id":   "net1",
					"auth": map[string]any{"type": "auth.mock", "config": map[string]any{}},
					"services": []any{
						map[string]any{
							"id":      "svc1",
							"service": map[string]any{"type": "service.mock", "config": map[string]any{}},
							"codecs": []any{
								map[string]any{
									"type":   PluginType,
									"config": cfg,
								},
							},
						},
					},
				},
			},
		}
		inst, err := jv6.UnmarshalJSON(bytes.NewReader(mustJSON(t, doc)))
		if err != nil {
			t.Fatalf("UnmarshalJSON: %v", err)
		}
		return compiled.Validate(inst)
	}

	for _, framing := range []string{FramingLineLF, FramingU16BELen, FramingU32BELen} {
		if err := validateCfg(map[string]any{"external_framing": framing}); err != nil {
			t.Fatalf("valid framing %q failed schema: %v", framing, err)
		}
	}
	if err := validateCfg(map[string]any{"external_framing": FramingLineLF, "max_frame_bytes": 64}); err != nil {
		t.Fatalf("valid min max_frame_bytes failed: %v", err)
	}
	if err := validateCfg(map[string]any{"external_framing": FramingU32BELen, "max_frame_bytes": 1048576}); err != nil {
		t.Fatalf("valid max max_frame_bytes failed: %v", err)
	}

	// Invalid cases
	for name, bad := range map[string]any{
		"missing_external_framing": map[string]any{"max_frame_bytes": 1024},
		"invalid_enum":             map[string]any{"external_framing": "line_crlf"},
		"below_min":                map[string]any{"external_framing": FramingLineLF, "max_frame_bytes": 63},
		"above_max":                map[string]any{"external_framing": FramingLineLF, "max_frame_bytes": 1048577},
		"unknown_field":            map[string]any{"external_framing": FramingLineLF, "extra": 1},
	} {
		if err := validateCfg(bad); err == nil {
			t.Fatalf("case %s unexpectedly passed schema validation", name)
		}
	}
}

func encodeFrame(framing string, payload []byte) []byte {
	switch framing {
	case FramingLineLF:
		out := make([]byte, len(payload)+1)
		copy(out, payload)
		out[len(payload)] = '\n'
		return out
	case FramingU16BELen:
		out := make([]byte, 2+len(payload))
		binary.BigEndian.PutUint16(out[:2], uint16(len(payload)))
		copy(out[2:], payload)
		return out
	case FramingU32BELen:
		out := make([]byte, 4+len(payload))
		binary.BigEndian.PutUint32(out[:4], uint32(len(payload)))
		copy(out[4:], payload)
		return out
	default:
		panic(framing)
	}
}

func TestCrossFramingTranslationAndChunkedIO(t *testing.T) {
	pairs := [][2]string{
		{FramingLineLF, FramingU32BELen},
		{FramingU16BELen, FramingLineLF},
		{FramingU16BELen, FramingU32BELen},
	}
	msgs := [][]byte{
		[]byte("hello"),
		[]byte(""),
		[]byte("second message with spaces and 1234567890"),
		bytes.Repeat([]byte("X"), 512),
	}

	for _, pair := range pairs {
		consumerFraming, providerFraming := pair[0], pair[1]
		t.Run(consumerFraming+"_to_"+providerFraming, func(t *testing.T) {
			rawC, rawP := newMemMessagePair(3, contract.ChannelOpenSpec{
				ServiceID:    "svc",
				Delivery:     model.DeliveryReliableMessage,
				PayloadProto: InternalProto,
			})
			cCodec := newProvisionedCodec(t, consumerFraming, 32768)
			pCodec := newProvisionedCodec(t, providerFraming, 32768)

			cCh, err := cCodec.WrapChannel(context.Background(), rawC, contract.CodecSideConsumer)
			if err != nil {
				t.Fatalf("WrapChannel consumer: %v", err)
			}
			pCh, err := pCodec.WrapChannel(context.Background(), rawP, contract.CodecSideProvider)
			if err != nil {
				t.Fatalf("WrapChannel provider: %v", err)
			}
			defer cCh.Close()
			defer pCh.Close()

			cStream, err := cCh.AsStream()
			if err != nil {
				t.Fatalf("consumer AsStream: %v", err)
			}
			pStream, err := pCh.AsStream()
			if err != nil {
				t.Fatalf("provider AsStream: %v", err)
			}

			var wireFromC bytes.Buffer
			var expectedOnP bytes.Buffer
			for _, m := range msgs {
				wireFromC.Write(encodeFrame(consumerFraming, m))
				expectedOnP.Write(encodeFrame(providerFraming, m))
			}

			var wireFromP bytes.Buffer
			var expectedOnC bytes.Buffer
			for i := len(msgs) - 1; i >= 0; i-- {
				wireFromP.Write(encodeFrame(providerFraming, msgs[i]))
				expectedOnC.Write(encodeFrame(consumerFraming, msgs[i]))
			}

			var wg sync.WaitGroup
			// Consumer writes 1 byte at a time (partial writes across frames & headers)
			wg.Add(1)
			go func() {
				defer wg.Done()
				b := wireFromC.Bytes()
				for i := 0; i < len(b); i++ {
					if _, err := cStream.Write(b[i : i+1]); err != nil {
						t.Errorf("cStream.Write byte %d: %v", i, err)
						return
					}
				}
				if err := cStream.CloseWrite(); err != nil {
					t.Errorf("cStream.CloseWrite: %v", err)
				}
			}()

			// Provider reads with small 3-byte buffer (partial reads across frames), then replies & CloseWrites
			var gotOnP bytes.Buffer
			buf := make([]byte, 3)
			for {
				n, err := pStream.Read(buf)
				if n > 0 {
					gotOnP.Write(buf[:n])
				}
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatalf("pStream.Read: %v", err)
				}
			}
			wg.Wait()

			if !bytes.Equal(gotOnP.Bytes(), expectedOnP.Bytes()) {
				t.Fatalf("provider received mismatch:\ngot  %x\nwant %x", gotOnP.Bytes(), expectedOnP.Bytes())
			}

			// Verify internal envelopes used InternalProto
			for _, proto := range rawC.getSentProtos() {
				if proto != InternalProto {
					t.Fatalf("expected internal proto %q, got %q", InternalProto, proto)
				}
			}

			// Reverse direction: provider writes in one big batch, consumer reads 1 byte at a time
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := pStream.Write(wireFromP.Bytes()); err != nil {
					t.Errorf("pStream.Write: %v", err)
					return
				}
				if err := pStream.CloseWrite(); err != nil {
					t.Errorf("pStream.CloseWrite: %v", err)
				}
			}()

			var gotOnC bytes.Buffer
			one := make([]byte, 1)
			for {
				n, err := cStream.Read(one)
				if n > 0 {
					gotOnC.Write(one[:n])
				}
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatalf("cStream.Read: %v", err)
				}
			}
			wg.Wait()

			if !bytes.Equal(gotOnC.Bytes(), expectedOnC.Bytes()) {
				t.Fatalf("consumer received mismatch:\ngot  %x\nwant %x", gotOnC.Bytes(), expectedOnC.Bytes())
			}
		})
	}
}

func TestMaxFrameBytesResetCode3(t *testing.T) {
	t.Run("write_line_lf_exceeds_without_newline", func(t *testing.T) {
		rawC, rawP := newMemMessagePair(3, contract.ChannelOpenSpec{Delivery: model.DeliveryReliableMessage})
		defer rawP.Close()
		codec := newProvisionedCodec(t, FramingLineLF, 64)
		ch, _ := codec.WrapChannel(context.Background(), rawC, contract.CodecSideConsumer)
		st, _ := ch.AsStream()

		_, err := st.Write(bytes.Repeat([]byte("a"), 65))
		if !errors.Is(err, contract.ErrFrameTooLarge) {
			t.Fatalf("expected ErrFrameTooLarge, got %v", err)
		}
		codes := rawC.getResetCodes()
		if len(codes) != 1 || codes[0] != 3 {
			t.Fatalf("expected inner.Reset(3), got %v", codes)
		}
	})

	t.Run("write_line_lf_exceeds_with_newline", func(t *testing.T) {
		rawC, rawP := newMemMessagePair(3, contract.ChannelOpenSpec{Delivery: model.DeliveryReliableMessage})
		defer rawP.Close()
		codec := newProvisionedCodec(t, FramingLineLF, 64)
		ch, _ := codec.WrapChannel(context.Background(), rawC, contract.CodecSideConsumer)
		st, _ := ch.AsStream()

		payload := append(bytes.Repeat([]byte("a"), 65), '\n')
		_, err := st.Write(payload)
		if !errors.Is(err, contract.ErrFrameTooLarge) {
			t.Fatalf("expected ErrFrameTooLarge, got %v", err)
		}
		codes := rawC.getResetCodes()
		if len(codes) != 1 || codes[0] != 3 {
			t.Fatalf("expected inner.Reset(3), got %v", codes)
		}
	})

	t.Run("write_u16be_exceeds_on_header", func(t *testing.T) {
		rawC, rawP := newMemMessagePair(3, contract.ChannelOpenSpec{Delivery: model.DeliveryReliableMessage})
		defer rawP.Close()
		codec := newProvisionedCodec(t, FramingU16BELen, 64)
		ch, _ := codec.WrapChannel(context.Background(), rawC, contract.CodecSideConsumer)
		st, _ := ch.AsStream()

		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], 65)
		_, err := st.Write(hdr[:])
		if !errors.Is(err, contract.ErrFrameTooLarge) {
			t.Fatalf("expected ErrFrameTooLarge, got %v", err)
		}
		codes := rawC.getResetCodes()
		if len(codes) != 1 || codes[0] != 3 {
			t.Fatalf("expected inner.Reset(3), got %v", codes)
		}
	})

	t.Run("write_u32be_exceeds_on_header", func(t *testing.T) {
		rawC, rawP := newMemMessagePair(3, contract.ChannelOpenSpec{Delivery: model.DeliveryReliableMessage})
		defer rawP.Close()
		codec := newProvisionedCodec(t, FramingU32BELen, 64)
		ch, _ := codec.WrapChannel(context.Background(), rawC, contract.CodecSideConsumer)
		st, _ := ch.AsStream()

		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], 0x7fffffff)
		_, err := st.Write(hdr[:])
		if !errors.Is(err, contract.ErrFrameTooLarge) {
			t.Fatalf("expected ErrFrameTooLarge, got %v", err)
		}
		codes := rawC.getResetCodes()
		if len(codes) != 1 || codes[0] != 3 {
			t.Fatalf("expected inner.Reset(3), got %v", codes)
		}
	})

	t.Run("read_envelope_exceeds_max_frame_bytes", func(t *testing.T) {
		rawC, rawP := newMemMessagePair(3, contract.ChannelOpenSpec{Delivery: model.DeliveryReliableMessage})
		defer rawC.Close()
		codec := newProvisionedCodec(t, FramingU32BELen, 64)
		ch, _ := codec.WrapChannel(context.Background(), rawP, contract.CodecSideProvider)
		st, _ := ch.AsStream()

		oversized := model.AcquireBuffer(65)
		if err := rawC.SendEnvelope(context.Background(), contract.Envelope{
			Proto:   InternalProto,
			Payload: oversized,
		}); err != nil {
			t.Fatalf("SendEnvelope: %v", err)
		}

		buf := make([]byte, 128)
		_, err := st.Read(buf)
		if !errors.Is(err, contract.ErrFrameTooLarge) {
			t.Fatalf("expected ErrFrameTooLarge, got %v", err)
		}
		codes := rawP.getResetCodes()
		if len(codes) != 1 || codes[0] != 3 {
			t.Fatalf("expected inner.Reset(3), got %v", codes)
		}
	})

	t.Run("read_envelope_exceeds_u16be_65535", func(t *testing.T) {
		rawC, rawP := newMemMessagePair(3, contract.ChannelOpenSpec{Delivery: model.DeliveryReliableMessage})
		defer rawC.Close()
		codec := newProvisionedCodec(t, FramingU16BELen, 131072)
		ch, _ := codec.WrapChannel(context.Background(), rawP, contract.CodecSideProvider)
		st, _ := ch.AsStream()

		oversized := model.AcquireBuffer(65536)
		if err := rawC.SendEnvelope(context.Background(), contract.Envelope{
			Proto:   InternalProto,
			Payload: oversized,
		}); err != nil {
			t.Fatalf("SendEnvelope: %v", err)
		}

		buf := make([]byte, 128)
		_, err := st.Read(buf)
		if !errors.Is(err, contract.ErrFrameTooLarge) {
			t.Fatalf("expected ErrFrameTooLarge, got %v", err)
		}
		codes := rawP.getResetCodes()
		if len(codes) != 1 || codes[0] != 3 {
			t.Fatalf("expected inner.Reset(3), got %v", codes)
		}
	})
}

func TestCloseWriteWithTrailingPartialBytesResetCode2(t *testing.T) {
	for _, tc := range []struct {
		name    string
		framing string
		partial []byte
	}{
		{"line_lf_partial", FramingLineLF, []byte("unterminated")},
		{"u16be_partial_hdr", FramingU16BELen, []byte{0x00}},
		{"u16be_partial_body", FramingU16BELen, []byte{0x00, 0x05, 'a', 'b'}},
		{"u32be_partial_hdr", FramingU32BELen, []byte{0x00, 0x00, 0x00}},
		{"u32be_partial_body", FramingU32BELen, []byte{0x00, 0x00, 0x00, 0x04, 'x'}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rawC, rawP := newMemMessagePair(5, contract.ChannelOpenSpec{Delivery: model.DeliveryReliableMessage})
			defer rawP.Close()
			codec := newProvisionedCodec(t, tc.framing, 1024)
			ch, err := codec.WrapChannel(context.Background(), rawC, contract.CodecSideConsumer)
			if err != nil {
				t.Fatalf("WrapChannel: %v", err)
			}
			st, err := ch.AsStream()
			if err != nil {
				t.Fatalf("AsStream: %v", err)
			}

			// First write a complete frame, then partial trailing bytes.
			if _, err := st.Write(encodeFrame(tc.framing, []byte("ok"))); err != nil {
				t.Fatalf("Write complete frame: %v", err)
			}
			if _, err := st.Write(tc.partial); err != nil {
				t.Fatalf("Write partial bytes: %v", err)
			}
			if err := st.CloseWrite(); err == nil {
				t.Fatalf("expected CloseWrite error on trailing partial bytes")
			}
			codes := rawC.getResetCodes()
			if len(codes) != 1 || codes[0] != 2 {
				t.Fatalf("expected inner.Reset(2), got %v", codes)
			}
		})
	}
}

func TestChannelDelegationAndUnreliableError(t *testing.T) {
	rawC, rawP := newMemMessagePair(7, contract.ChannelOpenSpec{
		TargetNode:   "n_peer",
		ServiceID:    "svc",
		Delivery:     model.DeliveryReliableMessage,
		PayloadProto: InternalProto,
	})
	defer rawC.Close()
	defer rawP.Close()

	codec := newProvisionedCodec(t, FramingLineLF, 1024)
	ch, err := codec.WrapChannel(context.Background(), rawC, contract.CodecSideConsumer)
	if err != nil {
		t.Fatalf("WrapChannel: %v", err)
	}
	if ch.ID() != 7 || ch.Spec().ServiceID != "svc" {
		t.Fatalf("metadata delegation mismatch: id=%d spec=%+v", ch.ID(), ch.Spec())
	}

	// SendEnvelope / RecvEnvelope pass-through
	b := model.AcquireBuffer(4)
	copy(b.Bytes(), "ping")
	if err := ch.SendEnvelope(context.Background(), contract.Envelope{Proto: InternalProto, Payload: b}); err != nil {
		t.Fatalf("SendEnvelope: %v", err)
	}
	env, err := rawP.RecvEnvelope(context.Background())
	if err != nil {
		t.Fatalf("RecvEnvelope: %v", err)
	}
	if string(env.Payload.Bytes()) != "ping" {
		t.Fatalf("unexpected payload %q", env.Payload.Bytes())
	}
	env.Payload.Release()

	// Unreliable channel AsStream returns ErrStreamNotSupported
	unrel, unrelPeer := newMemMessagePair(9, contract.ChannelOpenSpec{
		Delivery: model.DeliveryUnreliableMessage,
	})
	defer unrel.Close()
	defer unrelPeer.Close()
	uCh, err := codec.WrapChannel(context.Background(), unrel, contract.CodecSideConsumer)
	if err != nil {
		t.Fatalf("WrapChannel unreliable: %v", err)
	}
	if _, err := uCh.AsStream(); !errors.Is(err, contract.ErrStreamNotSupported) {
		t.Fatalf("expected ErrStreamNotSupported, got %v", err)
	}
}

func TestConcurrencyAndCloseSafety(t *testing.T) {
	rawC, rawP := newMemMessagePair(11, contract.ChannelOpenSpec{
		Delivery:     model.DeliveryReliableMessage,
		PayloadProto: InternalProto,
	})
	cCodec := newProvisionedCodec(t, FramingU32BELen, 4096)
	pCodec := newProvisionedCodec(t, FramingLineLF, 4096)

	cCh, err := cCodec.WrapChannel(context.Background(), rawC, contract.CodecSideConsumer)
	if err != nil {
		t.Fatalf("WrapChannel c: %v", err)
	}
	pCh, err := pCodec.WrapChannel(context.Background(), rawP, contract.CodecSideProvider)
	if err != nil {
		t.Fatalf("WrapChannel p: %v", err)
	}

	cStream, _ := cCh.AsStream()
	pStream, _ := pCh.AsStream()

	var wg sync.WaitGroup
	var stopFlag atomic.Bool

	// Writer goroutine on consumer
	wg.Add(1)
	go func() {
		defer wg.Done()
		msg := encodeFrame(FramingU32BELen, []byte("concurrent-frame"))
		for i := 0; i < 200 && !stopFlag.Load(); i++ {
			if _, err := cStream.Write(msg); err != nil {
				return
			}
		}
	}()

	// Reader goroutine on provider (reading small chunks, holding partial readBuf intermittently)
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 5)
		for !stopFlag.Load() {
			if _, err := pStream.Read(buf); err != nil {
				return
			}
		}
	}()

	// Concurrent Close after a short run
	time.Sleep(10 * time.Millisecond)
	stopFlag.Store(true)
	_ = cStream.Close()
	_ = pStream.Close()
	wg.Wait()
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal JSON: %v", err)
	}
	return out
}
