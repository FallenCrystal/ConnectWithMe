package framedelimiter

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

func isBufferReleased(b *model.Buffer) (released bool) {
	if b == nil {
		return true
	}
	defer func() {
		if recover() != nil {
			released = true
		}
	}()
	b.Retain()
	b.Release()
	return false
}

func TestChallenger_Codec_U16BELen65536Boundary(t *testing.T) {
	p := New()
	if err := p.Provision(contract.ProvisionContext{}, &Config{
		ExternalFraming: FramingU16BELen,
		MaxFrameBytes:   MaxMaxFrameBytes, // 1 MiB (> 65535)
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	// 65535-byte inbound envelope must succeed on u16be_len Read.
	a1, b1 := newMemMessagePair(1, contract.ChannelOpenSpec{Delivery: model.DeliveryReliableMessage, PayloadProto: InternalProto})
	defer a1.Close()
	defer b1.Close()

	ch1, err := p.WrapChannel(context.Background(), b1, contract.CodecSideProvider)
	if err != nil {
		t.Fatal(err)
	}
	st1, err := ch1.AsStream()
	if err != nil {
		t.Fatal(err)
	}

	okPayload := bytes.Repeat([]byte("A"), 65535)
	okBuf := model.AcquireBuffer(len(okPayload))
	copy(okBuf.Bytes(), okPayload)
	if err := a1.SendEnvelope(context.Background(), contract.Envelope{Proto: InternalProto, Payload: okBuf}); err != nil {
		t.Fatal(err)
	}
	_ = a1.closeWrite()

	got, err := io.ReadAll(st1)
	if err != nil {
		t.Fatalf("ReadAll 65535B: %v", err)
	}
	if len(got) != 2+65535 || binary.BigEndian.Uint16(got[:2]) != 65535 || !bytes.Equal(got[2:], okPayload) {
		t.Fatalf("unexpected 65535B u16be_len output len=%d", len(got))
	}

	// 65536-byte inbound envelope MUST fail with ErrFrameTooLarge and Reset(3), NOT truncate uint16(65536)==0!
	a2, b2 := newMemMessagePair(3, contract.ChannelOpenSpec{Delivery: model.DeliveryReliableMessage, PayloadProto: InternalProto})
	defer a2.Close()
	defer b2.Close()

	ch2, err := p.WrapChannel(context.Background(), b2, contract.CodecSideProvider)
	if err != nil {
		t.Fatal(err)
	}
	st2, err := ch2.AsStream()
	if err != nil {
		t.Fatal(err)
	}

	badBuf := model.AcquireBuffer(65536)
	for i := range badBuf.Bytes() {
		badBuf.Bytes()[i] = 'B'
	}
	if err := a2.SendEnvelope(context.Background(), contract.Envelope{Proto: InternalProto, Payload: badBuf}); err != nil {
		t.Fatal(err)
	}

	tmp := make([]byte, 128)
	_, err = st2.Read(tmp)
	if !errors.Is(err, contract.ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge for 65536B frame on u16be_len, got %v", err)
	}
	if !isBufferReleased(badBuf) {
		t.Fatal("65536B rejected buffer was NOT released")
	}
	b2.mu.Lock()
	codes := append([]uint32(nil), b2.resetCodes...)
	b2.mu.Unlock()
	if len(codes) == 0 || codes[0] != 3 {
		t.Fatalf("expected Reset(3) on 65536B u16be_len frame, got %v", codes)
	}
}

func TestChallenger_Codec_MaxFrameBytesExactBoundaryWriteAndRead(t *testing.T) {
	const N = 64

	encodeExternal := func(framing string, payload []byte) []byte {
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

	for _, framing := range []string{FramingLineLF, FramingU16BELen, FramingU32BELen} {
		t.Run(framing, func(t *testing.T) {
			p := New()
			if err := p.Provision(contract.ProvisionContext{}, &Config{
				ExternalFraming: framing,
				MaxFrameBytes:   N,
			}); err != nil {
				t.Fatal(err)
			}

			// 1. Write N bytes -> succeeds
			a1, b1 := newMemMessagePair(1, contract.ChannelOpenSpec{Delivery: model.DeliveryReliableMessage, PayloadProto: InternalProto})
			ch1, _ := p.WrapChannel(context.Background(), a1, contract.CodecSideConsumer)
			st1, _ := ch1.AsStream()
			exact := bytes.Repeat([]byte("x"), N)
			if _, err := st1.Write(encodeExternal(framing, exact)); err != nil {
				t.Fatalf("Write N=%d failed: %v", N, err)
			}
			env, err := b1.RecvEnvelope(context.Background())
			if err != nil {
				t.Fatalf("RecvEnvelope N=%d: %v", N, err)
			}
			if env.Payload.Len() != N {
				t.Fatalf("expected payload len %d, got %d", N, env.Payload.Len())
			}
			env.Payload.Release()
			_ = ch1.Close()
			_ = b1.Close()

			// 2. Write N+1 bytes -> ErrFrameTooLarge + Reset(3)
			a2, b2 := newMemMessagePair(3, contract.ChannelOpenSpec{Delivery: model.DeliveryReliableMessage, PayloadProto: InternalProto})
			ch2, _ := p.WrapChannel(context.Background(), a2, contract.CodecSideConsumer)
			st2, _ := ch2.AsStream()
			over := bytes.Repeat([]byte("y"), N+1)
			if _, err := st2.Write(encodeExternal(framing, over)); !errors.Is(err, contract.ErrFrameTooLarge) {
				t.Fatalf("expected ErrFrameTooLarge on Write N+1, got %v", err)
			}
			a2.mu.Lock()
			wCodes := append([]uint32(nil), a2.resetCodes...)
			a2.mu.Unlock()
			if len(wCodes) == 0 || wCodes[0] != 3 {
				t.Fatalf("expected Reset(3) on Write N+1, got %v", wCodes)
			}
			_ = ch2.Close()
			_ = b2.Close()

			// 3. Read N bytes -> succeeds
			a3, b3 := newMemMessagePair(5, contract.ChannelOpenSpec{Delivery: model.DeliveryReliableMessage, PayloadProto: InternalProto})
			ch3, _ := p.WrapChannel(context.Background(), b3, contract.CodecSideProvider)
			st3, _ := ch3.AsStream()
			bufN := model.AcquireBuffer(N)
			copy(bufN.Bytes(), exact)
			_ = a3.SendEnvelope(context.Background(), contract.Envelope{Proto: InternalProto, Payload: bufN})
			_ = a3.closeWrite()
			got3, err := io.ReadAll(st3)
			if err != nil {
				t.Fatalf("ReadAll N=%d: %v", N, err)
			}
			if !bytes.Equal(got3, encodeExternal(framing, exact)) {
				t.Fatalf("unexpected encoded Read N=%d", N)
			}
			_ = ch3.Close()
			_ = a3.Close()

			// 4. Read N+1 bytes -> ErrFrameTooLarge + Reset(3)
			a4, b4 := newMemMessagePair(7, contract.ChannelOpenSpec{Delivery: model.DeliveryReliableMessage, PayloadProto: InternalProto})
			ch4, _ := p.WrapChannel(context.Background(), b4, contract.CodecSideProvider)
			st4, _ := ch4.AsStream()
			bufOver := model.AcquireBuffer(N + 1)
			copy(bufOver.Bytes(), over)
			_ = a4.SendEnvelope(context.Background(), contract.Envelope{Proto: InternalProto, Payload: bufOver})
			tmp := make([]byte, 256)
			if _, err := st4.Read(tmp); !errors.Is(err, contract.ErrFrameTooLarge) {
				t.Fatalf("expected ErrFrameTooLarge on Read N+1, got %v", err)
			}
			if !isBufferReleased(bufOver) {
				t.Fatal("over-limit read buffer was NOT released")
			}
			b4.mu.Lock()
			rCodes := append([]uint32(nil), b4.resetCodes...)
			b4.mu.Unlock()
			if len(rCodes) == 0 || rCodes[0] != 3 {
				t.Fatalf("expected Reset(3) on Read N+1, got %v", rCodes)
			}
			_ = ch4.Close()
			_ = a4.Close()
		})
	}
}

func TestChallenger_Codec_CloseWriteTrailingPartialBytesReset2(t *testing.T) {
	partials := []struct {
		framing string
		partial []byte
	}{
		{FramingLineLF, []byte("incomplete-line")},
		{FramingU16BELen, []byte{0x00}},                  // truncated length header
		{FramingU16BELen, []byte{0x00, 0x05, 'a', 'b'}}, // truncated body
		{FramingU32BELen, []byte{0x00, 0x00, 0x01}},     // truncated length header
		{FramingU32BELen, []byte{0x00, 0x00, 0x00, 0x04, 'x'}},
	}

	for _, tc := range partials {
		p := New()
		_ = p.Provision(contract.ProvisionContext{}, &Config{ExternalFraming: tc.framing, MaxFrameBytes: 1024})
		a, b := newMemMessagePair(1, contract.ChannelOpenSpec{Delivery: model.DeliveryReliableMessage, PayloadProto: InternalProto})
		ch, _ := p.WrapChannel(context.Background(), a, contract.CodecSideConsumer)
		st, _ := ch.AsStream()

		if _, err := st.Write(tc.partial); err != nil {
			t.Fatalf("%s Write partial: %v", tc.framing, err)
		}
		if err := st.CloseWrite(); err == nil {
			t.Fatalf("%s expected error on CloseWrite with trailing partial bytes", tc.framing)
		}
		a.mu.Lock()
		codes := append([]uint32(nil), a.resetCodes...)
		a.mu.Unlock()
		if len(codes) == 0 || codes[0] != 2 {
			t.Fatalf("%s expected Reset(2) on CloseWrite partial bytes, got %v", tc.framing, codes)
		}
		_ = ch.Close()
		_ = b.Close()
	}
}

type codecLeakMarker struct {
	pad [32]byte
}

//go:noinline
func attachCleanupMarker(b *model.Buffer) *atomic.Bool {
	var cleaned atomic.Bool
	marker := new(codecLeakMarker)
	runtime.AddCleanup(marker, func(done *atomic.Bool) {
		done.Store(true)
	}, &cleaned)
	b.SetOrigin(marker)
	return &cleaned
}

func TestChallenger_Codec_OneByteReadsAndWritesAndBufferLeakCheck(t *testing.T) {
	for _, framing := range []string{FramingLineLF, FramingU16BELen, FramingU32BELen} {
		t.Run(framing, func(t *testing.T) {
			p := New()
			_ = p.Provision(contract.ProvisionContext{}, &Config{ExternalFraming: framing, MaxFrameBytes: 1024})

			a, b := newMemMessagePair(1, contract.ChannelOpenSpec{Delivery: model.DeliveryReliableMessage, PayloadProto: InternalProto})
			defer a.Close()
			defer b.Close()

			chIn, _ := p.WrapChannel(context.Background(), a, contract.CodecSideConsumer)
			chOut, _ := p.WrapChannel(context.Background(), b, contract.CodecSideProvider)
			stIn, _ := chIn.AsStream()
			stOut, _ := chOut.AsStream()

			var wire bytes.Buffer
			msgs := [][]byte{[]byte("alpha"), []byte(""), []byte("beta-gamma-12345")}
			for _, m := range msgs {
				switch framing {
				case FramingLineLF:
					wire.Write(m)
					wire.WriteByte('\n')
				case FramingU16BELen:
					var h [2]byte
					binary.BigEndian.PutUint16(h[:], uint16(len(m)))
					wire.Write(h[:])
					wire.Write(m)
				case FramingU32BELen:
					var h [4]byte
					binary.BigEndian.PutUint32(h[:], uint32(len(m)))
					wire.Write(h[:])
					wire.Write(m)
				}
			}

			want := wire.Bytes()
			// Write 1 byte at a time
			for i := 0; i < len(want); i++ {
				n, err := stIn.Write(want[i : i+1])
				if err != nil || n != 1 {
					t.Fatalf("1-byte Write[%d]: n=%d err=%v", i, n, err)
				}
			}
			if err := stIn.CloseWrite(); err != nil {
				t.Fatalf("CloseWrite: %v", err)
			}

			// Read 1 byte at a time
			var got []byte
			one := make([]byte, 1)
			for {
				n, err := stOut.Read(one)
				if n == 1 {
					got = append(got, one[0])
				}
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatalf("1-byte Read: %v", err)
				}
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("1-byte roundtrip mismatch: got %x want %x", got, want)
			}
		})
	}

	// Buffer leak probe using runtime.AddCleanup on Origin marker when Close() interrupts partial Read.
	p := New()
	_ = p.Provision(contract.ProvisionContext{}, &Config{ExternalFraming: FramingU32BELen, MaxFrameBytes: 4096})
	a, b := newMemMessagePair(9, contract.ChannelOpenSpec{Delivery: model.DeliveryReliableMessage, PayloadProto: InternalProto})
	ch, _ := p.WrapChannel(context.Background(), b, contract.CodecSideProvider)
	st, _ := ch.AsStream()

	buf := model.AcquireBuffer(100)
	for i := range buf.Bytes() {
		buf.Bytes()[i] = byte(i)
	}
	cleaned := attachCleanupMarker(buf)

	if err := a.SendEnvelope(context.Background(), contract.Envelope{Proto: InternalProto, Payload: buf}); err != nil {
		t.Fatal(err)
	}

	// Read only 2 bytes, leaving the rest in delimitedStream.readBuf, then Close().
	two := make([]byte, 2)
	if n, err := st.Read(two); err != nil || n != 2 {
		t.Fatalf("partial Read: n=%d err=%v", n, err)
	}
	_ = ch.Close()
	_ = a.Close()

	if !isBufferReleased(buf) {
		t.Fatal("unread readBuf was NOT released on Close()")
	}
	if buf.Origin() != nil {
		t.Fatal("expected buf.Origin() == nil after release")
	}

	deadline := time.Now().Add(time.Second)
	for !cleaned.Load() && time.Now().Before(deadline) {
		runtime.GC()
		time.Sleep(5 * time.Millisecond)
	}
	if !cleaned.Load() {
		t.Fatal("AddCleanup marker was not reclaimed after Close() released readBuf")
	}
}
