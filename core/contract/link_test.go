package contract_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

type mockRawStream struct {
	net.Conn
	writeErr error
	readBuf  *bytes.Buffer
	written  bytes.Buffer
	closed   atomic.Bool
	deadline time.Time
}

func newBufferedStream(incoming []byte) *mockRawStream {
	return &mockRawStream{
		readBuf: bytes.NewBuffer(incoming),
	}
}

func (m *mockRawStream) Read(p []byte) (int, error) {
	if m.Conn != nil {
		return m.Conn.Read(p)
	}
	return m.readBuf.Read(p)
}

func (m *mockRawStream) Write(p []byte) (int, error) {
	if m.writeErr != nil {
		return 0, m.writeErr
	}
	if m.Conn != nil {
		return m.Conn.Write(p)
	}
	return m.written.Write(p)
}

func (m *mockRawStream) Close() error {
	m.closed.Store(true)
	if m.Conn != nil {
		return m.Conn.Close()
	}
	return nil
}

func (m *mockRawStream) SetDeadline(t time.Time) error {
	m.deadline = t
	if m.Conn != nil {
		return m.Conn.SetDeadline(t)
	}
	return nil
}

func (m *mockRawStream) SetReadDeadline(t time.Time) error {
	if m.Conn != nil {
		return m.Conn.SetReadDeadline(t)
	}
	return nil
}

func (m *mockRawStream) SetWriteDeadline(t time.Time) error {
	if m.Conn != nil {
		return m.Conn.SetWriteDeadline(t)
	}
	return nil
}

type mockRawLink struct {
	meta   *model.LinkMeta
	stream contract.RawStream
	packet contract.FrameCarrier
	closed atomic.Bool
}

func (l *mockRawLink) Meta() *model.LinkMeta         { return l.meta }
func (l *mockRawLink) Stream() contract.RawStream    { return l.stream }
func (l *mockRawLink) Packet() contract.FrameCarrier { return l.packet }
func (l *mockRawLink) Close() error {
	l.closed.Store(true)
	if l.stream != nil {
		return l.stream.Close()
	}
	if l.packet != nil {
		return l.packet.Close()
	}
	return nil
}

type stubPacketCarrier struct {
	contract.FrameCarrier
}

func assertBufferReleased(t *testing.T, buf *model.Buffer) {
	t.Helper()
	defer func() {
		if r := recover(); r == nil {
			t.Fatalf("expected Retain() on released Buffer to panic, but it succeeded")
		}
	}()
	buf.Retain()
}

func TestNormalizeToFrameCarrier_NilAndPacketPassthrough(t *testing.T) {
	if got := contract.NormalizeToFrameCarrier(nil); got != nil {
		t.Fatalf("NormalizeToFrameCarrier(nil) = %v, want nil", got)
	}

	pkt := &stubPacketCarrier{}
	link := &mockRawLink{packet: pkt}
	if got := contract.NormalizeToFrameCarrier(link); got != pkt {
		t.Fatalf("expected Packet() carrier passthrough")
	}
}

func TestStreamFrameCarrier_WireFormatAndRecvIntoAcquireBuffer(t *testing.T) {
	payloads := [][]byte{
		{},
		[]byte("hello"),
		bytes.Repeat([]byte{'A'}, 2046), // stackBuf threshold
		bytes.Repeat([]byte{'B'}, 2047), // net.Buffers path
		bytes.Repeat([]byte{'C'}, 65535),
	}

	for _, payload := range payloads {
		stream := newBufferedStream(nil)
		link := &mockRawLink{stream: stream}
		carrier := contract.NormalizeToFrameCarrier(link)

		if carrier.MaxFrameBytes() != 65535 {
			t.Fatalf("MaxFrameBytes() = %d, want 65535", carrier.MaxFrameBytes())
		}

		frame := model.AcquireBuffer(len(payload))
		copy(frame.Bytes(), payload)

		if err := carrier.SendFrame(context.Background(), frame); err != nil {
			t.Fatalf("SendFrame(len=%d) failed: %v", len(payload), err)
		}
		assertBufferReleased(t, frame)

		wire := stream.written.Bytes()
		if len(wire) != 2+len(payload) {
			t.Fatalf("wire length = %d, want %d", len(wire), 2+len(payload))
		}
		gotLen := int(binary.BigEndian.Uint16(wire[:2]))
		if gotLen != len(payload) {
			t.Fatalf("wire 2-byte BE prefix = %d, want %d", gotLen, len(payload))
		}
		if !bytes.Equal(wire[2:], payload) {
			t.Fatalf("wire payload mismatch for len=%d", len(payload))
		}

		// Now feed the exact wire bytes into RecvFrame and verify direct read into AcquireBuffer.
		recvCarrier := contract.NormalizeToFrameCarrier(&mockRawLink{stream: newBufferedStream(wire)})
		gotBuf, err := recvCarrier.RecvFrame(context.Background())
		if err != nil {
			t.Fatalf("RecvFrame(len=%d) failed: %v", len(payload), err)
		}
		if gotBuf.Len() != len(payload) || !bytes.Equal(gotBuf.Bytes(), payload) {
			gotBuf.Release()
			t.Fatalf("RecvFrame payload mismatch for len=%d", len(payload))
		}
		// Returned Buffer must be retainable/releasable (ownership transferred to caller).
		gotBuf.Retain()
		gotBuf.Release()
		gotBuf.Release()
		assertBufferReleased(t, gotBuf)
	}
}

func TestStreamFrameCarrier_ReleaseOnAllErrorPaths(t *testing.T) {
	t.Run("ErrFrameTooLarge releases frame", func(t *testing.T) {
		stream := newBufferedStream(nil)
		carrier := contract.NormalizeToFrameCarrier(&mockRawLink{stream: stream})

		oversized := model.AcquireBuffer(65536)
		err := carrier.SendFrame(context.Background(), oversized)
		if !errors.Is(err, contract.ErrFrameTooLarge) {
			t.Fatalf("SendFrame(65536) err = %v, want ErrFrameTooLarge", err)
		}
		assertBufferReleased(t, oversized)
		if stream.written.Len() != 0 {
			t.Fatalf("oversized frame wrote %d bytes to stream, want 0", stream.written.Len())
		}
	})

	t.Run("canceled context releases frame", func(t *testing.T) {
		stream := newBufferedStream(nil)
		carrier := contract.NormalizeToFrameCarrier(&mockRawLink{stream: stream})

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		frame := model.AcquireBuffer(16)
		err := carrier.SendFrame(ctx, frame)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("SendFrame with canceled ctx err = %v, want context.Canceled", err)
		}
		assertBufferReleased(t, frame)
	})

	t.Run("underlying stream write error releases frame", func(t *testing.T) {
		writeErr := errors.New("broken pipe")
		for _, size := range []int{16, 4096} {
			stream := &mockRawStream{writeErr: writeErr, readBuf: &bytes.Buffer{}}
			carrier := contract.NormalizeToFrameCarrier(&mockRawLink{stream: stream})

			frame := model.AcquireBuffer(size)
			err := carrier.SendFrame(context.Background(), frame)
			if !errors.Is(err, writeErr) {
				t.Fatalf("SendFrame(size=%d) err = %v, want %v", size, err, writeErr)
			}
			assertBufferReleased(t, frame)
		}
	})

	t.Run("nil frame returns error", func(t *testing.T) {
		carrier := contract.NormalizeToFrameCarrier(&mockRawLink{stream: newBufferedStream(nil)})
		if err := carrier.SendFrame(context.Background(), nil); err == nil {
			t.Fatal("SendFrame(nil) expected error, got nil")
		}
	})
}

func TestStreamFrameCarrier_RecvErrorsAndLifecycle(t *testing.T) {
	t.Run("truncated header and body", func(t *testing.T) {
		c1 := contract.NormalizeToFrameCarrier(&mockRawLink{stream: newBufferedStream([]byte{0x00})})
		if _, err := c1.RecvFrame(context.Background()); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("truncated header err = %v, want io.ErrUnexpectedEOF", err)
		}

		// Header says 10 bytes, stream only has 3.
		c2 := contract.NormalizeToFrameCarrier(&mockRawLink{stream: newBufferedStream([]byte{0x00, 0x0A, 1, 2, 3})})
		if _, err := c2.RecvFrame(context.Background()); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("truncated body err = %v, want io.ErrUnexpectedEOF", err)
		}
	})

	t.Run("RecvFrame canceled context", func(t *testing.T) {
		c := contract.NormalizeToFrameCarrier(&mockRawLink{stream: newBufferedStream(nil)})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := c.RecvFrame(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("RecvFrame canceled err = %v, want context.Canceled", err)
		}
	})

	t.Run("SetDeadline and Close delegate", func(t *testing.T) {
		stream := newBufferedStream(nil)
		link := &mockRawLink{stream: stream}
		c := contract.NormalizeToFrameCarrier(link)

		dl := time.Now().Add(time.Second)
		if err := c.SetDeadline(dl); err != nil {
			t.Fatalf("SetDeadline failed: %v", err)
		}
		if !stream.deadline.Equal(dl) {
			t.Fatalf("SetDeadline did not propagate to stream")
		}
		if err := c.Close(); err != nil {
			t.Fatalf("Close failed: %v", err)
		}
		if !link.closed.Load() || !stream.closed.Load() {
			t.Fatalf("Close did not propagate to RawLink/RawStream")
		}
	})
}

func TestStreamFrameCarrier_NetPipeConcurrent(t *testing.T) {
	c1, c2 := net.Pipe()
	fc1 := contract.NormalizeToFrameCarrier(&mockRawLink{stream: &mockRawStream{Conn: c1}})
	fc2 := contract.NormalizeToFrameCarrier(&mockRawLink{stream: &mockRawStream{Conn: c2}})
	defer fc1.Close()
	defer fc2.Close()

	const count = 40
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		for i := 0; i < count; i++ {
			sz := 32 + i*100
			b := model.AcquireBuffer(sz)
			for j := range b.Bytes() {
				b.Bytes()[j] = byte(i + j)
			}
			if err := fc1.SendFrame(context.Background(), b); err != nil {
				t.Errorf("SendFrame %d: %v", i, err)
				return
			}
		}
	}()

	go func() {
		defer wg.Done()
		for i := 0; i < count; i++ {
			b, err := fc2.RecvFrame(context.Background())
			if err != nil {
				t.Errorf("RecvFrame %d: %v", i, err)
				return
			}
			wantSz := 32 + i*100
			if b.Len() != wantSz {
				t.Errorf("RecvFrame %d len = %d, want %d", i, b.Len(), wantSz)
				b.Release()
				return
			}
			for j, v := range b.Bytes() {
				if v != byte(i+j) {
					t.Errorf("RecvFrame %d byte %d = %d, want %d", i, j, v, byte(i+j))
					b.Release()
					return
				}
			}
			b.Release()
		}
	}()

	wg.Wait()
}
