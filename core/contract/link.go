package contract

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"ConnectWithMe/core/model"
)

// RawStream is a byte-stream transport connection (TCP, TLS, or Loopback stream).
type RawStream interface {
	io.ReadWriteCloser
	SetDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

// FrameCarrier is the unified discrete-frame bearer interface operated on by auth, mux, and probing.
type FrameCarrier interface {
	// SendFrame transmits a complete frame. Ownership of frame always transfers to the carrier,
	// which is responsible for calling Release() on both success and error.
	// Returns ErrFrameTooLarge if frame.Len() exceeds MaxFrameBytes().
	SendFrame(ctx context.Context, frame *model.Buffer) error
	// MaxFrameBytes returns the maximum payload size accepted by SendFrame.
	MaxFrameBytes() int
	// RecvFrame blocks until the next frame arrives. Ownership of the returned Buffer transfers to the caller.
	RecvFrame(ctx context.Context) (*model.Buffer, error)
	SetDeadline(t time.Time) error
	Close() error
}

// RawLink is the unauthenticated link container passed from transport -> decorator -> auth.
// Exactly one of Stream() or Packet() must be non-nil.
type RawLink interface {
	Meta() *model.LinkMeta
	Stream() RawStream
	Packet() FrameCarrier
	Close() error
}

const maxStreamFrameBytes = 65535

// NormalizeToFrameCarrier adapts a RawLink into a FrameCarrier.
// If raw.Packet() != nil, it is returned directly; otherwise raw.Stream() is wrapped
// with 2-byte big-endian uint16 length-prefix framing (max 65535 bytes).
func NormalizeToFrameCarrier(raw RawLink) FrameCarrier {
	if raw == nil {
		return nil
	}
	if pkt := raw.Packet(); pkt != nil {
		return pkt
	}
	return &streamFrameCarrier{
		raw:    raw,
		stream: raw.Stream(),
	}
}

type streamFrameCarrier struct {
	raw     RawLink
	stream  RawStream
	writeMu sync.Mutex
	readMu  sync.Mutex
}

func (c *streamFrameCarrier) MaxFrameBytes() int {
	return maxStreamFrameBytes
}

func (c *streamFrameCarrier) SendFrame(ctx context.Context, frame *model.Buffer) error {
	if frame == nil {
		return errors.New("contract: nil frame passed to SendFrame")
	}
	defer frame.Release()

	if err := ctx.Err(); err != nil {
		return err
	}
	payload := frame.Bytes()
	if len(payload) > maxStreamFrameBytes {
		return ErrFrameTooLarge
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if ctx.Done() != nil {
		done := make(chan struct{})
		var mu sync.Mutex
		var finished bool
		stop := context.AfterFunc(ctx, func() {
			defer close(done)
			mu.Lock()
			defer mu.Unlock()
			if finished {
				return
			}
			_ = c.stream.SetWriteDeadline(time.Unix(1, 0))
		})
		defer func() {
			if !stop() {
				mu.Lock()
				finished = true
				mu.Unlock()
				<-done
				_ = c.stream.SetWriteDeadline(time.Time{})
			}
		}()
	}

	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(payload)))

	if len(payload) <= 2046 {
		var stackBuf [2048]byte
		copy(stackBuf[:2], hdr[:])
		copy(stackBuf[2:], payload)
		if err := writeFull(c.stream, stackBuf[:2+len(payload)]); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			return err
		}
		return nil
	}

	bufs := net.Buffers{hdr[:], payload}
	if _, err := bufs.WriteTo(c.stream); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return err
	}
	return nil
}

func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		p = p[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (c *streamFrameCarrier) RecvFrame(ctx context.Context) (*model.Buffer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	c.readMu.Lock()
	defer c.readMu.Unlock()

	if ctx.Done() != nil {
		done := make(chan struct{})
		var mu sync.Mutex
		var finished bool
		stop := context.AfterFunc(ctx, func() {
			defer close(done)
			mu.Lock()
			defer mu.Unlock()
			if finished {
				return
			}
			_ = c.stream.SetReadDeadline(time.Unix(1, 0))
		})
		defer func() {
			if !stop() {
				mu.Lock()
				finished = true
				mu.Unlock()
				<-done
				_ = c.stream.SetReadDeadline(time.Time{})
			}
		}()
	}

	var hdr [2]byte
	if _, err := io.ReadFull(c.stream, hdr[:]); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	buf := model.AcquireBuffer(n)
	if n > 0 {
		if _, err := io.ReadFull(c.stream, buf.Bytes()); err != nil {
			buf.Release()
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			return nil, err
		}
	}
	return buf, nil
}

func (c *streamFrameCarrier) SetDeadline(t time.Time) error {
	return c.stream.SetDeadline(t)
}

func (c *streamFrameCarrier) Close() error {
	return c.raw.Close()
}

// PacketAddr is an opaque comparable representation of a datagram peer address.
type PacketAddr interface {
	String() string
	Endpoint() model.EndpointDesc
}

// ObservedPacketAddr is optionally implemented by PacketAddr values produced by
// PacketSocket-wrapping outbound plugins (e.g., UDP PROXY Protocol v2) that have verified
// an upstream source hop against trusted_cidrs while preserving Endpoint() as the raw immediate hop.
type ObservedPacketAddr interface {
	PacketAddr
	Observations() []model.ObservedEndpoint
}

// PacketSocketWriter is optionally implemented by SharedPacketSocket to allow direct
// concurrent datagram transmission without registering a dummy receive subscription.
type PacketSocketWriter interface {
	WriteTo(p []byte, to PacketAddr) (int, error)
}

// PacketSocket is created by OutboundPlugin.ListenPacket.
type PacketSocket interface {
	ReadFrom(p []byte) (n int, from PacketAddr, err error)
	WriteTo(p []byte, to PacketAddr) (n int, err error)
	ResolveAddr(ep model.EndpointDesc) (PacketAddr, error)
	LocalEndpoint() model.EndpointDesc
	SetReadDeadline(t time.Time) error
	Close() error
}

// PacketClassifier reports whether an inbound datagram belongs to a subscriber.
type PacketClassifier func(pkt []byte, from PacketAddr) bool

// SharedPacketSocket is implemented by core to multiplex one PacketSocket across
// multiple prioritized subscribers.
type SharedPacketSocket interface {
	ID() string
	LocalEndpoint() model.EndpointDesc
	ResolveAddr(ep model.EndpointDesc) (PacketAddr, error)
	Subscribe(name string, priority int, match PacketClassifier) (PacketSubscription, error)
	Attachment(key string, create func() any) any
}

// PacketSubscription receives classified datagrams and allows concurrent writes on the shared socket.
type PacketSubscription interface {
	ReadFrom(p []byte) (n int, from PacketAddr, err error)
	WriteTo(p []byte, to PacketAddr) (n int, err error)
	Close() error
}

// RoamingCarrier is implemented by raw carriers that support peer address roaming (e.g. UDP).
type RoamingCarrier interface {
	// CommitOrigin atomically updates the return target to origin after a frame passes authentication.
	CommitOrigin(origin any)
}
