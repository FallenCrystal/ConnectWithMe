package tun

import (
	"context"
	"errors"
	"io"
	"slices"
	"sync"
)

// MemoryTUNDevice is an in-memory TUNDevice implementation for rootless deterministic testing.
type MemoryTUNDevice struct {
	name   string
	mtu    int
	inCh   chan []byte // OS -> Plugin (consumed by ReadPacket)
	outCh  chan []byte // Plugin -> OS (produced by WritePacket)
	closed chan struct{}
	once   sync.Once
}

// NewMemoryTUNDevice creates an in-memory virtual TUN device with the given name and MTU.
func NewMemoryTUNDevice(name string, mtu int) *MemoryTUNDevice {
	if name == "" {
		name = "memtun0"
	}
	if mtu <= 0 {
		mtu = defaultMTU
	}
	return &MemoryTUNDevice{
		name:   name,
		mtu:    mtu,
		inCh:   make(chan []byte, 256),
		outCh:  make(chan []byte, 256),
		closed: make(chan struct{}),
	}
}

// Name returns the virtual interface name.
func (d *MemoryTUNDevice) Name() string { return d.name }

// MTU returns the virtual interface MTU.
func (d *MemoryTUNDevice) MTU() int { return d.mtu }

// ReadPacket reads the next packet injected via InjectInbound.
func (d *MemoryTUNDevice) ReadPacket(buf []byte) (int, error) {
	select {
	case <-d.closed:
		return 0, io.EOF
	case pkt, ok := <-d.inCh:
		if !ok {
			return 0, io.EOF
		}
		if len(pkt) > len(buf) {
			return 0, io.ErrShortBuffer
		}
		n := copy(buf, pkt)
		return n, nil
	}
}

// WritePacket delivers a packet from the plugin into the outbound queue (read via ReceiveOutbound).
func (d *MemoryTUNDevice) WritePacket(pkt []byte) (int, error) {
	select {
	case <-d.closed:
		return 0, io.ErrClosedPipe
	default:
	}
	cp := slices.Clone(pkt)
	select {
	case <-d.closed:
		return 0, io.ErrClosedPipe
	case d.outCh <- cp:
		return len(pkt), nil
	default:
		return 0, errors.New("memory tun outbound queue full")
	}
}

// InjectInbound simulates a local OS packet entering the TUN device to be read by ReadPacket.
func (d *MemoryTUNDevice) InjectInbound(pkt []byte) error {
	select {
	case <-d.closed:
		return io.ErrClosedPipe
	default:
	}
	cp := slices.Clone(pkt)
	select {
	case <-d.closed:
		return io.ErrClosedPipe
	case d.inCh <- cp:
		return nil
	default:
		return errors.New("memory tun inbound queue full")
	}
}

// ReceiveOutbound receives the next packet written by the plugin via WritePacket.
func (d *MemoryTUNDevice) ReceiveOutbound(ctx context.Context) ([]byte, error) {
	select {
	case <-d.closed:
		return nil, io.EOF
	case <-ctx.Done():
		return nil, ctx.Err()
	case pkt := <-d.outCh:
		return pkt, nil
	}
}

// Close closes the in-memory TUN device and unblocks all readers/writers.
func (d *MemoryTUNDevice) Close() error {
	d.once.Do(func() {
		close(d.closed)
	})
	return nil
}
