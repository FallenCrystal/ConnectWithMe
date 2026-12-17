package model

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
)

const (
	DefaultHeadroom = 128
	DefaultTailroom = 32
)

const (
	poolClassOversized uint8 = 0
	poolClass2K        uint8 = 1
	poolClass32K       uint8 = 2
	poolClass128K      uint8 = 3
)

const (
	poolSize2K   = 2048
	poolSize32K  = 32768
	poolSize128K = 131072
)

var (
	pool2K = sync.Pool{
		New: func() any {
			b := make([]byte, poolSize2K)
			return &b
		},
	}
	pool32K = sync.Pool{
		New: func() any {
			b := make([]byte, poolSize32K)
			return &b
		},
	}
	pool128K = sync.Pool{
		New: func() any {
			b := make([]byte, poolSize128K)
			return &b
		},
	}
)

func acquireBacking(totalCap int) ([]byte, uint8) {
	switch {
	case totalCap <= poolSize2K:
		bp := pool2K.Get().(*[]byte)
		b := (*bp)[:cap(*bp)]
		return b, poolClass2K
	case totalCap <= poolSize32K:
		bp := pool32K.Get().(*[]byte)
		b := (*bp)[:cap(*bp)]
		return b, poolClass32K
	case totalCap <= poolSize128K:
		bp := pool128K.Get().(*[]byte)
		b := (*bp)[:cap(*bp)]
		return b, poolClass128K
	default:
		return make([]byte, totalCap), poolClassOversized
	}
}

func releaseBacking(b []byte, class uint8) {
	if b == nil {
		return
	}
	b = b[:cap(b)]
	switch class {
	case poolClass2K:
		if cap(b) >= poolSize2K {
			pool2K.Put(&b)
		}
	case poolClass32K:
		if cap(b) >= poolSize32K {
			pool32K.Put(&b)
		}
	case poolClass128K:
		if cap(b) >= poolSize128K {
			pool128K.Put(&b)
		}
	}
}

// Buffer is a reference-counted byte buffer with pre-reserved headroom and tailroom
// for zero-copy framing across codec, mux, auth, and carrier layers.
type Buffer struct {
	raw      []byte
	start    int
	end      int
	refCount atomic.Int32
	origin   any
	class    uint8
}

// AcquireBuffer returns a Buffer of valid length size with at least DefaultHeadroom
// and DefaultTailroom reserved. Panics if size < 0.
func AcquireBuffer(size int) *Buffer {
	if size < 0 {
		panic(fmt.Sprintf("model: AcquireBuffer negative size %d", size))
	}
	total := DefaultHeadroom + size + DefaultTailroom
	raw, class := acquireBacking(total)
	b := &Buffer{
		raw:   raw,
		start: DefaultHeadroom,
		end:   DefaultHeadroom + size,
		class: class,
	}
	b.refCount.Store(1)
	return b
}

// Bytes returns the active payload slice [start:end].
func (b *Buffer) Bytes() []byte {
	return b.raw[b.start:b.end]
}

// Len returns the active payload length.
func (b *Buffer) Len() int {
	return b.end - b.start
}

// Prepend reserves n bytes before the current start and returns the newly exposed slice.
// Reallocates if current headroom is smaller than n.
func (b *Buffer) Prepend(n int) []byte {
	if n < 0 {
		panic(fmt.Sprintf("model: Prepend negative length %d", n))
	}
	if b.start >= n {
		b.start -= n
		return b.raw[b.start : b.start+n]
	}
	curLen := b.end - b.start
	newHeadroom := max(DefaultHeadroom, n)
	needTotal := newHeadroom + curLen + DefaultTailroom
	newRaw, newClass := acquireBacking(needTotal)
	copy(newRaw[newHeadroom:], b.raw[b.start:b.end])
	releaseBacking(b.raw, b.class)

	b.raw = newRaw
	b.class = newClass
	b.start = newHeadroom - n
	b.end = newHeadroom + curLen
	return b.raw[b.start : b.start+n]
}

// Append reserves n bytes after the current end and returns the newly exposed slice.
// Reallocates if remaining tail capacity is smaller than n.
func (b *Buffer) Append(n int) []byte {
	if n < 0 {
		panic(fmt.Sprintf("model: Append negative length %d", n))
	}
	if cap(b.raw)-b.end >= n {
		oldEnd := b.end
		b.end += n
		b.raw = b.raw[:b.end]
		return b.raw[oldEnd:b.end]
	}
	curLen := b.end - b.start
	needTotal := DefaultHeadroom + curLen + n + DefaultTailroom
	newRaw, newClass := acquireBacking(needTotal)
	copy(newRaw[DefaultHeadroom:], b.raw[b.start:b.end])
	releaseBacking(b.raw, b.class)

	oldEnd := DefaultHeadroom + curLen
	b.raw = newRaw
	b.class = newClass
	b.start = DefaultHeadroom
	b.end = oldEnd + n
	return b.raw[oldEnd:b.end]
}

// TrimHead advances start by n bytes.
func (b *Buffer) TrimHead(n int) error {
	if n < 0 || n > b.Len() {
		return errors.New("model: TrimHead length out of range")
	}
	b.start += n
	return nil
}

// TrimTail shrinks end by n bytes.
func (b *Buffer) TrimTail(n int) error {
	if n < 0 || n > b.Len() {
		return errors.New("model: TrimTail length out of range")
	}
	b.end -= n
	return nil
}

// Retain increments the reference count and returns b.
// Panics if the buffer has already been released (refCount <= 0).
func (b *Buffer) Retain() *Buffer {
	for {
		cur := b.refCount.Load()
		if cur <= 0 {
			panic("model: Retain on released buffer")
		}
		if b.refCount.CompareAndSwap(cur, cur+1) {
			return b
		}
	}
}

// Release decrements the reference count and returns the backing slice to the pool
// when it reaches 0. Panics on double release (pre-count <= 0).
func (b *Buffer) Release() {
	for {
		cur := b.refCount.Load()
		if cur <= 0 {
			panic("model: double Release on buffer")
		}
		if b.refCount.CompareAndSwap(cur, cur-1) {
			if cur-1 == 0 {
				raw := b.raw
				class := b.class
				b.origin = nil
				b.raw = nil
				b.start = 0
				b.end = 0
				b.class = 0
				releaseBacking(raw, class)
			}
			return
		}
	}
}

// Clone returns an independent Buffer containing a copy of b's active bytes and origin.
func (b *Buffer) Clone() *Buffer {
	nb := AcquireBuffer(b.Len())
	copy(nb.Bytes(), b.Bytes())
	nb.origin = b.origin
	return nb
}

// Origin returns the opaque transport origin attached to this buffer.
func (b *Buffer) Origin() any {
	return b.origin
}

// SetOrigin attaches an opaque transport origin to this buffer.
func (b *Buffer) SetOrigin(o any) {
	b.origin = o
}
