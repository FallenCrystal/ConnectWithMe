package model_test

import (
	"bytes"
	"sync"
	"testing"

	"ConnectWithMe/core/model"
)

func TestChallenger_BufferBeyondPoolClassesAndMultiplePrepend(t *testing.T) {
	// Oversized acquisition (> 128 KiB)
	const oversized = 150 * 1024
	b := model.AcquireBuffer(oversized)
	if b.Len() != oversized {
		t.Fatalf("Len() = %d, want %d", b.Len(), oversized)
	}
	for i := range b.Bytes() {
		b.Bytes()[i] = byte(i)
	}

	// Prepend within DefaultHeadroom (128)
	p1 := b.Prepend(64)
	for i := range p1 {
		p1[i] = 0xAA
	}
	// Prepend crossing headroom boundary (64 remaining < 100)
	p2 := b.Prepend(100)
	for i := range p2 {
		p2[i] = 0xBB
	}
	// Prepend huge header (> 128 KiB)
	p3 := b.Prepend(140 * 1024)
	for i := range p3 {
		p3[i] = 0xCC
	}
	// Append beyond initial buffer
	a1 := b.Append(32 * 1024)
	for i := range a1 {
		a1[i] = 0xDD
	}

	got := b.Bytes()
	wantLen := 140*1024 + 100 + 64 + oversized + 32*1024
	if len(got) != wantLen {
		t.Fatalf("total Len = %d, want %d", len(got), wantLen)
	}
	if !bytes.Equal(got[:140*1024], bytes.Repeat([]byte{0xCC}, 140*1024)) {
		t.Fatalf("p3 corrupted")
	}
	off := 140 * 1024
	if !bytes.Equal(got[off:off+100], bytes.Repeat([]byte{0xBB}, 100)) {
		t.Fatalf("p2 corrupted")
	}
	off += 100
	if !bytes.Equal(got[off:off+64], bytes.Repeat([]byte{0xAA}, 64)) {
		t.Fatalf("p1 corrupted")
	}
	off += 64
	for i := 0; i < oversized; i++ {
		if got[off+i] != byte(i) {
			t.Fatalf("payload corrupted at %d: got %x want %x", i, got[off+i], byte(i))
		}
	}
	off += oversized
	if !bytes.Equal(got[off:], bytes.Repeat([]byte{0xDD}, 32*1024)) {
		t.Fatalf("a1 corrupted")
	}
	b.Release()

	// Also test small buffer growing across 2K -> 32K -> 128K -> oversized via Append/Prepend.
	sb := model.AcquireBuffer(100)
	copy(sb.Bytes(), bytes.Repeat([]byte{0x11}, 100))
	sb.Append(2048) // crosses 2K -> 32K
	sb.Prepend(200) // crosses headroom on 32K
	sb.Append(140 * 1024) // crosses 32K -> oversized
	if sb.Len() != 100+2048+200+140*1024 {
		t.Fatalf("unexpected grown length %d", sb.Len())
	}
	sb.Release()
}

func TestChallenger_BufferConcurrentRetainReleaseStress(t *testing.T) {
	const workers = 16
	const iters = 200
	for iter := 0; iter < iters; iter++ {
		b := model.AcquireBuffer(256)
		b.SetOrigin("origin")
		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			b.Retain()
			go func() {
				defer wg.Done()
				b.Retain()
				b.Release()
				b.Release()
			}()
		}
		wg.Wait()
		// Release initial reference.
		b.Release()
	}
}
