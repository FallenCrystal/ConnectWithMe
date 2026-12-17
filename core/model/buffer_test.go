package model_test

import (
	"bytes"
	"runtime"
	"runtime/debug"
	"sync"
	"testing"

	"ConnectWithMe/core/model"
)

func assertPanics(t *testing.T, name string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r == nil {
			t.Fatalf("%s: expected panic, got none", name)
		}
	}()
	fn()
}

func TestBuffer_RefCountAndPanics(t *testing.T) {
	b := model.AcquireBuffer(16)
	if b.Len() != 16 {
		t.Fatalf("Len() = %d, want 16", b.Len())
	}

	if got := b.Retain(); got != b {
		t.Fatalf("Retain() returned different pointer")
	}

	// First Release drops refCount 2 -> 1; buffer must still be usable.
	b.Release()
	copy(b.Bytes(), []byte("0123456789abcdef"))
	if !bytes.Equal(b.Bytes(), []byte("0123456789abcdef")) {
		t.Fatalf("buffer mutated unexpectedly after non-final Release")
	}

	// Second Release drops refCount 1 -> 0; returns to pool.
	b.SetOrigin("udp:1.2.3.4:5555")
	b.Release()
	if b.Origin() != nil {
		t.Fatalf("Origin() after final Release = %v, want nil", b.Origin())
	}

	assertPanics(t, "double Release", func() {
		b.Release()
	})
	assertPanics(t, "Retain after Release", func() {
		b.Retain()
	})
	assertPanics(t, "AcquireBuffer negative size", func() {
		model.AcquireBuffer(-1)
	})
}

func TestBuffer_ConcurrentRetainRelease(t *testing.T) {
	const goroutines = 16
	const iters = 200

	for iter := 0; iter < iters; iter++ {
		b := model.AcquireBuffer(64)
		copy(b.Bytes(), []byte("concurrent-payload"))
		b.SetOrigin(iter)

		var wg sync.WaitGroup
		wg.Add(goroutines)
		for g := 0; g < goroutines; g++ {
			b.Retain()
			go func() {
				defer wg.Done()
				// Exercise read-only Bytes()/Len() while retained, plus nested Retain/Release.
				_ = b.Len()
				_ = b.Bytes()[0]
				b.Retain()
				b.Release()
				b.Release()
			}()
		}
		wg.Wait()
		b.Release()
		assertPanics(t, "Retain after concurrent Releases", func() {
			b.Retain()
		})
	}
}

func TestBuffer_HeadroomTailroomAndRealloc(t *testing.T) {
	t.Run("Prepend within default headroom", func(t *testing.T) {
		b := model.AcquireBuffer(8)
		defer b.Release()
		copy(b.Bytes(), []byte("PAYLOAD!"))
		b.SetOrigin("origin-keep")

		basePtr := &b.Bytes()[0]

		h1 := b.Prepend(16)
		copy(h1, bytes.Repeat([]byte{'A'}, 16))
		h2 := b.Prepend(model.DefaultHeadroom - 16)
		copy(h2, bytes.Repeat([]byte{'B'}, model.DefaultHeadroom-16))

		if b.Len() != model.DefaultHeadroom+8 {
			t.Fatalf("Len() = %d, want %d", b.Len(), model.DefaultHeadroom+8)
		}
		// Still within backing slice; original payload byte stayed at exact same memory location.
		if &b.Bytes()[model.DefaultHeadroom] != basePtr {
			t.Fatalf("unexpected reallocation during Prepend within DefaultHeadroom")
		}
		if b.Origin() != "origin-keep" {
			t.Fatalf("Origin() = %v, want origin-keep", b.Origin())
		}
	})

	t.Run("Prepend exceeding headroom reallocates and preserves data", func(t *testing.T) {
		b := model.AcquireBuffer(10)
		defer b.Release()
		copy(b.Bytes(), []byte("0123456789"))
		b.SetOrigin("origin-realloc")

		// Exhaust default 128B headroom, then prepend another 200B.
		p1 := b.Prepend(100)
		copy(p1, bytes.Repeat([]byte{'X'}, 100))
		p2 := b.Prepend(200)
		copy(p2, bytes.Repeat([]byte{'Y'}, 200))

		want := append(bytes.Repeat([]byte{'Y'}, 200), bytes.Repeat([]byte{'X'}, 100)...)
		want = append(want, []byte("0123456789")...)
		if !bytes.Equal(b.Bytes(), want) {
			t.Fatalf("Bytes() mismatch after Prepend realloc: len=%d want=%d", b.Len(), len(want))
		}
		if b.Origin() != "origin-realloc" {
			t.Fatalf("Origin() lost after Prepend realloc: %v", b.Origin())
		}
	})

	t.Run("Append within tailroom and exceeding capacity", func(t *testing.T) {
		// Choose size so headroom(128) + size + tailroom(32) fits inside 2KiB pool class,
		// then test within 32B tailroom and exceeding 2KiB total capacity.
		size := 2048 - model.DefaultHeadroom - model.DefaultTailroom
		b := model.AcquireBuffer(size)
		defer b.Release()
		for i := range b.Bytes() {
			b.Bytes()[i] = byte(i)
		}
		b.SetOrigin("origin-append")

		// Append within 32B tailroom (no realloc needed).
		tail1 := b.Append(model.DefaultTailroom)
		copy(tail1, bytes.Repeat([]byte{0xAA}, model.DefaultTailroom))
		if b.Len() != size+model.DefaultTailroom {
			t.Fatalf("Len() = %d, want %d", b.Len(), size+model.DefaultTailroom)
		}

		// Now total used = 2048, so next Append must reallocate into next pool class.
		tail2 := b.Append(64)
		copy(tail2, bytes.Repeat([]byte{0xBB}, 64))

		if b.Len() != size+model.DefaultTailroom+64 {
			t.Fatalf("Len() after realloc = %d, want %d", b.Len(), size+model.DefaultTailroom+64)
		}
		got := b.Bytes()
		for i := 0; i < size; i++ {
			if got[i] != byte(i) {
				t.Fatalf("payload byte %d corrupted after Append realloc: got %d want %d", i, got[i], byte(i))
			}
		}
		if !bytes.Equal(got[size:size+model.DefaultTailroom], bytes.Repeat([]byte{0xAA}, model.DefaultTailroom)) {
			t.Fatalf("tail1 corrupted after Append realloc")
		}
		if !bytes.Equal(got[size+model.DefaultTailroom:], bytes.Repeat([]byte{0xBB}, 64)) {
			t.Fatalf("tail2 mismatch after Append realloc")
		}
		if b.Origin() != "origin-append" {
			t.Fatalf("Origin() lost after Append realloc: %v", b.Origin())
		}
	})

	t.Run("Negative Prepend/Append panic", func(t *testing.T) {
		b := model.AcquireBuffer(4)
		defer b.Release()
		assertPanics(t, "Prepend(-1)", func() { b.Prepend(-1) })
		assertPanics(t, "Append(-1)", func() { b.Append(-1) })
	})
}

func TestBuffer_TrimHeadAndTrimTail(t *testing.T) {
	b := model.AcquireBuffer(10)
	defer b.Release()
	copy(b.Bytes(), []byte("0123456789"))

	if err := b.TrimHead(-1); err == nil {
		t.Fatal("TrimHead(-1) expected error, got nil")
	}
	if err := b.TrimHead(11); err == nil {
		t.Fatal("TrimHead(11) expected error, got nil")
	}
	if err := b.TrimTail(-1); err == nil {
		t.Fatal("TrimTail(-1) expected error, got nil")
	}
	if err := b.TrimTail(11); err == nil {
		t.Fatal("TrimTail(11) expected error, got nil")
	}

	if err := b.TrimHead(0); err != nil {
		t.Fatalf("TrimHead(0) unexpected error: %v", err)
	}
	if err := b.TrimTail(0); err != nil {
		t.Fatalf("TrimTail(0) unexpected error: %v", err)
	}
	if err := b.TrimHead(3); err != nil {
		t.Fatalf("TrimHead(3) unexpected error: %v", err)
	}
	if err := b.TrimTail(2); err != nil {
		t.Fatalf("TrimTail(2) unexpected error: %v", err)
	}
	if got := string(b.Bytes()); got != "34567" {
		t.Fatalf("Bytes() = %q, want %q", got, "34567")
	}

	// Trimming remaining length to 0 is valid.
	if err := b.TrimHead(5); err != nil {
		t.Fatalf("TrimHead(5) unexpected error: %v", err)
	}
	if b.Len() != 0 {
		t.Fatalf("Len() = %d, want 0", b.Len())
	}
	if err := b.TrimTail(1); err == nil {
		t.Fatal("TrimTail(1) on empty buffer expected error, got nil")
	}
}

func TestBuffer_CloneIndependence(t *testing.T) {
	orig := model.AcquireBuffer(5)
	copy(orig.Bytes(), []byte("hello"))
	orig.SetOrigin("orig-ep")

	cloned := orig.Clone()
	defer cloned.Release()

	if cloned == orig {
		t.Fatal("Clone() returned same pointer")
	}
	if !bytes.Equal(cloned.Bytes(), []byte("hello")) {
		t.Fatalf("Clone Bytes() = %q, want %q", cloned.Bytes(), "hello")
	}
	if cloned.Origin() != "orig-ep" {
		t.Fatalf("Clone Origin() = %v, want orig-ep", cloned.Origin())
	}

	// Mutate clone and release original; clone must stay intact.
	cloned.Bytes()[0] = 'J'
	cloned.SetOrigin("cloned-ep")
	p := cloned.Prepend(2)
	copy(p, ">>")

	if got := string(orig.Bytes()); got != "hello" {
		t.Fatalf("original mutated by clone: got %q, want %q", got, "hello")
	}
	if orig.Origin() != "orig-ep" {
		t.Fatalf("original origin mutated by clone: %v", orig.Origin())
	}

	orig.Release()
	if got := string(cloned.Bytes()); got != ">>Jello" {
		t.Fatalf("clone corrupted after orig Release: got %q, want %q", got, ">>Jello")
	}
}

func TestBuffer_PoolClassesAndOriginReset(t *testing.T) {
	cases := []struct {
		name    string
		size    int
		wantCap int // cap(b.Bytes()) == totalBacking - DefaultHeadroom
	}{
		{name: "2K class small", size: 0, wantCap: 2048 - model.DefaultHeadroom},
		{name: "2K class boundary", size: 2048 - model.DefaultHeadroom - model.DefaultTailroom, wantCap: 2048 - model.DefaultHeadroom},
		{name: "32K class", size: 2048 - model.DefaultHeadroom - model.DefaultTailroom + 1, wantCap: 32768 - model.DefaultHeadroom},
		{name: "32K class boundary", size: 32768 - model.DefaultHeadroom - model.DefaultTailroom, wantCap: 32768 - model.DefaultHeadroom},
		{name: "128K class", size: 32768 - model.DefaultHeadroom - model.DefaultTailroom + 1, wantCap: 131072 - model.DefaultHeadroom},
		{name: "128K class boundary", size: 131072 - model.DefaultHeadroom - model.DefaultTailroom, wantCap: 131072 - model.DefaultHeadroom},
		{name: "oversized >128KiB", size: 131072, wantCap: 131072 + model.DefaultTailroom},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := model.AcquireBuffer(tc.size)
			defer b.Release()
			if b.Len() != tc.size {
				t.Fatalf("Len() = %d, want %d", b.Len(), tc.size)
			}
			if got := cap(b.Bytes()); got != tc.wantCap {
				t.Fatalf("cap(Bytes()) = %d, want %d", got, tc.wantCap)
			}
			if b.Origin() != nil {
				t.Fatalf("fresh buffer Origin() = %v, want nil", b.Origin())
			}
		})
	}

	t.Run("Pool reuse and Origin cleared on return", func(t *testing.T) {
		prevGC := debug.SetGCPercent(-1)
		defer debug.SetGCPercent(prevGC)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		b1 := model.AcquireBuffer(64)
		b1.SetOrigin("stale-origin")
		// Record address of underlying array byte at headroom offset.
		ptr1 := &b1.Bytes()[0]
		b1.Release()
		if b1.Origin() != nil {
			t.Fatalf("Origin() not cleared on Release: %v", b1.Origin())
		}

		// Go's sync.Pool intentionally drops Put items under -race.
		if !raceEnabled {
			b2 := model.AcquireBuffer(128)
			if b2.Origin() != nil {
				b2.Release()
				t.Fatalf("reused buffer Origin() = %v, want nil", b2.Origin())
			}
			if &b2.Bytes()[0] != ptr1 {
				b2.Release()
				t.Fatalf("expected 2K pool class backing slice reuse")
			}
			b2.Release()
		}

		// Oversized buffers (> 128 KiB) must not be pooled; each acquire gets a distinct backing slice.
		ov1 := model.AcquireBuffer(131072 + 1024)
		ovPtr1 := &ov1.Bytes()[0]
		ov1.Release()

		ov2 := model.AcquireBuffer(131072 + 1024)
		defer ov2.Release()
		if &ov2.Bytes()[0] == ovPtr1 {
			t.Fatalf("oversized buffer unexpectedly reused pooled backing slice")
		}
	})
}
