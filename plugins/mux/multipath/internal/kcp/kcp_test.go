package kcp

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/rand"
	"sync"
	"testing"
	"time"
)

type wirePacket struct {
	deliverAt uint32
	data      []byte
}

// simLink models a bidirectional packet network with deterministic clock, loss,
// reorder, duplication, and latency for testing KCP peers.
type simLink struct {
	nowMs uint32
	rng   *rand.Rand

	baseLatMs uint32
	jitterMs  uint32
	dropRate  float64
	dupRate   float64
	reorder   bool

	aToB []wirePacket
	bToA []wirePacket

	sentA, sentB int
	dropped      int
}

func newSimLink(seed int64, baseLatMs, jitterMs uint32, dropRate, dupRate float64, reorder bool) *simLink {
	return &simLink{
		rng:       rand.New(rand.NewSource(seed)),
		baseLatMs: baseLatMs,
		jitterMs:  jitterMs,
		dropRate:  dropRate,
		dupRate:   dupRate,
		reorder:   reorder,
	}
}

func (s *simLink) clock() uint32 {
	return s.nowMs
}

func (s *simLink) emit(fromA bool, buf []byte, size int) {
	if fromA {
		s.sentA++
	} else {
		s.sentB++
	}
	if s.dropRate > 0 && s.rng.Float64() < s.dropRate {
		s.dropped++
		return
	}
	enqueue := func(extraDelay uint32) {
		cp := make([]byte, size)
		copy(cp, buf[:size])
		delay := s.baseLatMs + extraDelay
		if s.jitterMs > 0 {
			delay += uint32(s.rng.Intn(int(s.jitterMs) + 1))
		}
		pkt := wirePacket{deliverAt: s.nowMs + delay, data: cp}
		if fromA {
			s.aToB = append(s.aToB, pkt)
		} else {
			s.bToA = append(s.bToA, pkt)
		}
	}
	var extra uint32
	if s.reorder && s.rng.Float64() < 0.3 {
		extra = s.baseLatMs + 15
	}
	enqueue(extra)
	if s.dupRate > 0 && s.rng.Float64() < s.dupRate {
		enqueue(uint32(s.rng.Intn(10) + 1))
	}
}

func (s *simLink) deliver(to *KCP, queue *[]wirePacket, ackNoDelay bool) int {
	delivered := 0
	var remaining []wirePacket
	for _, pkt := range *queue {
		if itimediff(s.nowMs, pkt.deliverAt) >= 0 {
			rc := to.Input(pkt.data, IKCP_PACKET_REGULAR, ackNoDelay)
			if rc != 0 {
				panic("unexpected KCP Input error in simLink")
			}
			delivered++
		} else {
			remaining = append(remaining, pkt)
		}
	}
	*queue = remaining
	return delivered
}

func newTestPair(link *simLink, conv uint32) (*KCP, *KCP) {
	a := NewKCP(conv, func(buf []byte, size int) { link.emit(true, buf, size) })
	b := NewKCP(conv, func(buf []byte, size int) { link.emit(false, buf, size) })
	a.clock = link.clock
	b.clock = link.clock
	return a, b
}

func TestWireHeaderLayoutAndInputValidation(t *testing.T) {
	var emitted [][]byte
	k := NewKCP(0x43575931, func(buf []byte, size int) {
		cp := make([]byte, size)
		copy(cp, buf[:size])
		emitted = append(emitted, cp)
	})
	var now uint32 = 1234
	k.clock = func() uint32 { return now }
	k.NoDelay(1, 10, 2, 0)
	k.WndSize(128, 128)
	k.SetMtu(1201)

	payload := []byte("hello-kcp-wire")
	if rc := k.Send(payload); rc != 0 {
		t.Fatalf("Send failed: %d", rc)
	}
	k.Update()

	if len(emitted) != 1 {
		t.Fatalf("expected 1 emitted packet, got %d", len(emitted))
	}
	pkt := emitted[0]
	if len(pkt) != IKCP_OVERHEAD+len(payload) {
		t.Fatalf("packet len=%d, want %d", len(pkt), IKCP_OVERHEAD+len(payload))
	}
	if got := binary.LittleEndian.Uint32(pkt[0:4]); got != 0x43575931 {
		t.Fatalf("conv=0x%x, want 0x43575931", got)
	}
	if pkt[4] != IKCP_CMD_PUSH {
		t.Fatalf("cmd=%d, want %d", pkt[4], IKCP_CMD_PUSH)
	}
	if pkt[5] != 0 {
		t.Fatalf("frg=%d, want 0", pkt[5])
	}
	if got := binary.LittleEndian.Uint16(pkt[6:8]); got != 128 {
		t.Fatalf("wnd=%d, want 128", got)
	}
	if got := binary.LittleEndian.Uint32(pkt[8:12]); got != 1234 {
		t.Fatalf("ts=%d, want 1234", got)
	}
	if got := binary.LittleEndian.Uint32(pkt[IKCP_SN_OFFSET : IKCP_SN_OFFSET+4]); got != 0 {
		t.Fatalf("sn=%d, want 0", got)
	}
	if got := binary.LittleEndian.Uint32(pkt[16:20]); got != 0 {
		t.Fatalf("una=%d, want 0", got)
	}
	if got := binary.LittleEndian.Uint32(pkt[20:24]); got != uint32(len(payload)) {
		t.Fatalf("len=%d, want %d", got, len(payload))
	}
	if !bytes.Equal(pkt[24:], payload) {
		t.Fatalf("payload mismatch: %q", pkt[24:])
	}

	// Input error codes: too short, wrong conv, truncated payload, invalid cmd.
	peer := NewKCP(0x43575931, nil)
	if rc := peer.Input(pkt[:23], IKCP_PACKET_REGULAR, false); rc != -1 {
		t.Fatalf("short packet rc=%d, want -1", rc)
	}
	badConv := append([]byte(nil), pkt...)
	binary.LittleEndian.PutUint32(badConv[0:4], 0xDEADBEEF)
	if rc := peer.Input(badConv, IKCP_PACKET_REGULAR, false); rc != -1 {
		t.Fatalf("bad conv rc=%d, want -1", rc)
	}
	trunc := append([]byte(nil), pkt[:len(pkt)-1]...)
	if rc := peer.Input(trunc, IKCP_PACKET_REGULAR, false); rc != -2 {
		t.Fatalf("truncated payload rc=%d, want -2", rc)
	}
	badLen := append([]byte(nil), pkt...)
	binary.LittleEndian.PutUint32(badLen[20:24], 0xFFFFFFFF)
	if rc := peer.Input(badLen, IKCP_PACKET_REGULAR, false); rc != -2 {
		t.Fatalf("huge length rc=%d, want -2", rc)
	}
	badCmd := append([]byte(nil), pkt...)
	badCmd[4] = 99
	if rc := peer.Input(badCmd, IKCP_PACKET_REGULAR, false); rc != -3 {
		t.Fatalf("unknown cmd rc=%d, want -3", rc)
	}
}

func TestMTUBoundsAndReserveBytes(t *testing.T) {
	var emitted [][]byte
	k := NewKCP(1, func(buf []byte, size int) {
		cp := make([]byte, size)
		copy(cp, buf[:size])
		emitted = append(emitted, cp)
	})

	// Reject MTU <= IKCP_OVERHEAD.
	for _, mtu := range []int{-10, 0, 1, 23, IKCP_OVERHEAD} {
		if rc := k.SetMtu(mtu); rc != -1 {
			t.Fatalf("SetMtu(%d) = %d, want -1", mtu, rc)
		}
	}
	// Reject MTU > math.MaxInt32 on 64-bit platforms without corrupting mtu/mss.
	if ^uint(0)>>63 == 1 {
		prevMtu, prevMss := k.mtu, k.mss
		over := int(uint64(math.MaxInt32) + 1)
		if rc := k.SetMtu(over); rc != -1 {
			t.Fatalf("SetMtu(%d) = %d, want -1", over, rc)
		}
		overU32 := int(uint64(math.MaxUint32) + 10)
		if rc := k.SetMtu(overU32); rc != -1 {
			t.Fatalf("SetMtu(%d) = %d, want -1", overU32, rc)
		}
		if k.mtu != prevMtu || k.mss != prevMss {
			t.Fatalf("oversized SetMtu mutated state: mtu=%d mss=%d", k.mtu, k.mss)
		}
	}

	// Minimum valid MTU: 25 (mss == 1).
	if rc := k.SetMtu(IKCP_OVERHEAD + 1); rc != 0 {
		t.Fatalf("SetMtu(%d) = %d, want 0", IKCP_OVERHEAD+1, rc)
	}
	if k.mss != 1 {
		t.Fatalf("mss=%d, want 1", k.mss)
	}

	// Transfer a 5-byte message across MSS=1 (5 fragments).
	link := newSimLink(101, 5, 0, 0, 0, false)
	a, b := newTestPair(link, 7)
	a.SetMtu(IKCP_OVERHEAD + 1)
	b.SetMtu(IKCP_OVERHEAD + 1)
	a.NoDelay(1, 10, 2, 0)
	b.NoDelay(1, 10, 2, 0)
	a.WndSize(16, 16)
	b.WndSize(16, 16)

	msg := []byte("ABCDE")
	if rc := a.Send(msg); rc != 0 {
		t.Fatalf("Send(MSS=1) = %d, want 0", rc)
	}
	recvBuf := make([]byte, 16)
	got := -1
	for step := 0; step < 200 && got < 0; step++ {
		link.nowMs += 5
		a.Update()
		b.Update()
		link.deliver(b, &link.aToB, true)
		link.deliver(a, &link.bToA, true)
		if n := b.Recv(recvBuf); n > 0 {
			got = n
		}
	}
	if got != len(msg) || !bytes.Equal(recvBuf[:got], msg) {
		t.Fatalf("MSS=1 recv got=%d data=%q, want %q", got, recvBuf[:max(got, 0)], msg)
	}

	// ReserveBytes validation & prefix preservation.
	emitted = nil
	k.SetMtu(100)
	if k.ReserveBytes(-1) {
		t.Fatal("ReserveBytes(-1) should fail")
	}
	if k.ReserveBytes(100 - IKCP_OVERHEAD) {
		t.Fatal("ReserveBytes(mtu-overhead) should fail (mss would be 0)")
	}
	if !k.ReserveBytes(4) {
		t.Fatal("ReserveBytes(4) failed")
	}
	if k.mss != 100-IKCP_OVERHEAD-4 {
		t.Fatalf("mss=%d, want %d", k.mss, 100-IKCP_OVERHEAD-4)
	}
	if k.SetMtu(IKCP_OVERHEAD+4) != -1 {
		t.Fatal("SetMtu(overhead+reserved) should fail")
	}
	if k.SetMtu(IKCP_OVERHEAD+5) != 0 {
		t.Fatal("SetMtu(overhead+reserved+1) should succeed")
	}
	// Reset MTU to 64 with 4 reserved bytes and verify output size and offset.
	k.SetMtu(64)
	copy(k.buffer[:4], []byte{0xAA, 0xBB, 0xCC, 0xDD})
	k.Send([]byte("hi"))
	k.Flush(false)
	if len(emitted) != 1 {
		t.Fatalf("expected 1 reserved output packet, got %d", len(emitted))
	}
	if len(emitted[0]) != 4+IKCP_OVERHEAD+2 {
		t.Fatalf("reserved output size=%d, want %d", len(emitted[0]), 4+IKCP_OVERHEAD+2)
	}
	if !bytes.Equal(emitted[0][:4], []byte{0xAA, 0xBB, 0xCC, 0xDD}) {
		t.Fatalf("reserved prefix clobbered: %x", emitted[0][:4])
	}
	if gotConv := binary.LittleEndian.Uint32(emitted[0][4:8]); gotConv != 1 {
		t.Fatalf("conv after reserved prefix = %d, want 1", gotConv)
	}

	// Shrinking MTU after queuing larger segment must not panic on Flush.
	k2 := NewKCP(2, func(buf []byte, size int) {})
	k2.SetMtu(1200)
	k2.Send(make([]byte, 1000))
	k2.SetMtu(100)
	k2.Flush(false)
}

func TestFragmentationReassemblyAndStreamMode(t *testing.T) {
	link := newSimLink(202, 5, 0, 0, 0, false)
	a, b := newTestPair(link, 42)
	a.SetMtu(124) // mss = 100
	b.SetMtu(124)
	a.NoDelay(1, 10, 2, 0)
	b.NoDelay(1, 10, 2, 0)
	a.WndSize(64, 64)
	b.WndSize(64, 64)

	// Empty send rejected.
	if rc := a.Send(nil); rc != -1 {
		t.Fatalf("Send(nil) = %d, want -1", rc)
	}
	if rc := a.Send([]byte{}); rc != -1 {
		t.Fatalf("Send(empty) = %d, want -1", rc)
	}
	// > 255 fragments rejected.
	if rc := a.Send(make([]byte, 255*100+1)); rc != -2 {
		t.Fatalf("Send(256 frags) = %d, want -2", rc)
	}
	// Receive on empty returns -1.
	if rc := b.Recv(make([]byte, 10)); rc != -1 {
		t.Fatalf("Recv(empty) = %d, want -1", rc)
	}

	// Send a 550-byte message (6 fragments: frg=5,4,3,2,1,0).
	big := make([]byte, 550)
	for i := range big {
		big[i] = byte(i*31 + 7)
	}
	if rc := a.Send(big); rc != 0 {
		t.Fatalf("Send(550) = %d, want 0", rc)
	}

	// Deliver only first 3 fragments and confirm PeekSize == -1, Recv == -2.
	a.cwnd = 10
	a.Flush(false)
	if len(link.aToB) < 6 {
		t.Fatalf("expected 6 wire packets, got %d", len(link.aToB))
	}
	link.nowMs += 10
	for i := 0; i < 3; i++ {
		if rc := b.Input(link.aToB[i].data, IKCP_PACKET_REGULAR, false); rc != 0 {
			t.Fatalf("Input frag %d: %d", i, rc)
		}
	}
	if ps := b.PeekSize(); ps != -1 {
		t.Fatalf("partial PeekSize = %d, want -1", ps)
	}
	if rc := b.Recv(make([]byte, 1000)); rc != -2 {
		t.Fatalf("partial Recv = %d, want -2", rc)
	}

	// Deliver remaining fragments in reverse order (5, 4, 3).
	for i := 5; i >= 3; i-- {
		if rc := b.Input(link.aToB[i].data, IKCP_PACKET_REGULAR, false); rc != 0 {
			t.Fatalf("Input frag %d: %d", i, rc)
		}
	}
	if ps := b.PeekSize(); ps != len(big) {
		t.Fatalf("complete PeekSize = %d, want %d", ps, len(big))
	}
	// Small buffer returns -3 without consuming message.
	if rc := b.Recv(make([]byte, len(big)-1)); rc != -3 {
		t.Fatalf("small buf Recv = %d, want -3", rc)
	}
	out := make([]byte, len(big))
	if n := b.Recv(out); n != len(big) {
		t.Fatalf("Recv = %d, want %d", n, len(big))
	}
	if !bytes.Equal(out, big) {
		t.Fatal("reassembled fragmented message mismatch")
	}

	// Stream mode coalescing check.
	var streamPkts [][]byte
	sa := NewKCP(9, func(buf []byte, size int) {
		cp := make([]byte, size)
		copy(cp, buf[:size])
		streamPkts = append(streamPkts, cp)
	})
	sa.SetMtu(124) // mss = 100
	sa.SetStreamMode(true)
	sa.Send([]byte("hello "))
	sa.Send([]byte("world"))
	if len(sa.snd_queue) != 1 {
		t.Fatalf("stream mode expected 1 coalesced segment, got %d", len(sa.snd_queue))
	}
	sa.Flush(false)
	if len(streamPkts) != 1 || streamPkts[0][5] != 0 || string(streamPkts[0][24:]) != "hello world" {
		t.Fatalf("unexpected stream output: pkts=%d", len(streamPkts))
	}
}

func TestPeekSizeAndRecvFrg255NoWraparound(t *testing.T) {
	// Regression: seg.frg == 255 must compare against int(seg.frg)+1 == 256, not uint8(255+1) == 0.
	k := NewKCP(55, nil)
	k.WndSize(512, 512)

	makePush := func(sn uint32, frg uint8, payload []byte) []byte {
		pkt := make([]byte, IKCP_OVERHEAD+len(payload))
		binary.LittleEndian.PutUint32(pkt[0:4], 55)
		pkt[4] = IKCP_CMD_PUSH
		pkt[5] = frg
		binary.LittleEndian.PutUint16(pkt[6:8], 512)
		binary.LittleEndian.PutUint32(pkt[12:16], sn)
		binary.LittleEndian.PutUint32(pkt[20:24], uint32(len(payload)))
		copy(pkt[IKCP_OVERHEAD:], payload)
		return pkt
	}

	// Crafted [frg=255, frg=0] (only 2 segments) must NOT pass length guard!
	if rc := k.Input(makePush(0, 255, []byte("a")), IKCP_PACKET_REGULAR, false); rc != 0 {
		t.Fatalf("Input sn=0: %d", rc)
	}
	if rc := k.Input(makePush(1, 0, []byte("b")), IKCP_PACKET_REGULAR, false); rc != 0 {
		t.Fatalf("Input sn=1: %d", rc)
	}
	if ps := k.PeekSize(); ps != -1 {
		t.Fatalf("PeekSize on 2-segment frg=255 = %d, want -1", ps)
	}
	if rc := k.Recv(make([]byte, 512)); rc != -2 {
		t.Fatalf("Recv on 2-segment frg=255 = %d, want -2", rc)
	}
	if len(k.rcv_queue) != 2 {
		t.Fatalf("rcv_queue mutated on incomplete frg=255: len=%d, want 2", len(k.rcv_queue))
	}

	// Complete 256-segment message [frg=255, 254, ..., 0] reassembles cleanly.
	k2 := NewKCP(55, nil)
	k2.WndSize(512, 512)
	want := make([]byte, 256)
	for i := 0; i < 256; i++ {
		want[i] = byte(i)
		frg := uint8(255 - i)
		if rc := k2.Input(makePush(uint32(i), frg, want[i:i+1]), IKCP_PACKET_REGULAR, false); rc != 0 {
			t.Fatalf("Input sn=%d: %d", i, rc)
		}
		if i < 255 {
			if ps := k2.PeekSize(); ps != -1 {
				t.Fatalf("incomplete 256-frag at i=%d: PeekSize=%d, want -1", i, ps)
			}
		}
	}
	if ps := k2.PeekSize(); ps != 256 {
		t.Fatalf("complete 256-frag PeekSize=%d, want 256", ps)
	}
	got := make([]byte, 256)
	if n := k2.Recv(got); n != 256 || !bytes.Equal(got, want) {
		t.Fatalf("complete 256-frag Recv n=%d match=%v", n, bytes.Equal(got, want))
	}
}

func TestStreamSendAtomicityOnTooManyFragments(t *testing.T) {
	// Regression: failed Send (-2) in stream mode must NOT partially mutate the tail segment of snd_queue.
	k := NewKCP(66, nil)
	k.SetMtu(124) // mss = 100
	k.SetStreamMode(true)

	if rc := k.Send([]byte("seed")); rc != 0 {
		t.Fatalf("initial Send = %d, want 0", rc)
	}
	if len(k.snd_queue) != 1 || string(k.snd_queue[0].data) != "seed" {
		t.Fatalf("unexpected initial snd_queue: %+v", k.snd_queue)
	}

	// Tail has 96 bytes free. Sending 96 + 255*100 + 1 requires 256 new segments -> must fail with -2 atomically!
	tooBig := bytes.Repeat([]byte{'X'}, 96+255*100+1)
	if rc := k.Send(tooBig); rc != -2 {
		t.Fatalf("oversized stream Send = %d, want -2", rc)
	}
	if len(k.snd_queue) != 1 {
		t.Fatalf("failed stream Send mutated snd_queue len to %d, want 1", len(k.snd_queue))
	}
	if string(k.snd_queue[0].data) != "seed" {
		t.Fatalf("failed stream Send corrupted tail segment: got %d bytes (%q), want %q",
			len(k.snd_queue[0].data), string(k.snd_queue[0].data[:min(16, len(k.snd_queue[0].data))]), "seed")
	}

	// Exact boundary: 96 + 255*100 bytes fills tail to 100B + 255 new segments -> must succeed!
	exact := bytes.Repeat([]byte{'Y'}, 96+255*100)
	if rc := k.Send(exact); rc != 0 {
		t.Fatalf("exact boundary stream Send = %d, want 0", rc)
	}
	if len(k.snd_queue) != 256 {
		t.Fatalf("exact boundary snd_queue len = %d, want 256", len(k.snd_queue))
	}
	if len(k.snd_queue[0].data) != 100 || string(k.snd_queue[0].data[:4]) != "seed" || k.snd_queue[0].data[99] != 'Y' {
		t.Fatalf("unexpected coalesced tail segment after exact boundary Send: len=%d", len(k.snd_queue[0].data))
	}
}

func TestLossReorderDuplicateFullDuplex(t *testing.T) {
	link := newSimLink(303, 15, 10, 0.20, 0.20, true)
	a, b := newTestPair(link, 0x43575931)
	a.SetMtu(1201)
	b.SetMtu(1201)
	a.NoDelay(1, 10, 2, 0)
	b.NoDelay(1, 10, 2, 0)
	a.WndSize(128, 128)
	b.WndSize(128, 128)

	const numMsgs = 120
	rng := rand.New(rand.NewSource(999))
	wantAB := make([][]byte, numMsgs)
	wantBA := make([][]byte, numMsgs)
	for i := 0; i < numMsgs; i++ {
		sz := 1 + rng.Intn(2500) // mixes single-seg and multi-frag messages
		wantAB[i] = make([]byte, sz)
		rng.Read(wantAB[i])
		wantBA[i] = make([]byte, sz)
		rng.Read(wantBA[i])
	}

	sentAB, sentBA := 0, 0
	var gotAB, gotBA [][]byte
	scratch := make([]byte, 4096)

	for step := 0; step < 30000; step++ {
		link.nowMs += 5

		for sentAB < numMsgs && a.WaitSnd() < 64 {
			if rc := a.Send(wantAB[sentAB]); rc != 0 {
				t.Fatalf("a.Send(%d) = %d", sentAB, rc)
			}
			sentAB++
		}
		for sentBA < numMsgs && b.WaitSnd() < 64 {
			if rc := b.Send(wantBA[sentBA]); rc != 0 {
				t.Fatalf("b.Send(%d) = %d", sentBA, rc)
			}
			sentBA++
		}

		a.Update()
		b.Update()
		link.deliver(b, &link.aToB, true)
		link.deliver(a, &link.bToA, true)

		for {
			n := b.Recv(scratch)
			if n < 0 {
				break
			}
			cp := make([]byte, n)
			copy(cp, scratch[:n])
			gotAB = append(gotAB, cp)
		}
		for {
			n := a.Recv(scratch)
			if n < 0 {
				break
			}
			cp := make([]byte, n)
			copy(cp, scratch[:n])
			gotBA = append(gotBA, cp)
		}

		if len(gotAB) == numMsgs && len(gotBA) == numMsgs && a.WaitSnd() == 0 && b.WaitSnd() == 0 {
			break
		}
	}

	if len(gotAB) != numMsgs || len(gotBA) != numMsgs {
		t.Fatalf("incomplete delivery under loss/reorder/dup: gotAB=%d gotBA=%d want=%d (aWait=%d bWait=%d)",
			len(gotAB), len(gotBA), numMsgs, a.WaitSnd(), b.WaitSnd())
	}
	if a.WaitSnd() != 0 || b.WaitSnd() != 0 {
		t.Fatalf("unacked segments remain: a=%d b=%d", a.WaitSnd(), b.WaitSnd())
	}
	for i := 0; i < numMsgs; i++ {
		if !bytes.Equal(gotAB[i], wantAB[i]) {
			t.Fatalf("A->B message %d mismatch", i)
		}
		if !bytes.Equal(gotBA[i], wantBA[i]) {
			t.Fatalf("B->A message %d mismatch", i)
		}
	}
	if link.dropped == 0 {
		t.Fatal("expected non-zero packet drops in lossy test")
	}
}

func TestFastRetransmitAndSpuriousSuppression(t *testing.T) {
	var now uint32 = 100
	var aOut, bOut [][]byte

	a := NewKCP(11, func(buf []byte, size int) {
		cp := make([]byte, size)
		copy(cp, buf[:size])
		aOut = append(aOut, cp)
	})
	b := NewKCP(11, func(buf []byte, size int) {
		cp := make([]byte, size)
		copy(cp, buf[:size])
		bOut = append(bOut, cp)
	})
	a.clock = func() uint32 { return now }
	b.clock = func() uint32 { return now }

	a.SetMtu(100) // mss = 76
	b.SetMtu(100)
	a.NoDelay(1, 10, 2, 0) // resend = 2, nc = 0
	b.NoDelay(1, 10, 2, 0)
	a.WndSize(64, 64)
	b.WndSize(64, 64)
	// Raise cwnd so 5 segments can be sent in one burst (testing fast retransmit directly).
	a.cwnd = 10
	a.incr = 10 * a.mss

	for i := 0; i < 5; i++ {
		a.Send(bytes.Repeat([]byte{byte('a' + i)}, 70))
	}
	a.Flush(false)
	if len(aOut) != 5 {
		t.Fatalf("expected 5 initial packets, got %d", len(aOut))
	}

	// Drop sn=0; deliver sn=1 and sn=2 to B (each triggers immediate ACK).
	now += 10 // t=110 (well before default 200ms RTO!)
	b.Input(aOut[1], IKCP_PACKET_REGULAR, true)
	b.Input(aOut[2], IKCP_PACKET_REGULAR, true)
	if len(bOut) != 2 {
		t.Fatalf("expected 2 immediate ACKs, got %d", len(bOut))
	}

	// Feed both ACKs to A -> sn=0 reaches fastack=2.
	now += 5 // t=115
	a.Input(bOut[0], IKCP_PACKET_REGULAR, true)
	a.Input(bOut[1], IKCP_PACKET_REGULAR, true)
	if len(a.snd_buf) == 0 || a.snd_buf[0].sn != 0 || a.snd_buf[0].fastack != 2 {
		t.Fatalf("expected sn=0 fastack=2, got snd_buf=%+v", a.snd_buf)
	}

	// Flush triggers fast retransmit of sn=0 BEFORE RTO (115 < 100+200) and cuts ssthresh/cwnd.
	origOut := aOut
	aOut = nil
	a.Flush(false)
	if len(aOut) != 1 {
		t.Fatalf("expected 1 fast-retransmitted packet, got %d", len(aOut))
	}
	if sn := binary.LittleEndian.Uint32(aOut[0][IKCP_SN_OFFSET : IKCP_SN_OFFSET+4]); sn != 0 {
		t.Fatalf("fast-retransmitted sn=%d, want 0", sn)
	}
	if a.snd_buf[0].xmit != 2 || a.snd_buf[0].ts != 115 {
		t.Fatalf("unexpected sn=0 post-fastretx state: xmit=%d ts=%d", a.snd_buf[0].xmit, a.snd_buf[0].ts)
	}
	// Verify Reno fast-recovery update: inflight=5 -> ssthresh=max(5/2,2)=2, cwnd=ssthresh+2=4.
	if a.ssthresh != 2 || a.cwnd != 4 {
		t.Fatalf("post-fastretx ssthresh=%d cwnd=%d, want 2 and 4", a.ssthresh, a.cwnd)
	}

	// Late ACKs for sn=3 and sn=4 (sent at t=100 < sn=0's retx ts=115) MUST NOT spuriously re-trigger fast retx!
	bOut = nil
	now += 1 // t=116
	b.Input(origOut[3], IKCP_PACKET_REGULAR, true)
	b.Input(origOut[4], IKCP_PACKET_REGULAR, true)
	a.Input(bOut[0], IKCP_PACKET_REGULAR, true)
	a.Input(bOut[1], IKCP_PACKET_REGULAR, true)
	if a.snd_buf[0].fastack != 0 {
		t.Fatalf("late pre-retx ACKs spuriously incremented fastack to %d", a.snd_buf[0].fastack)
	}

	// Deliver fast-retransmitted sn=0 to B -> all 5 messages become readable in order.
	b.Input(aOut[0], IKCP_PACKET_REGULAR, true)
	buf := make([]byte, 100)
	for i := 0; i < 5; i++ {
		n := b.Recv(buf)
		if n != 70 || buf[0] != byte('a'+i) {
			t.Fatalf("Recv(%d) = (%d, %q), want 70x%q", i, n, buf[:max(n, 0)], byte('a'+i))
		}
	}
}

func TestRTOBackoffCheckAndDeadlink(t *testing.T) {
	t.Run("nodelay_1_backoff_1.5x_and_deadlink", func(t *testing.T) {
		var now uint32 = 1000
		emits := 0
		k := NewKCP(1, func(buf []byte, size int) { emits++ })
		k.clock = func() uint32 { return now }
		k.NoDelay(1, 10, 2, 0)
		k.Update()
		k.Send([]byte("lost-packet"))

		// Initial send at t=1010 (first interval after Update at t=1000).
		if next := k.Check(); next != 1010 {
			t.Fatalf("Check() before first send = %d, want 1010", next)
		}
		now = 1010
		k.Update()
		if emits != 1 {
			t.Fatalf("expected 1 initial emit, got %d", emits)
		}
		// Initial rto is IKCP_RTO_DEF (200), resendts = 1010 + 200 = 1210.
		if k.snd_buf[0].rto != 200 || k.snd_buf[0].resendts != 1210 {
			t.Fatalf("initial rto=%d resendts=%d, want 200 and 1210", k.snd_buf[0].rto, k.snd_buf[0].resendts)
		}

		// Jump to first RTO timeout (1210): nodelay=1 grows rto by 1.5x (200 -> 300), cwnd resets to 1.
		k.cwnd = 10
		now = 1210
		k.Update()
		if emits != 2 {
			t.Fatalf("expected 2 emits after first RTO, got %d", emits)
		}
		if k.snd_buf[0].rto != 300 {
			t.Fatalf("rto after 1st nodelay=1 backoff = %d, want 300", k.snd_buf[0].rto)
		}
		if k.cwnd != 1 || k.ssthresh != 5 {
			t.Fatalf("RTO timeout congestion reaction: cwnd=%d ssthresh=%d, want 1 and 5", k.cwnd, k.ssthresh)
		}

		// Keep timing out until IKCP_DEADLINK (20) transmissions; verify cap at IKCP_RTO_MAX and deadlink state.
		for k.snd_buf[0].xmit < IKCP_DEADLINK {
			now = k.snd_buf[0].resendts
			k.Update()
			if k.snd_buf[0].rto > IKCP_RTO_MAX {
				t.Fatalf("rto %d exceeded IKCP_RTO_MAX %d", k.snd_buf[0].rto, IKCP_RTO_MAX)
			}
		}
		if k.State() != math.MaxUint32 {
			t.Fatalf("expected deadlink state 0xFFFFFFFF after %d xmits, got 0x%x", IKCP_DEADLINK, k.State())
		}
	})

	t.Run("nodelay_0_backoff_2x", func(t *testing.T) {
		var now uint32 = 500
		k := NewKCP(2, func(buf []byte, size int) {})
		k.clock = func() uint32 { return now }
		k.NoDelay(0, 100, 0, 0)
		k.Send([]byte("tcp-like"))
		k.Flush(false)
		rto0 := k.snd_buf[0].rto // 200
		now = k.snd_buf[0].resendts
		k.Flush(false)
		if k.snd_buf[0].rto != rto0*2 {
			t.Fatalf("nodelay=0 expected 2x backoff %d, got %d", rto0*2, k.snd_buf[0].rto)
		}
	})
}

func TestZeroWindowProbingAndRecovery(t *testing.T) {
	var now uint32 = 100
	var aOut, bOut [][]byte

	a := NewKCP(77, func(buf []byte, size int) {
		cp := make([]byte, size)
		copy(cp, buf[:size])
		aOut = append(aOut, cp)
	})
	b := NewKCP(77, func(buf []byte, size int) {
		cp := make([]byte, size)
		copy(cp, buf[:size])
		bOut = append(bOut, cp)
	})
	a.clock = func() uint32 { return now }
	b.clock = func() uint32 { return now }

	a.SetMtu(200)
	b.SetMtu(200)
	a.NoDelay(1, 10, 2, 0)
	b.NoDelay(1, 10, 2, 0)
	a.WndSize(4, 4)
	b.WndSize(4, 4)

	// Queue 8 messages on A while B never calls Recv yet.
	for i := 0; i < 8; i++ {
		a.Send([]byte{byte('0' + i), 'x', 'y'})
	}

	// Run exchange until B's rcv_queue is full (4 packets) and A observes rmt_wnd == 0.
	for step := 0; step < 50 && a.rmt_wnd > 0; step++ {
		now += 10
		a.Update()
		b.Update()
		for _, p := range aOut {
			b.Input(p, IKCP_PACKET_REGULAR, true)
		}
		aOut = nil
		for _, p := range bOut {
			a.Input(p, IKCP_PACKET_REGULAR, true)
		}
		bOut = nil
	}

	if a.rmt_wnd != 0 {
		t.Fatalf("expected A rmt_wnd == 0 when B rcv_queue is full, got %d (b.rcv_queue=%d)", a.rmt_wnd, len(b.rcv_queue))
	}
	if a.WaitSnd() == 0 {
		t.Fatal("expected remaining queued segments on A blocked by zero window")
	}

	// First flush with rmt_wnd==0 schedules probe_wait = IKCP_PROBE_INIT (7000ms).
	a.Flush(false)
	if a.probe_wait != IKCP_PROBE_INIT {
		t.Fatalf("probe_wait=%d, want %d", a.probe_wait, IKCP_PROBE_INIT)
	}

	// Advance clock by IKCP_PROBE_INIT -> A emits IKCP_CMD_WASK!
	aOut = nil
	now += IKCP_PROBE_INIT
	a.Flush(false)
	sawWask := false
	for _, p := range aOut {
		if len(p) >= IKCP_OVERHEAD && p[4] == IKCP_CMD_WASK {
			sawWask = true
		}
		b.Input(p, IKCP_PACKET_REGULAR, false)
	}
	if !sawWask {
		t.Fatal("expected A to emit IKCP_CMD_WASK after IKCP_PROBE_INIT")
	}
	if a.probe_wait != IKCP_PROBE_INIT+IKCP_PROBE_INIT/2 {
		t.Fatalf("probe_wait backoff=%d, want %d", a.probe_wait, IKCP_PROBE_INIT+IKCP_PROBE_INIT/2)
	}

	// B responds with IKCP_CMD_WINS (still wnd=0 since B hasn't drained).
	bOut = nil
	b.Flush(false)
	sawWinsZero := false
	for _, p := range bOut {
		if len(p) >= IKCP_OVERHEAD && p[4] == IKCP_CMD_WINS && binary.LittleEndian.Uint16(p[6:8]) == 0 {
			sawWinsZero = true
		}
		a.Input(p, IKCP_PACKET_REGULAR, false)
	}
	if !sawWinsZero {
		t.Fatal("expected B to reply IKCP_CMD_WINS with wnd=0")
	}

	// Now B drains its receive queue -> fastRecover sets IKCP_ASK_TELL -> immediate WINS with wnd > 0!
	buf := make([]byte, 32)
	var received []byte
	for {
		n := b.Recv(buf)
		if n < 0 {
			break
		}
		received = append(received, buf[0])
	}
	if len(received) < 4 {
		t.Fatalf("expected at least 4 drained messages, got %d", len(received))
	}

	bOut = nil
	b.Flush(false)
	sawWinsOpen := false
	for _, p := range bOut {
		if len(p) >= IKCP_OVERHEAD && p[4] == IKCP_CMD_WINS && binary.LittleEndian.Uint16(p[6:8]) > 0 {
			sawWinsOpen = true
		}
		a.Input(p, IKCP_PACKET_REGULAR, false)
	}
	if !sawWinsOpen {
		t.Fatal("expected B fastRecover to emit IKCP_CMD_WINS with wnd > 0")
	}
	if a.rmt_wnd == 0 {
		t.Fatal("expected A rmt_wnd > 0 after receiving WINS")
	}

	// Complete remaining transfer and verify all 8 messages arrived in order.
	for step := 0; step < 100 && (len(received) < 8 || a.WaitSnd() > 0); step++ {
		now += 10
		a.Update()
		b.Update()
		for _, p := range aOut {
			b.Input(p, IKCP_PACKET_REGULAR, true)
		}
		aOut = nil
		for _, p := range bOut {
			a.Input(p, IKCP_PACKET_REGULAR, true)
		}
		bOut = nil
		for {
			n := b.Recv(buf)
			if n < 0 {
				break
			}
			received = append(received, buf[0])
		}
	}
	if string(received) != "01234567" {
		t.Fatalf("received=%q, want 01234567", string(received))
	}
	if a.probe_wait != 0 || a.ts_probe != 0 {
		t.Fatalf("expected probe timers cleared after recovery, got wait=%d ts=%d", a.probe_wait, a.ts_probe)
	}
}

func TestCongestionControlRenoAIMD(t *testing.T) {
	// Verify nc == 0 strictly enforces cwnd slow-start up to IKCP_THRESH_INIT (32) followed by
	// linear AIMD congestion avoidance, whereas nc == 1 bypasses cwnd.
	linkNC0 := newSimLink(404, 10, 0, 0, 0, false)
	a0, b0 := newTestPair(linkNC0, 100)
	a0.SetMtu(1201)
	b0.SetMtu(1201)
	a0.NoDelay(1, 10, 2, 0) // nc = 0 (Reno/AIMD enabled)
	b0.NoDelay(1, 10, 2, 0)
	a0.WndSize(128, 128)
	b0.WndSize(128, 128)

	if a0.ssthresh != IKCP_THRESH_INIT || IKCP_THRESH_INIT != 16 || IKCP_THRESH_MIN != 2 {
		t.Fatalf("unexpected thresholds: ssthresh=%d init=%d min=%d", a0.ssthresh, IKCP_THRESH_INIT, IKCP_THRESH_MIN)
	}

	for i := 0; i < 200; i++ {
		a0.Send(make([]byte, 1000))
	}
	// First flush with cwnd == 1 MUST emit only 1 segment (NOT 128!).
	a0.Flush(false)
	if len(a0.snd_buf) != 1 {
		t.Fatalf("nc=0 initial flight = %d, want 1 (congestion control must be active!)", len(a0.snd_buf))
	}

	// Deliver first packet + ACK -> slow start cwnd: 1 -> 2.
	linkNC0.nowMs += 10
	linkNC0.deliver(b0, &linkNC0.aToB, true)
	linkNC0.nowMs += 10
	linkNC0.deliver(a0, &linkNC0.bToA, true)
	if a0.cwnd != 2 {
		t.Fatalf("after 1st ACK slow-start cwnd=%d, want 2", a0.cwnd)
	}

	// Continue running and verify:
	// 1. Slow-start ramps smoothly (at most doubling per RTT) up to IKCP_THRESH_INIT (32), never jumping to 128.
	// 2. Once cwnd >= ssthresh, congestion avoidance grows linearly via AIMD (<= 2 per step).
	prevCwnd := a0.cwnd
	sawSlowStartReachedThresh := false
	sawAIMDGrowth := false
	scratch := make([]byte, 2048)
	for step := 0; step < 400 && a0.WaitSnd() > 0; step++ {
		linkNC0.nowMs += 10
		a0.Update()
		b0.Update()
		linkNC0.deliver(b0, &linkNC0.aToB, true)
		linkNC0.deliver(a0, &linkNC0.bToA, true)
		for b0.Recv(scratch) >= 0 {
		}
		if a0.cwnd > prevCwnd {
			if prevCwnd < a0.ssthresh {
				// During slow-start, cwnd can at most double in a single RTT step (plus 1 if crossing ssthresh).
				maxSlowStartStep := prevCwnd*2 + 1
				if a0.cwnd > maxSlowStartStep {
					t.Fatalf("slow-start cwnd jumped abruptly from %d to %d (max expected %d)", prevCwnd, a0.cwnd, maxSlowStartStep)
				}
				if a0.cwnd >= a0.ssthresh {
					sawSlowStartReachedThresh = true
				}
			} else {
				// Above ssthresh, KCP Reno/AIMD congestion avoidance adds (mss*mss)/incr + mss/16 per ACK,
				// bounding single-RTT growth to 1 + ceil(prevCwnd/16) + 1 (fractional carry), strictly sub-doubling.
				maxAIMDStep := uint32(2) + (prevCwnd+15)/16
				if a0.cwnd-prevCwnd > maxAIMDStep {
					t.Fatalf("AIMD cwnd jumped abruptly from %d to %d above ssthresh=%d (max expected delta %d)", prevCwnd, a0.cwnd, a0.ssthresh, maxAIMDStep)
				}
				if a0.cwnd >= a0.ssthresh+4 {
					sawAIMDGrowth = true
				}
			}
			prevCwnd = a0.cwnd
		}
	}
	if !sawSlowStartReachedThresh {
		t.Fatalf("expected slow-start to reach ssthresh=%d, ended at cwnd=%d", a0.ssthresh, a0.cwnd)
	}
	if !sawAIMDGrowth {
		t.Fatalf("expected linear AIMD cwnd growth >= %d, ended at cwnd=%d", a0.ssthresh+3, a0.cwnd)
	}

	// Contrast with nc=1: first flush immediately fills up to min(snd_wnd, rmt_wnd)=32.
	linkNC1 := newSimLink(405, 10, 0, 0, 0, false)
	a1, _ := newTestPair(linkNC1, 101)
	a1.SetMtu(1201)
	a1.NoDelay(1, 10, 2, 1) // nc = 1
	a1.WndSize(32, 32)
	for i := 0; i < 40; i++ {
		a1.Send(make([]byte, 1000))
	}
	a1.Flush(false)
	if len(a1.snd_buf) != 32 {
		t.Fatalf("nc=1 initial flight = %d, want 32", len(a1.snd_buf))
	}
}

func TestUint32Wraparound(t *testing.T) {
	link := newSimLink(505, 5, 5, 0.15, 0.10, true)
	link.nowMs = math.MaxUint32 - 40
	a, b := newTestPair(link, 0x12345678)
	a.SetMtu(256)
	b.SetMtu(256)
	a.NoDelay(1, 10, 2, 0)
	b.NoDelay(1, 10, 2, 0)
	a.WndSize(64, 64)
	b.WndSize(64, 64)

	// Start sequence numbers just before 32-bit wraparound.
	startSN := uint32(math.MaxUint32 - 3)
	a.snd_una = startSN
	a.snd_nxt = startSN
	b.rcv_nxt = startSN
	b.snd_una = startSN
	b.snd_nxt = startSN
	a.rcv_nxt = startSN

	const count = 40
	for i := 0; i < count; i++ {
		a.Send([]byte{byte(i), byte(i ^ 0x5A)})
	}

	var got [][]byte
	scratch := make([]byte, 256)
	for step := 0; step < 5000 && (len(got) < count || a.WaitSnd() > 0); step++ {
		link.nowMs += 5 // wraps uint32 clock across 0
		a.Update()
		b.Update()
		link.deliver(b, &link.aToB, true)
		link.deliver(a, &link.bToA, true)
		for {
			n := b.Recv(scratch)
			if n < 0 {
				break
			}
			cp := make([]byte, n)
			copy(cp, scratch[:n])
			got = append(got, cp)
		}
	}

	if len(got) != count || a.WaitSnd() != 0 {
		t.Fatalf("wraparound failed: got=%d want=%d waitSnd=%d", len(got), count, a.WaitSnd())
	}
	for i := 0; i < count; i++ {
		if len(got[i]) != 2 || got[i][0] != byte(i) || got[i][1] != byte(i^0x5A) {
			t.Fatalf("wraparound msg %d mismatch: %x", i, got[i])
		}
	}
	if a.snd_una != startSN+count || b.rcv_nxt != startSN+count {
		t.Fatalf("unexpected wrapped counters: snd_una=%d rcv_nxt=%d want=%d", a.snd_una, b.rcv_nxt, startSN+count)
	}
}

func TestInputMalformedAndFuzzStress(t *testing.T) {
	rng := rand.New(rand.NewSource(2026))
	k := NewKCP(0x43575931, func(buf []byte, size int) {
		if size < 0 || size > len(buf) {
			t.Fatalf("invalid output bounds: size=%d len=%d", size, len(buf))
		}
	})
	k.SetMtu(1201)
	k.NoDelay(1, 10, 2, 0)
	k.WndSize(64, 64)

	scratch := make([]byte, 4096)
	for i := 0; i < 5000; i++ {
		sz := rng.Intn(300)
		pkt := make([]byte, sz)
		rng.Read(pkt)
		// Half the time force matching conv and valid cmd so parser reaches deep logic.
		if sz >= IKCP_OVERHEAD && i%2 == 0 {
			binary.LittleEndian.PutUint32(pkt[0:4], 0x43575931)
			cmds := []byte{IKCP_CMD_PUSH, IKCP_CMD_ACK, IKCP_CMD_WASK, IKCP_CMD_WINS}
			pkt[4] = cmds[rng.Intn(len(cmds))]
			rem := sz - IKCP_OVERHEAD
			if i%4 == 0 {
				binary.LittleEndian.PutUint32(pkt[20:24], uint32(rng.Intn(rem+1)))
			}
		}
		_ = k.Input(pkt, i%3 != 0, i%2 == 0)
		if i%10 == 0 {
			k.Update()
			_ = k.Check()
		}
		for k.Recv(scratch) >= 0 {
		}
	}
}

func FuzzKCPInput(f *testing.F) {
	// Seed with valid PUSH, ACK, WASK, WINS headers.
	for _, cmd := range []uint8{IKCP_CMD_PUSH, IKCP_CMD_ACK, IKCP_CMD_WASK, IKCP_CMD_WINS} {
		hdr := make([]byte, IKCP_OVERHEAD+4)
		binary.LittleEndian.PutUint32(hdr[0:4], 1)
		hdr[4] = cmd
		binary.LittleEndian.PutUint16(hdr[6:8], 32)
		if cmd == IKCP_CMD_PUSH {
			binary.LittleEndian.PutUint32(hdr[20:24], 4)
		}
		f.Add(hdr)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		k := NewKCP(1, func(buf []byte, size int) {
			if size < 0 || size > len(buf) {
				t.Fatalf("invalid output slice %d/%d", size, len(buf))
			}
		})
		k.NoDelay(1, 10, 2, 0)
		k.WndSize(32, 32)
		k.SetMtu(1201)
		_ = k.Input(data, IKCP_PACKET_REGULAR, true)
		k.Update()
		_ = k.Check()
		buf := make([]byte, 4096)
		for k.Recv(buf) >= 0 {
		}
	})
}

func TestConcurrentIndependentPairsRace(t *testing.T) {
	// Verify zero shared mutable global state across concurrent independent KCP pairs under -race.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			var muA, muB sync.Mutex
			chAB := make(chan []byte, 256)
			chBA := make(chan []byte, 256)

			a := NewKCP(uint32(100+id), func(buf []byte, size int) {
				cp := make([]byte, size)
				copy(cp, buf[:size])
				select {
				case chAB <- cp:
				default:
				}
			})
			b := NewKCP(uint32(100+id), func(buf []byte, size int) {
				cp := make([]byte, size)
				copy(cp, buf[:size])
				select {
				case chBA <- cp:
				default:
				}
			})
			a.SetMtu(512)
			b.SetMtu(512)
			a.NoDelay(1, 10, 2, 0)
			b.NoDelay(1, 10, 2, 0)
			a.WndSize(64, 64)
			b.WndSize(64, 64)
			a.Update()
			b.Update()

			const total = 30
			done := make(chan struct{})
			go func() {
				ticker := time.NewTicker(5 * time.Millisecond)
				defer ticker.Stop()
				for {
					select {
					case <-done:
						return
					case pkt := <-chAB:
						muB.Lock()
						_ = b.Input(pkt, IKCP_PACKET_REGULAR, true)
						muB.Unlock()
					case pkt := <-chBA:
						muA.Lock()
						_ = a.Input(pkt, IKCP_PACKET_REGULAR, true)
						muA.Unlock()
					case <-ticker.C:
						muA.Lock()
						a.Update()
						muA.Unlock()
						muB.Lock()
						b.Update()
						muB.Unlock()
					}
				}
			}()

			for i := 0; i < total; i++ {
				payload := bytes.Repeat([]byte{byte(i)}, 200)
				muA.Lock()
				rc := a.Send(payload)
				a.Update()
				muA.Unlock()
				if rc != 0 {
					t.Errorf("pair %d Send(%d)=%d", id, i, rc)
				}
			}

			got := 0
			buf := make([]byte, 512)
			deadline := time.Now().Add(5 * time.Second)
			for got < total && time.Now().Before(deadline) {
				muB.Lock()
				n := b.Recv(buf)
				muB.Unlock()
				if n >= 0 {
					if n != 200 || buf[0] != byte(got) {
						t.Errorf("pair %d msg %d corrupted", id, got)
					}
					got++
				} else {
					time.Sleep(2 * time.Millisecond)
				}
			}
			close(done)
			if got != total {
				t.Errorf("pair %d received %d/%d messages", id, got, total)
			}
		}(g)
	}
	wg.Wait()
}
