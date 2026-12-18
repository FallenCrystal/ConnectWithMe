package multipath_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	goruntime "runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/plugins/mux/multipath"
	"ConnectWithMe/plugins/mux/multipath/internal/kcp"
)

type trackingCarrier struct {
	inner contract.FrameCarrier

	mu       sync.Mutex
	sent     int
	recvd    int
	cleanups *atomic.Int64
	total    *atomic.Int64
}

func newTrackingCarrierPair(maxFrame int, total, cleanups *atomic.Int64) (*trackingCarrier, *trackingCarrier) {
	a, b := newChanCarrierPair(maxFrame)
	return &trackingCarrier{inner: a, total: total, cleanups: cleanups},
		&trackingCarrier{inner: b, total: total, cleanups: cleanups}
}

func (c *trackingCarrier) track(b *model.Buffer) {
	if b == nil || c.total == nil || c.cleanups == nil {
		return
	}
	c.total.Add(1)
	goruntime.AddCleanup(b, func(cnt *atomic.Int64) {
		cnt.Add(1)
	}, c.cleanups)
}

func (c *trackingCarrier) MaxFrameBytes() int          { return c.inner.MaxFrameBytes() }
func (c *trackingCarrier) SetDeadline(t time.Time) error { return c.inner.SetDeadline(t) }
func (c *trackingCarrier) Close() error                { return c.inner.Close() }
func (c *trackingCarrier) SendFrame(ctx context.Context, frame *model.Buffer) error {
	c.mu.Lock()
	c.sent++
	c.mu.Unlock()
	return c.inner.SendFrame(ctx, frame)
}
func (c *trackingCarrier) RecvFrame(ctx context.Context) (*model.Buffer, error) {
	b, err := c.inner.RecvFrame(ctx)
	if err == nil && b != nil {
		c.mu.Lock()
		c.recvd++
		c.mu.Unlock()
		c.track(b)
	}
	return b, err
}

type cloningCarrier struct {
	inner contract.FrameCarrier
}

func (c *cloningCarrier) MaxFrameBytes() int          { return c.inner.MaxFrameBytes() }
func (c *cloningCarrier) SetDeadline(t time.Time) error { return c.inner.SetDeadline(t) }
func (c *cloningCarrier) Close() error                { return c.inner.Close() }
func (c *cloningCarrier) RecvFrame(ctx context.Context) (*model.Buffer, error) {
	return c.inner.RecvFrame(ctx)
}
func (c *cloningCarrier) SendFrame(ctx context.Context, frame *model.Buffer) error {
	if frame == nil {
		return errors.New("nil frame")
	}
	cp := frame.Clone()
	frame.Release()
	return c.inner.SendFrame(ctx, cp)
}

func TestChallenger_WireMalformedAndControlAbuse(t *testing.T) {
	cfg := multipath.NewConfig()
	cfg.ProbeWarmupInterval = schema.Duration(40 * time.Millisecond)
	cfg.ProbeInterval = schema.Duration(200 * time.Millisecond)
	pol := &testPathPolicy{minSamples: 2}
	muxA, muxB, ctrlA, ctrlB, acceptA, acceptB, extA, _, _, _, _, _ := newTestMuxPair(t, cfg, cfg, pol, pol)

	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:7101", Transport: "tcp"}
	relCaps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535, CostWeight: 100}
	cRelA, cRelB := newChanCarrierPair(65535)
	if err := muxA.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionOutbound, "rel", ep, ep, relCaps), Carrier: cRelA}); err != nil {
		t.Fatalf("AddLink rel A: %v", err)
	}
	if err := muxB.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionInbound, "rel", ep, ep, relCaps), Carrier: cRelB}); err != nil {
		t.Fatalf("AddLink rel B: %v", err)
	}

	unrelCaps := model.LinkCapabilities{NativeReliability: model.ReliabilityUnreliablePacket, MaxFrameBytes: 1202, CostWeight: 100}
	cUnrelA, cUnrelB := newChanCarrierPair(1202)
	if err := muxA.AddLink(contract.MuxLinkHandle{ID: 2, Meta: model.NewLinkMeta(model.DirectionOutbound, "unrel", ep, ep, unrelCaps), Carrier: cUnrelA}); err != nil {
		t.Fatalf("AddLink unrel A: %v", err)
	}
	if err := muxB.AddLink(contract.MuxLinkHandle{ID: 2, Meta: model.NewLinkMeta(model.DirectionInbound, "unrel", ep, ep, unrelCaps), Carrier: cUnrelB}); err != nil {
		t.Fatalf("AddLink unrel B: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Helper to inject arbitrary raw frames into muxA via cRelB / cUnrelB.
	inject := func(carrier *chanFrameCarrier, raw []byte) {
		b := model.AcquireBuffer(len(raw))
		copy(b.Bytes(), raw)
		_ = carrier.SendFrame(ctx, b)
	}

	// 1) Truncated / wrong-version / invalid-length / unknown-type frames on reliable link.
	inject(cRelB, []byte{})
	for ver := uint8(0); ver <= 15; ver++ {
		if ver == 1 {
			continue
		}
		for typ := uint8(0); typ <= 0xF; typ++ {
			inject(cRelB, []byte{(ver << 4) | typ, 0, 0, 0})
		}
	}
	for _, typ := range []uint8{0x0, 0x8, 0x9, 0xA, 0xE} {
		inject(cRelB, []byte{(1 << 4) | typ, 0, 0, 0, 0})
	}
	// PROBE_PING / PROBE_PONG invalid lengths (1, 31, 33)
	for _, l := range []int{1, 31, 33} {
		p := make([]byte, l)
		p[0] = (1 << 4) | 0x1
		inject(cRelB, p)
		p2 := make([]byte, l)
		p2[0] = (1 << 4) | 0x2
		inject(cRelB, p2)
	}
	// STREAM_DATA truncated (<16), unknown channel, Seq=0 on ChannelID 0
	inject(cRelB, []byte{(1 << 4) | 0x3, 0, 0, 0, 0, 0, 0, 1})
	sdZeroSeq := make([]byte, 20)
	sdZeroSeq[0] = (1 << 4) | 0x3
	binary.BigEndian.PutUint32(sdZeroSeq[4:8], 0)
	binary.BigEndian.PutUint64(sdZeroSeq[8:16], 0)
	inject(cRelB, sdZeroSeq)
	sdUnknown := make([]byte, 20)
	sdUnknown[0] = (1 << 4) | 0x3
	binary.BigEndian.PutUint32(sdUnknown[4:8], 99999)
	binary.BigEndian.PutUint64(sdUnknown[8:16], 1)
	inject(cRelB, sdUnknown)

	// STREAM_ACK invalid lengths (1, 19, 21)
	for _, l := range []int{1, 19, 21} {
		sa := make([]byte, l)
		sa[0] = (1 << 4) | 0x4
		inject(cRelB, sa)
	}
	// DATAGRAM invalid lengths & unknown/wrong-type channel
	inject(cRelB, []byte{(1 << 4) | 0x5, 0, 0})
	dgCtrl := make([]byte, 12)
	dgCtrl[0] = (1 << 4) | 0x5
	binary.BigEndian.PutUint32(dgCtrl[2:6], 0) // ChannelID 0 is reliable_message, not unreliable
	dgCtrl[8] = 0
	dgCtrl[9] = 1
	inject(cRelB, dgCtrl)

	// EXT_DATAGRAM truncated (1, 3)
	inject(cRelB, []byte{(1 << 4) | 0x6})
	inject(cRelB, []byte{(1 << 4) | 0x6, 0, 1})
	// LINK_GOAWAY invalid lengths (1, 3, 5) — note: valid 4-byte LINK_GOAWAY is NOT injected here so Link 1 stays up
	for _, l := range []int{1, 3, 5} {
		ga := make([]byte, l)
		ga[0] = (1 << 4) | 0x7
		inject(cRelB, ga)
	}
	// ARQ_SEGMENT on reliable link (must be rejected/ignored cleanly)
	inject(cRelB, []byte{(1 << 4) | 0xF, 1, 2, 3, 4})

	// 2) Malformed frames on unreliable link: direct STREAM_DATA / STREAM_ACK (must be ignored), truncated/garbage ARQ_SEGMENT.
	inject(cUnrelB, sdZeroSeq)
	sa20 := make([]byte, 20)
	sa20[0] = (1 << 4) | 0x4
	inject(cUnrelB, sa20)
	inject(cUnrelB, []byte{(1 << 4) | 0xF})
	inject(cUnrelB, []byte{(1 << 4) | 0xF, 0, 1, 2})
	junkARQ := make([]byte, 40)
	junkARQ[0] = (1 << 4) | 0xF
	_, _ = rand.Read(junkARQ[1:])
	inject(cUnrelB, junkARQ)

	// 3) Control channel #0 abuse:
	// - ChannelID 0 chan_open
	// - Parity violation: B (responder, IsInitiator=false) expects odd ChannelIDs from A;
	//   so A sending an EVEN ChannelID (e.g. 2) violates parity, and B sending an ODD ChannelID (e.g. 3) violates parity!
	// - Duplicate chan_open for an already open channel
	// - Invalid delivery semantic
	// - chan_reset for ChannelID 0
	sendCtrl := func(ch contract.Channel, rawJSON string) {
		b := model.AcquireBuffer(len(rawJSON))
		copy(b.Bytes(), rawJSON)
		if err := ch.SendEnvelope(ctx, contract.Envelope{Proto: "cwm/control-v1", Payload: b}); err != nil {
			t.Fatalf("sendCtrl(%s): %v", rawJSON, err)
		}
	}

	// Open a legitimate channel first from A -> B (gets ChannelID 1).
	ch1A, err := muxA.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   "n_peerb0000000000000000000",
		ServiceID:    "svc.legit",
		Delivery:     model.DeliveryReliableMessage,
		PayloadProto: "app/msg",
	})
	if err != nil {
		t.Fatalf("OpenChannel legit: %v", err)
	}
	ch1B := <-acceptB

	// Send chan_open(channel_id=0), parity-violating even channel_id=2 from initiator A,
	// duplicate channel_id=1 from initiator A, late chan_open_ack{ok:false} for already-open channel 1,
	// and invalid delivery from initiator A.
	sendCtrl(ctrlA, `{"type":"chan_open","payload":{"channel_id":0,"spec":{"service_id":"x","delivery":"reliable_ordered","payload_proto":"raw/bytes"},"initial_window":1024}}`)
	sendCtrl(ctrlA, `{"type":"chan_open","payload":{"channel_id":2,"spec":{"service_id":"x","delivery":"reliable_ordered","payload_proto":"raw/bytes"},"initial_window":1024}}`)
	sendCtrl(ctrlA, `{"type":"chan_open","payload":{"channel_id":1,"spec":{"service_id":"x","delivery":"reliable_ordered","payload_proto":"raw/bytes"},"initial_window":1024}}`)
	sendCtrl(ctrlA, `{"type":"chan_open","payload":{"channel_id":3,"spec":{"service_id":"x","delivery":"bogus_delivery","payload_proto":"raw/bytes"},"initial_window":1024}}`)
	sendCtrl(ctrlA, `{"type":"chan_reset","payload":{"channel_id":0,"code":1}}`)

	// Also from responder B, send parity-violating odd channel_id=5 to initiator A,
	// plus direct chan_open_ack{ok:false} targeting channel 0 and already-open channel 1.
	sendCtrl(ctrlB, `{"type":"chan_open","payload":{"channel_id":5,"spec":{"service_id":"x","delivery":"reliable_ordered","payload_proto":"raw/bytes"},"initial_window":1024}}`)
	sendCtrl(ctrlB, `{"type":"chan_open_ack","payload":{"channel_id":0,"ok":false,"code":"spoof"}}`)
	sendCtrl(ctrlB, `{"type":"chan_open_ack","payload":{"channel_id":1,"ok":false,"code":"spoof"}}`)

	// None of the invalid chan_open attempts may trigger OnAcceptChannel!
	// Wait briefly and verify legit ch1A/ch1B and control channels still work.
	time.Sleep(100 * time.Millisecond)
	select {
	case unexpected := <-acceptB:
		t.Fatalf("invalid chan_open produced accepted channel %d on B", unexpected.ID())
	default:
	}
	select {
	case unexpected := <-acceptA:
		t.Fatalf("invalid chan_open produced accepted channel %d on A", unexpected.ID())
	default:
	}

	// Legit channel 1 still works!
	msg := model.AcquireBuffer(5)
	copy(msg.Bytes(), "alive")
	if err := ch1A.SendEnvelope(ctx, contract.Envelope{Proto: "app/msg", Payload: msg}); err != nil {
		t.Fatalf("ch1A SendEnvelope after abuse: %v", err)
	}
	gotEnv, err := ch1B.RecvEnvelope(ctx)
	if err != nil || string(gotEnv.Payload.Bytes()) != "alive" {
		t.Fatalf("ch1B RecvEnvelope after abuse = (%v, %v)", gotEnv, err)
	}
	gotEnv.Payload.Release()

	// Control channel #0 still passes non-chan_* messages!
	sig := model.AcquireBuffer(30)
	copy(sig.Bytes(), `{"type":"signal","payload":{}}`)
	if err := ctrlA.SendEnvelope(ctx, contract.Envelope{Proto: "cwm/control-v1", Payload: sig}); err != nil {
		t.Fatalf("ctrlA SendEnvelope after abuse: %v", err)
	}
	gotSig, err := ctrlB.RecvEnvelope(ctx)
	if err != nil {
		t.Fatalf("ctrlB RecvEnvelope after abuse: %v", err)
	}
	gotSig.Payload.Release()

	// ExtDatagram still works!
	ext := model.AcquireBuffer(4)
	copy(ext.Bytes(), "ext!")
	if err := muxB.SendExtDatagram(0x0042, ext); err != nil {
		t.Fatalf("SendExtDatagram after abuse: %v", err)
	}
	select {
	case got := <-extA:
		if got.id != 0x0042 || string(got.buf.Bytes()) != "ext!" {
			t.Fatalf("unexpected ext: %+v", got)
		}
		got.buf.Release()
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for EXT_DATAGRAM after malformed flood")
	}

	// Verify malformed reliable_message (missing ENV_HDR on first frame) triggers protoErr Reset cleanly without panic.
	chBadMsgA, err := muxA.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   "n_peerb0000000000000000000",
		ServiceID:    "svc.badmsg",
		Delivery:     model.DeliveryReliableMessage,
		PayloadProto: "app/msg",
	})
	if err != nil {
		t.Fatalf("OpenChannel badmsg: %v", err)
	}
	chBadMsgB := <-acceptB
	pol.setForced(1, 2, nil)
	badFirst := make([]byte, 16+5)
	badFirst[0] = (1 << 4) | 0x3
	badFirst[1] = 0x01 // MSG_END without ENV_HDR!
	binary.BigEndian.PutUint32(badFirst[4:8], uint32(chBadMsgA.ID()))
	binary.BigEndian.PutUint64(badFirst[8:16], 1)
	copy(badFirst[16:], "hello")
	inject(cRelA, badFirst)

	if _, err := chBadMsgB.RecvEnvelope(ctx); !errors.Is(err, contract.ErrClosed) {
		t.Fatalf("expected chBadMsgB to reset with ErrClosed on missing ENV_HDR, got %v", err)
	}
}

func TestChallenger_BufferGCAndZeroPanicsUnderDropResetClose(t *testing.T) {
	cfg := multipath.NewConfig()
	cfg.ProbeWarmupInterval = schema.Duration(40 * time.Millisecond)
	cfg.ProbeInterval = schema.Duration(200 * time.Millisecond)
	cfg.MaxStreamFramePayload = 1024
	cfg.ChannelSendBuffer = schema.ByteSize(4096)
	cfg.ChannelRecvWindow = schema.ByteSize(4096)

	pol := &testPathPolicy{minSamples: 2}
	muxA, muxB, _, _, _, acceptB, _, _, _, _, _, _ := newTestMuxPair(t, cfg, cfg, pol, pol)

	var totalTracked, cleaned atomic.Int64
	cA, cB := newTrackingCarrierPair(65535, &totalTracked, &cleaned)
	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:7201", Transport: "tcp"}
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535, CostWeight: 100}

	if err := muxA.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionOutbound, "s", ep, ep, caps), Carrier: cA}); err != nil {
		t.Fatal(err)
	}
	if err := muxB.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionInbound, "s", ep, ep, caps), Carrier: cB}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Channel with queued OOO frames, partial reliable_message, unread ordered/msg buffers, and unacked outbound frames.
	chRelA, err := muxA.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   "n_peerb0000000000000000000",
		ServiceID:    "svc.leak1",
		Delivery:     model.DeliveryReliableMessage,
		PayloadProto: "app/x",
	})
	if err != nil {
		t.Fatal(err)
	}
	chRelB := <-acceptB

	// Deliver one full unread message into chRelB.msgQueue
	m1 := model.AcquireBuffer(512)
	_, _ = rand.Read(m1.Bytes())
	if err := chRelA.SendEnvelope(ctx, contract.Envelope{Proto: "app/x", Payload: m1}); err != nil {
		t.Fatal(err)
	}
	// Inject a partial reliable_message fragment (ENV_HDR without MSG_END) and OOO frames (Seq 10, 11) directly into B.
	rawRelB := cB.inner.(*chanFrameCarrier)
	injectStream := func(chID model.ChannelID, flags uint8, seq uint64, payload []byte) {
		f := model.AcquireBuffer(16 + len(payload))
		b := f.Bytes()
		b[0] = (1 << 4) | 0x3
		b[1] = flags
		binary.BigEndian.PutUint32(b[4:8], uint32(chID))
		binary.BigEndian.PutUint64(b[8:16], seq)
		copy(b[16:], payload)
		_ = cA.inner.SendFrame(ctx, f)
	}
	_ = rawRelB
	// Seq 2 (after m1's Seq 1): partial message with ENV_HDR, no MSG_END.
	hdr := `{"p":"app/x"}`
	part := make([]byte, 2+len(hdr)+64)
	binary.BigEndian.PutUint16(part[:2], uint16(len(hdr)))
	copy(part[2:], hdr)
	injectStream(chRelA.ID(), 0x04, 2, part)
	// Seq 10 & 11: OOO frames buffered in oooMap.
	injectStream(chRelA.ID(), 0x00, 10, make([]byte, 256))
	injectStream(chRelA.ID(), 0x01, 11, make([]byte, 256))

	// 2. Unreliable channel with queued datagrams and partial datagram fragments.
	chDgramA, err := muxA.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   "n_peerb0000000000000000000",
		ServiceID:    "svc.leak2",
		Delivery:     model.DeliveryUnreliableMessage,
		PayloadProto: model.ProtoRawDatagram,
	})
	if err != nil {
		t.Fatal(err)
	}
	chDgramB := <-acceptB

	// Complete datagram left unread in chDgramB.dgramQueue
	dgFull := model.AcquireBuffer(200)
	if err := chDgramA.SendEnvelope(ctx, contract.Envelope{Proto: model.ProtoRawDatagram, Payload: dgFull}); err != nil {
		t.Fatal(err)
	}
	// Partial datagram fragments left in chDgramB.reasm
	for i := uint16(1); i <= 10; i++ {
		f := model.AcquireBuffer(10 + 100)
		b := f.Bytes()
		b[0] = (1 << 4) | 0x5
		binary.BigEndian.PutUint32(b[2:6], uint32(chDgramA.ID()))
		binary.BigEndian.PutUint16(b[6:8], i)
		b[8] = 0
		b[9] = 3
		_ = cA.inner.SendFrame(ctx, f)
	}

	time.Sleep(80 * time.Millisecond)

	// Remove link so A becomes Orphaned, then queue unacked outbound frames while Orphaned.
	muxA.RemoveLink(1, errors.New("orphan test"))
	for i := 0; i < 3; i++ {
		ub := model.AcquireBuffer(256)
		if err := chRelA.SendEnvelope(ctx, contract.Envelope{Proto: "app/x", Payload: ub}); err != nil {
			t.Fatalf("SendEnvelope while orphaned: %v", err)
		}
	}

	// Reset/Close channels and close both muxes!
	_ = chRelA.Reset(1)
	_ = chRelB.Close()
	_ = chDgramA.Close()
	_ = chDgramB.Reset(1)
	_ = muxA.Close(nil)
	_ = muxB.Close(nil)

	// Force GC multiple times and verify all tracked buffers are reclaimed (no retained references in mux/channels).
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		goruntime.GC()
		goruntime.Gosched()
		if cleaned.Load() == totalTracked.Load() && totalTracked.Load() > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if cleaned.Load() != totalTracked.Load() {
		t.Fatalf("potential Buffer leak: cleaned=%d totalTracked=%d", cleaned.Load(), totalTracked.Load())
	}
}

func TestChallenger_KCPAndMTUBoundaries(t *testing.T) {
	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:7301", Transport: "udp"}

	t.Run("kcp_min_max_frame_bytes", func(t *testing.T) {
		cfg := multipath.NewConfig()
		pol := &testPathPolicy{minSamples: 1}
		muxA, _, _, _, _, _, _, _, _, _, _, _ := newTestMuxPair(t, cfg, cfg, pol, pol)

		// kcp.IKCP_OVERHEAD + 1 (25 bytes -> mtu = 24 <= IKCP_OVERHEAD) MUST be rejected.
		cTooSmall, _ := newChanCarrierPair(kcp.IKCP_OVERHEAD + 1)
		err := muxA.AddLink(contract.MuxLinkHandle{
			ID:      1,
			Meta:    model.NewLinkMeta(model.DirectionOutbound, "udp", ep, ep, model.LinkCapabilities{NativeReliability: model.ReliabilityUnreliablePacket, MaxFrameBytes: kcp.IKCP_OVERHEAD + 1}),
			Carrier: cTooSmall,
		})
		if !errors.Is(err, contract.ErrFrameTooLarge) {
			t.Fatalf("AddLink(MaxFrameBytes=%d) = %v, want ErrFrameTooLarge", kcp.IKCP_OVERHEAD+1, err)
		}
		_ = cTooSmall.Close()

		// kcp.IKCP_OVERHEAD + 2 (26 bytes -> mtu = 25, mss = 1) is the minimal valid MaxFrameBytes for KCP pipe.
		// Verify AddLink succeeds and handles probe oversized SendFrame gracefully without panic/leak.
		cMinValid, _ := newChanCarrierPair(kcp.IKCP_OVERHEAD + 2)
		err = muxA.AddLink(contract.MuxLinkHandle{
			ID:      2,
			Meta:    model.NewLinkMeta(model.DirectionOutbound, "udp", ep, ep, model.LinkCapabilities{NativeReliability: model.ReliabilityUnreliablePacket, MaxFrameBytes: kcp.IKCP_OVERHEAD + 2}),
			Carrier: cMinValid,
		})
		if err != nil {
			t.Fatalf("AddLink(MaxFrameBytes=%d) unexpected error: %v", kcp.IKCP_OVERHEAD+2, err)
		}
		time.Sleep(30 * time.Millisecond)
		_ = cMinValid.Close()

		// Reliable link boundary: MaxStreamFramePayload + 16 - 1 fails, exact + 16 succeeds.
		cRelFail, _ := newChanCarrierPair(cfg.MaxStreamFramePayload + 15)
		err = muxA.AddLink(contract.MuxLinkHandle{
			ID:      3,
			Meta:    model.NewLinkMeta(model.DirectionOutbound, "tcp", ep, ep, model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: cfg.MaxStreamFramePayload + 15}),
			Carrier: cRelFail,
		})
		if !errors.Is(err, contract.ErrFrameTooLarge) {
			t.Fatalf("AddLink reliable undersized = %v, want ErrFrameTooLarge", err)
		}
		_ = cRelFail.Close()

		cRelOK, _ := newChanCarrierPair(cfg.MaxStreamFramePayload + 16)
		err = muxA.AddLink(contract.MuxLinkHandle{
			ID:      4,
			Meta:    model.NewLinkMeta(model.DirectionOutbound, "tcp", ep, ep, model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: cfg.MaxStreamFramePayload + 16}),
			Carrier: cRelOK,
		})
		if err != nil {
			t.Fatalf("AddLink reliable exact min = %v, want nil", err)
		}
	})

	t.Run("unreliable_message_4096_4frag_vs_4097", func(t *testing.T) {
		cfg := multipath.NewConfig()
		cfg.ProbeWarmupInterval = schema.Duration(40 * time.Millisecond)
		cfg.ProbeInterval = schema.Duration(200 * time.Millisecond)
		pol := &testPathPolicy{minSamples: 2}
		muxA, muxB, _, _, _, acceptB, _, _, _, _, _, _ := newTestMuxPair(t, cfg, cfg, pol, pol)

		// maxFrame = 1034 => maxFrag = 1034 - 10 = 1024 => 4 * 1024 = 4096 exact 4-fragment boundary!
		cA, cB := newChanCarrierPair(1034)
		caps := model.LinkCapabilities{NativeReliability: model.ReliabilityUnreliablePacket, MaxFrameBytes: 1034, CostWeight: 100}
		if err := muxA.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionOutbound, "udp", ep, ep, caps), Carrier: cA}); err != nil {
			t.Fatal(err)
		}
		if err := muxB.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionInbound, "udp", ep, ep, caps), Carrier: cB}); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		chA, err := muxA.OpenChannel(ctx, contract.ChannelOpenSpec{
			TargetNode:   "n_peerb0000000000000000000",
			ServiceID:    "svc.mtu",
			Delivery:     model.DeliveryUnreliableMessage,
			PayloadProto: model.ProtoRawDatagram,
		})
		if err != nil {
			t.Fatal(err)
		}
		chB := <-acceptB

		// 4096 bytes -> succeeds in 4 fragments.
		payload4096 := make([]byte, 4096)
		_, _ = rand.Read(payload4096)
		b4096 := model.AcquireBuffer(4096)
		copy(b4096.Bytes(), payload4096)
		if err := chA.SendEnvelope(ctx, contract.Envelope{Proto: model.ProtoRawDatagram, Payload: b4096}); err != nil {
			t.Fatalf("SendEnvelope(4096B over 1034B link): %v", err)
		}
		got, err := chB.RecvEnvelope(ctx)
		if err != nil {
			t.Fatalf("RecvEnvelope(4096B): %v", err)
		}
		if !bytes.Equal(got.Payload.Bytes(), payload4096) {
			t.Fatal("4096B datagram mismatch")
		}
		got.Payload.Release()

		// 4097 bytes -> ErrFrameTooLarge.
		b4097 := model.AcquireBuffer(4097)
		if err := chA.SendEnvelope(ctx, contract.Envelope{Proto: model.ProtoRawDatagram, Payload: b4097}); !errors.Is(err, contract.ErrFrameTooLarge) {
			t.Fatalf("SendEnvelope(4097B) = %v, want ErrFrameTooLarge", err)
		}

		// Link with maxFrame = 1033 (maxFrag = 1023, 4*1023 = 4092 < 4096): 4096B needs 5 frags -> ErrFrameTooLarge.
		c2A, c2B := newChanCarrierPair(1033)
		caps2 := model.LinkCapabilities{NativeReliability: model.ReliabilityUnreliablePacket, MaxFrameBytes: 1033, CostWeight: 100}
		_ = muxA.AddLink(contract.MuxLinkHandle{ID: 2, Meta: model.NewLinkMeta(model.DirectionOutbound, "udp2", ep, ep, caps2), Carrier: c2A})
		_ = muxB.AddLink(contract.MuxLinkHandle{ID: 2, Meta: model.NewLinkMeta(model.DirectionInbound, "udp2", ep, ep, caps2), Carrier: c2B})
		pol.setForced(1, 2, nil)
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			bTest := model.AcquireBuffer(4096)
			err := chA.SendEnvelope(ctx, contract.Envelope{Proto: model.ProtoRawDatagram, Payload: bTest})
			if errors.Is(err, contract.ErrFrameTooLarge) {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("expected 4096B over 1033B DatagramPrimary (5 fragments) to return ErrFrameTooLarge")
	})
}

func TestChallenger_StreamCloseUnblocksBlockedRead(t *testing.T) {
	cfg := multipath.NewConfig()
	cfg.ProbeWarmupInterval = schema.Duration(40 * time.Millisecond)
	cfg.ProbeInterval = schema.Duration(200 * time.Millisecond)
	pol := &testPathPolicy{minSamples: 2}
	muxA, muxB, _, _, _, acceptB, _, _, _, _, _, _ := newTestMuxPair(t, cfg, cfg, pol, pol)

	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:7401", Transport: "tcp"}
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535, CostWeight: 100}
	cA, cB := newChanCarrierPair(65535)
	_ = muxA.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionOutbound, "tcp", ep, ep, caps), Carrier: cA})
	_ = muxB.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionInbound, "tcp", ep, ep, caps), Carrier: cB})

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	chA, err := muxA.OpenChannel(ctx, contract.ChannelOpenSpec{
		TargetNode:   "n_peerb0000000000000000000",
		ServiceID:    "svc.streamclose",
		Delivery:     model.DeliveryReliableOrdered,
		PayloadProto: model.ProtoRawBytes,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = <-acceptB

	stA, err := chA.AsStream()
	if err != nil {
		t.Fatal(err)
	}

	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		_, err := stA.Read(buf)
		readDone <- err
	}()

	time.Sleep(30 * time.Millisecond)
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- stA.Close()
	}()

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("stA.Close() error: %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("deadlock: stA.Close() blocked while stA.Read() was waiting for data")
	}

	select {
	case err := <-readDone:
		if !errors.Is(err, io.EOF) && !errors.Is(err, contract.ErrClosed) {
			t.Fatalf("expected EOF/ErrClosed from unblocked Read, got %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("deadlock: stA.Read() did not unblock after stA.Close()")
	}
}

func TestChallenger_LinkDeadTimeoutSingleEvent(t *testing.T) {
	cfg := multipath.NewConfig()
	cfg.ProbeWarmupInterval = schema.Duration(40 * time.Millisecond)
	cfg.ProbeInterval = schema.Duration(200 * time.Millisecond)
	cfg.LinkSuspectTimeout = schema.Duration(120 * time.Millisecond)
	cfg.LinkDeadTimeout = schema.Duration(250 * time.Millisecond)

	pol := &testPathPolicy{minSamples: 2}
	muxA := multipath.New()
	if err := muxA.Provision(contract.ProvisionContext{}, cfg); err != nil {
		t.Fatal(err)
	}
	defer muxA.Close(nil)

	var deadCount atomic.Int32
	emptyCh := make(chan struct{}, 4)
	_, err := muxA.BindSession(contract.SessionBinding{
		IsInitiator: true,
		Peer:        model.PeerIdentity{NodeID: "n_peerb0000000000000000000"},
		Policy:      pol,
		OnLinkState: func(id model.LinkID, st contract.LinkState) {
			if id == 1 && st == contract.LinkDead {
				deadCount.Add(1)
			}
		},
		OnEmpty: func() {
			select {
			case emptyCh <- struct{}{}:
			default:
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	cA, _ := newChanCarrierPair(65535)
	cA.blackhole.Store(true)
	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:7501", Transport: "tcp"}
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535, CostWeight: 100}
	if err := muxA.AddLink(contract.MuxLinkHandle{ID: 1, Meta: model.NewLinkMeta(model.DirectionOutbound, "tcp", ep, ep, caps), Carrier: cA}); err != nil {
		t.Fatal(err)
	}

	select {
	case <-emptyCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for OnEmpty on LinkDeadTimeout")
	}
	time.Sleep(50 * time.Millisecond)
	if got := deadCount.Load(); got != 1 {
		t.Fatalf("OnLinkState(1, LinkDead) called %d times on LinkDeadTimeout, want 1", got)
	}
}

func TestChallenger_ConcurrentOpenAddRemoveCloseRace(t *testing.T) {
	cfg := multipath.NewConfig()
	cfg.ProbeWarmupInterval = schema.Duration(30 * time.Millisecond)
	cfg.ProbeInterval = schema.Duration(200 * time.Millisecond)
	cfg.LinkSuspectTimeout = schema.Duration(150 * time.Millisecond)
	cfg.LinkDeadTimeout = schema.Duration(500 * time.Millisecond)
	polA := &testPathPolicy{minSamples: 2}
	polB := &testPathPolicy{minSamples: 2}
	muxA, muxB, _, _, _, acceptB, _, _, _, _, _, _ := newTestMuxPair(t, cfg, cfg, polA, polB)

	go func() {
		for ch := range acceptB {
			go func(c contract.Channel) {
				defer c.Close()
				for {
					env, err := c.RecvEnvelope(context.Background())
					if err != nil {
						return
					}
					if env.Payload != nil {
						env.Payload.Release()
					}
				}
			}(ch)
		}
	}()

	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:7601", Transport: "tcp"}
	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535, CostWeight: 100}

	var wg sync.WaitGroup
	// Concurrent AddLink / RemoveLink churn using cloning carriers (matching real encrypted carriers)
	newCloningCarrierPair := func(maxFrame int) (contract.FrameCarrier, contract.FrameCarrier) {
		a, b := newChanCarrierPair(maxFrame)
		return &cloningCarrier{inner: a}, &cloningCarrier{inner: b}
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := uint64(1); i <= 12; i++ {
			id := model.LinkID(i)
			cA, cB := newCloningCarrierPair(65535)
			_ = muxA.AddLink(contract.MuxLinkHandle{ID: id, Meta: model.NewLinkMeta(model.DirectionOutbound, fmt.Sprintf("l%d", i), ep, ep, caps), Carrier: cA})
			_ = muxB.AddLink(contract.MuxLinkHandle{ID: id, Meta: model.NewLinkMeta(model.DirectionInbound, fmt.Sprintf("l%d", i), ep, ep, caps), Carrier: cB})
			time.Sleep(10 * time.Millisecond)
			if i > 2 {
				muxA.RemoveLink(model.LinkID(i-2), errors.New("churn"))
				muxB.RemoveLink(model.LinkID(i-2), errors.New("churn"))
			}
		}
	}()

	// Concurrent OpenChannel + SendEnvelope + Close + SnapshotLinks + SendExtDatagram
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for j := 0; j < 8; j++ {
				ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
				ch, err := muxA.OpenChannel(ctx, contract.ChannelOpenSpec{
					TargetNode:   "n_peerb0000000000000000000",
					ServiceID:    "svc.race",
					Delivery:     model.DeliveryReliableMessage,
					PayloadProto: "app/race",
				})
				if err == nil {
					b := model.AcquireBuffer(64)
					_ = ch.SendEnvelope(ctx, contract.Envelope{Proto: "app/race", Payload: b})
					_ = ch.Close()
				}
				cancel()
				_ = muxA.SnapshotLinks()
				eb := model.AcquireBuffer(16)
				_ = muxA.SendExtDatagram(0x0010, eb)
			}
		}(g)
	}

	time.Sleep(60 * time.Millisecond)
	_ = muxA.Close(errors.New("concurrent close"))
	_ = muxB.Close(errors.New("concurrent close"))
	wg.Wait()
}
