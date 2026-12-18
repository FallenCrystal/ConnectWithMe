package multipath

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

const (
	resetCodeCancelled   uint32 = 1
	resetCodeProtoError  uint32 = 2
	resetCodeSessionDown uint32 = 6

	maxDatagramPayloadBytes = 4096
	maxDatagramFragments    = 4
	datagramReasmTimeout    = 250 * time.Millisecond
	maxDatagramReasmEntries = 64
	maxDatagramRecvQueue    = 256

	ackThresholdFrames = 8
	ackThresholdBytes  = 32 * 1024
	ackDelayDuration   = 20 * time.Millisecond
)

type envelopeWireHeader struct {
	P string            `json:"p"`
	H map[string]string `json:"h,omitempty"`
}

type unackedEntry struct {
	seq        uint64
	frame      *model.Buffer
	sentOn     model.LinkID
	payloadLen int
}

type oooEntry struct {
	flags uint8
	buf   *model.Buffer
}

type dgramReasmEntry struct {
	createdAt time.Time
	fragTotal uint8
	received  uint8
	totalLen  int
	frags     [maxDatagramFragments]*model.Buffer
}

type multipathChannel struct {
	mux  *MultipathMux
	id   model.ChannelID
	spec contract.ChannelOpenSpec
	peer model.PeerIdentity

	isControl    bool
	isUnreliable bool

	// Handshake state for outbound OpenChannel
	openOnce sync.Once
	openCh   chan struct{}
	openErr  error

	// Send side (lock order: writeMu -> mux.mu -> ch.sendMu -> link.sendMu)
	writeMu       sync.Mutex
	sendMu        sync.Mutex
	sendCond      *sync.Cond
	nextSeq       uint64
	unacked       []unackedEntry
	unackedBytes  uint64
	remoteWindow  uint32
	localWriteEnd bool
	localFINSeq   uint64
	localFINAcked bool
	sendClosed    bool
	sendErr       error

	// Datagram ID generator
	nextDgramID atomic.Uint32

	// Receive side (protected by recvMu; leaf lock)
	recvMu          sync.Mutex
	recvCond        *sync.Cond
	localRecvWindow uint32
	nextDeliver     uint64
	oooMap          map[uint64]oooEntry
	oooBytes        int
	msgFrags        []*model.Buffer
	msgFragBytes    int
	orderedQueue    []*model.Buffer
	msgQueue        []contract.Envelope
	deliverBytes    int
	remoteFIN       bool
	recvClosed      bool
	recvErr         error

	// ACK tracking (protected by recvMu)
	framesSinceAck int
	bytesSinceAck  int
	ackPendingAt   time.Time
	lastAckedCum   uint64
	lastSentWindow uint32

	// Unreliable datagram receive & reassembly (protected by recvMu)
	dgramQueue []*model.Buffer
	reasm      map[uint16]*dgramReasmEntry

	// Cached stream view
	streamOnce sync.Once
	streamView *channelStream
}

func newMultipathChannel(
	mux *MultipathMux,
	id model.ChannelID,
	spec contract.ChannelOpenSpec,
	peer model.PeerIdentity,
	localRecvWindow uint32,
	initialRemoteWindow uint32,
	alreadyOpen bool,
) *multipathChannel {
	ch := &multipathChannel{
		mux:             mux,
		id:              id,
		spec:            spec,
		peer:            peer,
		isControl:       id == 0,
		isUnreliable:    spec.Delivery == model.DeliveryUnreliableMessage,
		openCh:          make(chan struct{}),
		nextSeq:         1,
		remoteWindow:    initialRemoteWindow,
		localRecvWindow: localRecvWindow,
		nextDeliver:     1,
		lastSentWindow:  localRecvWindow,
		oooMap:          make(map[uint64]oooEntry),
		reasm:           make(map[uint16]*dgramReasmEntry),
	}
	ch.sendCond = sync.NewCond(&ch.sendMu)
	ch.recvCond = sync.NewCond(&ch.recvMu)
	if alreadyOpen {
		ch.openOnce.Do(func() {
			close(ch.openCh)
		})
	}
	return ch
}

func (c *multipathChannel) ID() model.ChannelID    { return c.id }
func (c *multipathChannel) Spec() contract.ChannelOpenSpec { return c.spec }
func (c *multipathChannel) Peer() model.PeerIdentity     { return c.peer }

func (c *multipathChannel) resolveOpen(err error) {
	c.openOnce.Do(func() {
		c.openErr = err
		close(c.openCh)
	})
}

func (c *multipathChannel) tryResolveOpen(ack chanOpenAckPayload) {
	var won bool
	var rejErr error
	c.openOnce.Do(func() {
		won = true
		if !ack.OK {
			code := ack.Code
			if code == "" {
				code = "rejected"
			}
			rejErr = fmt.Errorf("mux.multipath: channel open rejected (%s)", code)
			c.openErr = rejErr
			close(c.openCh)
			return
		}
		c.sendMu.Lock()
		c.remoteWindow = ack.InitialWindow
		c.sendCond.Broadcast()
		c.sendMu.Unlock()
		close(c.openCh)
	})
	if won && !ack.OK {
		c.localReset(resetCodeCancelled, rejErr)
		c.mux.removeChannel(c.id)
	}
}

func (c *multipathChannel) waitOpen(ctx context.Context) error {
	select {
	case <-c.openCh:
		return c.openErr
	case <-c.mux.closedCh:
		return contract.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *multipathChannel) broadcastSend() {
	c.sendMu.Lock()
	c.sendCond.Broadcast()
	c.sendMu.Unlock()
}

func (c *multipathChannel) broadcastRecv() {
	c.recvMu.Lock()
	c.recvCond.Broadcast()
	c.recvMu.Unlock()
}

func (c *multipathChannel) SendEnvelope(ctx context.Context, env contract.Envelope) error {
	payload := env.Payload
	defer func() {
		if payload != nil {
			payload.Release()
		}
	}()

	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.waitOpen(ctx); err != nil {
		return err
	}

	if c.isUnreliable {
		var data []byte
		if payload != nil {
			data = payload.Bytes()
		}
		return c.mux.sendDatagram(ctx, c, data)
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	var body []byte
	if payload != nil {
		body = payload.Bytes()
	}

	if c.spec.Delivery == model.DeliveryReliableOrdered {
		return c.sendReliableOrderedBytes(ctx, body)
	}

	// reliable_message (and ControlChannel #0): prefix with [2B HdrLen][JSON {"p":...,"h":...}]
	proto := env.Proto
	if proto == "" {
		proto = c.spec.PayloadProto
	}
	hdrJSON, err := json.Marshal(envelopeWireHeader{
		P: proto,
		H: env.Headers,
	})
	if err != nil {
		return err
	}
	if len(hdrJSON) > 65535 {
		return contract.ErrFrameTooLarge
	}

	maxPayload := c.mux.cfg.MaxStreamFramePayload
	hdrPrefixLen := 2 + len(hdrJSON)
	if hdrPrefixLen > maxPayload {
		return contract.ErrFrameTooLarge
	}

	firstBodyTake := min(len(body), maxPayload-hdrPrefixLen)
	firstChunk := make([]byte, hdrPrefixLen+firstBodyTake)
	binary.BigEndian.PutUint16(firstChunk[:2], uint16(len(hdrJSON)))
	copy(firstChunk[2:hdrPrefixLen], hdrJSON)
	copy(firstChunk[hdrPrefixLen:], body[:firstBodyTake])
	body = body[firstBodyTake:]

	flags := streamFlagEnvHdr
	if len(body) == 0 {
		flags |= streamFlagMsgEnd
	}
	if err := c.sendReliableFrame(ctx, flags, firstChunk); err != nil {
		return err
	}

	for len(body) > 0 {
		n := min(len(body), maxPayload)
		f := uint8(0)
		if n == len(body) {
			f |= streamFlagMsgEnd
		}
		if err := c.sendReliableFrame(ctx, f, body[:n]); err != nil {
			return err
		}
		body = body[n:]
	}
	return nil
}

func (c *multipathChannel) sendReliableOrderedBytes(ctx context.Context, data []byte) error {
	maxPayload := c.mux.cfg.MaxStreamFramePayload
	if len(data) == 0 {
		return nil
	}
	for len(data) > 0 {
		n := min(len(data), maxPayload)
		if err := c.sendReliableFrame(ctx, 0, data[:n]); err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func (c *multipathChannel) sendReliableFrame(ctx context.Context, flags uint8, payload []byte) error {
	if c.isUnreliable {
		return contract.ErrNotSupported
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	stop := context.AfterFunc(ctx, c.broadcastSend)
	defer stop()

	sendBufCap := uint64(c.mux.cfg.ChannelSendBuffer)
	payloadLen := len(payload)

	for {
		// Step 1: Wait for send window availability without holding mux.mu.
		c.sendMu.Lock()
		for {
			if c.sendClosed || c.localWriteEnd {
				err := c.sendErr
				if err == nil {
					err = contract.ErrClosed
				}
				c.sendMu.Unlock()
				return err
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				c.sendMu.Unlock()
				return ctxErr
			}
			if payloadLen == 0 {
				break
			}
			limit := min(uint64(c.remoteWindow), sendBufCap)
			if limit > 0 && (c.unackedBytes == 0 || c.unackedBytes+uint64(payloadLen) <= limit) {
				break
			}
			c.sendCond.Wait()
		}
		c.sendMu.Unlock()

		// Step 2: Acquire mux.mu -> ch.sendMu in canonical lock order to assign Seq,
		// record SentOn atomically, and enqueue onto StreamPrimary.
		c.mux.mu.Lock()
		if c.mux.closed {
			c.mux.mu.Unlock()
			return contract.ErrClosed
		}
		c.sendMu.Lock()
		if c.sendClosed || c.localWriteEnd {
			err := c.sendErr
			if err == nil {
				err = contract.ErrClosed
			}
			c.sendMu.Unlock()
			c.mux.mu.Unlock()
			return err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			c.sendMu.Unlock()
			c.mux.mu.Unlock()
			return ctxErr
		}
		if payloadLen > 0 {
			limit := min(uint64(c.remoteWindow), sendBufCap)
			if limit == 0 || (c.unackedBytes > 0 && c.unackedBytes+uint64(payloadLen) > limit) {
				c.sendMu.Unlock()
				c.mux.mu.Unlock()
				continue
			}
		}

		seq := c.nextSeq
		c.nextSeq++
		if flags&streamFlagFIN != 0 {
			c.localWriteEnd = true
			c.localFINSeq = seq
			c.sendCond.Broadcast()
		}

		frame := encodeStreamDataFrame(flags, c.id, seq, payload)
		primaryID := c.mux.decision.StreamPrimary
		var primaryLink *link
		if primaryID != 0 {
			primaryLink = c.mux.links[primaryID]
			if primaryLink == nil {
				primaryID = 0
			}
		}

		c.unacked = append(c.unacked, unackedEntry{
			seq:        seq,
			frame:      frame,
			sentOn:     primaryID,
			payloadLen: payloadLen,
		})
		c.unackedBytes += uint64(payloadLen)

		var sendCopy *model.Buffer
		if primaryLink != nil {
			sendCopy = frame.Retain()
		}
		c.sendMu.Unlock()

		if primaryLink != nil {
			if !primaryLink.enqueueReliable(sendCopy) {
				// Link closed right as we tried to enqueue; migration/cleanup will resend when a new primary is elected.
				c.sendMu.Lock()
				for i := len(c.unacked) - 1; i >= 0; i-- {
					if c.unacked[i].seq == seq {
						c.unacked[i].sentOn = 0
						break
					}
				}
				c.sendMu.Unlock()
			}
		}
		c.mux.mu.Unlock()
		return nil
	}
}

func (c *multipathChannel) RecvEnvelope(ctx context.Context) (contract.Envelope, error) {
	if err := ctx.Err(); err != nil {
		return contract.Envelope{}, err
	}
	stop := context.AfterFunc(ctx, c.broadcastRecv)
	defer stop()

	if c.isUnreliable {
		c.recvMu.Lock()
		for len(c.dgramQueue) == 0 {
			if c.recvClosed {
				err := c.recvErr
				if err == nil {
					err = contract.ErrClosed
				}
				c.recvMu.Unlock()
				return contract.Envelope{}, err
			}
			if c.remoteFIN {
				c.recvMu.Unlock()
				return contract.Envelope{}, io.EOF
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				c.recvMu.Unlock()
				return contract.Envelope{}, ctxErr
			}
			c.recvCond.Wait()
		}
		buf := c.dgramQueue[0]
		c.dgramQueue[0] = nil
		c.dgramQueue = c.dgramQueue[1:]
		if len(c.dgramQueue) == 0 {
			c.dgramQueue = c.dgramQueue[:0]
		}
		c.recvMu.Unlock()
		return contract.Envelope{
			Proto:   c.spec.PayloadProto,
			Headers: nil,
			Payload: buf,
		}, nil
	}

	if c.spec.Delivery == model.DeliveryReliableOrdered {
		c.recvMu.Lock()
		for len(c.orderedQueue) == 0 {
			if c.recvClosed {
				err := c.recvErr
				if err == nil {
					err = contract.ErrClosed
				}
				c.recvMu.Unlock()
				return contract.Envelope{}, err
			}
			if c.remoteFIN {
				c.recvMu.Unlock()
				return contract.Envelope{}, io.EOF
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				c.recvMu.Unlock()
				return contract.Envelope{}, ctxErr
			}
			c.recvCond.Wait()
		}
		buf := c.orderedQueue[0]
		c.orderedQueue[0] = nil
		c.orderedQueue = c.orderedQueue[1:]
		if len(c.orderedQueue) == 0 {
			c.orderedQueue = c.orderedQueue[:0]
		}
		c.deliverBytes -= buf.Len()
		ackNow, cumSeq, win := c.checkWindowGrowthAckLocked()
		c.recvMu.Unlock()
		if ackNow {
			c.mux.sendStreamAck(c.id, cumSeq, win)
		}
		return contract.Envelope{
			Proto:   c.spec.PayloadProto,
			Payload: buf,
		}, nil
	}

	// reliable_message (including ControlChannel #0)
	c.recvMu.Lock()
	for len(c.msgQueue) == 0 {
		if c.recvClosed {
			err := c.recvErr
			if err == nil {
				err = contract.ErrClosed
			}
			c.recvMu.Unlock()
			return contract.Envelope{}, err
		}
		if c.remoteFIN {
			c.recvMu.Unlock()
			return contract.Envelope{}, io.EOF
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			c.recvMu.Unlock()
			return contract.Envelope{}, ctxErr
		}
		c.recvCond.Wait()
	}
	env := c.msgQueue[0]
	c.msgQueue[0] = contract.Envelope{}
	c.msgQueue = c.msgQueue[1:]
	if len(c.msgQueue) == 0 {
		c.msgQueue = c.msgQueue[:0]
	}
	if env.Payload != nil {
		c.deliverBytes -= env.Payload.Len()
	}
	ackNow, cumSeq, win := c.checkWindowGrowthAckLocked()
	c.recvMu.Unlock()
	if ackNow {
		c.mux.sendStreamAck(c.id, cumSeq, win)
	}
	return env, nil
}

func (c *multipathChannel) AsStream() (contract.HalfClosableStream, error) {
	if c.isUnreliable {
		return nil, contract.ErrStreamNotSupported
	}
	c.streamOnce.Do(func() {
		c.streamView = &channelStream{ch: c}
	})
	return c.streamView, nil
}

func (c *multipathChannel) CloseWrite() error {
	if c.isUnreliable {
		return contract.ErrStreamNotSupported
	}
	c.sendMu.Lock()
	already := c.localWriteEnd || c.sendClosed
	c.sendMu.Unlock()
	if already {
		return nil
	}
	return c.sendReliableFrame(context.Background(), streamFlagFIN, nil)
}

func (c *multipathChannel) Reset(code uint32) error {
	if c.isControl {
		return c.mux.Close(fmt.Errorf("control channel reset (%d)", code))
	}
	changed := c.localReset(code, contract.ErrClosed)
	c.mux.removeChannel(c.id)
	if changed {
		c.mux.log().Debug("multipath channel reset locally",
			"peer", c.peer.NodeID,
			"channel_id", c.id,
			"code", code,
		)
		c.mux.sendControlChanReset(c.id, code)
	}
	return nil
}

func (c *multipathChannel) Close() error {
	if c.isControl {
		return nil
	}
	if c.isUnreliable {
		changed := c.localReset(resetCodeCancelled, contract.ErrClosed)
		c.mux.removeChannel(c.id)
		if changed {
			c.mux.sendControlChanReset(c.id, resetCodeCancelled)
		}
		return nil
	}

	_ = c.CloseWrite()

	c.recvMu.Lock()
	c.recvClosed = true
	if c.recvErr == nil {
		c.recvErr = io.EOF
	}
	c.releaseRecvBuffersLocked()
	done := c.remoteFIN
	c.recvCond.Broadcast()
	c.recvMu.Unlock()

	c.sendMu.Lock()
	finAcked := c.localFINAcked
	c.sendMu.Unlock()

	if done && finAcked {
		c.mux.removeChannel(c.id)
	}
	return nil
}

func (c *multipathChannel) localReset(code uint32, err error) bool {
	c.resolveOpen(err)

	var changed bool
	c.sendMu.Lock()
	if !c.sendClosed {
		changed = true
	}
	c.sendClosed = true
	if c.sendErr == nil {
		c.sendErr = err
	}
	for i := range c.unacked {
		if c.unacked[i].frame != nil {
			c.unacked[i].frame.Release()
			c.unacked[i].frame = nil
		}
	}
	c.unacked = nil
	c.unackedBytes = 0
	c.sendCond.Broadcast()
	c.sendMu.Unlock()

	c.recvMu.Lock()
	if !c.recvClosed {
		changed = true
	}
	c.recvClosed = true
	if c.recvErr == nil {
		c.recvErr = err
	}
	c.releaseRecvBuffersLocked()
	c.recvCond.Broadcast()
	c.recvMu.Unlock()

	_ = code
	return changed
}

func (c *multipathChannel) releaseRecvBuffersLocked() {
	for k, e := range c.oooMap {
		if e.buf != nil {
			e.buf.Release()
		}
		delete(c.oooMap, k)
	}
	c.oooBytes = 0

	for i := range c.msgFrags {
		if c.msgFrags[i] != nil {
			c.msgFrags[i].Release()
			c.msgFrags[i] = nil
		}
	}
	c.msgFrags = nil
	c.msgFragBytes = 0

	for i := range c.orderedQueue {
		if c.orderedQueue[i] != nil {
			c.orderedQueue[i].Release()
			c.orderedQueue[i] = nil
		}
	}
	c.orderedQueue = nil

	for i := range c.msgQueue {
		if c.msgQueue[i].Payload != nil {
			c.msgQueue[i].Payload.Release()
			c.msgQueue[i].Payload = nil
		}
	}
	c.msgQueue = nil
	c.deliverBytes = 0

	for i := range c.dgramQueue {
		if c.dgramQueue[i] != nil {
			c.dgramQueue[i].Release()
			c.dgramQueue[i] = nil
		}
	}
	c.dgramQueue = nil

	for id, entry := range c.reasm {
		for i := range entry.frags {
			if entry.frags[i] != nil {
				entry.frags[i].Release()
				entry.frags[i] = nil
			}
		}
		delete(c.reasm, id)
	}
}

func (c *multipathChannel) availableWindowLocked() uint32 {
	used := c.deliverBytes + c.msgFragBytes + c.oooBytes
	if used >= int(c.localRecvWindow) {
		return 0
	}
	return c.localRecvWindow - uint32(used)
}

func (c *multipathChannel) checkWindowGrowthAckLocked() (sendNow bool, cumSeq uint64, win uint32) {
	if c.recvClosed || c.remoteFIN {
		return false, 0, 0
	}
	avail := c.availableWindowLocked()
	if avail > c.lastSentWindow {
		delta := avail - c.lastSentWindow
		if c.lastSentWindow == 0 || uint64(delta)*4 >= uint64(c.localRecvWindow) {
			c.framesSinceAck = 0
			c.bytesSinceAck = 0
			c.ackPendingAt = time.Time{}
			c.lastAckedCum = c.nextDeliver - 1
			c.lastSentWindow = avail
			return true, c.lastAckedCum, avail
		}
	}
	return false, 0, 0
}

func (c *multipathChannel) handleStreamAck(cumSeq uint64, windowBytes uint32) (bothClosed bool) {
	c.sendMu.Lock()
	c.remoteWindow = windowBytes
	cut := 0
	for cut < len(c.unacked) && c.unacked[cut].seq <= cumSeq {
		if c.unacked[cut].frame != nil {
			c.unacked[cut].frame.Release()
			c.unacked[cut].frame = nil
		}
		c.unackedBytes -= uint64(c.unacked[cut].payloadLen)
		if c.localFINSeq != 0 && c.unacked[cut].seq == c.localFINSeq {
			c.localFINAcked = true
		}
		cut++
	}
	if cut > 0 {
		rem := len(c.unacked) - cut
		copy(c.unacked[:rem], c.unacked[cut:])
		for i := rem; i < len(c.unacked); i++ {
			c.unacked[i] = unackedEntry{}
		}
		c.unacked = c.unacked[:rem]
	}
	finAcked := c.localFINAcked
	c.sendCond.Broadcast()
	c.sendMu.Unlock()

	if finAcked && !c.isControl {
		c.recvMu.Lock()
		done := c.remoteFIN
		c.recvMu.Unlock()
		return done
	}
	return false
}

// handleIncomingStreamData consumes payloadBuf ownership.
func (c *multipathChannel) handleIncomingStreamData(hdr streamDataHeader, payloadBuf *model.Buffer, now time.Time) {
	if c.isUnreliable {
		payloadBuf.Release()
		return
	}
	if hdr.Seq == 0 {
		payloadBuf.Release()
		return
	}

	var internalCtrlMsgs [][]byte
	var sendAckNow bool
	var ackCum uint64
	var ackWin uint32
	var protoErr bool
	var bothClosed bool

	c.recvMu.Lock()
	if hdr.Seq < c.nextDeliver {
		// Duplicate already-delivered frame: drop and trigger immediate ACK.
		payloadBuf.Release()
		ackCum = c.nextDeliver - 1
		ackWin = c.availableWindowLocked()
		c.lastAckedCum = ackCum
		c.lastSentWindow = ackWin
		c.framesSinceAck = 0
		c.bytesSinceAck = 0
		c.ackPendingAt = time.Time{}
		c.recvMu.Unlock()
		c.mux.sendStreamAck(c.id, ackCum, ackWin)
		return
	}
	if _, dup := c.oooMap[hdr.Seq]; dup {
		payloadBuf.Release()
		ackCum = c.nextDeliver - 1
		ackWin = c.availableWindowLocked()
		c.lastAckedCum = ackCum
		c.lastSentWindow = ackWin
		c.framesSinceAck = 0
		c.bytesSinceAck = 0
		c.ackPendingAt = time.Time{}
		c.recvMu.Unlock()
		c.mux.sendStreamAck(c.id, ackCum, ackWin)
		return
	}

	if hdr.Seq > c.nextDeliver {
		// Out-of-order frame: check window capacity before buffering.
		if !c.recvClosed {
			used := c.deliverBytes + c.msgFragBytes + c.oooBytes
			if used+payloadBuf.Len() > int(c.localRecvWindow) && len(c.oooMap) > 0 {
				payloadBuf.Release()
				c.recvMu.Unlock()
				c.mux.logHotPathDrop(now, "ooo_recv_window_full", 0, c.id)
				return
			}
			c.oooMap[hdr.Seq] = oooEntry{flags: hdr.Flags, buf: payloadBuf}
			c.oooBytes += payloadBuf.Len()
		} else {
			payloadBuf.Release()
		}
		c.framesSinceAck++
		if c.ackPendingAt.IsZero() {
			c.ackPendingAt = now
		}
		if c.framesSinceAck >= ackThresholdFrames {
			sendAckNow = true
			ackCum = c.nextDeliver - 1
			ackWin = c.availableWindowLocked()
			c.lastAckedCum = ackCum
			c.lastSentWindow = ackWin
			c.framesSinceAck = 0
			c.bytesSinceAck = 0
			c.ackPendingAt = time.Time{}
		}
		c.recvMu.Unlock()
		if sendAckNow {
			c.mux.sendStreamAck(c.id, ackCum, ackWin)
		}
		return
	}

	// hdr.Seq == c.nextDeliver: deliver this frame and any contiguous OOO frames.
	curFlags := hdr.Flags
	curBuf := payloadBuf
	for {
		deliveredBytes := curBuf.Len()
		c.nextDeliver++
		c.framesSinceAck++
		c.bytesSinceAck += deliveredBytes

		if c.recvClosed {
			curBuf.Release()
			if curFlags&streamFlagFIN != 0 {
				c.remoteFIN = true
			}
		} else if c.spec.Delivery == model.DeliveryReliableOrdered {
			if curBuf.Len() > 0 {
				c.orderedQueue = append(c.orderedQueue, curBuf)
				c.deliverBytes += curBuf.Len()
			} else {
				curBuf.Release()
			}
			if curFlags&streamFlagFIN != 0 {
				c.remoteFIN = true
			}
			c.recvCond.Broadcast()
		} else {
			// reliable_message or ControlChannel #0
			if curBuf.Len() > 0 || (curFlags&(streamFlagEnvHdr|streamFlagMsgEnd)) != 0 {
				if len(c.msgFrags) == 0 && (curFlags&streamFlagEnvHdr) == 0 {
					curBuf.Release()
					protoErr = true
				} else {
					c.msgFrags = append(c.msgFrags, curBuf)
					c.msgFragBytes += curBuf.Len()
					if curFlags&streamFlagMsgEnd != 0 {
						env, ctrlJSON, err := c.assembleMessageLocked()
						if err != nil {
							protoErr = true
						} else if ctrlJSON != nil {
							internalCtrlMsgs = append(internalCtrlMsgs, ctrlJSON)
						} else {
							c.msgQueue = append(c.msgQueue, env)
							if env.Payload != nil {
								c.deliverBytes += env.Payload.Len()
							}
							c.recvCond.Broadcast()
						}
					}
				}
			} else {
				curBuf.Release()
			}
			if curFlags&streamFlagFIN != 0 {
				c.remoteFIN = true
				c.recvCond.Broadcast()
			}
		}

		next, ok := c.oooMap[c.nextDeliver]
		if !ok {
			break
		}
		delete(c.oooMap, c.nextDeliver)
		c.oooBytes -= next.buf.Len()
		curFlags = next.flags
		curBuf = next.buf
	}

	if c.ackPendingAt.IsZero() {
		c.ackPendingAt = now
	}
	if c.framesSinceAck >= ackThresholdFrames || c.bytesSinceAck >= ackThresholdBytes || c.remoteFIN {
		sendAckNow = true
		ackCum = c.nextDeliver - 1
		ackWin = c.availableWindowLocked()
		c.lastAckedCum = ackCum
		c.lastSentWindow = ackWin
		c.framesSinceAck = 0
		c.bytesSinceAck = 0
		c.ackPendingAt = time.Time{}
	}
	remFIN := c.remoteFIN
	c.recvMu.Unlock()

	if protoErr && !c.isControl {
		c.mux.log().Warn("multipath channel protocol error; resetting channel",
			"peer", c.peer.NodeID,
			"channel_id", c.id,
			"code", resetCodeProtoError,
		)
		_ = c.Reset(resetCodeProtoError)
		return
	}

	for _, raw := range internalCtrlMsgs {
		c.mux.handleInternalControlJSON(raw)
	}

	if sendAckNow {
		c.mux.sendStreamAck(c.id, ackCum, ackWin)
	}

	if remFIN && !c.isControl {
		c.sendMu.Lock()
		bothClosed = c.localFINAcked
		c.sendMu.Unlock()
		if bothClosed {
			c.mux.removeChannel(c.id)
		}
	}
}

func (c *multipathChannel) assembleMessageLocked() (env contract.Envelope, internalCtrl []byte, err error) {
	frags := c.msgFrags
	c.msgFrags = nil
	c.msgFragBytes = 0

	defer func() {
		for _, f := range frags {
			if f != nil {
				f.Release()
			}
		}
	}()

	total := 0
	for _, f := range frags {
		total += f.Len()
	}
	if total < 2 {
		return contract.Envelope{}, nil, errShortFrame
	}

	var raw []byte
	if len(frags) == 1 {
		raw = frags[0].Bytes()
	} else {
		raw = make([]byte, total)
		off := 0
		for _, f := range frags {
			copy(raw[off:], f.Bytes())
			off += f.Len()
		}
	}

	hdrLen := int(binary.BigEndian.Uint16(raw[:2]))
	if len(raw) < 2+hdrLen {
		return contract.Envelope{}, nil, errShortFrame
	}
	var hdr envelopeWireHeader
	if err := json.Unmarshal(raw[2:2+hdrLen], &hdr); err != nil {
		return contract.Envelope{}, nil, err
	}
	bodySlice := raw[2+hdrLen:]

	if c.isControl && isInternalControlJSON(bodySlice) {
		cp := make([]byte, len(bodySlice))
		copy(cp, bodySlice)
		return contract.Envelope{}, cp, nil
	}

	var bodyBuf *model.Buffer
	if len(frags) == 1 {
		// Zero-copy fast path for single-fragment reliable_message envelopes.
		if err := frags[0].TrimHead(2 + hdrLen); err != nil {
			return contract.Envelope{}, nil, err
		}
		bodyBuf = frags[0]
		frags[0] = nil // ownership transferred to bodyBuf
	} else {
		bodyBuf = model.AcquireBuffer(len(bodySlice))
		copy(bodyBuf.Bytes(), bodySlice)
	}
	return contract.Envelope{
		Proto:   hdr.P,
		Headers: hdr.H,
		Payload: bodyBuf,
	}, nil, nil
}

func (c *multipathChannel) maybeFlushDelayedAck(now time.Time) (bool, uint64, uint32) {
	if c.isUnreliable {
		return false, 0, 0
	}
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	if c.recvClosed || c.ackPendingAt.IsZero() {
		return false, 0, 0
	}
	if now.Sub(c.ackPendingAt) < ackDelayDuration {
		return false, 0, 0
	}
	cum := c.nextDeliver - 1
	win := c.availableWindowLocked()
	c.ackPendingAt = time.Time{}
	c.framesSinceAck = 0
	c.bytesSinceAck = 0
	c.lastAckedCum = cum
	c.lastSentWindow = win
	return true, cum, win
}

func (c *multipathChannel) currentAckSnapshot() (active bool, cum uint64, win uint32) {
	if c.isUnreliable {
		return false, 0, 0
	}
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	if c.recvClosed {
		return false, 0, 0
	}
	win = c.availableWindowLocked()
	cum = c.nextDeliver - 1
	c.lastAckedCum = cum
	c.lastSentWindow = win
	c.ackPendingAt = time.Time{}
	c.framesSinceAck = 0
	c.bytesSinceAck = 0
	return true, cum, win
}

func (c *multipathChannel) handleIncomingDatagram(hdr datagramHeader, frameBuf *model.Buffer, now time.Time) {
	if !c.isUnreliable {
		frameBuf.Release()
		c.mux.datagramDrops.Add(1)
		return
	}
	if hdr.FragTotal < 1 || hdr.FragTotal > maxDatagramFragments || hdr.FragIdx >= hdr.FragTotal {
		frameBuf.Release()
		c.mux.datagramDrops.Add(1)
		return
	}
	if err := frameBuf.TrimHead(datagramHdrSize); err != nil {
		frameBuf.Release()
		c.mux.datagramDrops.Add(1)
		return
	}

	c.recvMu.Lock()
	if c.recvClosed {
		c.recvMu.Unlock()
		frameBuf.Release()
		c.mux.datagramDrops.Add(1)
		return
	}

	if hdr.FragTotal == 1 {
		if frameBuf.Len() > maxDatagramPayloadBytes {
			c.recvMu.Unlock()
			frameBuf.Release()
			c.mux.datagramDrops.Add(1)
			return
		}
		c.pushDatagramLocked(frameBuf)
		c.recvMu.Unlock()
		return
	}

	c.sweepDatagramReasmLocked(now)

	entry, ok := c.reasm[hdr.DatagramID]
	if !ok {
		if len(c.reasm) >= maxDatagramReasmEntries {
			c.evictOldestDatagramReasmLocked()
		}
		entry = &dgramReasmEntry{
			createdAt: now,
			fragTotal: hdr.FragTotal,
		}
		c.reasm[hdr.DatagramID] = entry
	} else if entry.fragTotal != hdr.FragTotal {
		c.deleteDatagramReasmLocked(hdr.DatagramID)
		c.recvMu.Unlock()
		frameBuf.Release()
		c.mux.datagramDrops.Add(1)
		return
	}

	if entry.frags[hdr.FragIdx] != nil {
		// Duplicate fragment
		c.recvMu.Unlock()
		frameBuf.Release()
		return
	}
	if entry.totalLen+frameBuf.Len() > maxDatagramPayloadBytes {
		c.deleteDatagramReasmLocked(hdr.DatagramID)
		c.recvMu.Unlock()
		frameBuf.Release()
		c.mux.datagramDrops.Add(1)
		return
	}

	entry.frags[hdr.FragIdx] = frameBuf
	entry.totalLen += frameBuf.Len()
	entry.received++

	if entry.received == entry.fragTotal {
		combined := model.AcquireBuffer(entry.totalLen)
		off := 0
		for i := uint8(0); i < entry.fragTotal; i++ {
			f := entry.frags[i]
			copy(combined.Bytes()[off:], f.Bytes())
			off += f.Len()
			f.Release()
			entry.frags[i] = nil
		}
		delete(c.reasm, hdr.DatagramID)
		c.pushDatagramLocked(combined)
	}
	c.recvMu.Unlock()
}

func (c *multipathChannel) pushDatagramLocked(buf *model.Buffer) {
	if len(c.dgramQueue) >= maxDatagramRecvQueue {
		c.dgramQueue[0].Release()
		c.dgramQueue = c.dgramQueue[1:]
		c.mux.datagramDrops.Add(1)
		c.mux.logHotPathDrop(time.Now(), "datagram_recv_queue_overflow", 0, c.id)
	}
	c.dgramQueue = append(c.dgramQueue, buf)
	c.recvCond.Broadcast()
}

func (c *multipathChannel) deleteDatagramReasmLocked(id uint16) {
	entry, ok := c.reasm[id]
	if !ok {
		return
	}
	for i := range entry.frags {
		if entry.frags[i] != nil {
			entry.frags[i].Release()
			entry.frags[i] = nil
		}
	}
	delete(c.reasm, id)
}

func (c *multipathChannel) evictOldestDatagramReasmLocked() {
	var oldestID uint16
	var oldestAt time.Time
	first := true
	for id, e := range c.reasm {
		if first || e.createdAt.Before(oldestAt) {
			first = false
			oldestID = id
			oldestAt = e.createdAt
		}
	}
	if !first {
		c.deleteDatagramReasmLocked(oldestID)
		c.mux.datagramDrops.Add(1)
	}
}

func (c *multipathChannel) sweepDatagramReasm(now time.Time) {
	if !c.isUnreliable {
		return
	}
	c.recvMu.Lock()
	c.sweepDatagramReasmLocked(now)
	c.recvMu.Unlock()
}

func (c *multipathChannel) sweepDatagramReasmLocked(now time.Time) {
	for id, e := range c.reasm {
		if now.Sub(e.createdAt) >= datagramReasmTimeout {
			c.deleteDatagramReasmLocked(id)
			c.mux.datagramDrops.Add(1)
		}
	}
}

// channelStream adapts reliable_ordered and reliable_message channels to contract.HalfClosableStream.
type channelStream struct {
	ch      *multipathChannel
	readMu  sync.Mutex
	curBuf  *model.Buffer
	curOff  int
	writeMu sync.Mutex
}

func (s *channelStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()

	if s.curBuf != nil {
		b := s.curBuf.Bytes()[s.curOff:]
		n := copy(p, b)
		s.curOff += n
		if s.curOff >= s.curBuf.Len() {
			s.curBuf.Release()
			s.curBuf = nil
			s.curOff = 0
		}
		return n, nil
	}

	for {
		env, err := s.ch.RecvEnvelope(context.Background())
		if err != nil {
			return 0, err
		}
		if env.Payload == nil || env.Payload.Len() == 0 {
			if env.Payload != nil {
				env.Payload.Release()
			}
			continue
		}
		n := copy(p, env.Payload.Bytes())
		if n < env.Payload.Len() {
			s.curBuf = env.Payload
			s.curOff = n
		} else {
			env.Payload.Release()
		}
		return n, nil
	}
}

func (s *channelStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.ch.spec.Delivery == model.DeliveryReliableOrdered {
		s.ch.writeMu.Lock()
		err := s.ch.sendReliableOrderedBytes(context.Background(), p)
		s.ch.writeMu.Unlock()
		if err != nil {
			return 0, err
		}
		return len(p), nil
	}

	// reliable_message: encapsulate write chunk as an Envelope
	buf := model.AcquireBuffer(len(p))
	copy(buf.Bytes(), p)
	err := s.ch.SendEnvelope(context.Background(), contract.Envelope{
		Proto:   s.ch.spec.PayloadProto,
		Payload: buf,
	})
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *channelStream) CloseWrite() error {
	return s.ch.CloseWrite()
}

func (s *channelStream) Close() error {
	err := s.ch.Close()
	s.readMu.Lock()
	if s.curBuf != nil {
		s.curBuf.Release()
		s.curBuf = nil
		s.curOff = 0
	}
	s.readMu.Unlock()
	return err
}
