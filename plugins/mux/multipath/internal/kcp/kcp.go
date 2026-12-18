// Package kcp implements a minimal, zero-external-dependency pure-Go KCP ARQ core
// (RFC-style wire-compatible with skywind3000/kcp and xtaci/kcp-go) with Reno/AIMD
// congestion control, fast retransmit, RTO backoff, window probing, and fragmentation.
//
// KCP instances are not safe for concurrent use; callers must synchronize access.
package kcp

import (
	"encoding/binary"
	"math"
	"time"
)

const (
	IKCP_RTO_NDL     = 30     // no-delay minimum RTO (ms)
	IKCP_RTO_MIN     = 100    // normal minimum RTO (ms)
	IKCP_RTO_DEF     = 200    // default RTO (ms)
	IKCP_RTO_MAX     = 60000  // maximum RTO (ms)
	IKCP_CMD_PUSH    = 81     // cmd: push data
	IKCP_CMD_ACK     = 82     // cmd: acknowledge
	IKCP_CMD_WASK    = 83     // cmd: window probe (ask)
	IKCP_CMD_WINS    = 84     // cmd: window size (tell)
	IKCP_ASK_SEND    = 1      // flag: need to send IKCP_CMD_WASK
	IKCP_ASK_TELL    = 2      // flag: need to send IKCP_CMD_WINS
	IKCP_WND_SND     = 32     // default send window (packets)
	IKCP_WND_RCV     = 32     // default receive window (packets)
	IKCP_MTU_DEF     = 1400   // default MTU (bytes)
	IKCP_ACK_FAST    = 3      // default fast ack count
	IKCP_INTERVAL    = 100    // default flush interval (ms)
	IKCP_OVERHEAD    = 24     // 24-byte KCP segment header
	IKCP_DEADLINK    = 20     // retransmit count before marking deadlink
	IKCP_THRESH_INIT = 16     // initial slow-start threshold (packets, RFC 5681 style slow-start before AIMD)
	IKCP_THRESH_MIN  = 2      // minimum slow-start threshold on loss (packets)
	IKCP_PROBE_INIT  = 7000   // initial zero-window probe interval (ms)
	IKCP_PROBE_LIMIT = 120000 // maximum zero-window probe interval (ms)
	IKCP_SN_OFFSET   = 12     // byte offset of sn in the 24-byte wire header

	// IKCP_PACKET_REGULAR indicates a normal wire packet (participates in RTT/cwnd/fastack).
	IKCP_PACKET_REGULAR  = true
	IKCP_PACKET_ACK_ONLY = false
)

// OutputFunc emits a wire datagram contained in buf[:size].
// Implementations must not retain buf after returning.
type OutputFunc func(buf []byte, size int)

type ackItem struct {
	sn uint32
	ts uint32
}

type segment struct {
	conv     uint32
	cmd      uint8
	frg      uint8
	wnd      uint16
	ts       uint32
	sn       uint32
	una      uint32
	rto      uint32
	xmit     uint32
	resendts uint32
	fastack  uint32
	data     []byte
}

func (seg *segment) encode(ptr []byte) []byte {
	binary.LittleEndian.PutUint32(ptr[0:4], seg.conv)
	ptr[4] = seg.cmd
	ptr[5] = seg.frg
	binary.LittleEndian.PutUint16(ptr[6:8], seg.wnd)
	binary.LittleEndian.PutUint32(ptr[8:12], seg.ts)
	binary.LittleEndian.PutUint32(ptr[12:16], seg.sn)
	binary.LittleEndian.PutUint32(ptr[16:20], seg.una)
	binary.LittleEndian.PutUint32(ptr[20:24], uint32(len(seg.data)))
	return ptr[IKCP_OVERHEAD:]
}

// KCP is a single KCP ARQ protocol state machine.
type KCP struct {
	conv, mtu, mss, state                  uint32
	snd_una, snd_nxt, rcv_nxt              uint32
	ssthresh                               uint32
	rx_rttvar, rx_srtt                     int32
	rx_rto, rx_minrto                      uint32
	snd_wnd, rcv_wnd, rmt_wnd, cwnd, probe uint32
	interval, ts_flush                     uint32
	nodelay, updated                       uint32
	ts_probe, probe_wait                   uint32
	dead_link, incr                        uint32

	fastresend     int32
	nocwnd, stream int32

	snd_queue []segment
	rcv_queue []segment
	snd_buf   []segment
	rcv_buf   []segment

	acklist []ackItem

	buffer   []byte
	reserved int
	output   OutputFunc

	startTime time.Time
	clock     func() uint32 // nil uses monotonic ms since startTime
}

// NewKCP creates a new KCP ARQ instance for conversation conv and output callback.
func NewKCP(conv uint32, output OutputFunc) *KCP {
	kcp := &KCP{
		conv:      conv,
		snd_wnd:   IKCP_WND_SND,
		rcv_wnd:   IKCP_WND_RCV,
		rmt_wnd:   IKCP_WND_RCV,
		mtu:       IKCP_MTU_DEF,
		mss:       IKCP_MTU_DEF - IKCP_OVERHEAD,
		rx_rto:    IKCP_RTO_DEF,
		rx_minrto: IKCP_RTO_MIN,
		interval:  IKCP_INTERVAL,
		ts_flush:  IKCP_INTERVAL,
		ssthresh:  IKCP_THRESH_INIT,
		dead_link: IKCP_DEADLINK,
		cwnd:      1,
		incr:      IKCP_MTU_DEF - IKCP_OVERHEAD,
		buffer:    make([]byte, IKCP_MTU_DEF),
		output:    output,
		startTime: time.Now(),
	}
	return kcp
}

func (kcp *KCP) now() uint32 {
	if kcp.clock != nil {
		return kcp.clock()
	}
	return uint32(time.Since(kcp.startTime).Milliseconds())
}

// Conv returns the conversation identifier.
func (kcp *KCP) Conv() uint32 {
	return kcp.conv
}

// State returns the link state (0 = healthy, 0xFFFFFFFF = deadlink reached).
func (kcp *KCP) State() uint32 {
	return kcp.state
}

// ReserveBytes keeps ret bytes untouched at the start of each output buffer
// passed to OutputFunc, reducing MSS accordingly.
func (kcp *KCP) ReserveBytes(ret int) bool {
	if ret < 0 || ret >= int(kcp.mtu)-IKCP_OVERHEAD {
		return false
	}
	kcp.reserved = ret
	kcp.mss = kcp.mtu - IKCP_OVERHEAD - uint32(ret)
	if kcp.cwnd <= 1 {
		kcp.incr = kcp.mss
	}
	return true
}

// SetMtu changes the maximum transmission unit size.
// Returns 0 on success, -1 if mtu is too small to hold the KCP header plus reserved bytes and at least 1 byte of payload, or exceeds MaxInt32.
func (kcp *KCP) SetMtu(mtu int) int {
	if mtu <= IKCP_OVERHEAD+kcp.reserved || int64(mtu) > math.MaxInt32 {
		return -1
	}
	kcp.mtu = uint32(mtu)
	kcp.mss = kcp.mtu - IKCP_OVERHEAD - uint32(kcp.reserved)
	kcp.buffer = make([]byte, mtu)
	if kcp.cwnd <= 1 {
		kcp.incr = kcp.mss
	}
	return 0
}

// NoDelay configures KCP responsiveness and congestion control parameters.
// Pass negative values to leave a parameter unchanged:
//   - nodelay: 0 = disabled (default), 1 = enabled (1.5x backoff, 30ms min RTO), >=2 = linear backoff
//   - interval: internal flush timer interval in ms (clamped to [10, 5000])
//   - resend: fast retransmit trigger threshold (0 = disabled, 2 = fast retransmit on 2 out-of-order ACKs)
//   - nc: 0 = Reno/AIMD congestion control enabled (default), 1 = congestion control disabled
func (kcp *KCP) NoDelay(nodelay, interval, resend, nc int) int {
	if nodelay >= 0 {
		kcp.nodelay = uint32(nodelay)
		if nodelay != 0 {
			kcp.rx_minrto = IKCP_RTO_NDL
		} else {
			kcp.rx_minrto = IKCP_RTO_MIN
		}
	}
	if interval >= 0 {
		if interval > 5000 {
			interval = 5000
		} else if interval < 10 {
			interval = 10
		}
		kcp.interval = uint32(interval)
	}
	if resend >= 0 {
		kcp.fastresend = int32(resend)
	}
	if nc >= 0 {
		kcp.nocwnd = int32(nc)
	}
	return 0
}

// WndSize sets maximum send and receive window sizes in packets.
// Non-positive values leave the respective window unchanged.
func (kcp *KCP) WndSize(sndwnd, rcvwnd int) int {
	if sndwnd > 0 {
		if int64(sndwnd) > math.MaxInt32 {
			sndwnd = math.MaxInt32
		}
		kcp.snd_wnd = uint32(sndwnd)
	}
	if rcvwnd > 0 {
		if int64(rcvwnd) > math.MaxInt32 {
			rcvwnd = math.MaxInt32
		}
		kcp.rcv_wnd = uint32(rcvwnd)
	}
	return 0
}

// SetStreamMode toggles streaming mode (frg=0, coalescing into previous segment) vs message mode (default).
func (kcp *KCP) SetStreamMode(enabled bool) {
	if enabled {
		kcp.stream = 1
	} else {
		kcp.stream = 0
	}
}

// WaitSnd returns the number of segments currently queued or in-flight awaiting acknowledgment.
func (kcp *KCP) WaitSnd() int {
	return len(kcp.snd_buf) + len(kcp.snd_queue)
}

// PeekSize checks the size of the next complete message in the receive queue.
// Returns -1 if no complete message is available.
func (kcp *KCP) PeekSize() int {
	if len(kcp.rcv_queue) == 0 {
		return -1
	}
	seg := &kcp.rcv_queue[0]
	if seg.frg == 0 {
		return len(seg.data)
	}
	if len(kcp.rcv_queue) < int(seg.frg)+1 {
		return -1
	}
	length := 0
	for i := range kcp.rcv_queue {
		length += len(kcp.rcv_queue[i].data)
		if kcp.rcv_queue[i].frg == 0 {
			return length
		}
	}
	return -1
}

// Recv reads the next complete message from the receive queue into buffer.
// Returns the number of bytes copied (>= 0), or a negative error code:
//   - -1: receive queue is empty
//   - -2: next message is incomplete (waiting for remaining fragments)
//   - -3: buffer is smaller than PeekSize()
func (kcp *KCP) Recv(buffer []byte) int {
	if len(kcp.rcv_queue) == 0 {
		return -1
	}
	peeksize := kcp.PeekSize()
	if peeksize < 0 {
		return -2
	}
	if peeksize > len(buffer) {
		return -3
	}

	fastRecover := len(kcp.rcv_queue) >= int(kcp.rcv_wnd)

	// Reassemble fragments from rcv_queue into buffer.
	count := 0
	n := 0
	for i := range kcp.rcv_queue {
		seg := &kcp.rcv_queue[i]
		copy(buffer[n:], seg.data)
		n += len(seg.data)
		count++
		frg := seg.frg
		seg.data = nil
		if frg == 0 {
			break
		}
	}
	if count > 0 {
		kcp.rcv_queue = removeFront(kcp.rcv_queue, count)
	}

	// Move contiguous segments from rcv_buf into rcv_queue.
	kcp.moveToRecvQueue()

	// Proactively notify peer if receive window opened up from full.
	if len(kcp.rcv_queue) < int(kcp.rcv_wnd) && fastRecover {
		kcp.probe |= IKCP_ASK_TELL
	}
	return n
}

// Send queues buffer for reliable transmission.
// Returns 0 on success, -1 if buffer is empty, or -2 if the message requires more than 255 fragments.
func (kcp *KCP) Send(buffer []byte) int {
	if len(buffer) == 0 {
		return -1
	}
	mss := int(kcp.mss)
	if mss <= 0 {
		return -2
	}

	// Pre-compute stream-mode tail coalescing and validate total fragment count
	// before mutating snd_queue so a -2 failure has zero side effects.
	extend := 0
	if kcp.stream != 0 {
		if n := len(kcp.snd_queue); n > 0 {
			if tailLen := len(kcp.snd_queue[n-1].data); tailLen < mss {
				extend = min(len(buffer), mss-tailLen)
			}
		}
	}

	rem := len(buffer) - extend
	count := 0
	if rem > 0 {
		count = (rem + mss - 1) / mss
		if count > 255 {
			return -2
		}
	}

	if extend > 0 {
		seg := &kcp.snd_queue[len(kcp.snd_queue)-1]
		seg.data = append(seg.data, buffer[:extend]...)
		seg.frg = 0
		buffer = buffer[extend:]
	}
	if len(buffer) == 0 {
		return 0
	}

	for i := 0; i < count; i++ {
		size := min(len(buffer), mss)
		data := make([]byte, size)
		copy(data, buffer[:size])
		seg := segment{data: data}
		if kcp.stream == 0 {
			seg.frg = uint8(count - i - 1)
		}
		kcp.snd_queue = append(kcp.snd_queue, seg)
		buffer = buffer[size:]
	}
	return 0
}

// Input feeds a lower-level datagram into the KCP state machine.
// regular indicates a normal wire packet (IKCP_PACKET_REGULAR).
// When ackNoDelay is true, any newly queued ACKs are flushed immediately.
// Returns 0 on success, or negative error codes (-1 bad header/conv, -2 truncated payload, -3 unknown cmd).
func (kcp *KCP) Input(data []byte, regular, ackNoDelay bool) int {
	if len(data) < IKCP_OVERHEAD {
		return -1
	}

	prevUna := kcp.snd_una
	var maxack, latestTs uint32
	var flag bool
	current := kcp.now()

	for len(data) >= IKCP_OVERHEAD {
		conv := binary.LittleEndian.Uint32(data[0:4])
		if conv != kcp.conv {
			return -1
		}
		cmd := data[4]
		frg := data[5]
		wnd := binary.LittleEndian.Uint16(data[6:8])
		ts := binary.LittleEndian.Uint32(data[8:12])
		sn := binary.LittleEndian.Uint32(data[12:16])
		una := binary.LittleEndian.Uint32(data[16:20])
		length := binary.LittleEndian.Uint32(data[20:24])
		data = data[IKCP_OVERHEAD:]

		if uint64(length) > uint64(len(data)) {
			return -2
		}
		if cmd != IKCP_CMD_PUSH && cmd != IKCP_CMD_ACK && cmd != IKCP_CMD_WASK && cmd != IKCP_CMD_WINS {
			return -3
		}

		if regular {
			kcp.rmt_wnd = uint32(wnd)
		}

		kcp.parseUna(una)
		kcp.shrinkBuf()

		switch cmd {
		case IKCP_CMD_ACK:
			if regular {
				if rtt := itimediff(current, ts); rtt >= 0 {
					kcp.updateAck(rtt)
				}
			}
			kcp.parseAck(sn)
			kcp.shrinkBuf()
			if !flag {
				flag = true
				maxack = sn
				latestTs = ts
			} else if itimediff(sn, maxack) > 0 {
				maxack = sn
				latestTs = ts
			}

		case IKCP_CMD_PUSH:
			if itimediff(sn, kcp.rcv_nxt+kcp.rcv_wnd) < 0 {
				kcp.ackPush(sn, ts)
				if itimediff(sn, kcp.rcv_nxt) >= 0 {
					seg := segment{
						conv: conv,
						cmd:  cmd,
						frg:  frg,
						wnd:  wnd,
						ts:   ts,
						sn:   sn,
						una:  una,
					}
					if length > 0 {
						seg.data = make([]byte, length)
						copy(seg.data, data[:length])
					}
					kcp.parseData(seg)
				}
			}

		case IKCP_CMD_WASK:
			kcp.probe |= IKCP_ASK_TELL

		case IKCP_CMD_WINS:
			// rmt_wnd already updated above.
		}

		data = data[length:]
	}

	if flag && regular {
		kcp.parseFastack(maxack, latestTs)
	}

	// Reno/AIMD congestion window growth on snd_una advance.
	if itimediff(kcp.snd_una, prevUna) > 0 {
		if kcp.cwnd < kcp.rmt_wnd {
			mss := uint64(kcp.mss)
			if kcp.cwnd < kcp.ssthresh {
				kcp.cwnd++
				kcp.incr += kcp.mss
			} else {
				incr := uint64(kcp.incr)
				if incr < mss {
					incr = mss
				}
				if incr > 0 {
					incr += (mss*mss)/incr + (mss / 16)
				}
				if (uint64(kcp.cwnd)+1)*mss <= incr {
					if mss > 0 {
						kcp.cwnd = uint32((incr + mss - 1) / mss)
					} else {
						kcp.cwnd = uint32(incr)
					}
				}
				if incr > math.MaxUint32 {
					incr = math.MaxUint32
				}
				kcp.incr = uint32(incr)
			}
			if kcp.cwnd > kcp.rmt_wnd {
				kcp.cwnd = kcp.rmt_wnd
				if prod := uint64(kcp.rmt_wnd) * mss; prod > math.MaxUint32 {
					kcp.incr = math.MaxUint32
				} else {
					kcp.incr = uint32(prod)
				}
			}
		}
	}

	if ackNoDelay && len(kcp.acklist) > 0 {
		kcp.Flush(true)
	}

	return 0
}

// Update advances the KCP state machine clock and triggers Flush(false)
// whenever the configured flush interval has elapsed.
func (kcp *KCP) Update() {
	current := kcp.now()
	if kcp.updated == 0 {
		kcp.updated = 1
		kcp.ts_flush = current
	}

	slap := itimediff(current, kcp.ts_flush)

	if slap >= 10000 || slap < -10000 {
		kcp.ts_flush = current
		slap = 0
	}

	if slap >= 0 {
		kcp.ts_flush += kcp.interval
		if itimediff(current, kcp.ts_flush) >= 0 {
			kcp.ts_flush = current + kcp.interval
		}
		kcp.Flush(false)
	}
}

// Check returns the next timestamp (ms) when Update should be invoked.
func (kcp *KCP) Check() uint32 {
	current := kcp.now()
	if kcp.updated == 0 {
		return current
	}

	tsFlush := kcp.ts_flush
	if itimediff(current, tsFlush) >= 10000 || itimediff(current, tsFlush) < -10000 {
		tsFlush = current
	}
	if itimediff(current, tsFlush) >= 0 {
		return current
	}

	tmFlush := itimediff(tsFlush, current)
	tmPacket := int32(math.MaxInt32)

	for i := range kcp.snd_buf {
		diff := itimediff(kcp.snd_buf[i].resendts, current)
		if diff <= 0 {
			return current
		}
		if diff < tmPacket {
			tmPacket = diff
		}
	}

	minimal := uint32(tmPacket)
	if tmFlush < tmPacket {
		minimal = uint32(tmFlush)
	}
	if minimal >= kcp.interval {
		minimal = kcp.interval
	}
	return current + minimal
}

// Flush emits pending ACKs, window probes, new data segments, fast retransmits,
// and RTO-expired retransmits. When ackOnly is true, only queued ACKs are emitted.
func (kcp *KCP) Flush(ackOnly bool) {
	current := kcp.now()
	seg := segment{
		conv: kcp.conv,
		cmd:  IKCP_CMD_ACK,
		wnd:  kcp.wndUnused(),
		una:  kcp.rcv_nxt,
	}

	buffer := kcp.buffer
	offset := kcp.reserved

	flushBuf := func() {
		if offset > kcp.reserved {
			if kcp.output != nil {
				kcp.output(buffer, offset)
			}
			offset = kcp.reserved
		}
	}

	makeSpace := func(space int) {
		if offset > kcp.reserved && offset+space > int(kcp.mtu) {
			flushBuf()
		}
		if offset+space > len(buffer) {
			newBuf := make([]byte, offset+space)
			copy(newBuf, buffer[:offset])
			buffer = newBuf
			kcp.buffer = newBuf
		}
	}

	// 1. Flush pending ACKs.
	for i := range kcp.acklist {
		makeSpace(IKCP_OVERHEAD)
		seg.sn = kcp.acklist[i].sn
		seg.ts = kcp.acklist[i].ts
		seg.encode(buffer[offset:])
		offset += IKCP_OVERHEAD
	}
	if cap(kcp.acklist) > 4096 {
		kcp.acklist = nil
	} else {
		kcp.acklist = kcp.acklist[:0]
	}

	if ackOnly {
		flushBuf()
		return
	}

	// 2. Zero-window probing state machine.
	if kcp.rmt_wnd == 0 {
		if kcp.probe_wait == 0 {
			kcp.probe_wait = IKCP_PROBE_INIT
			kcp.ts_probe = current + kcp.probe_wait
		} else if itimediff(current, kcp.ts_probe) >= 0 {
			if kcp.probe_wait < IKCP_PROBE_INIT {
				kcp.probe_wait = IKCP_PROBE_INIT
			}
			kcp.probe_wait += kcp.probe_wait / 2
			if kcp.probe_wait > IKCP_PROBE_LIMIT {
				kcp.probe_wait = IKCP_PROBE_LIMIT
			}
			kcp.ts_probe = current + kcp.probe_wait
			kcp.probe |= IKCP_ASK_SEND
		}
	} else {
		kcp.ts_probe = 0
		kcp.probe_wait = 0
	}

	// 3. Flush window probe commands (WASK / WINS).
	seg.sn = 0
	seg.ts = 0
	if (kcp.probe & IKCP_ASK_SEND) != 0 {
		seg.cmd = IKCP_CMD_WASK
		makeSpace(IKCP_OVERHEAD)
		seg.encode(buffer[offset:])
		offset += IKCP_OVERHEAD
	}
	if (kcp.probe & IKCP_ASK_TELL) != 0 {
		seg.cmd = IKCP_CMD_WINS
		makeSpace(IKCP_OVERHEAD)
		seg.encode(buffer[offset:])
		offset += IKCP_OVERHEAD
	}
	kcp.probe = 0

	// 4. Calculate effective send window (preserving Reno/AIMD cwnd when nocwnd == 0).
	cwnd := min(kcp.snd_wnd, kcp.rmt_wnd)
	if kcp.nocwnd == 0 {
		cwnd = min(kcp.cwnd, cwnd)
	}

	// 5. Move segments from snd_queue to snd_buf within effective window.
	newSegsCount := 0
	for i := range kcp.snd_queue {
		if itimediff(kcp.snd_nxt, kcp.snd_una+cwnd) >= 0 {
			break
		}
		newseg := kcp.snd_queue[i]
		newseg.conv = kcp.conv
		newseg.cmd = IKCP_CMD_PUSH
		newseg.wnd = seg.wnd
		newseg.ts = current
		newseg.sn = kcp.snd_nxt
		newseg.una = kcp.rcv_nxt
		newseg.resendts = current
		newseg.rto = kcp.rx_rto
		newseg.fastack = 0
		newseg.xmit = 0
		kcp.snd_buf = append(kcp.snd_buf, newseg)
		kcp.snd_nxt++
		newSegsCount++
	}
	if newSegsCount > 0 {
		kcp.snd_queue = removeFront(kcp.snd_queue, newSegsCount)
	}

	// 6. Determine fast-retransmit threshold and initial RTO jitter allowance.
	var resent uint32 = math.MaxUint32
	if kcp.fastresend > 0 {
		resent = uint32(kcp.fastresend)
	}
	var rtomin uint32
	if kcp.nodelay == 0 {
		rtomin = kcp.rx_rto >> 3
	}

	// 7. Emit new segments, RTO-expired retransmits, and fast retransmits.
	var change, lost bool
	for i := range kcp.snd_buf {
		s := &kcp.snd_buf[i]
		needsend := false
		if s.xmit == 0 {
			needsend = true
			s.xmit++
			s.rto = kcp.rx_rto
			s.resendts = current + s.rto + rtomin
		} else if itimediff(current, s.resendts) >= 0 {
			needsend = true
			s.xmit++
			if kcp.nodelay == 0 {
				step := max(s.rto, kcp.rx_rto)
				s.rto = min(s.rto+step, IKCP_RTO_MAX)
			} else {
				var step uint32
				if kcp.nodelay < 2 {
					step = s.rto
				} else {
					step = kcp.rx_rto
				}
				s.rto = min(s.rto+step/2, IKCP_RTO_MAX)
			}
			s.resendts = current + s.rto
			lost = true
		} else if s.fastack >= resent {
			needsend = true
			s.xmit++
			s.fastack = 0
			s.resendts = current + s.rto
			change = true
		}

		if needsend {
			s.ts = current
			s.wnd = seg.wnd
			s.una = kcp.rcv_nxt

			need := IKCP_OVERHEAD + len(s.data)
			makeSpace(need)
			ptr := s.encode(buffer[offset:])
			if len(s.data) > 0 {
				copy(ptr, s.data)
			}
			offset += need

			if s.xmit >= kcp.dead_link {
				kcp.state = math.MaxUint32
			}
		}
	}

	// 8. Flush remaining packed segments.
	flushBuf()

	// 9. Update Reno/AIMD ssthresh and cwnd on fast retransmit or RTO timeout.
	if change {
		inflight := kcp.snd_nxt - kcp.snd_una
		kcp.ssthresh = inflight / 2
		if kcp.ssthresh < IKCP_THRESH_MIN {
			kcp.ssthresh = IKCP_THRESH_MIN
		}
		kcp.cwnd = kcp.ssthresh + resent
		if prod := uint64(kcp.cwnd) * uint64(kcp.mss); prod > math.MaxUint32 {
			kcp.incr = math.MaxUint32
		} else {
			kcp.incr = uint32(prod)
		}
	}

	if lost {
		kcp.ssthresh = cwnd / 2
		if kcp.ssthresh < IKCP_THRESH_MIN {
			kcp.ssthresh = IKCP_THRESH_MIN
		}
		kcp.cwnd = 1
		kcp.incr = kcp.mss
	}

	if kcp.cwnd < 1 {
		kcp.cwnd = 1
		kcp.incr = kcp.mss
	}
}

func (kcp *KCP) wndUnused() uint16 {
	if len(kcp.rcv_queue) < int(kcp.rcv_wnd) {
		unused := int(kcp.rcv_wnd) - len(kcp.rcv_queue)
		if unused > math.MaxUint16 {
			return math.MaxUint16
		}
		return uint16(unused)
	}
	return 0
}

func (kcp *KCP) ackPush(sn, ts uint32) {
	kcp.acklist = append(kcp.acklist, ackItem{sn: sn, ts: ts})
}

func (kcp *KCP) updateAck(rtt int32) {
	if rtt < 0 {
		return
	}
	if kcp.rx_srtt == 0 {
		kcp.rx_srtt = rtt
		kcp.rx_rttvar = rtt >> 1
	} else {
		delta := int64(rtt) - int64(kcp.rx_srtt)
		if delta < 0 {
			delta = -delta
		}
		kcp.rx_rttvar = int32((3*int64(kcp.rx_rttvar) + delta) >> 2)
		kcp.rx_srtt = int32((7*int64(kcp.rx_srtt) + int64(rtt)) >> 3)
		if kcp.rx_srtt < 1 {
			kcp.rx_srtt = 1
		}
	}
	rto := int64(kcp.rx_srtt) + max(int64(kcp.interval), 4*int64(kcp.rx_rttvar))
	if rto < int64(kcp.rx_minrto) {
		kcp.rx_rto = kcp.rx_minrto
	} else if rto > IKCP_RTO_MAX {
		kcp.rx_rto = IKCP_RTO_MAX
	} else {
		kcp.rx_rto = uint32(rto)
	}
}

func (kcp *KCP) shrinkBuf() {
	if len(kcp.snd_buf) > 0 {
		kcp.snd_una = kcp.snd_buf[0].sn
	} else {
		kcp.snd_una = kcp.snd_nxt
	}
}

func (kcp *KCP) parseAck(sn uint32) {
	if itimediff(sn, kcp.snd_una) < 0 || itimediff(sn, kcp.snd_nxt) >= 0 {
		return
	}
	for i := range kcp.snd_buf {
		if sn == kcp.snd_buf[i].sn {
			copy(kcp.snd_buf[i:], kcp.snd_buf[i+1:])
			kcp.snd_buf[len(kcp.snd_buf)-1] = segment{}
			kcp.snd_buf = kcp.snd_buf[:len(kcp.snd_buf)-1]
			break
		}
		if itimediff(sn, kcp.snd_buf[i].sn) < 0 {
			break
		}
	}
}

func (kcp *KCP) parseUna(una uint32) {
	count := 0
	for i := range kcp.snd_buf {
		if itimediff(una, kcp.snd_buf[i].sn) > 0 {
			count++
		} else {
			break
		}
	}
	if count > 0 {
		kcp.snd_buf = removeFront(kcp.snd_buf, count)
	}
}

func (kcp *KCP) parseFastack(sn, ts uint32) {
	if itimediff(sn, kcp.snd_una) < 0 || itimediff(sn, kcp.snd_nxt) >= 0 {
		return
	}
	for i := range kcp.snd_buf {
		seg := &kcp.snd_buf[i]
		if itimediff(sn, seg.sn) < 0 {
			break
		}
		if sn != seg.sn && itimediff(seg.ts, ts) <= 0 {
			seg.fastack++
		}
	}
}

func (kcp *KCP) parseData(newseg segment) {
	sn := newseg.sn
	if itimediff(sn, kcp.rcv_nxt+kcp.rcv_wnd) >= 0 || itimediff(sn, kcp.rcv_nxt) < 0 {
		return
	}

	insertIdx := 0
	repeat := false
	for i := len(kcp.rcv_buf) - 1; i >= 0; i-- {
		seg := &kcp.rcv_buf[i]
		if seg.sn == sn {
			repeat = true
			break
		}
		if itimediff(sn, seg.sn) > 0 {
			insertIdx = i + 1
			break
		}
	}

	if !repeat {
		kcp.rcv_buf = append(kcp.rcv_buf, segment{})
		if insertIdx < len(kcp.rcv_buf)-1 {
			copy(kcp.rcv_buf[insertIdx+1:], kcp.rcv_buf[insertIdx:])
		}
		kcp.rcv_buf[insertIdx] = newseg
	}

	kcp.moveToRecvQueue()
}

func (kcp *KCP) moveToRecvQueue() {
	count := 0
	for i := range kcp.rcv_buf {
		seg := &kcp.rcv_buf[i]
		if seg.sn == kcp.rcv_nxt && len(kcp.rcv_queue)+count < int(kcp.rcv_wnd) {
			kcp.rcv_nxt++
			count++
		} else {
			break
		}
	}
	if count > 0 {
		kcp.rcv_queue = append(kcp.rcv_queue, kcp.rcv_buf[:count]...)
		kcp.rcv_buf = removeFront(kcp.rcv_buf, count)
	}
}

func itimediff(later, earlier uint32) int32 {
	return int32(later - earlier)
}

func removeFront[T any](s []T, n int) []T {
	if n <= 0 {
		return s
	}
	if n >= len(s) {
		clear(s)
		return s[:0]
	}
	rem := copy(s, s[n:])
	clear(s[rem:])
	return s[:rem]
}
