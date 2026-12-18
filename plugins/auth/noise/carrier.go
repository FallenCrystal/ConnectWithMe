package noiseauth

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"github.com/flynn/noise"
)

const (
	frameTypeHSInit    byte = 0x01
	frameTypeHSResp    byte = 0x02
	frameTypeHSReject  byte = 0x03
	frameTypeTransport byte = 0x04

	transportHeaderBytes = 9  // [1B 0x04][8B Seq]
	transportTagBytes    = 16 // ChaCha20-Poly1305 tag
	transportOverhead    = transportHeaderBytes + transportTagBytes

	maxTransportSeq uint64 = 1 << 60
	replayWindowBit        = 2048
	replayWords            = replayWindowBit / 64 // 32
	carrierLogRateInterval = 10 * time.Second
)

type carrierRateLimiter struct {
	interval   time.Duration
	lastNano   atomic.Int64
	suppressed atomic.Uint64
}

func (r *carrierRateLimiter) allow(now time.Time) (bool, uint64) {
	nowNano := now.UnixNano()
	last := r.lastNano.Load()
	if last != 0 && time.Duration(nowNano-last) < r.interval {
		r.suppressed.Add(1)
		return false, 0
	}
	if r.lastNano.CompareAndSwap(last, nowNano) {
		return true, r.suppressed.Swap(0)
	}
	r.suppressed.Add(1)
	return false, 0
}

type secureCarrier struct {
	raw         contract.FrameCarrier
	reliability model.ReliabilityKind
	maxFrame    int
	logger      *slog.Logger
	peer        model.NodeID

	sendCipher noise.Cipher
	recvCipher noise.Cipher

	sendMu  sync.Mutex
	sendSeq uint64

	recvMu sync.Mutex
	window replayWindow

	replayLogLimit carrierRateLimiter
	aeadLogLimit   carrierRateLimiter

	// Optional responder-side hook to resend cached HS_RESP if a retransmitted HS_INIT
	// arrives on the same carrier within 10s after Respond() returned.
	onHSInit func(ctx context.Context, data []byte)

	closed    atomic.Bool
	closeOnce sync.Once
}

func newSecureCarrier(
	raw contract.FrameCarrier,
	sendCS *noise.CipherState,
	recvCS *noise.CipherState,
	reliability model.ReliabilityKind,
	onHSInit func(ctx context.Context, data []byte),
	logger *slog.Logger,
	peer model.NodeID,
) *secureCarrier {
	maxFrame := raw.MaxFrameBytes() - transportOverhead
	if maxFrame < 0 {
		maxFrame = 0
	}
	return &secureCarrier{
		raw:            raw,
		reliability:    reliability,
		maxFrame:       maxFrame,
		logger:         logger,
		peer:           peer,
		sendCipher:     sendCS.Cipher(),
		recvCipher:     recvCS.Cipher(),
		window:         replayWindow{ordered: reliability == model.ReliabilityOrderedStream},
		replayLogLimit: carrierRateLimiter{interval: carrierLogRateInterval},
		aeadLogLimit:   carrierRateLimiter{interval: carrierLogRateInterval},
		onHSInit:       onHSInit,
	}
}

func (c *secureCarrier) MaxFrameBytes() int {
	return c.maxFrame
}

func (c *secureCarrier) SetDeadline(t time.Time) error {
	return c.raw.SetDeadline(t)
}

func (c *secureCarrier) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		err = c.raw.Close()
	})
	return err
}

func (c *secureCarrier) SendFrame(ctx context.Context, frame *model.Buffer) error {
	if frame == nil {
		return errors.New("auth.noise: nil frame passed to SendFrame")
	}
	defer frame.Release()

	if c.closed.Load() {
		return contract.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	pt := frame.Bytes()
	if len(pt) > c.maxFrame {
		return contract.ErrFrameTooLarge
	}

	c.sendMu.Lock()
	seq := c.sendSeq
	if seq >= maxTransportSeq {
		c.sendMu.Unlock()
		if c.logger != nil {
			c.logger.Warn("transport send sequence limit reached; closing link", "peer", c.peer, "seq", seq)
		}
		_ = c.Close()
		return contract.ErrClosed
	}
	c.sendSeq = seq + 1

	outBuf := model.AcquireBuffer(transportHeaderBytes + len(pt) + transportTagBytes)
	out := outBuf.Bytes()
	out[0] = frameTypeTransport
	binary.BigEndian.PutUint64(out[1:9], seq)
	ad := out[:9]
	c.sendCipher.Encrypt(out[9:9], seq, ad, pt)

	if c.reliability == model.ReliabilityOrderedStream {
		// Keep SendFrame ordered with seq allocation on ordered streams.
		err := c.raw.SendFrame(ctx, outBuf)
		c.sendMu.Unlock()
		return err
	}
	c.sendMu.Unlock()

	return c.raw.SendFrame(ctx, outBuf)
}

func (c *secureCarrier) RecvFrame(ctx context.Context) (*model.Buffer, error) {
	for {
		if c.closed.Load() {
			return nil, contract.ErrClosed
		}
		rawBuf, err := c.raw.RecvFrame(ctx)
		if err != nil {
			return nil, err
		}

		data := rawBuf.Bytes()
		if len(data) == 0 {
			rawBuf.Release()
			if c.reliability == model.ReliabilityOrderedStream {
				_ = c.Close()
				return nil, contract.NewAuthError("protocol_error", "auth.noise: empty frame")
			}
			continue
		}

		if data[0] != frameTypeTransport {
			if data[0] == frameTypeHSInit && c.onHSInit != nil {
				c.onHSInit(ctx, data)
			}
			rawBuf.Release()
			if c.reliability == model.ReliabilityOrderedStream {
				_ = c.Close()
				return nil, contract.NewAuthError("protocol_error", fmt.Sprintf("auth.noise: unexpected frame type 0x%02x", data[0]))
			}
			continue
		}

		if len(data) < transportOverhead {
			rawBuf.Release()
			if c.reliability == model.ReliabilityOrderedStream {
				_ = c.Close()
				return nil, contract.NewAuthError("protocol_error", "auth.noise: truncated transport frame")
			}
			continue
		}

		seq := binary.BigEndian.Uint64(data[1:9])

		// Pre-check replay window BEFORE AEAD decryption (do not mutate window yet).
		c.recvMu.Lock()
		allowed := c.window.canAccept(seq)
		c.recvMu.Unlock()
		if !allowed {
			rawBuf.Release()
			if c.reliability == model.ReliabilityOrderedStream {
				if c.logger != nil {
					c.logger.Warn("rejected out-of-order or replayed stream frame", "peer", c.peer, "seq", seq)
				}
				_ = c.Close()
				return nil, contract.NewAuthError("protocol_error", fmt.Sprintf("auth.noise: out-of-order or replayed stream seq %d", seq))
			}
			if c.logger != nil {
				if emit, sup := c.replayLogLimit.allow(time.Now()); emit {
					c.logger.Debug("dropped replayed or out-of-window transport frame", "peer", c.peer, "seq", seq, "suppressed", sup)
				}
			}
			continue
		}

		ad := data[:9]
		ct := data[9:]
		ptLen := len(ct) - transportTagBytes
		ptBuf := model.AcquireBuffer(ptLen)
		pt, err := c.recvCipher.Decrypt(ptBuf.Bytes()[:0], seq, ad, ct)
		if err != nil || len(pt) != ptLen {
			ptBuf.Release()
			rawBuf.Release()
			if c.reliability == model.ReliabilityOrderedStream {
				if c.logger != nil {
					c.logger.Warn("stream frame failed AEAD verification; closing link", "peer", c.peer, "seq", seq)
				}
				_ = c.Close()
				return nil, contract.WrapAuthError("protocol_error", fmt.Errorf("auth.noise: AEAD authentication failed: %w", err))
			}
			if c.logger != nil {
				if emit, sup := c.aeadLogLimit.allow(time.Now()); emit {
					c.logger.Debug("dropped datagram failing AEAD verification", "peer", c.peer, "seq", seq, "suppressed", sup)
				}
			}
			continue
		}

		// Only enforce Seq >= 2^60 close AFTER AEAD authentication succeeds to prevent unauthenticated DoS.
		if seq >= maxTransportSeq {
			ptBuf.Release()
			rawBuf.Release()
			if c.logger != nil {
				c.logger.Warn("transport recv sequence limit reached; closing link", "peer", c.peer, "seq", seq)
			}
			_ = c.Close()
			return nil, contract.ErrClosed
		}

		// Commit sequence to replay window AFTER AEAD succeeds.
		c.recvMu.Lock()
		committed := c.window.accept(seq)
		c.recvMu.Unlock()
		if !committed {
			ptBuf.Release()
			rawBuf.Release()
			if c.reliability == model.ReliabilityOrderedStream {
				_ = c.Close()
				return nil, contract.NewAuthError("protocol_error", "auth.noise: concurrent replay")
			}
			continue
		}

		// Commit roaming origin only after AEAD + replay verification passes (03 §2.3).
		if origin := rawBuf.Origin(); origin != nil {
			if rc, ok := c.raw.(contract.RoamingCarrier); ok {
				rc.CommitOrigin(origin)
			}
		}

		rawBuf.Release()
		return ptBuf, nil
	}
}

// replayWindow enforces strict monotonic Seq on ordered streams and a
// 2048-bit RFC 6479 sliding window on unreliable packet links.
type replayWindow struct {
	ordered     bool
	initialized bool
	lastSeq     uint64
	bitmap      [replayWords]uint64 // bit k (k/64, k%64) corresponds to lastSeq - k
}

func (w *replayWindow) canAccept(seq uint64) bool {
	if w.ordered {
		if !w.initialized {
			return seq == 0
		}
		return seq == w.lastSeq+1
	}
	if !w.initialized {
		return true
	}
	if seq > w.lastSeq {
		return true
	}
	diff := w.lastSeq - seq
	if diff >= replayWindowBit {
		return false
	}
	word := diff / 64
	bit := diff % 64
	return (w.bitmap[word] & (uint64(1) << bit)) == 0
}

func (w *replayWindow) accept(seq uint64) bool {
	if !w.canAccept(seq) {
		return false
	}
	if w.ordered {
		w.initialized = true
		w.lastSeq = seq
		return true
	}
	if !w.initialized {
		w.initialized = true
		w.lastSeq = seq
		w.bitmap[0] = 1
		return true
	}
	if seq > w.lastSeq {
		shift := seq - w.lastSeq
		w.shiftUp(shift)
		w.bitmap[0] |= 1
		w.lastSeq = seq
		return true
	}
	diff := w.lastSeq - seq
	word := diff / 64
	bit := diff % 64
	w.bitmap[word] |= uint64(1) << bit
	return true
}

func (w *replayWindow) shiftUp(shift uint64) {
	if shift >= replayWindowBit {
		w.bitmap = [replayWords]uint64{}
		return
	}
	wordShift := int(shift / 64)
	bitShift := shift % 64
	if wordShift > 0 {
		for i := replayWords - 1; i >= wordShift; i-- {
			w.bitmap[i] = w.bitmap[i-wordShift]
		}
		for i := wordShift - 1; i >= 0; i-- {
			w.bitmap[i] = 0
		}
	}
	if bitShift > 0 {
		for i := replayWords - 1; i > 0; i-- {
			w.bitmap[i] = (w.bitmap[i] << bitShift) | (w.bitmap[i-1] >> (64 - bitShift))
		}
		w.bitmap[0] <<= bitShift
	}
}
