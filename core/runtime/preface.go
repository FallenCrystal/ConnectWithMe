package runtime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

const (
	prefaceMagic           = "CWM1"
	prefaceErrMagic        = "CWMX"
	prefaceErrAuthMismatch = byte(0x01)

	prefaceStateWaiting    int32 = 0
	prefaceStateConfirming int32 = 1
	prefaceStateDone       int32 = 2
)

// prefaceCarrier implements the 04 §2.1 Link Preface wrapper around a raw FrameCarrier
// during authentication handshake. Once SetHandshakeDone is called, it passes frames
// directly through with zero overhead.
type prefaceCarrier struct {
	inner         contract.FrameCarrier
	isInitiator   bool
	localAuthType string
	reliable      bool
	prefaceBytes  []byte

	state atomic.Int32
}

func newOutboundPrefaceCarrier(inner contract.FrameCarrier, localAuthType string) (*prefaceCarrier, error) {
	if len(localAuthType) == 0 || len(localAuthType) > 255 {
		return nil, fmt.Errorf("runtime: invalid auth type length for preface: %q", localAuthType)
	}
	p := make([]byte, 5+len(localAuthType))
	copy(p[:4], prefaceMagic)
	p[4] = byte(len(localAuthType))
	copy(p[5:], localAuthType)
	return &prefaceCarrier{
		inner:         inner,
		isInitiator:   true,
		localAuthType: localAuthType,
		prefaceBytes:  p,
	}, nil
}

func newInboundPrefaceCarrier(inner contract.FrameCarrier, localAuthType string, reliable bool) (*prefaceCarrier, error) {
	if len(localAuthType) == 0 || len(localAuthType) > 255 {
		return nil, fmt.Errorf("runtime: invalid auth type length for preface: %q", localAuthType)
	}
	return &prefaceCarrier{
		inner:         inner,
		isInitiator:   false,
		localAuthType: localAuthType,
		reliable:      reliable,
	}, nil
}

// SetConfirming switches an inbound prefaceCarrier into post-HS_RESP confirmation-pending mode:
// retransmitted CWM1-prefixed handshake frames continue to have their preface stripped so auth
// can resend cached HS_RESP, while non-CWM1 frames (e.g. 0x04 TRANSPORT) pass through directly.
func (c *prefaceCarrier) SetConfirming() {
	c.state.Store(prefaceStateConfirming)
}

func (c *prefaceCarrier) SetHandshakeDone() {
	c.state.Store(prefaceStateDone)
}

func (c *prefaceCarrier) MaxFrameBytes() int {
	if c.state.Load() == prefaceStateDone || !c.isInitiator {
		return c.inner.MaxFrameBytes()
	}
	rem := c.inner.MaxFrameBytes() - len(c.prefaceBytes)
	if rem < 0 {
		return 0
	}
	return rem
}

func (c *prefaceCarrier) SetDeadline(t time.Time) error {
	return c.inner.SetDeadline(t)
}

func (c *prefaceCarrier) Close() error {
	return c.inner.Close()
}

func (c *prefaceCarrier) CommitOrigin(origin any) {
	if rc, ok := c.inner.(contract.RoamingCarrier); ok {
		rc.CommitOrigin(origin)
	}
}

func (c *prefaceCarrier) SendFrame(ctx context.Context, frame *model.Buffer) error {
	if frame == nil {
		return errors.New("runtime: nil frame")
	}
	if !c.isInitiator || c.state.Load() == prefaceStateDone {
		return c.inner.SendFrame(ctx, frame)
	}

	defer frame.Release()
	total := len(c.prefaceBytes) + frame.Len()
	if total > c.inner.MaxFrameBytes() {
		return contract.ErrFrameTooLarge
	}
	out := model.AcquireBuffer(total)
	copy(out.Bytes()[:len(c.prefaceBytes)], c.prefaceBytes)
	copy(out.Bytes()[len(c.prefaceBytes):], frame.Bytes())
	return c.inner.SendFrame(ctx, out)
}

func (c *prefaceCarrier) RecvFrame(ctx context.Context) (*model.Buffer, error) {
	st := c.state.Load()
	if st == prefaceStateDone {
		return c.inner.RecvFrame(ctx)
	}

	if c.isInitiator {
		buf, err := c.inner.RecvFrame(ctx)
		if err != nil {
			return nil, err
		}
		data := buf.Bytes()
		if len(data) >= 6 && string(data[:4]) == prefaceErrMagic && data[4] == prefaceErrAuthMismatch {
			aLen := int(data[5])
			expected := ""
			if len(data) >= 6+aLen {
				expected = string(data[6 : 6+aLen])
			}
			buf.Release()
			_ = c.inner.Close()
			return nil, contract.NewAuthError("auth_mismatch", fmt.Sprintf("auth mismatch: remote expects %q (local is %q)", expected, c.localAuthType))
		}
		return buf, nil
	}

	for {
		buf, err := c.inner.RecvFrame(ctx)
		if err != nil {
			return nil, err
		}
		data := buf.Bytes()
		st = c.state.Load()
		if st == prefaceStateDone {
			return buf, nil
		}

		// In confirming state, authenticated 0x04 TRANSPORT frames (or any non-CWM1 frame)
		// pass straight through, while retransmitted CWM1-prefixed handshake frames are
		// validated and stripped so auth.noise's onHSInit can resend cached HS_RESP.
		if st == prefaceStateConfirming {
			if len(data) < 4 || !bytes.Equal(data[:4], []byte(prefaceMagic)) {
				return buf, nil
			}
			if len(data) < 5 {
				buf.Release()
				continue
			}
			aLen := int(data[4])
			if aLen == 0 || len(data) < 5+aLen || string(data[5:5+aLen]) != c.localAuthType {
				buf.Release()
				continue
			}
			if err := buf.TrimHead(5 + aLen); err != nil {
				buf.Release()
				return nil, err
			}
			return buf, nil
		}

		if len(data) < 5 || !bytes.Equal(data[:4], []byte(prefaceMagic)) {
			buf.Release()
			if c.reliable {
				_ = c.inner.Close()
				return nil, contract.NewAuthError("protocol_error", "runtime: invalid link preface magic")
			}
			continue
		}

		aLen := int(data[4])
		if aLen == 0 || len(data) < 5+aLen {
			buf.Release()
			if c.reliable {
				_ = c.inner.Close()
				return nil, contract.NewAuthError("protocol_error", "runtime: truncated link preface auth type")
			}
			continue
		}

		peerAuth := string(data[5 : 5+aLen])
		if peerAuth != c.localAuthType {
			errBuf := model.AcquireBuffer(6 + len(c.localAuthType))
			out := errBuf.Bytes()
			copy(out[:4], prefaceErrMagic)
			out[4] = prefaceErrAuthMismatch
			out[5] = byte(len(c.localAuthType))
			copy(out[6:], c.localAuthType)
			_ = c.inner.SendFrame(ctx, errBuf)
			buf.Release()
			_ = c.inner.Close()
			return nil, contract.NewAuthError("auth_mismatch", fmt.Sprintf("auth mismatch: peer sent %q, local expects %q", peerAuth, c.localAuthType))
		}

		if err := buf.TrimHead(5 + aLen); err != nil {
			buf.Release()
			return nil, err
		}
		return buf, nil
	}
}

// replayFirstFrameCarrier yields a pre-read confirmation frame on the first RecvFrame call,
// then delegates all subsequent calls to the underlying secured FrameCarrier (03 §4.4).
type replayFirstFrameCarrier struct {
	inner     contract.FrameCarrier
	mu        sync.Mutex
	first     *model.Buffer
	closeOnce sync.Once
}

func newReplayFirstFrameCarrier(inner contract.FrameCarrier, first *model.Buffer) contract.FrameCarrier {
	if first == nil {
		return inner
	}
	return &replayFirstFrameCarrier{
		inner: inner,
		first: first,
	}
}

func (c *replayFirstFrameCarrier) SendFrame(ctx context.Context, frame *model.Buffer) error {
	return c.inner.SendFrame(ctx, frame)
}

func (c *replayFirstFrameCarrier) MaxFrameBytes() int {
	return c.inner.MaxFrameBytes()
}

func (c *replayFirstFrameCarrier) RecvFrame(ctx context.Context) (*model.Buffer, error) {
	c.mu.Lock()
	buf := c.first
	c.first = nil
	c.mu.Unlock()
	if buf != nil {
		return buf, nil
	}
	return c.inner.RecvFrame(ctx)
}

func (c *replayFirstFrameCarrier) SetDeadline(t time.Time) error {
	return c.inner.SetDeadline(t)
}

func (c *replayFirstFrameCarrier) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.mu.Lock()
		buf := c.first
		c.first = nil
		c.mu.Unlock()
		if buf != nil {
			buf.Release()
		}
		err = c.inner.Close()
	})
	return err
}
