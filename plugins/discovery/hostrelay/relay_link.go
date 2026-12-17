package hostrelay

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"sync"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

const maxRelayQueueDepth = 1024

// RelayLink adapts a relay circuit into a contract.RawLink and contract.FrameCarrier.
type RelayLink struct {
	host    contract.NetworkHost
	via     model.NodeID
	cid     uint32
	mtu     int
	meta    *model.LinkMeta
	onClose func(notifyPeer bool)

	mu        sync.Mutex
	closed    bool
	closedCh  chan struct{}
	rxQueue   []*model.Buffer
	rxNotify  chan struct{}
	closeOnce sync.Once

	dlMu     sync.Mutex
	deadline time.Time
	dlNotify chan struct{}
}

func newRelayLink(
	host contract.NetworkHost,
	via model.NodeID,
	cid uint32,
	mtu int,
	meta *model.LinkMeta,
	onClose func(notifyPeer bool),
) *RelayLink {
	return &RelayLink{
		host:     host,
		via:      via,
		cid:      cid,
		mtu:      mtu,
		meta:     meta,
		onClose:  onClose,
		closedCh: make(chan struct{}),
		rxNotify: make(chan struct{}, 1),
		dlNotify: make(chan struct{}, 1),
	}
}

func (l *RelayLink) Meta() *model.LinkMeta        { return l.meta }
func (l *RelayLink) Stream() contract.RawStream   { return nil }
func (l *RelayLink) Packet() contract.FrameCarrier { return l }
func (l *RelayLink) MaxFrameBytes() int           { return l.mtu }

func (l *RelayLink) SetDeadline(t time.Time) error {
	l.dlMu.Lock()
	l.deadline = t
	l.dlMu.Unlock()
	select {
	case l.dlNotify <- struct{}{}:
	default:
	}
	return nil
}

func (l *RelayLink) getDeadline() time.Time {
	l.dlMu.Lock()
	t := l.deadline
	l.dlMu.Unlock()
	return t
}

func (l *RelayLink) isClosed() bool {
	l.mu.Lock()
	c := l.closed
	l.mu.Unlock()
	return c
}

func (l *RelayLink) SendFrame(ctx context.Context, frame *model.Buffer) error {
	if frame == nil {
		return errors.New("discovery.host_relay: nil frame")
	}
	if l.isClosed() {
		frame.Release()
		return contract.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		frame.Release()
		return err
	}
	if dl := l.getDeadline(); !dl.IsZero() && !time.Now().Before(dl) {
		frame.Release()
		return os.ErrDeadlineExceeded
	}
	if frame.Len() > l.mtu {
		frame.Release()
		return contract.ErrFrameTooLarge
	}

	hdr := frame.Prepend(4)
	binary.BigEndian.PutUint32(hdr, l.cid)
	return l.host.SendExtDatagram(l.via, RelayExtFrameID, frame)
}

func (l *RelayLink) deliverFrame(frame *model.Buffer) {
	if frame == nil {
		return
	}
	var dropped *model.Buffer
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		frame.Release()
		return
	}
	if len(l.rxQueue) >= maxRelayQueueDepth {
		dropped = l.rxQueue[0]
		copy(l.rxQueue, l.rxQueue[1:])
		l.rxQueue[len(l.rxQueue)-1] = frame
	} else {
		l.rxQueue = append(l.rxQueue, frame)
	}
	l.mu.Unlock()

	if dropped != nil {
		dropped.Release()
	}
	select {
	case l.rxNotify <- struct{}{}:
	default:
	}
}

func (l *RelayLink) RecvFrame(ctx context.Context) (*model.Buffer, error) {
	for {
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			return nil, contract.ErrClosed
		}
		if len(l.rxQueue) > 0 {
			buf := l.rxQueue[0]
			l.rxQueue[0] = nil
			l.rxQueue = l.rxQueue[1:]
			if len(l.rxQueue) == 0 {
				l.rxQueue = l.rxQueue[:0]
			}
			l.mu.Unlock()
			return buf, nil
		}
		l.mu.Unlock()

		if err := ctx.Err(); err != nil {
			return nil, err
		}

		dl := l.getDeadline()
		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(rem)
			timerCh = timer.C
		}

		select {
		case <-l.closedCh:
			if timer != nil {
				timer.Stop()
			}
			return nil, contract.ErrClosed
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return nil, ctx.Err()
		case <-timerCh:
			return nil, os.ErrDeadlineExceeded
		case <-l.rxNotify:
			if timer != nil {
				timer.Stop()
			}
		case <-l.dlNotify:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (l *RelayLink) Close() error {
	return l.closeInternal(true)
}

func (l *RelayLink) closeNoNotify() error {
	return l.closeInternal(false)
}

func (l *RelayLink) closeInternal(notifyPeer bool) error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	close(l.closedCh)
	drained := l.rxQueue
	l.rxQueue = nil
	l.mu.Unlock()

	for _, buf := range drained {
		if buf != nil {
			buf.Release()
		}
	}
	l.closeOnce.Do(func() {
		if l.onClose != nil {
			l.onClose(notifyPeer)
		}
	})
	return nil
}
