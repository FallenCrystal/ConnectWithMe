package multipath

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"ConnectWithMe/core/model"
	"ConnectWithMe/plugins/mux/multipath/internal/kcp"
)

const kcpConv uint32 = 0x43575931

type kcpPipe struct {
	mu          sync.Mutex
	kcp         *kcp.KCP
	mtu         int
	mss         int
	closed      bool
	pendingOut  []*model.Buffer
	recvScratch []byte
	chunkBuf    []byte
	reasmBuf    []byte
	reasmOff    int
}

func newKCPPipe(maxFrameBytes, arqWindowPackets int) (*kcpPipe, error) {
	mtu := maxFrameBytes - arqSegmentHdrSize
	if mtu <= kcp.IKCP_OVERHEAD {
		return nil, fmt.Errorf("mux.multipath: carrier max frame %d too small for KCP overhead (%d)", maxFrameBytes, kcp.IKCP_OVERHEAD+arqSegmentHdrSize)
	}
	if arqWindowPackets < 1 {
		arqWindowPackets = defaultARQWindowPackets
	}
	p := &kcpPipe{
		mtu:         mtu,
		mss:         mtu - kcp.IKCP_OVERHEAD,
		recvScratch: make([]byte, mtu+64),
		chunkBuf:    make([]byte, mtu-kcp.IKCP_OVERHEAD),
		reasmBuf:    make([]byte, 0, 4096),
	}
	k := kcp.NewKCP(kcpConv, func(buf []byte, size int) {
		if size <= 0 || p.closed {
			return
		}
		out := model.AcquireBuffer(arqSegmentHdrSize + size)
		b := out.Bytes()
		b[0] = makeVersionType(frameTypeARQSegment)
		copy(b[1:], buf[:size])
		p.pendingOut = append(p.pendingOut, out)
	})
	if k.SetMtu(mtu) != 0 {
		return nil, fmt.Errorf("mux.multipath: KCP SetMtu(%d) failed", mtu)
	}
	// 04 §4.1: NoDelay(1, 10, 2, 0) strictly retaining congestion control (nc=0).
	k.NoDelay(1, 10, 2, 0)
	k.WndSize(arqWindowPackets, arqWindowPackets)
	// Initialize cwnd = 1 immediately so the first Update/Send does not stall.
	k.Update()
	p.kcp = k
	return p, nil
}

func (p *kcpPipe) takePendingOutLocked() []*model.Buffer {
	if len(p.pendingOut) == 0 {
		return nil
	}
	out := p.pendingOut
	p.pendingOut = nil
	return out
}

func (p *kcpPipe) sendL2Frame(frame *model.Buffer) ([]*model.Buffer, error) {
	if frame == nil {
		return nil, errors.New("mux.multipath: nil frame in kcpPipe.sendL2Frame")
	}
	defer frame.Release()

	data := frame.Bytes()
	if len(data) > 65535 {
		return nil, fmt.Errorf("mux.multipath: L2 frame length %d exceeds uint16", len(data))
	}

	var lenHdr [2]byte
	binary.BigEndian.PutUint16(lenHdr[:], uint16(len(data)))

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, errors.New("mux.multipath: kcp pipe closed")
	}

	// Chunk [2B BigEndian Len][L2 Frame] into slices <= mss so seg.frg == 0 ALWAYS (H1).
	mss := p.mss
	if mss >= 2 {
		take := min(len(data), mss-2)
		firstLen := 2 + take
		copy(p.chunkBuf[:2], lenHdr[:])
		copy(p.chunkBuf[2:firstLen], data[:take])
		if rc := p.kcp.Send(p.chunkBuf[:firstLen]); rc < 0 {
			p.mu.Unlock()
			return nil, fmt.Errorf("mux.multipath: kcp.Send failed (%d)", rc)
		}
		data = data[take:]
	} else {
		for i := 0; i < 2; i++ {
			if rc := p.kcp.Send(lenHdr[i : i+1]); rc < 0 {
				p.mu.Unlock()
				return nil, fmt.Errorf("mux.multipath: kcp.Send header failed (%d)", rc)
			}
		}
	}

	for len(data) > 0 {
		n := min(len(data), mss)
		if rc := p.kcp.Send(data[:n]); rc < 0 {
			p.mu.Unlock()
			return nil, fmt.Errorf("mux.multipath: kcp.Send chunk failed (%d)", rc)
		}
		data = data[n:]
	}

	p.kcp.Update()
	out := p.takePendingOutLocked()
	p.mu.Unlock()
	return out, nil
}

func (p *kcpPipe) input(arqPayload []byte) (outFrames []*model.Buffer, inFrames []*model.Buffer, err error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, nil, errors.New("mux.multipath: kcp pipe closed")
	}

	// H2: pass ackNoDelay = true to avoid artificial 10ms delayed ACK inflation.
	rc := p.kcp.Input(arqPayload, kcp.IKCP_PACKET_REGULAR, true)
	outFrames = p.takePendingOutLocked()
	if rc < 0 {
		p.mu.Unlock()
		return outFrames, nil, fmt.Errorf("mux.multipath: kcp.Input rejected segment (%d)", rc)
	}

	for {
		n := p.kcp.Recv(p.recvScratch)
		if n < 0 {
			break
		}
		if n > 0 {
			p.reasmBuf = append(p.reasmBuf, p.recvScratch[:n]...)
		}
	}

	for len(p.reasmBuf)-p.reasmOff >= 2 {
		avail := p.reasmBuf[p.reasmOff:]
		frameLen := int(binary.BigEndian.Uint16(avail[:2]))
		if len(avail) < 2+frameLen {
			break
		}
		l2 := model.AcquireBuffer(frameLen)
		if frameLen > 0 {
			copy(l2.Bytes(), avail[2:2+frameLen])
		}
		inFrames = append(inFrames, l2)
		p.reasmOff += 2 + frameLen
	}

	if p.reasmOff > 0 {
		rem := len(p.reasmBuf) - p.reasmOff
		if rem == 0 {
			p.reasmBuf = p.reasmBuf[:0]
			p.reasmOff = 0
			if cap(p.reasmBuf) > 256*1024 {
				p.reasmBuf = make([]byte, 0, 4096)
			}
		} else if p.reasmOff >= cap(p.reasmBuf)/2 {
			copy(p.reasmBuf[:rem], p.reasmBuf[p.reasmOff:])
			p.reasmBuf = p.reasmBuf[:rem]
			p.reasmOff = 0
		}
	}

	p.mu.Unlock()
	return outFrames, inFrames, nil
}

func (p *kcpPipe) update() []*model.Buffer {
	out, _ := p.updateWithState()
	return out
}

func (p *kcpPipe) updateWithState() ([]*model.Buffer, bool) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, false
	}
	p.kcp.Update()
	out := p.takePendingOutLocked()
	deadlink := p.kcp.State() != 0
	p.mu.Unlock()
	return out, deadlink
}

func (p *kcpPipe) waitSnd() int {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return 0
	}
	n := p.kcp.WaitSnd()
	p.mu.Unlock()
	return n
}

func (p *kcpPipe) close() {
	p.mu.Lock()
	p.closed = true
	pending := p.takePendingOutLocked()
	p.reasmBuf = nil
	p.reasmOff = 0
	p.mu.Unlock()
	for _, b := range pending {
		b.Release()
	}
}
