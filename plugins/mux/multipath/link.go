package multipath

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

type pendingProbe struct {
	seq      uint32
	sentAt   time.Time
	deadline time.Time
	txFrames uint64
	expired  bool
}

type link struct {
	id                 model.LinkID
	meta               *model.LinkMeta
	carrier            contract.FrameCarrier
	reliable           bool
	maxFrame           int
	kcp                *kcpPipe
	mux                *MultipathMux
	datagramQueueLimit int

	ctx    context.Context
	cancel context.CancelFunc

	writeCtx    context.Context
	writeCancel context.CancelFunc

	closing   atomic.Bool
	prunedOut atomic.Bool

	txFrames atomic.Uint64
	rxFrames atomic.Uint64
	txBytes  atomic.Uint64
	rxBytes  atomic.Uint64

	stateMu          sync.Mutex
	state            contract.LinkState
	preSuspectState  contract.LinkState
	connectedAt      time.Time
	lastRecvAt       time.Time
	drainStartedAt   time.Time
	remoteGoaway     bool
	nextProbeSeq     uint32
	probesSent       uint32
	nextProbeAt      time.Time
	probeSamples     uint32
	srtt             time.Duration
	jitter           time.Duration
	hasRTT           bool
	pendingProbes    map[uint32]pendingProbe
	probeHistory     []bool
	probeLossRate    float64
	hasCountBaseline bool
	lastCountedSeq   uint32
	prevPingTx       uint64
	prevPongRx       uint64
	countLossRate    float64
	score            float64

	sendMu      sync.Mutex
	writeClosed bool
	urgentQueue []*model.Buffer
	relQueue    []*model.Buffer
	dgramQueue  []*model.Buffer
	sendWake    chan struct{}

	readDone  chan struct{}
	writeDone chan struct{}
	wg        sync.WaitGroup
}

func newLink(mux *MultipathMux, h contract.MuxLinkHandle, reliable bool, kcp *kcpPipe, now time.Time) *link {
	ctx, cancel := context.WithCancel(context.Background())
	writeCtx, writeCancel := context.WithCancel(context.Background())
	return &link{
		id:                 h.ID,
		meta:               h.Meta,
		carrier:            h.Carrier,
		reliable:           reliable,
		maxFrame:           h.Carrier.MaxFrameBytes(),
		kcp:                kcp,
		mux:                mux,
		datagramQueueLimit: mux.cfg.DatagramQueueLimit,
		ctx:                ctx,
		cancel:             cancel,
		writeCtx:           writeCtx,
		writeCancel:        writeCancel,
		state:              contract.LinkWarmingUp,
		preSuspectState:    contract.LinkWarmingUp,
		connectedAt:        now,
		lastRecvAt:         now,
		nextProbeAt:        now,
		pendingProbes:      make(map[uint32]pendingProbe),
		probeHistory:       make([]bool, 0, mux.cfg.ProbeLossWindow),
		sendWake:           make(chan struct{}, 1),
		readDone:           make(chan struct{}),
		writeDone:          make(chan struct{}),
	}
}

func (l *link) startLoops() {
	l.wg.Add(2)
	go l.readLoop()
	go l.writeLoop()
	if !l.reliable && l.kcp != nil {
		l.wg.Add(1)
		go l.kcpLoop()
	}
}

func (l *link) readLoop() {
	defer l.wg.Done()
	defer close(l.readDone)
	for {
		buf, err := l.carrier.RecvFrame(l.ctx)
		if err != nil {
			if !l.closing.Load() {
				l.mux.handleLinkIOError(l.id, err)
			}
			return
		}
		l.mux.handleIncomingL1Frame(l, buf)
	}
}

func (l *link) writeLoop() {
	defer l.wg.Done()
	defer close(l.writeDone)
	for {
		frame, ok := l.popOutboundFrame()
		if !ok {
			return
		}
		if err := l.carrier.SendFrame(l.writeCtx, frame); err != nil {
			if !l.closing.Load() && !l.prunedOut.Load() {
				l.mux.handleLinkIOError(l.id, err)
			}
			return
		}
	}
}

func (l *link) popOutboundFrame() (*model.Buffer, bool) {
	for {
		l.sendMu.Lock()
		if len(l.urgentQueue) > 0 {
			f := l.urgentQueue[0]
			l.urgentQueue[0] = nil
			l.urgentQueue = l.urgentQueue[1:]
			if len(l.urgentQueue) == 0 {
				l.urgentQueue = l.urgentQueue[:0]
			}
			l.sendMu.Unlock()
			return f, true
		}
		if len(l.relQueue) > 0 {
			f := l.relQueue[0]
			l.relQueue[0] = nil
			l.relQueue = l.relQueue[1:]
			if len(l.relQueue) == 0 {
				l.relQueue = l.relQueue[:0]
			}
			l.sendMu.Unlock()
			return f, true
		}
		if len(l.dgramQueue) > 0 {
			f := l.dgramQueue[0]
			l.dgramQueue[0] = nil
			l.dgramQueue = l.dgramQueue[1:]
			if len(l.dgramQueue) == 0 {
				l.dgramQueue = l.dgramQueue[:0]
			}
			l.sendMu.Unlock()
			return f, true
		}
		if l.writeClosed {
			l.sendMu.Unlock()
			return nil, false
		}
		l.sendMu.Unlock()

		select {
		case <-l.sendWake:
		case <-l.writeCtx.Done():
			l.sendMu.Lock()
			l.releaseQueuesLocked()
			l.sendMu.Unlock()
			return nil, false
		}
	}
}

func (l *link) kcpLoop() {
	defer l.wg.Done()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-l.ctx.Done():
			return
		case <-ticker.C:
			out, deadlink := l.kcp.updateWithState()
			if len(out) > 0 {
				l.enqueueARQSegments(out)
			}
			if deadlink {
				l.mux.logKCPDebug(time.Now(), "multipath kcp arq deadlink state reached", l.id, nil)
			}
		}
	}
}

func (l *link) wakeWriter() {
	select {
	case l.sendWake <- struct{}{}:
	default:
	}
}

func (l *link) recordRxFrame(n int) {
	l.rxFrames.Add(1)
	if n > 0 {
		l.rxBytes.Add(uint64(n))
	}
}

func (l *link) enqueueUrgent(buf *model.Buffer, preCounted bool) bool {
	if buf == nil {
		return false
	}
	l.sendMu.Lock()
	if l.writeClosed {
		l.sendMu.Unlock()
		buf.Release()
		return false
	}
	if !preCounted {
		l.txFrames.Add(1)
	}
	l.txBytes.Add(uint64(buf.Len()))
	l.urgentQueue = append(l.urgentQueue, buf)
	l.sendMu.Unlock()
	l.wakeWriter()
	return true
}

func (l *link) enqueueARQSegments(frames []*model.Buffer) {
	if len(frames) == 0 {
		return
	}
	l.sendMu.Lock()
	if l.writeClosed {
		l.sendMu.Unlock()
		for _, f := range frames {
			f.Release()
		}
		return
	}
	for _, f := range frames {
		l.txFrames.Add(1)
		l.txBytes.Add(uint64(f.Len()))
		l.relQueue = append(l.relQueue, f)
	}
	l.sendMu.Unlock()
	l.wakeWriter()
}

func (l *link) enqueueReliable(buf *model.Buffer) bool {
	if buf == nil {
		return false
	}
	if l.reliable {
		l.sendMu.Lock()
		if l.writeClosed {
			l.sendMu.Unlock()
			buf.Release()
			return false
		}
		l.txFrames.Add(1)
		l.txBytes.Add(uint64(buf.Len()))
		l.relQueue = append(l.relQueue, buf)
		l.sendMu.Unlock()
		l.wakeWriter()
		return true
	}

	if l.kcp == nil {
		buf.Release()
		return false
	}
	out, err := l.kcp.sendL2Frame(buf)
	if err != nil {
		l.mux.logKCPDebug(time.Now(), "multipath kcp arq send failed", l.id, err)
		return false
	}
	l.enqueueARQSegments(out)
	return true
}

func (l *link) enqueueDatagram(buf *model.Buffer) bool {
	if buf == nil {
		return false
	}
	l.sendMu.Lock()
	if l.writeClosed {
		l.sendMu.Unlock()
		buf.Release()
		l.mux.datagramDrops.Add(1)
		return false
	}
	queued := len(l.dgramQueue)
	if l.reliable {
		queued += len(l.relQueue)
	}
	if queued >= l.datagramQueueLimit {
		l.sendMu.Unlock()
		buf.Release()
		l.mux.datagramDrops.Add(1)
		l.mux.logHotPathDrop(time.Now(), "datagram_send_queue_full", l.id, 0)
		return false
	}
	l.txFrames.Add(1)
	l.txBytes.Add(uint64(buf.Len()))
	l.dgramQueue = append(l.dgramQueue, buf)
	l.sendMu.Unlock()
	l.wakeWriter()
	return true
}

func (l *link) relQueueLen() int {
	l.sendMu.Lock()
	n := len(l.relQueue)
	l.sendMu.Unlock()
	return n
}

func (l *link) hasPendingKCPOrQueue() bool {
	if l.relQueueLen() > 0 {
		return true
	}
	if !l.reliable && l.kcp != nil && l.kcp.waitSnd() > 0 {
		return true
	}
	return false
}

func (l *link) releaseQueuesLocked() {
	for i := range l.urgentQueue {
		if l.urgentQueue[i] != nil {
			l.urgentQueue[i].Release()
			l.urgentQueue[i] = nil
		}
	}
	l.urgentQueue = nil
	for i := range l.relQueue {
		if l.relQueue[i] != nil {
			l.relQueue[i].Release()
			l.relQueue[i] = nil
		}
	}
	l.relQueue = nil
	for i := range l.dgramQueue {
		if l.dgramQueue[i] != nil {
			l.dgramQueue[i].Release()
			l.dgramQueue[i] = nil
		}
	}
	l.dgramQueue = nil
}

func (l *link) stopWriterGraceful(timeout time.Duration) {
	l.sendMu.Lock()
	l.writeClosed = true
	l.sendMu.Unlock()
	l.wakeWriter()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-l.writeDone:
	case <-timer.C:
		l.writeCancel()
		<-l.writeDone
	}
}

func (l *link) shutdown(closeCarrier bool) {
	l.closing.Store(true)
	l.sendMu.Lock()
	l.writeClosed = true
	l.releaseQueuesLocked()
	l.sendMu.Unlock()
	l.writeCancel()
	l.cancel()
	if l.kcp != nil {
		l.kcp.close()
	}
	if closeCarrier && l.carrier != nil {
		_ = l.carrier.Close()
	}
}

func (l *link) sendPingNow(now time.Time) {
	l.stateMu.Lock()
	if l.state == contract.LinkDead || l.closing.Load() {
		l.stateMu.Unlock()
		return
	}
	l.nextProbeSeq++
	seq := l.nextProbeSeq
	l.probesSent++
	if int(l.probesSent) < l.mux.cfg.ProbeWarmupCount {
		l.nextProbeAt = now.Add(l.mux.cfg.ProbeWarmupInterval.AsDuration())
	} else {
		l.nextProbeAt = now.Add(l.mux.cfg.ProbeInterval.AsDuration())
	}
	tx := l.txFrames.Add(1)
	probeTimeout := max(3*l.srtt, time.Second)
	l.pendingProbes[seq] = pendingProbe{
		seq:      seq,
		sentAt:   now,
		deadline: now.Add(probeTimeout),
		txFrames: tx,
	}
	l.stateMu.Unlock()

	rx := l.rxFrames.Load()
	buf := encodeProbeFrame(probeFrame{
		IsPong:         false,
		ProbeSeq:       seq,
		OriginSentNano: now.UnixNano(),
		TxFrames:       tx,
		RxFrames:       rx,
	})
	l.enqueueUrgent(buf, true)
}

func (l *link) sendPong(ping probeFrame) {
	tx := l.txFrames.Add(1)
	rx := l.rxFrames.Load()
	buf := encodeProbeFrame(probeFrame{
		IsPong:         true,
		Flags:          ping.Flags,
		ProbeSeq:       ping.ProbeSeq,
		OriginSentNano: ping.OriginSentNano,
		TxFrames:       tx,
		RxFrames:       rx,
	})
	l.enqueueUrgent(buf, true)
}

func (l *link) recordProbeOutcomeLocked(lost bool) {
	win := l.mux.cfg.ProbeLossWindow
	if win <= 0 {
		win = defaultProbeLossWindow
	}
	l.probeHistory = append(l.probeHistory, lost)
	if len(l.probeHistory) > win {
		copy(l.probeHistory, l.probeHistory[len(l.probeHistory)-win:])
		l.probeHistory = l.probeHistory[:win]
	}
	lostCount := 0
	for _, b := range l.probeHistory {
		if b {
			lostCount++
		}
	}
	l.probeLossRate = float64(lostCount) / float64(len(l.probeHistory))
}

func (l *link) sweepExpiredProbesLocked(now time.Time) {
	deadRetention := l.mux.cfg.LinkDeadTimeout.AsDuration() * 2
	for seq, pp := range l.pendingProbes {
		if !pp.expired && now.After(pp.deadline) {
			pp.expired = true
			l.pendingProbes[seq] = pp
			l.recordProbeOutcomeLocked(true)
		}
		if pp.expired && now.Sub(pp.sentAt) > deadRetention {
			delete(l.pendingProbes, seq)
		}
	}
}

func (l *link) handlePong(p probeFrame, now time.Time) (stateChanged bool, newState contract.LinkState) {
	l.stateMu.Lock()
	defer l.stateMu.Unlock()

	pp, ok := l.pendingProbes[p.ProbeSeq]
	if !ok {
		return false, l.state
	}

	sample := now.Sub(pp.sentAt)
	if sample < 0 {
		sample = 0
	}
	if !l.hasRTT {
		l.srtt = sample
		l.jitter = sample / 2
		l.hasRTT = true
	} else {
		diff := sample - l.srtt
		if diff < 0 {
			diff = -diff
		}
		l.srtt = (7*l.srtt + sample) / 8
		l.jitter = (3*l.jitter + diff) / 4
	}
	l.probeSamples++

	if !pp.expired {
		late := now.After(pp.deadline)
		l.recordProbeOutcomeLocked(late)
	}
	delete(l.pendingProbes, p.ProbeSeq)

	if !l.reliable {
		if !l.hasCountBaseline {
			l.hasCountBaseline = true
			l.lastCountedSeq = p.ProbeSeq
			l.prevPingTx = pp.txFrames
			l.prevPongRx = p.RxFrames
		} else if p.ProbeSeq > l.lastCountedSeq {
			var dTx, dRx uint64
			if pp.txFrames >= l.prevPingTx {
				dTx = pp.txFrames - l.prevPingTx
			}
			if p.RxFrames >= l.prevPongRx {
				dRx = p.RxFrames - l.prevPongRx
			}
			if dTx > 0 {
				loss := 1.0 - float64(dRx)/float64(dTx)
				if loss < 0 {
					loss = 0
				} else if loss > 1 {
					loss = 1
				}
				l.countLossRate = 0.75*l.countLossRate + 0.25*loss
			}
			l.lastCountedSeq = p.ProbeSeq
			l.prevPingTx = pp.txFrames
			l.prevPongRx = p.RxFrames
		}
	}

	if l.state == contract.LinkWarmingUp && int(l.probeSamples) >= l.mux.minProbeSamples {
		l.state = contract.LinkActive
		l.preSuspectState = contract.LinkActive
		stateChanged = true
		newState = contract.LinkActive
	}
	return stateChanged, newState
}

func (l *link) markReceived(now time.Time) (restored bool, restoredState contract.LinkState) {
	l.stateMu.Lock()
	l.lastRecvAt = now
	if l.state == contract.LinkSuspect {
		target := l.preSuspectState
		if int(l.probeSamples) >= l.mux.minProbeSamples {
			target = contract.LinkActive
		}
		l.state = target
		restored = true
		restoredState = target
	}
	l.stateMu.Unlock()
	return restored, restoredState
}

func (l *link) snapshot(inFlight int) contract.LinkMetricsSnapshot {
	l.stateMu.Lock()
	loss := l.probeLossRate
	if !l.reliable && l.countLossRate > loss {
		loss = l.countLossRate
	}
	snap := contract.LinkMetricsSnapshot{
		LinkID:         l.id,
		Meta:           l.meta,
		State:          l.state,
		ConnectedAt:    l.connectedAt,
		LastRecvAt:     l.lastRecvAt,
		ProbeSamples:   l.probeSamples,
		SmoothedRTT:    l.srtt,
		RTTJitter:      l.jitter,
		LossRate:       loss,
		InFlightFrames: inFlight,
		Score:          l.score,
		TxBytes:        l.txBytes.Load(),
		RxBytes:        l.rxBytes.Load(),
		TxFrames:       l.txFrames.Load(),
		RxFrames:       l.rxFrames.Load(),
	}
	l.stateMu.Unlock()
	return snap
}
