package testsim

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

// SimAddr implements contract.PacketAddr for simulated UDP sockets.
type SimAddr struct {
	AddrPort netip.AddrPort
}

func (a SimAddr) String() string {
	return a.AddrPort.String()
}

func (a SimAddr) Endpoint() model.EndpointDesc {
	return model.EndpointDesc{
		Kind:      model.EndpointKindIP,
		Value:     a.AddrPort.String(),
		Transport: "udp",
	}
}

// SimNetwork is an in-memory deterministic network hub connecting SimOutbound instances,
// SimPacketSockets, and SimStreamListeners.
type SimNetwork struct {
	clock Clock
	rng   *detRand
	stats *Stats

	defaultPktProfile    *AtomicPacketProfile
	defaultStreamProfile *AtomicStreamProfile

	mu             sync.RWMutex
	dns            map[string]netip.Addr
	sockets        map[netip.AddrPort]*SimPacketSocket
	listeners      map[netip.AddrPort]*SimStreamListener
	nextPortByIP   map[netip.Addr]uint16
	pairPktProfile map[addrPair]*AtomicPacketProfile
	pairStrProfile map[addrPair]*AtomicStreamProfile
}

type addrPair struct {
	src netip.AddrPort
	dst netip.AddrPort
}

// SimNetworkOption configures a SimNetwork.
type SimNetworkOption func(*SimNetwork)

// WithClock configures the Clock used by SimNetwork (defaults to RealClock()).
func WithClock(c Clock) SimNetworkOption {
	return func(n *SimNetwork) {
		if c != nil {
			n.clock = c
		}
	}
}

// WithSeed configures the deterministic PRNG seed for SimNetwork.
func WithSeed(seed uint64) SimNetworkOption {
	return func(n *SimNetwork) {
		n.rng = newDetRand(seed)
	}
}

// WithDefaultPacketProfile sets the default PacketProfile for sockets without a per-socket/per-pair profile.
func WithDefaultPacketProfile(p PacketProfile) SimNetworkOption {
	return func(n *SimNetwork) {
		n.defaultPktProfile.Set(p)
	}
}

// WithDefaultStreamProfile sets the default StreamProfile for streams without a per-pair profile.
func WithDefaultStreamProfile(p StreamProfile) SimNetworkOption {
	return func(n *SimNetwork) {
		n.defaultStreamProfile.Set(p)
	}
}

// NewSimNetwork creates an in-memory simulated network.
func NewSimNetwork(opts ...SimNetworkOption) *SimNetwork {
	n := &SimNetwork{
		clock:                RealClock(),
		rng:                  newDetRand(0),
		stats:                &Stats{},
		defaultPktProfile:    NewAtomicPacketProfile(PacketProfile{}),
		defaultStreamProfile: NewAtomicStreamProfile(StreamProfile{}),
		dns:                  make(map[string]netip.Addr),
		sockets:              make(map[netip.AddrPort]*SimPacketSocket),
		listeners:            make(map[netip.AddrPort]*SimStreamListener),
		nextPortByIP:         make(map[netip.Addr]uint16),
		pairPktProfile:       make(map[addrPair]*AtomicPacketProfile),
		pairStrProfile:       make(map[addrPair]*AtomicStreamProfile),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(n)
		}
	}
	return n
}

// Clock returns the network's Clock.
func (n *SimNetwork) Clock() Clock {
	return n.clock
}

// Stats returns the network's traffic and drop counters.
func (n *SimNetwork) Stats() *Stats {
	return n.stats
}

// RegisterHost registers a deterministic DNS mapping from hostname to ip.
func (n *SimNetwork) RegisterHost(hostname string, ip netip.Addr) {
	n.mu.Lock()
	n.dns[hostname] = ip.Unmap()
	n.mu.Unlock()
}

// SetPairPacketProfile sets a directional PacketProfile between src and dst.
func (n *SimNetwork) SetPairPacketProfile(src, dst netip.AddrPort, p *AtomicPacketProfile) {
	n.mu.Lock()
	n.pairPktProfile[addrPair{src: src, dst: dst}] = p
	n.mu.Unlock()
}

// SetPairStreamProfile sets a directional StreamProfile between src and dst.
func (n *SimNetwork) SetPairStreamProfile(src, dst netip.AddrPort, p *AtomicStreamProfile) {
	n.mu.Lock()
	n.pairStrProfile[addrPair{src: src, dst: dst}] = p
	n.mu.Unlock()
}

func (n *SimNetwork) resolveEndpoint(ep model.EndpointDesc) (netip.AddrPort, error) {
	if ep.Kind == model.EndpointKindIP {
		ap, ok := ep.TryAddrPort()
		if !ok {
			return netip.AddrPort{}, fmt.Errorf("testsim: invalid ip endpoint %q", ep.Value)
		}
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
	}
	if ep.Kind == model.EndpointKindHostPort {
		if ap, err := netip.ParseAddrPort(ep.Value); err == nil {
			return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
		}
		host, portStr, err := net.SplitHostPort(ep.Value)
		if err != nil {
			return netip.AddrPort{}, fmt.Errorf("testsim: invalid hostport %q: %w", ep.Value, err)
		}
		port, err := net.LookupPort("tcp", portStr)
		if err != nil || port <= 0 || port > 65535 {
			return netip.AddrPort{}, fmt.Errorf("testsim: invalid port %q", portStr)
		}
		n.mu.RLock()
		ip, ok := n.dns[host]
		n.mu.RUnlock()
		if !ok {
			if parsed, err := netip.ParseAddr(host); err == nil {
				ip = parsed.Unmap()
				ok = true
			}
		}
		if !ok {
			return netip.AddrPort{}, fmt.Errorf("testsim: unknown host %q", host)
		}
		return netip.AddrPortFrom(ip, uint16(port)), nil
	}
	return netip.AddrPort{}, fmt.Errorf("testsim: unsupported endpoint kind %q", ep.Kind)
}

func (n *SimNetwork) allocPortLocked(ip netip.Addr, requested uint16, usedCheck func(netip.AddrPort) bool) (netip.AddrPort, error) {
	ip = ip.Unmap()
	if requested != 0 {
		ap := netip.AddrPortFrom(ip, requested)
		if usedCheck(ap) {
			return netip.AddrPort{}, fmt.Errorf("testsim: address %s already in use", ap)
		}
		return ap, nil
	}
	p := n.nextPortByIP[ip]
	if p < 10000 {
		p = 10000
	}
	for i := 0; i < 55000; i++ {
		cand := netip.AddrPortFrom(ip, p)
		p++
		if p < 10000 {
			p = 10000
		}
		if !usedCheck(cand) {
			n.nextPortByIP[ip] = p
			return cand, nil
		}
	}
	return netip.AddrPort{}, errors.New("testsim: ephemeral ports exhausted")
}

// SimOutbound is an in-memory OutboundPlugin bound to a simulated local IP on a SimNetwork.
type SimOutbound struct {
	net           *SimNetwork
	id            string
	localIP       netip.Addr
	packetProfile *AtomicPacketProfile
	streamProfile *AtomicStreamProfile
}

// NewOutbound creates a SimOutbound bound to localIP.
func (n *SimNetwork) NewOutbound(id string, localIP netip.Addr) *SimOutbound {
	if id == "" {
		id = "outbound.sim"
	}
	return &SimOutbound{
		net:     n,
		id:      id,
		localIP: localIP.Unmap(),
	}
}

// SetPacketProfile attaches an AtomicPacketProfile used by sockets created from this SimOutbound.
func (o *SimOutbound) SetPacketProfile(p *AtomicPacketProfile) {
	o.packetProfile = p
}

// SetStreamProfile attaches an AtomicStreamProfile used by streams dialed from this SimOutbound.
func (o *SimOutbound) SetStreamProfile(p *AtomicStreamProfile) {
	o.streamProfile = p
}

func (o *SimOutbound) Type() string {
	return "outbound.sim"
}

// DialStream opens an impaired in-memory RawStream to a SimStreamListener on the network.
func (o *SimOutbound) DialStream(ctx context.Context, target model.EndpointDesc) (contract.RawStream, model.EndpointDesc, model.EndpointDesc, error) {
	if err := ctx.Err(); err != nil {
		return nil, model.EndpointDesc{}, model.EndpointDesc{}, err
	}
	dst, err := o.net.resolveEndpoint(target)
	if err != nil {
		return nil, model.EndpointDesc{}, model.EndpointDesc{}, err
	}

	o.net.mu.Lock()
	ln, ok := o.net.listeners[dst]
	if !ok || ln.closed.Load() {
		o.net.mu.Unlock()
		return nil, model.EndpointDesc{}, model.EndpointDesc{}, fmt.Errorf("testsim: connection refused to %s", dst)
	}
	src, err := o.net.allocPortLocked(o.localIP, 0, func(ap netip.AddrPort) bool {
		return false
	})
	if err != nil {
		o.net.mu.Unlock()
		return nil, model.EndpointDesc{}, model.EndpointDesc{}, err
	}
	c2sProf := o.streamProfile
	if p, ok := o.net.pairStrProfile[addrPair{src: src, dst: dst}]; ok {
		c2sProf = p
	}
	if c2sProf == nil {
		c2sProf = o.net.defaultStreamProfile
	}
	s2cProf := ln.streamProfile
	if p, ok := o.net.pairStrProfile[addrPair{src: dst, dst: src}]; ok {
		s2cProf = p
	}
	if s2cProf == nil {
		s2cProf = o.net.defaultStreamProfile
	}
	o.net.mu.Unlock()

	clientSide, serverSide := NewSimStreamPair(o.net.clock, o.net.rng, o.net.stats, c2sProf, s2cProf)
	localEP := model.EndpointDesc{Kind: model.EndpointKindIP, Value: src.String(), Transport: "tcp"}
	remoteEP := model.EndpointDesc{Kind: model.EndpointKindIP, Value: dst.String(), Transport: "tcp"}

	if !ln.enqueue(ctx, acceptedSimStream{
		stream: serverSide,
		local:  remoteEP,
		remote: localEP,
	}) {
		_ = clientSide.Close()
		_ = serverSide.Close()
		return nil, model.EndpointDesc{}, model.EndpointDesc{}, errors.New("testsim: listener closed")
	}

	return clientSide, localEP, remoteEP, nil
}

// ListenPacket binds an in-memory SimPacketSocket on the network.
func (o *SimOutbound) ListenPacket(ctx context.Context, bind string) (contract.PacketSocket, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ip := o.localIP
	var port uint16
	if bind != "" {
		ap, err := netip.ParseAddrPort(bind)
		if err != nil {
			return nil, fmt.Errorf("testsim: invalid bind address %q: %w", bind, err)
		}
		if ap.Addr().IsValid() && !ap.Addr().IsUnspecified() {
			ip = ap.Addr().Unmap()
		}
		port = ap.Port()
	}
	return o.net.listenPacket(ip, port, o.packetProfile)
}

// ListenPacket binds a SimPacketSocket directly on the SimNetwork.
func (n *SimNetwork) ListenPacket(bind netip.AddrPort, prof *AtomicPacketProfile) (*SimPacketSocket, error) {
	return n.listenPacket(bind.Addr().Unmap(), bind.Port(), prof)
}

func (n *SimNetwork) listenPacket(ip netip.Addr, port uint16, prof *AtomicPacketProfile) (*SimPacketSocket, error) {
	if !ip.IsValid() || ip.IsUnspecified() {
		ip = netip.MustParseAddr("127.0.0.1")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	ap, err := n.allocPortLocked(ip, port, func(cand netip.AddrPort) bool {
		_, exists := n.sockets[cand]
		return exists
	})
	if err != nil {
		return nil, err
	}
	if prof == nil {
		prof = n.defaultPktProfile
	}
	sock := &SimPacketSocket{
		net:           n,
		boundAddr:     ap,
		effectiveAddr: ap,
		profile:       prof,
		recvCh:        make(chan simPacket, 1024),
		closedCh:      make(chan struct{}),
		notifyCh:      make(chan struct{}, 1),
	}
	n.sockets[ap] = sock
	return sock, nil
}

type simPacket struct {
	data []byte
	from SimAddr
}

// SimPacketSocket implements contract.PacketSocket with PacketProfile impairments and NAT rebinding.
type SimPacketSocket struct {
	net           *SimNetwork
	boundAddr     netip.AddrPort
	profile       *AtomicPacketProfile
	recvCh        chan simPacket
	closedCh      chan struct{}
	notifyCh      chan struct{}
	closeOnce     sync.Once
	closed        atomic.Bool

	mu            sync.Mutex
	effectiveAddr netip.AddrPort
	readDeadline  time.Time
	txNextFree    time.Time
}

// Profile returns the AtomicPacketProfile attached to this socket.
func (s *SimPacketSocket) Profile() *AtomicPacketProfile {
	return s.profile
}

// EffectiveAddr returns the current source address used for outbound packets (changes on RebindSource).
func (s *SimPacketSocket) EffectiveAddr() netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.effectiveAddr
}

func (s *SimPacketSocket) LocalEndpoint() model.EndpointDesc {
	return model.EndpointDesc{
		Kind:      model.EndpointKindIP,
		Value:     s.boundAddr.String(),
		Transport: "udp",
	}
}

func (s *SimPacketSocket) ResolveAddr(ep model.EndpointDesc) (contract.PacketAddr, error) {
	ap, err := s.net.resolveEndpoint(ep)
	if err != nil {
		return nil, err
	}
	return SimAddr{AddrPort: ap}, nil
}

func (s *SimPacketSocket) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	s.mu.Unlock()
	select {
	case s.notifyCh <- struct{}{}:
	default:
	}
	return nil
}

func (s *SimPacketSocket) ReadFrom(p []byte) (int, contract.PacketAddr, error) {
	for {
		if s.closed.Load() {
			return 0, nil, net.ErrClosed
		}

		// Prioritize queued packets before checking deadline expiration.
		select {
		case pkt := <-s.recvCh:
			n := copy(p, pkt.data)
			return n, pkt.from, nil
		default:
		}

		s.mu.Lock()
		dl := s.readDeadline
		s.mu.Unlock()

		var timer *SimTimer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			rem := dl.Sub(s.net.clock.Now())
			if rem <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = s.net.clock.NewTimer(rem)
			timerCh = timer.C
		}

		select {
		case pkt := <-s.recvCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, pkt.data)
			return n, pkt.from, nil
		case <-s.closedCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-timerCh:
			return 0, nil, os.ErrDeadlineExceeded
		case <-s.notifyCh:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (s *SimPacketSocket) WriteTo(p []byte, to contract.PacketAddr) (int, error) {
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	dst, ok := to.(SimAddr)
	if !ok {
		ap, err := s.net.resolveEndpoint(to.Endpoint())
		if err != nil {
			return 0, err
		}
		dst = SimAddr{AddrPort: ap}
	}

	prof := s.resolveProfile(dst.AddrPort)
	rebound := false
	if s.profile != nil && s.profile.ConsumeRebindSource() {
		rebound = true
	} else if prof != s.profile && prof != nil && prof.ConsumeRebindSource() {
		rebound = true
	}

	s.mu.Lock()
	if rebound {
		old := s.effectiveAddr
		s.net.mu.Lock()
		newAddr, err := s.net.allocPortLocked(old.Addr(), 0, func(cand netip.AddrPort) bool {
			_, exists := s.net.sockets[cand]
			return exists
		})
		if err == nil {
			delete(s.net.sockets, old)
			s.net.sockets[newAddr] = s
			s.effectiveAddr = newAddr
		}
		s.net.mu.Unlock()
	}
	srcAddr := s.effectiveAddr
	s.mu.Unlock()

	pCfg := prof.Get()
	pktLen := len(p)
	s.net.stats.PacketsSent.Add(1)
	s.net.stats.PacketBytesSent.Add(int64(pktLen))

	if pCfg.Blackhole {
		s.net.stats.PacketsDropped.Add(1)
		s.net.stats.PacketsDroppedBlackhole.Add(1)
		s.net.stats.PacketBytesDropped.Add(int64(pktLen))
		return pktLen, nil
	}
	if pCfg.MaxDatagram > 0 && pktLen > pCfg.MaxDatagram {
		s.net.stats.PacketsDropped.Add(1)
		s.net.stats.PacketsDroppedMTU.Add(1)
		s.net.stats.PacketBytesDropped.Add(int64(pktLen))
		return pktLen, nil
	}
	if pCfg.DropRate > 0 && s.net.rng.float64() < pCfg.DropRate {
		s.net.stats.PacketsDropped.Add(1)
		s.net.stats.PacketsDroppedRate.Add(1)
		s.net.stats.PacketBytesDropped.Add(int64(pktLen))
		return pktLen, nil
	}

	now := s.net.clock.Now()
	txDelay := time.Duration(0)
	s.mu.Lock()
	if pCfg.BandwidthBps > 0 {
		// Queue depth BDP * 2 (with a sensible minimum when BaseLatency == 0)
		rtt := pCfg.BaseLatency * 2
		if rtt <= 0 {
			rtt = 20 * time.Millisecond
		}
		bdpBytes := int64(float64(pCfg.BandwidthBps) * rtt.Seconds() / 8.0)
		maxQueueBytes := bdpBytes * 2
		if maxQueueBytes < 65536 {
			maxQueueBytes = 65536
		}
		queuedTime := s.txNextFree.Sub(now)
		if queuedTime < 0 {
			queuedTime = 0
		}
		queuedBytes := int64(float64(pCfg.BandwidthBps) * queuedTime.Seconds() / 8.0)
		if queuedBytes+int64(pktLen) > maxQueueBytes {
			s.mu.Unlock()
			s.net.stats.PacketsDropped.Add(1)
			s.net.stats.PacketsDroppedQueue.Add(1)
			s.net.stats.PacketBytesDropped.Add(int64(pktLen))
			return pktLen, nil
		}
		serialDur := time.Duration(float64(pktLen*8) / float64(pCfg.BandwidthBps) * float64(time.Second))
		start := now
		if s.txNextFree.After(start) {
			start = s.txNextFree
		}
		s.txNextFree = start.Add(serialDur)
		txDelay = s.txNextFree.Sub(now)
	}
	s.mu.Unlock()

	delay := txDelay + s.net.rng.jitterDelay(pCfg.BaseLatency, pCfg.Jitter)
	if pCfg.ReorderRate > 0 && s.net.rng.float64() < pCfg.ReorderRate {
		extra := max(pCfg.BaseLatency/2, 5*time.Millisecond)
		delay += extra
		s.net.stats.PacketsReordered.Add(1)
	}

	payloadCopy := make([]byte, pktLen)
	copy(payloadCopy, p)
	from := SimAddr{AddrPort: srcAddr}

	s.scheduleDeliver(dst.AddrPort, payloadCopy, from, delay)

	if pCfg.DuplicateRate > 0 && s.net.rng.float64() < pCfg.DuplicateRate {
		s.net.stats.PacketsDuplicated.Add(1)
		dupCopy := make([]byte, pktLen)
		copy(dupCopy, payloadCopy)
		dupDelay := delay + max(pCfg.Jitter, 2*time.Millisecond)
		s.scheduleDeliver(dst.AddrPort, dupCopy, from, dupDelay)
	}

	return pktLen, nil
}

func (s *SimPacketSocket) resolveProfile(dst netip.AddrPort) *AtomicPacketProfile {
	s.mu.Lock()
	src := s.effectiveAddr
	s.mu.Unlock()
	s.net.mu.RLock()
	p, ok := s.net.pairPktProfile[addrPair{src: src, dst: dst}]
	if !ok {
		p, ok = s.net.pairPktProfile[addrPair{src: s.boundAddr, dst: dst}]
	}
	s.net.mu.RUnlock()
	if ok && p != nil {
		return p
	}
	if s.profile != nil {
		return s.profile
	}
	return s.net.defaultPktProfile
}

func (s *SimPacketSocket) scheduleDeliver(dst netip.AddrPort, data []byte, from SimAddr, delay time.Duration) {
	deliver := func() {
		s.net.mu.RLock()
		target := s.net.sockets[dst]
		s.net.mu.RUnlock()
		if target == nil || target.closed.Load() {
			return
		}
		select {
		case target.recvCh <- simPacket{data: data, from: from}:
			s.net.stats.PacketsDelivered.Add(1)
			s.net.stats.PacketBytesDelivered.Add(int64(len(data)))
		default:
			s.net.stats.PacketsDropped.Add(1)
			s.net.stats.PacketsDroppedQueue.Add(1)
			s.net.stats.PacketBytesDropped.Add(int64(len(data)))
		}
	}

	if delay <= 0 {
		deliver()
		return
	}
	if sc, ok := s.net.clock.(*SimClock); ok {
		sc.AfterFunc(delay, deliver)
		return
	}
	time.AfterFunc(delay, deliver)
}

func (s *SimPacketSocket) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.closedCh)
		s.mu.Lock()
		eff := s.effectiveAddr
		s.mu.Unlock()
		s.net.mu.Lock()
		if cur := s.net.sockets[s.boundAddr]; cur == s {
			delete(s.net.sockets, s.boundAddr)
		}
		if cur := s.net.sockets[eff]; cur == s {
			delete(s.net.sockets, eff)
		}
		s.net.mu.Unlock()
	})
	return nil
}

// acceptedSimStream holds an accepted simulated stream connection.
type acceptedSimStream struct {
	stream contract.RawStream
	local  model.EndpointDesc
	remote model.EndpointDesc
}

// SimStreamListener listens for simulated DialStream connections on a SimNetwork.
type SimStreamListener struct {
	net           *SimNetwork
	addr          netip.AddrPort
	streamProfile *AtomicStreamProfile
	acceptCh      chan acceptedSimStream
	closedCh      chan struct{}
	closeOnce     sync.Once
	closed        atomic.Bool
}

// ListenStream binds a SimStreamListener on addr.
func (n *SimNetwork) ListenStream(addr netip.AddrPort, prof *AtomicStreamProfile) (*SimStreamListener, error) {
	ip := addr.Addr().Unmap()
	if !ip.IsValid() || ip.IsUnspecified() {
		ip = netip.MustParseAddr("127.0.0.1")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	ap, err := n.allocPortLocked(ip, addr.Port(), func(cand netip.AddrPort) bool {
		_, exists := n.listeners[cand]
		return exists
	})
	if err != nil {
		return nil, err
	}
	if prof == nil {
		prof = n.defaultStreamProfile
	}
	ln := &SimStreamListener{
		net:           n,
		addr:          ap,
		streamProfile: prof,
		acceptCh:      make(chan acceptedSimStream, 64),
		closedCh:      make(chan struct{}),
	}
	n.listeners[ap] = ln
	return ln, nil
}

func (l *SimStreamListener) Addr() netip.AddrPort {
	return l.addr
}

func (l *SimStreamListener) enqueue(ctx context.Context, conn acceptedSimStream) bool {
	select {
	case l.acceptCh <- conn:
		return true
	case <-l.closedCh:
		return false
	case <-ctx.Done():
		return false
	}
}

func (l *SimStreamListener) Accept(ctx context.Context) (contract.RawStream, model.EndpointDesc, model.EndpointDesc, error) {
	select {
	case conn := <-l.acceptCh:
		return conn.stream, conn.local, conn.remote, nil
	case <-l.closedCh:
		return nil, model.EndpointDesc{}, model.EndpointDesc{}, net.ErrClosed
	case <-ctx.Done():
		return nil, model.EndpointDesc{}, model.EndpointDesc{}, ctx.Err()
	}
}

func (l *SimStreamListener) Close() error {
	l.closeOnce.Do(func() {
		l.closed.Store(true)
		close(l.closedCh)
		l.net.mu.Lock()
		if cur := l.net.listeners[l.addr]; cur == l {
			delete(l.net.listeners, l.addr)
		}
		l.net.mu.Unlock()
		for {
			select {
			case conn := <-l.acceptCh:
				_ = conn.stream.Close()
			default:
				return
			}
		}
	})
	return nil
}

// SimRawStream implements contract.RawStream with StreamProfile impairments (FIFO, stall, bandwidth, blackhole).
type SimRawStream struct {
	tx *streamPipe
	rx *streamPipe

	mu            sync.Mutex
	readDeadline  time.Time
	writeDeadline time.Time
	closed        bool
	closeOnce     sync.Once
}

// NewSimStreamPair creates a connected pair of impaired SimRawStreams.
func NewSimStreamPair(clock Clock, rng *detRand, stats *Stats, aToB, bToA *AtomicStreamProfile) (*SimRawStream, *SimRawStream) {
	if clock == nil {
		clock = RealClock()
	}
	if rng == nil {
		rng = newDetRand(0)
	}
	if stats == nil {
		stats = &Stats{}
	}
	if aToB == nil {
		aToB = NewAtomicStreamProfile(StreamProfile{})
	}
	if bToA == nil {
		bToA = NewAtomicStreamProfile(StreamProfile{})
	}
	pAB := newStreamPipe(clock, rng, stats, aToB)
	pBA := newStreamPipe(clock, rng, stats, bToA)
	a := &SimRawStream{tx: pAB, rx: pBA}
	b := &SimRawStream{tx: pBA, rx: pAB}
	return a, b
}

func (s *SimRawStream) Read(p []byte) (int, error) {
	return s.rx.read(p, func() time.Time {
		s.mu.Lock()
		dl := s.readDeadline
		s.mu.Unlock()
		return dl
	})
}

func (s *SimRawStream) Write(p []byte) (int, error) {
	return s.tx.write(p, func() time.Time {
		s.mu.Lock()
		dl := s.writeDeadline
		s.mu.Unlock()
		return dl
	})
}

func (s *SimRawStream) CloseWrite() error {
	s.tx.closeWrite()
	return nil
}

func (s *SimRawStream) SetDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	s.writeDeadline = t
	s.mu.Unlock()
	s.rx.notifyDeadline()
	s.tx.notifyDeadline()
	return nil
}

func (s *SimRawStream) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	s.mu.Unlock()
	s.rx.notifyDeadline()
	return nil
}

func (s *SimRawStream) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	s.writeDeadline = t
	s.mu.Unlock()
	s.tx.notifyDeadline()
	return nil
}

func (s *SimRawStream) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		s.tx.closeWrite()
		s.rx.closeRead()
	})
	return nil
}

type streamChunk struct {
	data      []byte
	deliverAt time.Time
}

type streamPipe struct {
	clock   Clock
	rng     *detRand
	stats   *Stats
	profile *AtomicStreamProfile

	mu          sync.Mutex
	inQueue     []streamChunk
	readyBuf    []byte
	writeClosed bool
	readClosed  bool
	lastTxAt    time.Time
	lastDelivAt time.Time

	inNotify   chan struct{}
	outNotify  chan struct{}
	dlNotify   chan struct{}
	closedCh   chan struct{}
	closeOnce  sync.Once
}

func newStreamPipe(clock Clock, rng *detRand, stats *Stats, prof *AtomicStreamProfile) *streamPipe {
	sp := &streamPipe{
		clock:     clock,
		rng:       rng,
		stats:     stats,
		profile:   prof,
		inNotify:  make(chan struct{}, 1),
		outNotify: make(chan struct{}, 1),
		dlNotify:  make(chan struct{}, 1),
		closedCh:  make(chan struct{}),
	}
	go sp.pump()
	return sp
}

func (p *streamPipe) notifyDeadline() {
	select {
	case p.dlNotify <- struct{}{}:
	default:
	}
}

func (p *streamPipe) closeWrite() {
	p.mu.Lock()
	p.writeClosed = true
	p.mu.Unlock()
	select {
	case p.inNotify <- struct{}{}:
	default:
	}
	select {
	case p.outNotify <- struct{}{}:
	default:
	}
}

func (p *streamPipe) closeRead() {
	p.mu.Lock()
	p.readClosed = true
	p.inQueue = nil
	p.readyBuf = nil
	p.mu.Unlock()
	p.closeOnce.Do(func() { close(p.closedCh) })
	select {
	case p.inNotify <- struct{}{}:
	default:
	}
	select {
	case p.outNotify <- struct{}{}:
	default:
	}
}

func (p *streamPipe) write(b []byte, getDeadline func() time.Time) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if dl := getDeadline(); !dl.IsZero() && !dl.After(p.clock.Now()) {
		return 0, os.ErrDeadlineExceeded
	}
	p.mu.Lock()
	if p.writeClosed || p.readClosed {
		p.mu.Unlock()
		return 0, io.ErrClosedPipe
	}

	prof := p.profile.Get()
	now := p.clock.Now()
	txAt := now
	if p.lastTxAt.After(txAt) {
		txAt = p.lastTxAt
	}
	if prof.BandwidthBps > 0 {
		serial := time.Duration(float64(len(b)*8) / float64(prof.BandwidthBps) * float64(time.Second))
		txAt = txAt.Add(serial)
	}
	p.lastTxAt = txAt

	delay := p.rng.jitterDelay(prof.BaseLatency, prof.Jitter)
	deliverAt := txAt.Add(delay)
	if p.lastDelivAt.After(deliverAt) {
		deliverAt = p.lastDelivAt
	}
	if prof.StallProb > 0 && prof.StallFor > 0 && p.rng.float64() < prof.StallProb {
		deliverAt = deliverAt.Add(prof.StallFor)
		p.stats.StreamStalls.Add(1)
	}
	p.lastDelivAt = deliverAt

	cp := make([]byte, len(b))
	copy(cp, b)
	p.inQueue = append(p.inQueue, streamChunk{data: cp, deliverAt: deliverAt})
	p.mu.Unlock()

	p.stats.StreamWrites.Add(1)
	p.stats.StreamBytesSent.Add(int64(len(b)))

	select {
	case p.inNotify <- struct{}{}:
	default:
	}
	return len(b), nil
}

func (p *streamPipe) read(b []byte, getDeadline func() time.Time) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	for {
		p.mu.Lock()
		if p.readClosed {
			p.mu.Unlock()
			return 0, net.ErrClosed
		}
		if len(p.readyBuf) > 0 {
			n := copy(b, p.readyBuf)
			if n == len(p.readyBuf) {
				p.readyBuf = p.readyBuf[:0]
			} else {
				copy(p.readyBuf, p.readyBuf[n:])
				p.readyBuf = p.readyBuf[:len(p.readyBuf)-n]
			}
			p.mu.Unlock()
			return n, nil
		}
		if p.writeClosed && len(p.inQueue) == 0 {
			p.mu.Unlock()
			return 0, io.EOF
		}
		p.mu.Unlock()

		dl := getDeadline()
		var timer *SimTimer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			rem := dl.Sub(p.clock.Now())
			if rem <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = p.clock.NewTimer(rem)
			timerCh = timer.C
		}

		select {
		case <-p.outNotify:
			if timer != nil {
				timer.Stop()
			}
		case <-p.dlNotify:
			if timer != nil {
				timer.Stop()
			}
		case <-timerCh:
			return 0, os.ErrDeadlineExceeded
		case <-p.closedCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, net.ErrClosed
		}
	}
}

func (p *streamPipe) pump() {
	profCh, unsub := p.profile.subscribe()
	defer unsub()

	for {
		p.mu.Lock()
		if p.readClosed {
			p.mu.Unlock()
			return
		}
		prof := p.profile.Get()
		if prof.Blackhole {
			p.mu.Unlock()
			select {
			case <-profCh:
			case <-p.inNotify:
			case <-p.closedCh:
				return
			}
			continue
		}

		if len(p.inQueue) == 0 {
			done := p.writeClosed
			p.mu.Unlock()
			if done {
				select {
				case p.outNotify <- struct{}{}:
				default:
				}
				return
			}
			select {
			case <-p.inNotify:
			case <-p.closedCh:
				return
			}
			continue
		}

		now := p.clock.Now()
		head := p.inQueue[0]
		if head.deliverAt.After(now) {
			waitDur := head.deliverAt.Sub(now)
			p.mu.Unlock()
			t := p.clock.NewTimer(waitDur)
			select {
			case <-t.C:
			case <-p.closedCh:
				t.Stop()
				return
			}
			continue
		}

		p.inQueue[0].data = nil
		p.inQueue = p.inQueue[1:]
		p.readyBuf = append(p.readyBuf, head.data...)
		p.mu.Unlock()

		p.stats.StreamBytesDelivered.Add(int64(len(head.data)))
		select {
		case p.outNotify <- struct{}{}:
		default:
		}
	}
}
