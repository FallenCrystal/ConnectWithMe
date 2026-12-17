package testsim

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

// SimStreamRawLink adapts a contract.RawStream (such as *SimRawStream) and *model.LinkMeta
// into a contract.RawLink for direct injection into NetworkRuntime.AcceptInbound / EstablishOutbound.
type SimStreamRawLink struct {
	meta   *model.LinkMeta
	stream contract.RawStream
}

// NewSimStreamLink wraps an existing RawStream with meta as a stream RawLink.
func NewSimStreamLink(meta *model.LinkMeta, stream contract.RawStream) *SimStreamRawLink {
	return &SimStreamRawLink{
		meta:   meta,
		stream: stream,
	}
}

func (l *SimStreamRawLink) Meta() *model.LinkMeta         { return l.meta }
func (l *SimStreamRawLink) Stream() contract.RawStream    { return l.stream }
func (l *SimStreamRawLink) Packet() contract.FrameCarrier { return nil }
func (l *SimStreamRawLink) Close() error {
	if l.stream != nil {
		return l.stream.Close()
	}
	return nil
}

// SimStreamLinkConfig configures NewSimStreamRawLinkPair.
type SimStreamLinkConfig struct {
	Clock       Clock
	Seed        uint64
	Stats       *Stats
	SourceID    string
	ClientEP    model.EndpointDesc
	ServerEP    model.EndpointDesc
	ClientToSrv *AtomicStreamProfile
	SrvToClient *AtomicStreamProfile
	Caps        *model.LinkCapabilities
}

// NewSimStreamRawLinkPair creates a connected (outbound, inbound) pair of impaired stream RawLinks.
func NewSimStreamRawLinkPair(cfg SimStreamLinkConfig) (*SimStreamRawLink, *SimStreamRawLink) {
	var rng *detRand
	if cfg.Seed != 0 {
		rng = newDetRand(cfg.Seed)
	}
	cStream, sStream := NewSimStreamPair(cfg.Clock, rng, cfg.Stats, cfg.ClientToSrv, cfg.SrvToClient)

	clientEP := cfg.ClientEP
	if clientEP.Kind == "" {
		clientEP = model.EndpointDesc{Kind: model.EndpointKindIP, Value: "10.0.0.1:40000", Transport: "tcp"}
	}
	serverEP := cfg.ServerEP
	if serverEP.Kind == "" {
		serverEP = model.EndpointDesc{Kind: model.EndpointKindIP, Value: "10.0.0.2:17001", Transport: "tcp"}
	}
	sourceID := cfg.SourceID
	if sourceID == "" {
		sourceID = "sim.stream"
	}
	caps := model.LinkCapabilities{
		NativeReliability: model.ReliabilityOrderedStream,
		MaxFrameBytes:     65535,
		CostWeight:        100,
	}
	if cfg.Caps != nil {
		caps = *cfg.Caps
	}

	outMeta := model.NewLinkMeta(model.DirectionOutbound, sourceID, clientEP, serverEP, caps)
	inMeta := model.NewLinkMeta(model.DirectionInbound, sourceID, serverEP, clientEP, caps)
	return NewSimStreamLink(outMeta, cStream), NewSimStreamLink(inMeta, sStream)
}

// SimPacketCarrier adapts a *SimPacketSocket to contract.FrameCarrier (and contract.RoamingCarrier)
// with PacketProfile impairments.
type SimPacketCarrier struct {
	sock      *SimPacketSocket
	maxFrame  int
	closed    atomic.Bool
	closeOnce sync.Once

	peerMu sync.RWMutex
	peer   contract.PacketAddr

	dlMu         sync.Mutex
	readDeadline time.Time

	readMu    sync.Mutex
	rxScratch []byte
}

// NewSimPacketCarrier creates a FrameCarrier over sock targeting peerAddr.
func NewSimPacketCarrier(sock *SimPacketSocket, peerAddr contract.PacketAddr, maxFrameBytes int) *SimPacketCarrier {
	if maxFrameBytes <= 0 {
		maxFrameBytes = 1227
	}
	scratchSize := maxFrameBytes + 64
	if scratchSize < 65536 {
		scratchSize = 65536
	}
	return &SimPacketCarrier{
		sock:      sock,
		peer:      peerAddr,
		maxFrame:  maxFrameBytes,
		rxScratch: make([]byte, scratchSize),
	}
}

func (c *SimPacketCarrier) MaxFrameBytes() int {
	return c.maxFrame
}

func (c *SimPacketCarrier) SendFrame(ctx context.Context, frame *model.Buffer) error {
	if frame == nil {
		return errors.New("testsim: nil frame passed to SendFrame")
	}
	defer frame.Release()

	if err := ctx.Err(); err != nil {
		return err
	}
	if c.closed.Load() {
		return contract.ErrClosed
	}
	payload := frame.Bytes()
	if len(payload) > c.maxFrame {
		return contract.ErrFrameTooLarge
	}

	c.peerMu.RLock()
	dst := c.peer
	c.peerMu.RUnlock()

	if _, err := c.sock.WriteTo(payload, dst); err != nil {
		if errors.Is(err, net.ErrClosed) {
			return contract.ErrClosed
		}
		return err
	}
	return nil
}

func (c *SimPacketCarrier) RecvFrame(ctx context.Context) (*model.Buffer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.closed.Load() {
		return nil, contract.ErrClosed
	}

	c.readMu.Lock()
	defer c.readMu.Unlock()

	if ctx.Done() != nil {
		done := make(chan struct{})
		var mu sync.Mutex
		var finished bool
		stop := context.AfterFunc(ctx, func() {
			defer close(done)
			mu.Lock()
			defer mu.Unlock()
			if finished {
				return
			}
			_ = c.sock.SetReadDeadline(time.Unix(1, 0))
		})
		defer func() {
			if !stop() {
				mu.Lock()
				finished = true
				mu.Unlock()
				<-done
				c.dlMu.Lock()
				dl := c.readDeadline
				c.dlMu.Unlock()
				_ = c.sock.SetReadDeadline(dl)
			}
		}()
	}

	n, from, err := c.sock.ReadFrom(c.rxScratch)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if errors.Is(err, net.ErrClosed) {
			return nil, contract.ErrClosed
		}
		return nil, err
	}
	buf := model.AcquireBuffer(n)
	copy(buf.Bytes(), c.rxScratch[:n])
	buf.SetOrigin(from)
	return buf, nil
}

func (c *SimPacketCarrier) SetDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.readDeadline = t
	c.dlMu.Unlock()
	return c.sock.SetReadDeadline(t)
}

func (c *SimPacketCarrier) CommitOrigin(origin any) {
	if addr, ok := origin.(contract.PacketAddr); ok && addr != nil {
		c.peerMu.Lock()
		c.peer = addr
		c.peerMu.Unlock()
	}
}

func (c *SimPacketCarrier) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		_ = c.sock.Close()
	})
	return nil
}

// SimPacketRawLink adapts a *model.LinkMeta and a packet FrameCarrier into a contract.RawLink.
type SimPacketRawLink struct {
	meta    *model.LinkMeta
	carrier contract.FrameCarrier
}

// NewSimPacketLink wraps meta and carrier into a packet RawLink.
func NewSimPacketLink(meta *model.LinkMeta, carrier contract.FrameCarrier) *SimPacketRawLink {
	return &SimPacketRawLink{
		meta:    meta,
		carrier: carrier,
	}
}

func (l *SimPacketRawLink) Meta() *model.LinkMeta         { return l.meta }
func (l *SimPacketRawLink) Stream() contract.RawStream    { return nil }
func (l *SimPacketRawLink) Packet() contract.FrameCarrier { return l.carrier }
func (l *SimPacketRawLink) Close() error {
	if l.carrier != nil {
		return l.carrier.Close()
	}
	return nil
}

// SimPacketLinkConfig configures NewSimPacketRawLinkPair.
type SimPacketLinkConfig struct {
	Net           *SimNetwork
	SourceID      string
	ClientAddr    netip.AddrPort
	ServerAddr    netip.AddrPort
	ClientToSrv   *AtomicPacketProfile
	SrvToClient   *AtomicPacketProfile
	MaxFrameBytes int
	Caps          *model.LinkCapabilities
}

// NewSimPacketRawLinkPair creates a connected (outbound, inbound) pair of impaired datagram RawLinks
// backed by SimPacketSockets on a SimNetwork.
func NewSimPacketRawLinkPair(cfg SimPacketLinkConfig) (*SimPacketRawLink, *SimPacketRawLink, error) {
	netw := cfg.Net
	if netw == nil {
		netw = NewSimNetwork()
	}
	cAddr := cfg.ClientAddr
	if !cAddr.IsValid() {
		cAddr = netip.MustParseAddrPort("10.0.0.1:0")
	}
	sAddr := cfg.ServerAddr
	if !sAddr.IsValid() {
		sAddr = netip.MustParseAddrPort("10.0.0.2:0")
	}

	cSock, err := netw.ListenPacket(cAddr, cfg.ClientToSrv)
	if err != nil {
		return nil, nil, err
	}
	sSock, err := netw.ListenPacket(sAddr, cfg.SrvToClient)
	if err != nil {
		_ = cSock.Close()
		return nil, nil, err
	}

	maxFrame := cfg.MaxFrameBytes
	if maxFrame <= 0 {
		maxFrame = 1227
	}
	sourceID := cfg.SourceID
	if sourceID == "" {
		sourceID = "sim.packet"
	}
	caps := model.LinkCapabilities{
		NativeReliability: model.ReliabilityUnreliablePacket,
		MaxFrameBytes:     maxFrame,
		SupportsRoaming:   true,
		CostWeight:        100,
	}
	if cfg.Caps != nil {
		caps = *cfg.Caps
	}

	cEP := cSock.LocalEndpoint()
	sEP := sSock.LocalEndpoint()
	cPeerAddr, err := cSock.ResolveAddr(sEP)
	if err != nil {
		_ = cSock.Close()
		_ = sSock.Close()
		return nil, nil, err
	}
	sPeerAddr, err := sSock.ResolveAddr(cEP)
	if err != nil {
		_ = cSock.Close()
		_ = sSock.Close()
		return nil, nil, err
	}

	outCarrier := NewSimPacketCarrier(cSock, cPeerAddr, maxFrame)
	inCarrier := NewSimPacketCarrier(sSock, sPeerAddr, maxFrame)

	outMeta := model.NewLinkMeta(model.DirectionOutbound, sourceID, cEP, sEP, caps)
	inMeta := model.NewLinkMeta(model.DirectionInbound, sourceID, sEP, cEP, caps)

	return NewSimPacketLink(outMeta, outCarrier), NewSimPacketLink(inMeta, inCarrier), nil
}
