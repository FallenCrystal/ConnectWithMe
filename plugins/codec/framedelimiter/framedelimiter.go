package framedelimiter

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
)

const (
	PluginType    = "codec.frame_delimiter"
	InternalProto = "codec/delimited-frame-v1"

	resetCodeProtoError    uint32 = 2
	resetCodeFrameTooLarge uint32 = 3
)

func init() {
	registry.Register(contract.PluginSpec{
		Type:      PluginType,
		Category:  contract.CategoryCodec,
		Summary:   "Translates between delimited byte-stream framing and reliable_message envelopes",
		NewConfig: func() any { return NewConfig() },
		NewPlugin: func() contract.Plugin { return New() },
	})
}

var (
	_ contract.ProtocolCodecPlugin = (*Plugin)(nil)
	_ contract.Provisioner         = (*Plugin)(nil)
	_ contract.Validator           = (*Config)(nil)
)

// Plugin implements codec.frame_delimiter (05 §7.2).
type Plugin struct {
	mu     sync.RWMutex
	cfg    Config
	logger *slog.Logger
}

// New creates an unprovisioned codec.frame_delimiter plugin instance.
func New() *Plugin {
	return &Plugin{
		cfg:    *NewConfig(),
		logger: slog.Default(),
	}
}

// Type returns PluginType.
func (p *Plugin) Type() string {
	return PluginType
}

// Provision validates and applies cfg.
func (p *Plugin) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	var cfg Config
	switch v := rawCfg.(type) {
	case nil:
		cfg = *NewConfig()
	case *Config:
		if v == nil {
			cfg = *NewConfig()
		} else {
			cfg = *v
		}
	case Config:
		cfg = v
	default:
		return fmt.Errorf("codec.frame_delimiter: unexpected config type %T", rawCfg)
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	p.mu.Lock()
	p.cfg = cfg
	if ctx.Logger != nil {
		p.logger = ctx.Logger
	}
	p.mu.Unlock()
	return nil
}

// Descriptor returns the codec protocol descriptor.
func (p *Plugin) Descriptor() contract.CodecDescriptor {
	return contract.CodecDescriptor{
		ExternalProto:    model.ProtoRawBytes,
		InternalProto:    InternalProto,
		RequiredDelivery: model.DeliveryReliableMessage,
	}
}

// WrapChannel wraps inner with framing translation for its AsStream() view.
func (p *Plugin) WrapChannel(_ context.Context, inner contract.Channel, side contract.CodecSide) (contract.Channel, error) {
	if inner == nil {
		return nil, errors.New("codec.frame_delimiter: nil inner channel")
	}
	if side != contract.CodecSideConsumer && side != contract.CodecSideProvider {
		return nil, fmt.Errorf("codec.frame_delimiter: invalid codec side %d", side)
	}

	p.mu.RLock()
	cfg := p.cfg
	logger := p.logger
	p.mu.RUnlock()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}

	ctx, cancel := context.WithCancel(context.Background())
	return &delimitedChannel{
		inner:  inner,
		cfg:    cfg,
		side:   side,
		logger: logger,
		ctx:    ctx,
		cancel: cancel,
	}, nil
}

type delimitedChannel struct {
	inner  contract.Channel
	cfg    Config
	side   contract.CodecSide
	logger *slog.Logger
	ctx    context.Context
	cancel context.CancelFunc

	closed     atomic.Bool
	streamOnce sync.Once
	stream     atomic.Pointer[delimitedStream]
}

func (c *delimitedChannel) ID() model.ChannelID            { return c.inner.ID() }
func (c *delimitedChannel) Spec() contract.ChannelOpenSpec { return c.inner.Spec() }
func (c *delimitedChannel) Peer() model.PeerIdentity     { return c.inner.Peer() }

func (c *delimitedChannel) SendEnvelope(ctx context.Context, env contract.Envelope) error {
	return c.inner.SendEnvelope(ctx, env)
}

func (c *delimitedChannel) RecvEnvelope(ctx context.Context) (contract.Envelope, error) {
	return c.inner.RecvEnvelope(ctx)
}

func (c *delimitedChannel) AsStream() (contract.HalfClosableStream, error) {
	if c.inner.Spec().Delivery == model.DeliveryUnreliableMessage {
		return nil, contract.ErrStreamNotSupported
	}
	c.streamOnce.Do(func() {
		c.stream.Store(&delimitedStream{ch: c})
	})
	return c.stream.Load(), nil
}

func (c *delimitedChannel) Reset(code uint32) error {
	c.closed.Store(true)
	c.cancel()
	err := c.inner.Reset(code)
	c.cleanupStreamBuffers()
	return err
}

func (c *delimitedChannel) Close() error {
	c.closed.Store(true)
	c.cancel()
	err := c.inner.Close()
	c.cleanupStreamBuffers()
	return err
}

func (c *delimitedChannel) cleanupStreamBuffers() {
	s := c.stream.Load()
	if s == nil {
		return
	}
	s.readMu.Lock()
	if s.readBuf != nil {
		s.readBuf.Release()
		s.readBuf = nil
		s.readOff = 0
	}
	s.readMu.Unlock()

	s.writeMu.Lock()
	s.writeClosed = true
	s.writeBuf = nil
	s.writeOff = 0
	s.writeMu.Unlock()
}

type delimitedStream struct {
	ch *delimitedChannel

	readMu  sync.Mutex
	readBuf *model.Buffer
	readOff int

	writeMu     sync.Mutex
	writeBuf    []byte
	writeOff    int
	writeClosed bool
}

func (s *delimitedStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	s.readMu.Lock()
	defer s.readMu.Unlock()

	if s.readBuf != nil {
		n := copy(p, s.readBuf.Bytes()[s.readOff:])
		s.readOff += n
		if s.readOff >= s.readBuf.Len() {
			s.readBuf.Release()
			s.readBuf = nil
			s.readOff = 0
		}
		return n, nil
	}

	if s.ch.closed.Load() {
		return 0, contract.ErrClosed
	}

	env, err := s.ch.inner.RecvEnvelope(s.ch.ctx)
	if err != nil {
		return 0, err
	}

	frameLen := 0
	if env.Payload != nil {
		frameLen = env.Payload.Len()
	}
	if frameLen > s.ch.cfg.MaxFrameBytes || (s.ch.cfg.ExternalFraming == FramingU16BELen && frameLen > 65535) {
		if env.Payload != nil {
			env.Payload.Release()
		}
		if s.ch.logger != nil {
			s.ch.logger.Warn("codec.frame_delimiter frame exceeds limit; resetting channel",
				"channel_id", s.ch.ID(), "peer", s.ch.Peer().NodeID, "direction", "read",
				"framing", s.ch.cfg.ExternalFraming, "frame_bytes", frameLen, "max_frame_bytes", s.ch.cfg.MaxFrameBytes,
				"code", resetCodeFrameTooLarge, "reason", "frame_too_large")
		}
		_ = s.ch.inner.Reset(resetCodeFrameTooLarge)
		return 0, contract.ErrFrameTooLarge
	}

	buf := env.Payload
	if buf == nil {
		buf = model.AcquireBuffer(0)
	}
	switch s.ch.cfg.ExternalFraming {
	case FramingLineLF:
		tail := buf.Append(1)
		tail[0] = '\n'
	case FramingU16BELen:
		hdr := buf.Prepend(2)
		binary.BigEndian.PutUint16(hdr, uint16(frameLen))
	case FramingU32BELen:
		hdr := buf.Prepend(4)
		binary.BigEndian.PutUint32(hdr, uint32(frameLen))
	}

	if s.ch.closed.Load() {
		buf.Release()
		return 0, contract.ErrClosed
	}

	n := copy(p, buf.Bytes())
	if n < buf.Len() {
		s.readBuf = buf
		s.readOff = n
	} else {
		buf.Release()
	}
	return n, nil
}

func (s *delimitedStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.writeClosed || s.ch.closed.Load() {
		return 0, contract.ErrClosed
	}

	if s.writeOff == len(s.writeBuf) {
		s.writeBuf = s.writeBuf[:0]
		s.writeOff = 0
	} else if s.writeOff > 0 && len(s.writeBuf)+len(p) > cap(s.writeBuf) {
		rem := len(s.writeBuf) - s.writeOff
		copy(s.writeBuf[:rem], s.writeBuf[s.writeOff:])
		s.writeBuf = s.writeBuf[:rem]
		s.writeOff = 0
	}
	s.writeBuf = append(s.writeBuf, p...)

	for s.writeOff < len(s.writeBuf) {
		avail := s.writeBuf[s.writeOff:]
		var frame []byte
		var consume int

		switch s.ch.cfg.ExternalFraming {
		case FramingLineLF:
			idx := bytes.IndexByte(avail, '\n')
			if idx < 0 {
				if len(avail) > s.ch.cfg.MaxFrameBytes {
					if s.ch.logger != nil {
						s.ch.logger.Warn("codec.frame_delimiter frame exceeds limit; resetting channel",
							"channel_id", s.ch.ID(), "peer", s.ch.Peer().NodeID, "direction", "write",
							"framing", s.ch.cfg.ExternalFraming, "frame_bytes", len(avail), "max_frame_bytes", s.ch.cfg.MaxFrameBytes,
							"code", resetCodeFrameTooLarge, "reason", "frame_too_large")
					}
					s.discardWriteBufLocked()
					_ = s.ch.inner.Reset(resetCodeFrameTooLarge)
					return 0, contract.ErrFrameTooLarge
				}
				s.compactOrResetWriteBufLocked()
				return len(p), nil
			}
			if idx > s.ch.cfg.MaxFrameBytes {
				if s.ch.logger != nil {
					s.ch.logger.Warn("codec.frame_delimiter frame exceeds limit; resetting channel",
						"channel_id", s.ch.ID(), "peer", s.ch.Peer().NodeID, "direction", "write",
						"framing", s.ch.cfg.ExternalFraming, "frame_bytes", idx, "max_frame_bytes", s.ch.cfg.MaxFrameBytes,
						"code", resetCodeFrameTooLarge, "reason", "frame_too_large")
				}
				s.discardWriteBufLocked()
				_ = s.ch.inner.Reset(resetCodeFrameTooLarge)
				return 0, contract.ErrFrameTooLarge
			}
			frame = avail[:idx]
			consume = idx + 1

		case FramingU16BELen:
			if len(avail) < 2 {
				s.compactOrResetWriteBufLocked()
				return len(p), nil
			}
			frameLen := int(binary.BigEndian.Uint16(avail[:2]))
			if frameLen > s.ch.cfg.MaxFrameBytes {
				if s.ch.logger != nil {
					s.ch.logger.Warn("codec.frame_delimiter frame exceeds limit; resetting channel",
						"channel_id", s.ch.ID(), "peer", s.ch.Peer().NodeID, "direction", "write",
						"framing", s.ch.cfg.ExternalFraming, "frame_bytes", frameLen, "max_frame_bytes", s.ch.cfg.MaxFrameBytes,
						"code", resetCodeFrameTooLarge, "reason", "frame_too_large")
				}
				s.discardWriteBufLocked()
				_ = s.ch.inner.Reset(resetCodeFrameTooLarge)
				return 0, contract.ErrFrameTooLarge
			}
			if len(avail) < 2+frameLen {
				s.compactOrResetWriteBufLocked()
				return len(p), nil
			}
			frame = avail[2 : 2+frameLen]
			consume = 2 + frameLen

		case FramingU32BELen:
			if len(avail) < 4 {
				s.compactOrResetWriteBufLocked()
				return len(p), nil
			}
			rawLen := binary.BigEndian.Uint32(avail[:4])
			if uint64(rawLen) > uint64(s.ch.cfg.MaxFrameBytes) {
				if s.ch.logger != nil {
					s.ch.logger.Warn("codec.frame_delimiter frame exceeds limit; resetting channel",
						"channel_id", s.ch.ID(), "peer", s.ch.Peer().NodeID, "direction", "write",
						"framing", s.ch.cfg.ExternalFraming, "frame_bytes", rawLen, "max_frame_bytes", s.ch.cfg.MaxFrameBytes,
						"code", resetCodeFrameTooLarge, "reason", "frame_too_large")
				}
				s.discardWriteBufLocked()
				_ = s.ch.inner.Reset(resetCodeFrameTooLarge)
				return 0, contract.ErrFrameTooLarge
			}
			frameLen := int(rawLen)
			if len(avail) < 4+frameLen {
				s.compactOrResetWriteBufLocked()
				return len(p), nil
			}
			frame = avail[4 : 4+frameLen]
			consume = 4 + frameLen
		}

		s.writeOff += consume
		buf := model.AcquireBuffer(len(frame))
		copy(buf.Bytes(), frame)
		if err := s.ch.inner.SendEnvelope(s.ch.ctx, contract.Envelope{
			Proto:   InternalProto,
			Payload: buf,
		}); err != nil {
			s.discardWriteBufLocked()
			return 0, err
		}
	}

	s.compactOrResetWriteBufLocked()
	return len(p), nil
}

func (s *delimitedStream) discardWriteBufLocked() {
	s.writeBuf = nil
	s.writeOff = 0
}

func (s *delimitedStream) compactOrResetWriteBufLocked() {
	if s.writeOff == len(s.writeBuf) {
		if cap(s.writeBuf) > 64*1024 {
			s.writeBuf = nil
		} else {
			s.writeBuf = s.writeBuf[:0]
		}
		s.writeOff = 0
		return
	}
	if s.writeOff > 0 && s.writeOff >= cap(s.writeBuf)/2 {
		rem := len(s.writeBuf) - s.writeOff
		copy(s.writeBuf[:rem], s.writeBuf[s.writeOff:])
		s.writeBuf = s.writeBuf[:rem]
		s.writeOff = 0
	}
}

func (s *delimitedStream) CloseWrite() error {
	s.writeMu.Lock()
	if s.writeClosed {
		s.writeMu.Unlock()
		return nil
	}
	s.writeClosed = true
	trailing := len(s.writeBuf) - s.writeOff
	hasPartial := trailing > 0
	s.writeBuf = nil
	s.writeOff = 0
	s.writeMu.Unlock()

	if hasPartial {
		if s.ch.logger != nil {
			s.ch.logger.Warn("codec.frame_delimiter unframed trailing bytes on CloseWrite; resetting channel",
				"channel_id", s.ch.ID(), "peer", s.ch.Peer().NodeID, "framing", s.ch.cfg.ExternalFraming,
				"trailing_bytes", trailing, "code", resetCodeProtoError, "reason", "truncated_frame")
		}
		_ = s.ch.inner.Reset(resetCodeProtoError)
		return errors.New("codec.frame_delimiter: unframed trailing bytes on CloseWrite")
	}

	innerStream, err := s.ch.inner.AsStream()
	if err != nil {
		return err
	}
	return innerStream.CloseWrite()
}

func (s *delimitedStream) Close() error {
	return s.ch.Close()
}
