package protocol

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
)

const (
	defaultCloseTimeout = 1 * time.Second
	defaultReadBufBytes = 32768
	maxEmptyServiceRead = 8

	resetCodeProtoError    uint32 = 2
	resetCodeFrameTooLarge uint32 = 3
	resetCodeInternal      uint32 = 7
)

// Caller invokes a single bridge RPC method on a backend (external process or WASM engine).
type Caller interface {
	Call(ctx context.Context, method string, params any, out any) error
}

// --- Codec Slot Adapter ---

// CodecAdapterOptions configures BridgeCodecChannel.
type CodecAdapterOptions struct {
	Descriptor    contract.CodecDescriptor
	MaxFrameBytes int
	CloseTimeout  time.Duration
}

// WrapCodecChannel opens a bridged codec session on caller and returns a wrapped contract.Channel.
func WrapCodecChannel(
	ctx context.Context,
	caller Caller,
	inner contract.Channel,
	side contract.CodecSide,
	handle uint64,
	opts CodecAdapterOptions,
) (contract.Channel, error) {
	if caller == nil {
		return nil, errors.New("bridge codec: nil caller")
	}
	if inner == nil {
		return nil, errors.New("bridge codec: nil inner channel")
	}
	sideStr, err := codecSideString(side)
	if err != nil {
		return nil, err
	}
	if opts.MaxFrameBytes <= 0 {
		opts.MaxFrameBytes = 65536
	}
	if opts.CloseTimeout <= 0 {
		opts.CloseTimeout = defaultCloseTimeout
	}

	var openRes CodecOpenResult
	if err := caller.Call(ctx, MethodCodecOpen, CodecOpenParams{
		Handle:    handle,
		ChannelID: uint32(inner.ID()),
		Side:      sideStr,
		Spec:      ChannelOpenSpecToDTO(inner.Spec()),
		Peer:      PeerIdentityToDTO(inner.Peer()),
	}, &openRes); err != nil {
		return nil, fmt.Errorf("bridge codec open: %w", err)
	}
	if !openRes.OK {
		return nil, errors.New("bridge codec open rejected by guest")
	}

	runCtx, cancel := context.WithCancel(context.Background())
	return &BridgeCodecChannel{
		caller:  caller,
		inner:   inner,
		side:    sideStr,
		handle:  handle,
		opts:    opts,
		ctx:     runCtx,
		cancel:  cancel,
		recvBuf: nil,
	}, nil
}

func codecSideString(side contract.CodecSide) (string, error) {
	switch side {
	case contract.CodecSideConsumer:
		return "consumer", nil
	case contract.CodecSideProvider:
		return "provider", nil
	default:
		return "", fmt.Errorf("bridge codec: invalid codec side %d", side)
	}
}

// BridgeCodecChannel implements contract.Channel by delegating encode/decode to a bridge Caller.
type BridgeCodecChannel struct {
	caller Caller
	inner  contract.Channel
	side   string
	handle uint64
	opts   CodecAdapterOptions

	ctx    context.Context
	cancel context.CancelFunc

	closed    atomic.Bool
	closeOnce sync.Once

	recvMu  sync.Mutex
	recvBuf []FrameDTO

	streamOnce sync.Once
	stream     *bridgeCodecStream
}

func (c *BridgeCodecChannel) ID() model.ChannelID            { return c.inner.ID() }
func (c *BridgeCodecChannel) Spec() contract.ChannelOpenSpec { return c.inner.Spec() }
func (c *BridgeCodecChannel) Peer() model.PeerIdentity     { return c.inner.Peer() }

// SendEnvelope transforms env via codec.encode and forwards resulting frames to inner.
// Ownership of env.Payload always transfers to SendEnvelope.
func (c *BridgeCodecChannel) SendEnvelope(ctx context.Context, env contract.Envelope) error {
	var data []byte
	if env.Payload != nil {
		data = append([]byte(nil), env.Payload.Bytes()...)
		env.Payload.Release()
	}
	if c.closed.Load() {
		return contract.ErrClosed
	}

	proto := env.Proto
	if proto == "" {
		proto = c.opts.Descriptor.ExternalProto
	}

	var res CodecTransformResult
	err := c.caller.Call(ctx, MethodCodecEncode, CodecTransformParams{
		Handle:    c.handle,
		ChannelID: uint32(c.inner.ID()),
		Side:      c.side,
		Proto:     proto,
		Headers:   RedactStringMap(env.Headers),
		Data:      data,
	}, &res)
	if err != nil {
		return err
	}
	if res.ResetCode != 0 {
		_ = c.Reset(res.ResetCode)
		return resetCodeToError(res.ResetCode)
	}

	for _, f := range res.Frames {
		if len(f.Data) > c.opts.MaxFrameBytes {
			_ = c.Reset(resetCodeFrameTooLarge)
			return contract.ErrFrameTooLarge
		}
		outProto := f.Proto
		if outProto == "" {
			outProto = c.opts.Descriptor.InternalProto
		}
		buf := model.AcquireBuffer(len(f.Data))
		copy(buf.Bytes(), f.Data)
		if err := c.inner.SendEnvelope(ctx, contract.Envelope{
			Proto:   outProto,
			Headers: f.Headers,
			Payload: buf,
		}); err != nil {
			return err
		}
	}
	return nil
}

// RecvEnvelope reads from inner and transforms via codec.decode.
func (c *BridgeCodecChannel) RecvEnvelope(ctx context.Context) (contract.Envelope, error) {
	c.recvMu.Lock()
	defer c.recvMu.Unlock()

	for {
		if len(c.recvBuf) > 0 {
			f := c.recvBuf[0]
			c.recvBuf = c.recvBuf[1:]
			if len(c.recvBuf) == 0 {
				c.recvBuf = nil
			}
			outProto := f.Proto
			if outProto == "" {
				outProto = c.opts.Descriptor.ExternalProto
			}
			buf := model.AcquireBuffer(len(f.Data))
			copy(buf.Bytes(), f.Data)
			return contract.Envelope{
				Proto:   outProto,
				Headers: f.Headers,
				Payload: buf,
			}, nil
		}

		if c.closed.Load() {
			return contract.Envelope{}, contract.ErrClosed
		}

		inEnv, err := c.inner.RecvEnvelope(ctx)
		if err != nil {
			return contract.Envelope{}, err
		}
		var raw []byte
		if inEnv.Payload != nil {
			if inEnv.Payload.Len() > c.opts.MaxFrameBytes {
				inEnv.Payload.Release()
				_ = c.Reset(resetCodeFrameTooLarge)
				return contract.Envelope{}, contract.ErrFrameTooLarge
			}
			raw = append([]byte(nil), inEnv.Payload.Bytes()...)
			inEnv.Payload.Release()
		}

		var res CodecTransformResult
		err = c.caller.Call(ctx, MethodCodecDecode, CodecTransformParams{
			Handle:    c.handle,
			ChannelID: uint32(c.inner.ID()),
			Side:      c.side,
			Proto:     inEnv.Proto,
			Headers:   RedactStringMap(inEnv.Headers),
			Data:      raw,
		}, &res)
		if err != nil {
			return contract.Envelope{}, err
		}
		if res.ResetCode != 0 {
			_ = c.Reset(res.ResetCode)
			return contract.Envelope{}, resetCodeToError(res.ResetCode)
		}
		for _, f := range res.Frames {
			if len(f.Data) > c.opts.MaxFrameBytes {
				_ = c.Reset(resetCodeFrameTooLarge)
				return contract.Envelope{}, contract.ErrFrameTooLarge
			}
			c.recvBuf = append(c.recvBuf, f)
		}
	}
}

// AsStream returns a HalfClosableStream view unless the channel uses unreliable_message delivery.
func (c *BridgeCodecChannel) AsStream() (contract.HalfClosableStream, error) {
	if c.inner.Spec().Delivery == model.DeliveryUnreliableMessage {
		return nil, contract.ErrStreamNotSupported
	}
	c.streamOnce.Do(func() {
		c.stream = &bridgeCodecStream{ch: c}
	})
	return c.stream, nil
}

// Reset notifies the guest and resets the underlying channel.
func (c *BridgeCodecChannel) Reset(code uint32) error {
	c.notifyClose(code)
	return c.inner.Reset(code)
}

// Close notifies the guest and closes the underlying channel.
func (c *BridgeCodecChannel) Close() error {
	c.notifyClose(0)
	return c.inner.Close()
}

func (c *BridgeCodecChannel) notifyClose(resetCode uint32) {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.cancel()
		closeCtx, cancel := context.WithTimeout(context.Background(), c.opts.CloseTimeout)
		defer cancel()
		var res CodecCloseResult
		_ = c.caller.Call(closeCtx, MethodCodecClose, CodecCloseParams{
			Handle:    c.handle,
			ChannelID: uint32(c.inner.ID()),
			ResetCode: resetCode,
		}, &res)
	})
}

type bridgeCodecStream struct {
	ch *BridgeCodecChannel

	readMu  sync.Mutex
	readBuf []byte
	readOff int

	writeMu     sync.Mutex
	writeClosed bool
}

func (s *bridgeCodecStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()

	for {
		if s.readOff < len(s.readBuf) {
			n := copy(p, s.readBuf[s.readOff:])
			s.readOff += n
			if s.readOff >= len(s.readBuf) {
				s.readBuf = nil
				s.readOff = 0
			}
			return n, nil
		}
		if s.ch.closed.Load() {
			return 0, contract.ErrClosed
		}

		if s.ch.inner.Spec().Delivery == model.DeliveryReliableOrdered {
			innerStream, err := s.ch.inner.AsStream()
			if err != nil {
				return 0, err
			}
			chunkSize := min(s.ch.opts.MaxFrameBytes, defaultReadBufBytes)
			if chunkSize < 512 {
				chunkSize = 512
			}
			tmp := make([]byte, chunkSize)
			rn, rerr := innerStream.Read(tmp)
			if rn > 0 {
				var res CodecTransformResult
				err := s.ch.caller.Call(s.ch.ctx, MethodCodecDecode, CodecTransformParams{
					Handle:    s.ch.handle,
					ChannelID: uint32(s.ch.inner.ID()),
					Side:      s.ch.side,
					Proto:     s.ch.opts.Descriptor.InternalProto,
					Data:      tmp[:rn],
				}, &res)
				if err != nil {
					return 0, err
				}
				if res.ResetCode != 0 {
					_ = s.ch.Reset(res.ResetCode)
					return 0, resetCodeToError(res.ResetCode)
				}
				for _, f := range res.Frames {
					if len(f.Data) > s.ch.opts.MaxFrameBytes {
						_ = s.ch.Reset(resetCodeFrameTooLarge)
						return 0, contract.ErrFrameTooLarge
					}
					s.readBuf = append(s.readBuf, f.Data...)
				}
				if len(s.readBuf) > 0 {
					continue
				}
			}
			if rerr != nil {
				return 0, rerr
			}
			continue
		}

		// DeliveryReliableMessage: pull via RecvEnvelope (already decoded by guest).
		env, err := s.ch.RecvEnvelope(s.ch.ctx)
		if err != nil {
			return 0, err
		}
		if env.Payload != nil {
			if env.Payload.Len() > 0 {
				s.readBuf = append(s.readBuf, env.Payload.Bytes()...)
			}
			env.Payload.Release()
		}
	}
}

func (s *bridgeCodecStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.writeClosed || s.ch.closed.Load() {
		return 0, contract.ErrClosed
	}

	var res CodecTransformResult
	err := s.ch.caller.Call(s.ch.ctx, MethodCodecEncode, CodecTransformParams{
		Handle:    s.ch.handle,
		ChannelID: uint32(s.ch.inner.ID()),
		Side:      s.ch.side,
		Proto:     s.ch.opts.Descriptor.ExternalProto,
		Data:      p,
	}, &res)
	if err != nil {
		return 0, err
	}
	if res.ResetCode != 0 {
		_ = s.ch.Reset(res.ResetCode)
		return 0, resetCodeToError(res.ResetCode)
	}

	if s.ch.inner.Spec().Delivery == model.DeliveryReliableOrdered {
		innerStream, err := s.ch.inner.AsStream()
		if err != nil {
			return 0, err
		}
		for _, f := range res.Frames {
			if len(f.Data) > s.ch.opts.MaxFrameBytes {
				_ = s.ch.Reset(resetCodeFrameTooLarge)
				return 0, contract.ErrFrameTooLarge
			}
			if len(f.Data) == 0 {
				continue
			}
			if err := writeFull(innerStream, f.Data); err != nil {
				return 0, err
			}
		}
		return len(p), nil
	}

	for _, f := range res.Frames {
		if len(f.Data) > s.ch.opts.MaxFrameBytes {
			_ = s.ch.Reset(resetCodeFrameTooLarge)
			return 0, contract.ErrFrameTooLarge
		}
		outProto := f.Proto
		if outProto == "" {
			outProto = s.ch.opts.Descriptor.InternalProto
		}
		buf := model.AcquireBuffer(len(f.Data))
		copy(buf.Bytes(), f.Data)
		if err := s.ch.inner.SendEnvelope(s.ch.ctx, contract.Envelope{
			Proto:   outProto,
			Headers: f.Headers,
			Payload: buf,
		}); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (s *bridgeCodecStream) CloseWrite() error {
	s.writeMu.Lock()
	if s.writeClosed {
		s.writeMu.Unlock()
		return nil
	}
	s.writeClosed = true
	s.writeMu.Unlock()

	innerStream, err := s.ch.inner.AsStream()
	if err != nil {
		return err
	}
	return innerStream.CloseWrite()
}

func (s *bridgeCodecStream) Close() error {
	return s.ch.Close()
}

func resetCodeToError(code uint32) error {
	switch code {
	case resetCodeFrameTooLarge:
		return contract.ErrFrameTooLarge
	default:
		return fmt.Errorf("bridge: channel reset with code %d", code)
	}
}

// --- Decorator Slot Adapter ---

// DecoratorAdapterOptions configures DecorateLink.
type DecoratorAdapterOptions struct {
	PluginType      string
	Direction       string // "both" | "inbound" | "outbound"
	TrustedCIDRs    schema.CIDRList
	UntrustedAction string // "reject" | "ignore"
	PeekBytes       int
	PeekExact       bool
	PeekTimeout     time.Duration
	ForwardClaims   []string
}

// DecorateLink executes decorator.decorate via caller and applies allowed transformations
// while strictly enforcing LinkMeta trust boundaries (01 §3.1).
func DecorateLink(ctx context.Context, caller Caller, link contract.RawLink, opts DecoratorAdapterOptions) (contract.RawLink, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if caller == nil {
		return nil, errors.New("bridge decorator: nil caller")
	}
	if link == nil || link.Meta() == nil {
		return nil, errors.New("bridge decorator: nil link or metadata")
	}

	dir := link.Meta().Direction()
	switch opts.Direction {
	case "", "both":
	case "inbound":
		if dir != model.DirectionInbound {
			return nil, fmt.Errorf("%s: outbound links are not allowed by configured direction=inbound", opts.PluginType)
		}
	case "outbound":
		if dir != model.DirectionOutbound {
			return nil, fmt.Errorf("%s: inbound links are not allowed by configured direction=outbound", opts.PluginType)
		}
	default:
		return nil, fmt.Errorf("%s: invalid direction %q", opts.PluginType, opts.Direction)
	}

	stream := link.Stream()
	linkKind := "packet"
	if stream != nil {
		linkKind = "stream"
	}

	var peeked []byte
	if stream != nil && opts.PeekBytes > 0 {
		var err error
		peeked, err = peekStreamPreamble(ctx, stream, opts.PeekBytes, opts.PeekExact, opts.PeekTimeout)
		if err != nil {
			return nil, fmt.Errorf("%s: peek preamble: %w", opts.PluginType, err)
		}
	}

	var res DecorateResult
	err := caller.Call(ctx, MethodDecoratorDecorate, DecorateParams{
		Meta:     BuildLinkMetaDTO(link.Meta(), opts.ForwardClaims),
		LinkKind: linkKind,
		Preamble: peeked,
	}, &res)
	if err != nil {
		return nil, err
	}

	if !res.Allow {
		code := res.DenyCode
		if code == "" {
			code = ErrCodeDenied
		}
		msg := res.DenyReason
		if msg == "" {
			msg = "connection denied by bridge decorator"
		}
		return nil, &RPCError{Code: code, Message: msg}
	}

	if stream == nil {
		if res.ConsumePreamble != 0 || len(res.PrependInbound) > 0 || len(res.WritePreamble) > 0 {
			return nil, fmt.Errorf("%s: stream preamble transformations are not supported on packet links", opts.PluginType)
		}
	} else {
		if res.ConsumePreamble < 0 || res.ConsumePreamble > len(peeked) {
			return nil, fmt.Errorf("%s: invalid consume_preamble %d (peeked %d bytes)", opts.PluginType, res.ConsumePreamble, len(peeked))
		}
	}

	// Enforce 01 §3.1: Verified observations may ONLY be recorded when the current
	// EffectiveRemote() matches trusted_cidrs verified by the host itself.
	if res.Observation != nil {
		if strings.TrimSpace(res.Observation.Endpoint.Kind) == "" || strings.TrimSpace(res.Observation.Endpoint.Value) == "" {
			return nil, fmt.Errorf("%s: guest observation missing endpoint kind or value", opts.PluginType)
		}
		hopTrusted := false
		if len(opts.TrustedCIDRs) > 0 {
			if addr, ok := link.Meta().EffectiveRemote().TryAddr(); ok {
				hopTrusted = cidrsContains(opts.TrustedCIDRs, addr)
			}
		}
		if res.Observation.RequestVerified {
			if hopTrusted {
				link.Meta().AppendObservation(model.ObservedEndpoint{
					Endpoint:       res.Observation.Endpoint,
					Verified:       true,
					VerifierPlugin: opts.PluginType,
					ObservedAt:     time.Now(),
					Note:           res.Observation.Note,
				})
			} else if opts.UntrustedAction != "ignore" {
				return nil, contract.ErrUntrustedProxySource
			}
		} else {
			link.Meta().AppendObservation(model.ObservedEndpoint{
				Endpoint:       res.Observation.Endpoint,
				Verified:       false,
				VerifierPlugin: opts.PluginType,
				ObservedAt:     time.Now(),
				Note:           res.Observation.Note,
			})
		}
	}

	// Enforce 01 §3 claim prefixing and redaction.
	if len(res.SetClaims) > 0 {
		prefix := opts.PluginType + "."
		for k, v := range res.SetClaims {
			k = strings.TrimSpace(k)
			if k == "" || IsSensitiveKey(k) {
				continue
			}
			fullKey := k
			if !strings.HasPrefix(fullKey, prefix) {
				fullKey = prefix + k
			}
			if sv, ok := sanitizeValue(v, 0); ok {
				link.Meta().SetClaim(fullKey, sv)
			}
		}
	}

	if stream != nil {
		if len(res.WritePreamble) > 0 {
			if err := writeStreamPreamble(ctx, stream, res.WritePreamble, opts.PeekTimeout); err != nil {
				return nil, fmt.Errorf("%s: write preamble: %w", opts.PluginType, err)
			}
		}
		unconsumed := peeked[res.ConsumePreamble:]
		if len(res.PrependInbound) > 0 || len(unconsumed) > 0 {
			combined := make([]byte, 0, len(res.PrependInbound)+len(unconsumed))
			combined = append(combined, res.PrependInbound...)
			combined = append(combined, unconsumed...)
			return &prefixedLink{
				orig: link,
				stream: &prefixedStream{
					RawStream: stream,
					prefix:    combined,
				},
			}, nil
		}
	}

	return link, nil
}

func cidrsContains(list schema.CIDRList, addr netip.Addr) bool {
	if list.Contains(addr) {
		return true
	}
	if addr.Is4In6() {
		return list.Contains(addr.Unmap())
	}
	return false
}

func peekStreamPreamble(ctx context.Context, stream contract.RawStream, n int, exact bool, timeout time.Duration) ([]byte, error) {
	if timeout > 0 {
		_ = stream.SetReadDeadline(time.Now().Add(timeout))
		defer func() { _ = stream.SetReadDeadline(time.Time{}) }()
	}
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
			_ = stream.SetReadDeadline(time.Unix(1, 0))
		})
		defer func() {
			if !stop() {
				mu.Lock()
				finished = true
				mu.Unlock()
				<-done
				_ = stream.SetReadDeadline(time.Time{})
			}
		}()
	}

	buf := make([]byte, n)
	if exact {
		rn, err := io.ReadFull(stream, buf)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			return nil, err
		}
		return buf[:rn], nil
	}

	rn, err := stream.Read(buf)
	if rn > 0 {
		return buf[:rn], nil
	}
	if errors.Is(err, io.EOF) {
		return nil, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	return nil, err
}

func writeStreamPreamble(ctx context.Context, stream contract.RawStream, data []byte, timeout time.Duration) error {
	if timeout > 0 {
		_ = stream.SetWriteDeadline(time.Now().Add(timeout))
		defer func() { _ = stream.SetWriteDeadline(time.Time{}) }()
	}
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
			_ = stream.SetWriteDeadline(time.Unix(1, 0))
		})
		defer func() {
			if !stop() {
				mu.Lock()
				finished = true
				mu.Unlock()
				<-done
				_ = stream.SetWriteDeadline(time.Time{})
			}
		}()
	}
	if err := writeFull(stream, data); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return err
	}
	return nil
}

type prefixedLink struct {
	orig   contract.RawLink
	stream contract.RawStream
}

func (l *prefixedLink) Meta() *model.LinkMeta         { return l.orig.Meta() }
func (l *prefixedLink) Stream() contract.RawStream    { return l.stream }
func (l *prefixedLink) Packet() contract.FrameCarrier { return nil }
func (l *prefixedLink) Close() error                  { return l.orig.Close() }

type prefixedStream struct {
	contract.RawStream
	mu     sync.Mutex
	prefix []byte
	off    int
}

func (s *prefixedStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	if s.off < len(s.prefix) {
		n := copy(p, s.prefix[s.off:])
		s.off += n
		if s.off >= len(s.prefix) {
			s.prefix = nil
			s.off = 0
		}
		s.mu.Unlock()
		return n, nil
	}
	s.mu.Unlock()
	return s.RawStream.Read(p)
}

// --- Service Slot Adapter ---

// ServiceAdapterOptions configures ServeChannel.
type ServiceAdapterOptions struct {
	Delivery        model.DeliverySemantic
	DefaultProto    string
	ReadBufferBytes int
	CloseTimeout    time.Duration
	Logger          *slog.Logger
}

// ServeChannel proxies a single inbound contract.Channel's open/write/read/close lifecycle
// over caller using the bridge RPC protocol.
func ServeChannel(ctx context.Context, caller Caller, ch contract.Channel, handle uint64, opts ServiceAdapterOptions) {
	if caller == nil || ch == nil {
		return
	}
	if opts.ReadBufferBytes <= 0 {
		opts.ReadBufferBytes = defaultReadBufBytes
	}
	if opts.CloseTimeout <= 0 {
		opts.CloseTimeout = defaultCloseTimeout
	}
	if opts.DefaultProto == "" {
		if opts.Delivery == model.DeliveryUnreliableMessage {
			opts.DefaultProto = model.ProtoRawDatagram
		} else {
			opts.DefaultProto = model.ProtoRawBytes
		}
	}

	var openRes ServiceOpenResult
	if err := caller.Call(ctx, MethodServiceOpen, ServiceOpenParams{
		Handle:    handle,
		ChannelID: uint32(ch.ID()),
		Spec:      ChannelOpenSpecToDTO(ch.Spec()),
		Peer:      PeerIdentityToDTO(ch.Peer()),
	}, &openRes); err != nil {
		if opts.Logger != nil {
			opts.Logger.Debug("bridge service.open failed", "handle", handle, "err", err)
		}
		_ = ch.Reset(resetCodeInternal)
		return
	}
	if !openRes.Accept {
		code := openRes.ResetCode
		if code == 0 {
			code = resetCodeInternal
		}
		_ = ch.Reset(code)
		return
	}

	var finalReset uint32
	var finalReason string
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), opts.CloseTimeout)
		defer cancel()
		var closeRes ServiceCloseResult
		_ = caller.Call(closeCtx, MethodServiceClose, ServiceCloseParams{
			Handle:    handle,
			ResetCode: finalReset,
			Reason:    finalReason,
		}, &closeRes)
		if finalReset != 0 {
			_ = ch.Reset(finalReset)
		} else {
			_ = ch.Close()
		}
	}()

	useStream := opts.Delivery == model.DeliveryReliableOrdered
	var stream contract.HalfClosableStream
	if useStream {
		var err error
		stream, err = ch.AsStream()
		if err != nil {
			finalReset = resetCodeInternal
			finalReason = err.Error()
			return
		}
	}

	writeClosed := false
	closeWrite := func() {
		if writeClosed || !useStream {
			return
		}
		writeClosed = true
		_ = stream.CloseWrite()
	}

	deliverWrites := func(writes []ServiceWriteDTO) error {
		for _, w := range writes {
			if useStream {
				if len(w.Data) == 0 {
					continue
				}
				if err := writeFull(stream, w.Data); err != nil {
					return err
				}
				continue
			}
			proto := w.Proto
			if proto == "" {
				proto = opts.DefaultProto
			}
			buf := model.AcquireBuffer(len(w.Data))
			copy(buf.Bytes(), w.Data)
			if err := ch.SendEnvelope(ctx, contract.Envelope{
				Proto:   proto,
				Headers: w.Headers,
				Payload: buf,
			}); err != nil {
				return err
			}
		}
		return nil
	}

	drainReads := func(hasMore bool) (stop bool, resetCode uint32, err error) {
		emptyReads := 0
		for hasMore {
			if err := ctx.Err(); err != nil {
				return true, 0, err
			}
			var readRes ServiceReadResult
			if err := caller.Call(ctx, MethodServiceRead, ServiceReadParams{
				Handle:   handle,
				MaxBytes: opts.ReadBufferBytes,
			}, &readRes); err != nil {
				return true, resetCodeInternal, err
			}
			if readRes.ResetCode != 0 {
				return true, readRes.ResetCode, nil
			}
			if err := deliverWrites(readRes.Writes); err != nil {
				return true, 0, err
			}
			if readRes.EOF {
				closeWrite()
			}
			if readRes.Close {
				return true, 0, nil
			}
			if !readRes.HasMore || readRes.EOF {
				break
			}
			if len(readRes.Writes) == 0 {
				emptyReads++
				if emptyReads >= maxEmptyServiceRead {
					return true, resetCodeProtoError, errors.New("bridge service.read returned excessive empty responses with has_more=true")
				}
			} else {
				emptyReads = 0
			}
		}
		return false, 0, nil
	}

	if err := deliverWrites(openRes.InitialWrites); err != nil {
		finalReason = err.Error()
		return
	}
	if stop, rc, err := drainReads(openRes.HasMore); stop {
		finalReset = rc
		if err != nil {
			finalReason = err.Error()
		}
		return
	}
	if openRes.CloseWrite {
		closeWrite()
	}
	if openRes.Close {
		return
	}

	if useStream {
		buf := make([]byte, opts.ReadBufferBytes)
		for {
			n, rerr := stream.Read(buf)
			eof := errors.Is(rerr, io.EOF)
			if n > 0 || eof {
				var data []byte
				if n > 0 {
					data = buf[:n]
				}
				var wres ServiceWriteResult
				if err := caller.Call(ctx, MethodServiceWrite, ServiceWriteParams{
					Handle: handle,
					Proto:  opts.DefaultProto,
					Data:   data,
					EOF:    eof,
				}, &wres); err != nil {
					finalReset = resetCodeInternal
					finalReason = err.Error()
					return
				}
				if wres.ResetCode != 0 {
					finalReset = wres.ResetCode
					return
				}
				if err := deliverWrites(wres.Writes); err != nil {
					finalReason = err.Error()
					return
				}
				if stop, rc, err := drainReads(wres.HasMore); stop {
					finalReset = rc
					if err != nil {
						finalReason = err.Error()
					}
					return
				}
				if wres.CloseWrite {
					closeWrite()
				}
				if wres.Close {
					return
				}
			}
			if rerr != nil {
				if !eof {
					finalReason = rerr.Error()
				}
				return
			}
		}
	}

	// Message / datagram mode (reliable_message or unreliable_message).
	for {
		env, rerr := ch.RecvEnvelope(ctx)
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				var wres ServiceWriteResult
				if err := caller.Call(ctx, MethodServiceWrite, ServiceWriteParams{
					Handle: handle,
					EOF:    true,
				}, &wres); err == nil {
					if wres.ResetCode != 0 {
						finalReset = wres.ResetCode
						return
					}
					_ = deliverWrites(wres.Writes)
					_, rc, _ := drainReads(wres.HasMore)
					if rc != 0 {
						finalReset = rc
					}
				}
				return
			}
			finalReason = rerr.Error()
			return
		}

		var data []byte
		if env.Payload != nil {
			data = append([]byte(nil), env.Payload.Bytes()...)
			env.Payload.Release()
		}

		var wres ServiceWriteResult
		if err := caller.Call(ctx, MethodServiceWrite, ServiceWriteParams{
			Handle:  handle,
			Proto:   env.Proto,
			Headers: RedactStringMap(env.Headers),
			Data:    data,
		}, &wres); err != nil {
			finalReset = resetCodeInternal
			finalReason = err.Error()
			return
		}
		if wres.ResetCode != 0 {
			finalReset = wres.ResetCode
			return
		}
		if err := deliverWrites(wres.Writes); err != nil {
			finalReason = err.Error()
			return
		}
		if stop, rc, err := drainReads(wres.HasMore); stop {
			finalReset = rc
			if err != nil {
				finalReason = err.Error()
			}
			return
		}
		if wres.Close {
			return
		}
	}
}
