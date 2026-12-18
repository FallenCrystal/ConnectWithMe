package framedelimiter

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

type logMockChannel struct {
	id        model.ChannelID
	spec      contract.ChannelOpenSpec
	peer      model.PeerIdentity
	resetCode uint32
}

func (c *logMockChannel) ID() model.ChannelID            { return c.id }
func (c *logMockChannel) Spec() contract.ChannelOpenSpec { return c.spec }
func (c *logMockChannel) Peer() model.PeerIdentity       { return c.peer }
func (c *logMockChannel) SendEnvelope(_ context.Context, env contract.Envelope) error {
	if env.Payload != nil {
		env.Payload.Release()
	}
	return nil
}
func (c *logMockChannel) RecvEnvelope(context.Context) (contract.Envelope, error) {
	return contract.Envelope{}, contract.ErrClosed
}
func (c *logMockChannel) AsStream() (contract.HalfClosableStream, error) {
	return nil, contract.ErrStreamNotSupported
}
func (c *logMockChannel) Reset(code uint32) error {
	c.resetCode = code
	return nil
}
func (c *logMockChannel) Close() error { return nil }

func TestFrameDelimiter_WarnLogsOnLimitAndTruncationReset(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	p := New()
	if err := p.Provision(contract.ProvisionContext{Logger: logger}, &Config{
		ExternalFraming: FramingLineLF,
		MaxFrameBytes:   64,
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	// 1. Oversized frame write -> Reset(3) + Warn log
	inner1 := &logMockChannel{
		id:   3,
		spec: contract.ChannelOpenSpec{Delivery: model.DeliveryReliableMessage},
		peer: model.PeerIdentity{NodeID: "n_peer1"},
	}
	ch1, err := p.WrapChannel(context.Background(), inner1, contract.CodecSideConsumer)
	if err != nil {
		t.Fatalf("WrapChannel: %v", err)
	}
	st1, err := ch1.AsStream()
	if err != nil {
		t.Fatalf("AsStream: %v", err)
	}
	if _, err := st1.Write(bytes.Repeat([]byte("a"), 80)); !errors.Is(err, contract.ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}
	if inner1.resetCode != resetCodeFrameTooLarge {
		t.Fatalf("resetCode = %d, want %d", inner1.resetCode, resetCodeFrameTooLarge)
	}

	// 2. Truncated partial frame on CloseWrite -> Reset(2) + Warn log
	inner2 := &logMockChannel{
		id:   5,
		spec: contract.ChannelOpenSpec{Delivery: model.DeliveryReliableMessage},
		peer: model.PeerIdentity{NodeID: "n_peer2"},
	}
	ch2, err := p.WrapChannel(context.Background(), inner2, contract.CodecSideConsumer)
	if err != nil {
		t.Fatalf("WrapChannel 2: %v", err)
	}
	st2, err := ch2.AsStream()
	if err != nil {
		t.Fatalf("AsStream 2: %v", err)
	}
	if _, err := st2.Write([]byte("partial_no_newline")); err != nil {
		t.Fatalf("Write partial: %v", err)
	}
	if err := st2.CloseWrite(); err == nil {
		t.Fatal("expected CloseWrite error on trailing partial bytes")
	}
	if inner2.resetCode != resetCodeProtoError {
		t.Fatalf("resetCode = %d, want %d", inner2.resetCode, resetCodeProtoError)
	}

	logs := logBuf.String()
	for _, want := range []string{
		`"level":"WARN"`,
		`"reason":"frame_too_large"`,
		`"reason":"truncated_frame"`,
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("expected log substring %q, got:\n%s", want, logs)
		}
	}
}
