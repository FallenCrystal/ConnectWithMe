package contract

import (
	"context"
	"io"

	"ConnectWithMe/core/model"
)

// Envelope is the structured payload unit passed across codec pipelines and message-mode channels.
type Envelope struct {
	Proto   string            // Payload protocol identifier, e.g. "raw/datagram", "app/custom-frame-v1"
	Headers map[string]string // Optional per-frame metadata (nil means none)
	Payload *model.Buffer     // Ownership transfers with the Envelope; consumer must call Release()
}

// ChannelOpenSpec describes the parameters used to open a logical Channel.
type ChannelOpenSpec struct {
	TargetNode   model.NodeID           `json:"target_node"`
	ServiceID    model.ServiceID        `json:"service_id"`
	Delivery     model.DeliverySemantic `json:"delivery"`
	PayloadProto string                 `json:"payload_proto"`
	Metadata     map[string]string      `json:"metadata,omitempty"`
}

// HalfClosableStream is a byte-stream view supporting half-close on the write side.
type HalfClosableStream interface {
	io.ReadWriteCloser
	CloseWrite() error
}

// Channel is the unified bidirectional logical channel operated by service and codec plugins.
type Channel interface {
	ID() model.ChannelID
	Spec() ChannelOpenSpec
	Peer() model.PeerIdentity

	// Mode A: discrete message envelopes.
	SendEnvelope(ctx context.Context, env Envelope) error
	RecvEnvelope(ctx context.Context) (Envelope, error)

	// Mode B: byte stream view (returns ErrStreamNotSupported on unreliable_message channels).
	AsStream() (HalfClosableStream, error)

	// Reset abnormally terminates the channel with an error code. Close performs graceful shutdown.
	Reset(code uint32) error
	Close() error
}
