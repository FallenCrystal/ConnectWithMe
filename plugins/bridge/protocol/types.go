package protocol

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

const (
	// ProtocolVersion is the current bridge RPC wire/ABI protocol version.
	ProtocolVersion = 1

	// DefaultMaxPayloadBytes is the default per-frame JSON payload limit (4 MiB).
	DefaultMaxPayloadBytes = 4 * 1024 * 1024
	// MinMaxPayloadBytes is the minimum configurable payload limit (4 KiB).
	MinMaxPayloadBytes = 4 * 1024
	// HardMaxPayloadBytes is the hard upper bound for frame payloads (16 MiB).
	HardMaxPayloadBytes = 16 * 1024 * 1024
)

// RPC method names across lifecycle and bridged plugin slots.
const (
	MethodBridgeInit     = "bridge.init"
	MethodBridgePing     = "bridge.ping"
	MethodBridgeCancel   = "bridge.cancel"
	MethodBridgeShutdown = "bridge.shutdown"

	MethodCodecDescriptor = "codec.descriptor"
	MethodCodecOpen       = "codec.open"
	MethodCodecEncode     = "codec.encode"
	MethodCodecDecode     = "codec.decode"
	MethodCodecClose      = "codec.close"

	MethodDecoratorDecorate = "decorator.decorate"

	MethodServiceOpen  = "service.open"
	MethodServiceWrite = "service.write"
	MethodServiceRead  = "service.read"
	MethodServiceClose = "service.close"
)

// Structured RPC error codes mapped to core/contract sentinels where applicable.
const (
	ErrCodeInvalidRequest     = "invalid_request"
	ErrCodeVersionUnsupported = "version_unsupported"
	ErrCodeMethodNotFound     = "method_not_found"
	ErrCodeNotSupported       = "not_supported"
	ErrCodeFrameTooLarge      = "frame_too_large"
	ErrCodeStreamNotSupported = "stream_not_supported"
	ErrCodeUntrustedProxy     = "untrusted_proxy_source"
	ErrCodeDenied             = "denied"
	ErrCodeClosed             = "closed"
	ErrCodeTimeout            = "timeout"
	ErrCodeCancelled          = "cancelled"
	ErrCodePayloadTooLarge    = "payload_too_large"
	ErrCodeInternal           = "internal"
)

// Request is a single versioned RPC invocation or one-way notification (ID == 0).
type Request struct {
	V          int             `json:"v"`
	ID         uint64          `json:"id"`
	Method     string          `json:"method"`
	DeadlineMs int64           `json:"deadline_ms,omitempty"`
	Params     json.RawMessage `json:"params,omitempty"`
}

// Response is the correlated reply to a Request.
type Response struct {
	V      int             `json:"v"`
	ID     uint64          `json:"id"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *RPCError       `json:"error,omitempty"`
}

// RPCError carries a structured error code and human-readable message across the bridge.
type RPCError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Details string `json:"details,omitempty"`
}

// Error implements the error interface.
func (e *RPCError) Error() string {
	if e == nil {
		return ""
	}
	if e.Details != "" {
		return fmt.Sprintf("bridge rpc error [%s]: %s (%s)", e.Code, e.Message, e.Details)
	}
	if e.Message != "" {
		return fmt.Sprintf("bridge rpc error [%s]: %s", e.Code, e.Message)
	}
	return fmt.Sprintf("bridge rpc error [%s]", e.Code)
}

// Unwrap maps well-known bridge error codes to core/contract and context sentinel errors.
func (e *RPCError) Unwrap() error {
	if e == nil {
		return nil
	}
	switch e.Code {
	case ErrCodeNotSupported:
		return contract.ErrNotSupported
	case ErrCodeFrameTooLarge, ErrCodePayloadTooLarge:
		return contract.ErrFrameTooLarge
	case ErrCodeStreamNotSupported:
		return contract.ErrStreamNotSupported
	case ErrCodeUntrustedProxy:
		return contract.ErrUntrustedProxySource
	case ErrCodeClosed:
		return contract.ErrClosed
	case ErrCodeTimeout:
		return context.DeadlineExceeded
	case ErrCodeCancelled:
		return context.Canceled
	default:
		return nil
	}
}

// --- Lifecycle DTOs ---

type InitParams struct {
	Slot       string          `json:"slot"` // "codec" | "decorator" | "service"
	PluginType string          `json:"plugin_type"`
	InstanceID string          `json:"instance_id,omitempty"`
	NetworkID  string          `json:"network_id,omitempty"`
	Config     json.RawMessage `json:"config,omitempty"`
}

type InitResult struct {
	ProtocolVersion   int                   `json:"protocol_version"`
	PluginName        string                `json:"plugin_name,omitempty"`
	PluginVersion     string                `json:"plugin_version,omitempty"`
	Capabilities      []string              `json:"capabilities,omitempty"`
	CodecDescriptor   *CodecDescriptorDTO   `json:"codec_descriptor,omitempty"`
	ServiceDescriptor *ServiceDescriptorDTO `json:"service_descriptor,omitempty"`
}

type PingResult struct {
	OK bool `json:"ok"`
}

type CancelParams struct {
	TargetID uint64 `json:"target_id"`
}

type ShutdownParams struct {
	Reason string `json:"reason,omitempty"`
}

type ShutdownResult struct {
	OK bool `json:"ok"`
}

// --- Common Core Model DTOs ---

type PeerIdentityDTO struct {
	NodeID      model.NodeID     `json:"node_id"`
	DisplayName string           `json:"display_name,omitempty"`
	Grants      model.PeerGrants `json:"grants"`
}

func PeerIdentityToDTO(p model.PeerIdentity) PeerIdentityDTO {
	return PeerIdentityDTO{
		NodeID:      p.NodeID,
		DisplayName: p.DisplayName,
		Grants:      p.Grants,
	}
}

type ChannelOpenSpecDTO struct {
	TargetNode   model.NodeID           `json:"target_node"`
	ServiceID    model.ServiceID        `json:"service_id"`
	Delivery     model.DeliverySemantic `json:"delivery"`
	PayloadProto string                 `json:"payload_proto"`
	Metadata     map[string]string      `json:"metadata,omitempty"`
}

func ChannelOpenSpecToDTO(spec contract.ChannelOpenSpec) ChannelOpenSpecDTO {
	return ChannelOpenSpecDTO{
		TargetNode:   spec.TargetNode,
		ServiceID:    spec.ServiceID,
		Delivery:     spec.Delivery,
		PayloadProto: spec.PayloadProto,
		Metadata:     RedactStringMap(spec.Metadata),
	}
}

type ObservedEndpointDTO struct {
	Endpoint       model.EndpointDesc `json:"endpoint"`
	Verified       bool               `json:"verified"`
	VerifierPlugin string             `json:"verifier_plugin"`
	ObservedAt     time.Time          `json:"observed_at"`
	Note           string             `json:"note,omitempty"`
}

type LinkMetaDTO struct {
	LinkID          uint64                 `json:"link_id"`
	Direction       string                 `json:"direction"` // "inbound" | "outbound"
	SourceID        string                 `json:"source_id,omitempty"`
	CandidateID     string                 `json:"candidate_id,omitempty"`
	Local           model.EndpointDesc     `json:"local"`
	ImmediateRemote model.EndpointDesc     `json:"immediate_remote"`
	EffectiveRemote model.EndpointDesc     `json:"effective_remote"`
	Observations    []ObservedEndpointDTO  `json:"observations,omitempty"`
	Capabilities    model.LinkCapabilities `json:"capabilities"`
	Tags            []string               `json:"tags,omitempty"`
	Claims          map[string]any         `json:"claims,omitempty"`
}

// --- Codec Slot DTOs ---

type CodecDescriptorDTO struct {
	ExternalProto    string                 `json:"external_proto"`
	InternalProto    string                 `json:"internal_proto"`
	RequiredDelivery model.DeliverySemantic `json:"required_delivery"`
}

type CodecOpenParams struct {
	Handle    uint64             `json:"handle"`
	ChannelID uint32             `json:"channel_id"`
	Side      string             `json:"side"` // "consumer" | "provider"
	Spec      ChannelOpenSpecDTO `json:"spec"`
	Peer      PeerIdentityDTO    `json:"peer"`
}

type CodecOpenResult struct {
	OK bool `json:"ok"`
}

type CodecTransformParams struct {
	Handle    uint64            `json:"handle"`
	ChannelID uint32            `json:"channel_id"`
	Side      string            `json:"side"`
	Proto     string            `json:"proto,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Data      []byte            `json:"data,omitempty"`
}

type FrameDTO struct {
	Proto   string            `json:"proto,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Data    []byte            `json:"data,omitempty"`
}

type CodecTransformResult struct {
	Frames    []FrameDTO `json:"frames,omitempty"`
	ResetCode uint32     `json:"reset_code,omitempty"`
}

type CodecCloseParams struct {
	Handle    uint64 `json:"handle"`
	ChannelID uint32 `json:"channel_id"`
	ResetCode uint32 `json:"reset_code,omitempty"`
}

type CodecCloseResult struct {
	OK bool `json:"ok"`
}

// --- Decorator Slot DTOs ---

type DecorateParams struct {
	Meta     LinkMetaDTO `json:"meta"`
	LinkKind string      `json:"link_kind"` // "stream" | "packet"
	Preamble []byte      `json:"preamble,omitempty"`
}

type ObservedEndpointInput struct {
	Endpoint        model.EndpointDesc `json:"endpoint"`
	RequestVerified bool               `json:"request_verified,omitempty"`
	Note            string             `json:"note,omitempty"`
}

type DecorateResult struct {
	Allow           bool                   `json:"allow"`
	DenyReason      string                 `json:"deny_reason,omitempty"`
	DenyCode        string                 `json:"deny_code,omitempty"`
	ConsumePreamble int                    `json:"consume_preamble,omitempty"`
	PrependInbound  []byte                 `json:"prepend_inbound,omitempty"`
	WritePreamble   []byte                 `json:"write_preamble,omitempty"`
	Observation     *ObservedEndpointInput `json:"observation,omitempty"`
	SetClaims       map[string]any         `json:"set_claims,omitempty"`
}

// --- Service Slot DTOs ---

type ServiceDescriptorDTO struct {
	ServiceID      model.ServiceID        `json:"service_id"`
	Kind           string                 `json:"kind,omitempty"`
	Delivery       model.DeliverySemantic `json:"delivery,omitempty"`
	AcceptedProtos []string               `json:"accepted_protos,omitempty"`
	Metadata       map[string]any         `json:"metadata,omitempty"`
}

type ServiceWriteDTO struct {
	Proto   string            `json:"proto,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Data    []byte            `json:"data,omitempty"`
}

type ServiceOpenParams struct {
	Handle    uint64             `json:"handle"`
	ChannelID uint32             `json:"channel_id"`
	Spec      ChannelOpenSpecDTO `json:"spec"`
	Peer      PeerIdentityDTO    `json:"peer"`
}

type ServiceOpenResult struct {
	Accept        bool              `json:"accept"`
	ResetCode     uint32            `json:"reset_code,omitempty"`
	InitialWrites []ServiceWriteDTO `json:"initial_writes,omitempty"`
	HasMore       bool              `json:"has_more,omitempty"`
	CloseWrite    bool              `json:"close_write,omitempty"`
	Close         bool              `json:"close,omitempty"`
}

type ServiceWriteParams struct {
	Handle  uint64            `json:"handle"`
	Proto   string            `json:"proto,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Data    []byte            `json:"data,omitempty"`
	EOF     bool              `json:"eof,omitempty"`
}

type ServiceWriteResult struct {
	Writes     []ServiceWriteDTO `json:"writes,omitempty"`
	HasMore    bool              `json:"has_more,omitempty"`
	CloseWrite bool              `json:"close_write,omitempty"`
	Close      bool              `json:"close,omitempty"`
	ResetCode  uint32            `json:"reset_code,omitempty"`
}

type ServiceReadParams struct {
	Handle   uint64 `json:"handle"`
	MaxBytes int    `json:"max_bytes,omitempty"`
}

type ServiceReadResult struct {
	Writes     []ServiceWriteDTO `json:"writes,omitempty"`
	HasMore    bool              `json:"has_more,omitempty"`
	EOF        bool              `json:"eof,omitempty"`
	Close      bool              `json:"close,omitempty"`
	ResetCode  uint32            `json:"reset_code,omitempty"`
}

type ServiceCloseParams struct {
	Handle    uint64 `json:"handle"`
	ResetCode uint32 `json:"reset_code,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

type ServiceCloseResult struct {
	OK bool `json:"ok"`
}

// MarshalRequest encodes a versioned JSON Request, enforcing maxPayload bounds.
func MarshalRequest(id uint64, method string, params any, deadline time.Time, maxPayload int) ([]byte, error) {
	maxPayload = NormalizeMaxPayload(maxPayload)
	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, fmt.Errorf("bridge: marshal params for %q: %w", method, err)
		}
		rawParams = b
	}
	var deadlineMs int64
	if !deadline.IsZero() {
		rem := time.Until(deadline).Milliseconds()
		if rem < 1 {
			rem = 1
		}
		deadlineMs = rem
	}
	req := Request{
		V:          ProtocolVersion,
		ID:         id,
		Method:     method,
		DeadlineMs: deadlineMs,
		Params:     rawParams,
	}
	data, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("bridge: marshal request %q: %w", method, err)
	}
	if len(data) > maxPayload {
		return nil, fmt.Errorf("bridge: request %q payload (%d bytes) exceeds limit (%d): %w", method, len(data), maxPayload, contract.ErrFrameTooLarge)
	}
	return data, nil
}

// DecodeResponse decodes and validates a JSON Response against ProtocolVersion and expectedID.
func DecodeResponse(data []byte, expectedID uint64) (*Response, error) {
	var resp Response
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("bridge: decode response JSON: %w", err)
	}
	if resp.V != ProtocolVersion {
		return nil, &RPCError{
			Code:    ErrCodeVersionUnsupported,
			Message: fmt.Sprintf("unsupported bridge protocol version %d (expected %d)", resp.V, ProtocolVersion),
		}
	}
	if expectedID != 0 && resp.ID != expectedID {
		return nil, &RPCError{
			Code:    ErrCodeInvalidRequest,
			Message: fmt.Sprintf("response id mismatch: got %d, expected %d", resp.ID, expectedID),
		}
	}
	return &resp, nil
}

// NormalizeMaxPayload clamps a payload limit to safe defaults.
func NormalizeMaxPayload(maxBytes int) int {
	if maxBytes <= 0 {
		return DefaultMaxPayloadBytes
	}
	if maxBytes < MinMaxPayloadBytes {
		return MinMaxPayloadBytes
	}
	if maxBytes > HardMaxPayloadBytes {
		return HardMaxPayloadBytes
	}
	return maxBytes
}
