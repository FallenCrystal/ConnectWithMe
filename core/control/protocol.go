package control

import (
	"encoding/json"
	"errors"
	"fmt"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

const (
	// ControlProto is the ControlChannel #0 protocol identifier (04 §5.1).
	ControlProto = "cwm/control-v1"

	TypeCandidateSync = "candidate_sync"
	TypeServiceSync   = "service_sync"
	TypeSignal        = "signal"
	TypeGoingAway     = "going_away"
)

// ControlEnvelope is the JSON wire wrapper carried on ControlChannel #0 (04 §5.1).
type ControlEnvelope struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

// CandidateSyncPayload synchronizes reachable candidates over ControlChannel #0 (04 §5.2).
type CandidateSyncPayload struct {
	Upserts     []model.Candidate `json:"upserts,omitempty"`
	WithdrawIDs []string          `json:"withdraw_ids,omitempty"`
}

// ServiceWithdraw identifies a withdrawn service in service_sync (04 §5.2).
type ServiceWithdraw struct {
	OwnerNode model.NodeID    `json:"owner_node"`
	ServiceID model.ServiceID `json:"service_id"`
}

// ServiceSyncPayload synchronizes service descriptors over ControlChannel #0 (04 §5.2).
type ServiceSyncPayload struct {
	Upserts  []model.ServiceDescriptor `json:"upserts,omitempty"`
	Withdraw []ServiceWithdraw         `json:"withdraw,omitempty"`
}

// SignalPayload carries a routed or direct plugin signal over ControlChannel #0 (04 §5.2).
type SignalPayload struct {
	From      model.NodeID `json:"from"`
	To        model.NodeID `json:"to"`
	Namespace string       `json:"namespace"`
	DataB64   string       `json:"data_b64"`
	TTL       int          `json:"ttl"`
}

// GoingAwayPayload signals graceful session shutdown (04 §5.2).
type GoingAwayPayload struct {
	Reason string `json:"reason"`
}

// EncodeEnvelope serializes typ and payload into a contract.Envelope with an owned *model.Buffer.
func EncodeEnvelope(typ string, payload any) (contract.Envelope, error) {
	if typ == "" {
		return contract.Envelope{}, errors.New("control: empty message type")
	}
	pBytes, err := json.Marshal(payload)
	if err != nil {
		return contract.Envelope{}, fmt.Errorf("control: marshal %s payload: %w", typ, err)
	}
	raw, err := json.Marshal(ControlEnvelope{
		Type:    typ,
		Payload: pBytes,
	})
	if err != nil {
		return contract.Envelope{}, fmt.Errorf("control: marshal %s envelope: %w", typ, err)
	}
	buf := model.AcquireBuffer(len(raw))
	copy(buf.Bytes(), raw)
	return contract.Envelope{
		Proto:   ControlProto,
		Payload: buf,
	}, nil
}

// DecodeEnvelope parses a contract.Envelope into a ControlEnvelope without releasing env.Payload.
func DecodeEnvelope(env contract.Envelope) (ControlEnvelope, error) {
	if env.Proto != "" && env.Proto != ControlProto {
		return ControlEnvelope{}, fmt.Errorf("control: unexpected protocol %q", env.Proto)
	}
	if env.Payload == nil {
		return ControlEnvelope{}, errors.New("control: nil envelope payload")
	}
	var ce ControlEnvelope
	if err := json.Unmarshal(env.Payload.Bytes(), &ce); err != nil {
		return ControlEnvelope{}, fmt.Errorf("control: decode envelope: %w", err)
	}
	if ce.Type == "" {
		return ControlEnvelope{}, errors.New("control: missing envelope type")
	}
	return ce, nil
}
