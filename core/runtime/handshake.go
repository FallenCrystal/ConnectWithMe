package runtime

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"ConnectWithMe/core/model"
)

const (
	HandshakeVersion = 1

	HandshakeModeNew  = "new_session"
	HandshakeModeBind = "bind_session"

	HandshakeStatusOK    = "ok"
	HandshakeStatusError = "error"

	HandshakeCodeSessionNotFound    = "session_not_found"
	HandshakeCodeSessionExists      = "session_exists"
	HandshakeCodeMuxMismatch        = "mux_mismatch"
	HandshakeCodeVersionUnsupported = "version_unsupported"
	HandshakeCodeBusy               = "busy"
)

// HandshakeRequest is the core JSON payload sent by the initiator inside auth handshake (04 §2.3).
type HandshakeRequest struct {
	V            int      `json:"v"`
	Mode         string   `json:"mode"`
	SessionNonce string   `json:"session_nonce,omitempty"`
	SessionID    string   `json:"session_id,omitempty"`
	Mux          string   `json:"mux"`
	Features     []string `json:"features"`
}

// HandshakeResponse is the core JSON payload returned by the responder inside auth handshake (04 §2.3).
type HandshakeResponse struct {
	V              int                 `json:"v"`
	Status         string              `json:"status"`
	SessionID      string              `json:"session_id,omitempty"`
	Mux            string              `json:"mux,omitempty"`
	ObservedRemote *model.EndpointDesc `json:"observed_remote,omitempty"`
	Features       []string            `json:"features,omitempty"`
	Code           string              `json:"code,omitempty"`
}

// HandshakeError represents a session-level error returned inside an authenticated handshake response.
type HandshakeError struct {
	Code      string
	SessionID model.SessionID
}

func (e *HandshakeError) Error() string {
	if !e.SessionID.IsZero() {
		return fmt.Sprintf("runtime: handshake error %q (session_id=%s)", e.Code, e.SessionID)
	}
	return fmt.Sprintf("runtime: handshake error %q", e.Code)
}

func newRandomNonceHex() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func newRandomSessionID() (model.SessionID, error) {
	var id model.SessionID
	if _, err := rand.Read(id[:]); err != nil {
		return id, err
	}
	return id, nil
}
