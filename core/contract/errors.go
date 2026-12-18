package contract

import "errors"

// AuthError is implemented by authentication/handshake errors carrying a standard code.
// Standard codes: "unauthorized", "unknown_peer", "bad_credentials",
// "auth_mismatch", "handshake_timeout", "protocol_error".
type AuthError interface {
	error
	AuthCode() string
}

type authSentinel struct {
	code string
	msg  string
	err  error
}

func (e *authSentinel) Error() string {
	if e.msg != "" {
		return e.msg
	}
	if e.err != nil {
		return e.err.Error()
	}
	return "cwm: auth error (" + e.code + ")"
}

func (e *authSentinel) AuthCode() string {
	return e.code
}

func (e *authSentinel) Unwrap() error {
	return e.err
}

// NewAuthError constructs an AuthError with the given standard code and message.
func NewAuthError(code, msg string) error {
	return &authSentinel{code: code, msg: msg}
}

// WrapAuthError wraps err with an AuthError carrying the given standard code.
func WrapAuthError(code string, err error) error {
	return &authSentinel{code: code, err: err}
}

var (
	ErrNotSupported         = errors.New("cwm: operation not supported")
	ErrFrameTooLarge        = errors.New("cwm: frame exceeds carrier capacity")
	ErrStreamNotSupported   = errors.New("cwm: channel has no stream view")
	ErrUnknownPeer          = error(&authSentinel{code: "unknown_peer", msg: "cwm: unknown peer credentials"})
	ErrUnauthorized         = error(&authSentinel{code: "unauthorized", msg: "cwm: peer not authorized"})
	ErrNoSession            = errors.New("cwm: no session with target node")
	ErrUntrustedProxySource = errors.New("cwm: proxy header from untrusted hop")
	ErrServiceNotFound       = errors.New("cwm: service not found in catalog")
	ErrClosed                = errors.New("cwm: closed")
	ErrReloadRequiresRestart = errors.New("cwm: reload requires plugin or network restart")
)
