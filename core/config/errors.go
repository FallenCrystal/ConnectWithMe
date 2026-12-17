package config

import (
	"errors"
	"fmt"
)

// Configuration loading pipeline stages (06 §1.3).
const (
	StageJSONCParse   = "jsonc_parse"
	StageExtends      = "extends"
	StageParams       = "params"
	StageSlotDefaults = "slot_defaults"
	StageJSONSchema   = "json_schema"
	StageDecode       = "decode"
	StageSemantic     = "semantic"
)

// Standard configuration sentinel errors (02 §4).
var (
	ErrJSONCSyntax          = errors.New("cwm config: invalid JSONC syntax")
	ErrCircularExtends      = errors.New("cwm config: circular extends reference")
	ErrExtendsKind          = errors.New("cwm config: invalid config kind for profile/extends")
	ErrMissingParam         = errors.New("cwm config: missing required parameter")
	ErrInvalidParam         = errors.New("cwm config: invalid parameter value")
	ErrUndefinedEnv         = errors.New("cwm config: undefined environment variable")
	ErrNoSlotDefault        = errors.New("cwm config: no SlotDefault registered for omitted slot")
	ErrSchemaViolation      = errors.New("cwm config: JSON Schema validation failed")
	ErrUnknownPluginType    = errors.New("cwm config: unknown plugin type")
	ErrDanglingReference    = errors.New("cwm config: dangling reference")
	ErrDuplicateID          = errors.New("cwm config: duplicate identifier")
	ErrSlotCategory         = errors.New("cwm config: plugin category mismatch for slot")
	ErrIncompatibleLinkKind = errors.New("cwm config: incompatible link kind or direction")
	ErrInsufficientCapacity = errors.New("cwm config: transport frame capacity insufficient for mux")
	ErrPrivilegeRequired    = errors.New("cwm config: privileged plugin requires administrator/root")
)

// Origin tracks the 1-based source file location of a configuration value node.
type Origin struct {
	File        string `json:"file"`
	Line        int    `json:"line"`
	Column      int    `json:"column"`
	FromExtends bool   `json:"-"`
}

// Diagnostic represents a structured configuration error or warning (06 §1.3).
type Diagnostic struct {
	Stage       string `json:"stage"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	Column      int    `json:"column"`
	JSONPointer string `json:"json_pointer"`
	Message     string `json:"message"`
}

func (d Diagnostic) String() string {
	loc := d.File
	if d.Line > 0 {
		loc = fmt.Sprintf("%s:%d:%d", d.File, d.Line, d.Column)
	}
	if d.JSONPointer != "" {
		return fmt.Sprintf("[%s] %s (%s): %s", d.Stage, loc, d.JSONPointer, d.Message)
	}
	if loc != "" {
		return fmt.Sprintf("[%s] %s: %s", d.Stage, loc, d.Message)
	}
	return fmt.Sprintf("[%s] %s", d.Stage, d.Message)
}

// ConfigError wraps one or more configuration diagnostics and sentinel error(s).
type ConfigError struct {
	Sentinels   []error
	Diagnostics []Diagnostic
	Cause       error
}

func (e *ConfigError) Error() string {
	if len(e.Diagnostics) == 0 {
		if e.Cause != nil {
			return e.Cause.Error()
		}
		if len(e.Sentinels) > 0 {
			return e.Sentinels[0].Error()
		}
		return "cwm config: configuration error"
	}
	if len(e.Diagnostics) == 1 {
		return e.Diagnostics[0].String()
	}
	return fmt.Sprintf("%s (and %d more error(s))", e.Diagnostics[0].String(), len(e.Diagnostics)-1)
}

func (e *ConfigError) Unwrap() []error {
	out := make([]error, 0, len(e.Sentinels)+1)
	out = append(out, e.Sentinels...)
	if e.Cause != nil {
		out = append(out, e.Cause)
	}
	return out
}

func newSingleError(sentinel error, stage string, orig Origin, ptr string, msg string, cause error) *ConfigError {
	return &ConfigError{
		Sentinels: []error{sentinel},
		Diagnostics: []Diagnostic{
			{
				Stage:       stage,
				File:        orig.File,
				Line:        orig.Line,
				Column:      orig.Column,
				JSONPointer: ptr,
				Message:     msg,
			},
		},
		Cause: cause,
	}
}

// ExtractDiagnostics returns all structured diagnostics from err if it is (or wraps) a *ConfigError.
func ExtractDiagnostics(err error) []Diagnostic {
	var ce *ConfigError
	if errors.As(err, &ce) {
		out := make([]Diagnostic, len(ce.Diagnostics))
		copy(out, ce.Diagnostics)
		return out
	}
	return nil
}
