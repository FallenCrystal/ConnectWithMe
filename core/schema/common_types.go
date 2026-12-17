package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/invopop/jsonschema"
)

// Duration wraps time.Duration and accepts Go duration strings ("500ms", "5s", "1m30s")
// or non-negative integer milliseconds in JSON.
type Duration time.Duration

// AsDuration returns the underlying time.Duration.
func (d Duration) AsDuration() time.Duration {
	return time.Duration(d)
}

// String returns the Go duration string representation.
func (d Duration) String() string {
	return time.Duration(d).String()
}

// MarshalText implements encoding.TextMarshaler.
func (d Duration) MarshalText() ([]byte, error) {
	if d < 0 {
		return nil, errors.New("schema: negative duration")
	}
	return []byte(time.Duration(d).String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Duration) UnmarshalText(text []byte) error {
	parsed, err := time.ParseDuration(strings.TrimSpace(string(text)))
	if err != nil {
		return fmt.Errorf("schema: invalid duration %q: %w", string(text), err)
	}
	if parsed < 0 {
		return fmt.Errorf("schema: duration must be non-negative, got %q", string(text))
	}
	*d = Duration(parsed)
	return nil
}

// MarshalJSON implements json.Marshaler.
func (d Duration) MarshalJSON() ([]byte, error) {
	if d < 0 {
		return nil, errors.New("schema: negative duration")
	}
	return json.Marshal(time.Duration(d).String())
}

// UnmarshalJSON implements json.Unmarshaler.
func (d *Duration) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return fmt.Errorf("schema: invalid duration JSON string: %w", err)
		}
		return d.UnmarshalText([]byte(s))
	}
	var num json.Number
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&num); err != nil || dec.More() {
		return fmt.Errorf("schema: duration must be a string or non-negative integer milliseconds, got %s", string(trimmed))
	}
	ms, err := strconv.ParseInt(num.String(), 10, 64)
	if err != nil {
		return fmt.Errorf("schema: duration integer milliseconds invalid (%q): %w", num.String(), err)
	}
	if ms < 0 {
		return fmt.Errorf("schema: duration must be non-negative, got %d", ms)
	}
	if ms > math.MaxInt64/int64(time.Millisecond) {
		return fmt.Errorf("schema: duration overflow (%d ms)", ms)
	}
	*d = Duration(time.Duration(ms) * time.Millisecond)
	return nil
}

// JSONSchema returns the Draft 2020-12 schema for Duration.
func (Duration) JSONSchema() *jsonschema.Schema {
	return &jsonschema.Schema{
		OneOf: []*jsonschema.Schema{
			{
				Type:    "string",
				Pattern: `^(0|([0-9]+(\.[0-9]+)?(ns|us|µs|μs|ms|s|m|h))+)$`,
			},
			{
				Type:    "integer",
				Minimum: json.Number("0"),
			},
		},
		Description: "Duration string (e.g. \"500ms\", \"5s\", \"1m30s\") or non-negative integer milliseconds",
	}
}

// ByteSize wraps int64 byte counts and accepts strings ("1200B", "64KiB", "16MiB", "10MB")
// or non-negative integer byte counts in JSON.
type ByteSize int64

// Int64 returns the byte count as int64.
func (b ByteSize) Int64() int64 {
	return int64(b)
}

// String formats ByteSize using binary IEC units when exact, or bytes otherwise.
func (b ByteSize) String() string {
	v := int64(b)
	if v == 0 {
		return "0B"
	}
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
		tib = 1024 * gib
	)
	switch {
	case v%tib == 0:
		return strconv.FormatInt(v/tib, 10) + "TiB"
	case v%gib == 0:
		return strconv.FormatInt(v/gib, 10) + "GiB"
	case v%mib == 0:
		return strconv.FormatInt(v/mib, 10) + "MiB"
	case v%kib == 0:
		return strconv.FormatInt(v/kib, 10) + "KiB"
	default:
		return strconv.FormatInt(v, 10) + "B"
	}
}

// ParseByteSize parses a byte size string (e.g. "1200B", "64KiB", "10MB").
func ParseByteSize(s string) (ByteSize, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New("schema: empty byte size")
	}
	type unitDef struct {
		suffix string
		mult   int64
	}
	units := []unitDef{
		{"TiB", 1024 * 1024 * 1024 * 1024},
		{"GiB", 1024 * 1024 * 1024},
		{"MiB", 1024 * 1024},
		{"KiB", 1024},
		{"TB", 1000 * 1000 * 1000 * 1000},
		{"GB", 1000 * 1000 * 1000},
		{"MB", 1000 * 1000},
		{"KB", 1000},
		{"B", 1},
	}
	var numPart string
	var mult int64
	for _, u := range units {
		if len(s) > len(u.suffix) && strings.EqualFold(s[len(s)-len(u.suffix):], u.suffix) {
			numPart = s[:len(s)-len(u.suffix)]
			mult = u.mult
			break
		}
	}
	if mult == 0 {
		return 0, fmt.Errorf("schema: invalid byte size %q: missing or unknown unit", s)
	}
	if numPart == "" || numPart[0] == '-' || numPart[0] == '+' {
		return 0, fmt.Errorf("schema: invalid byte size %q", s)
	}
	if !strings.ContainsRune(numPart, '.') {
		v, err := strconv.ParseInt(numPart, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("schema: invalid byte size %q: %w", s, err)
		}
		if v < 0 || v > math.MaxInt64/mult {
			return 0, fmt.Errorf("schema: byte size overflow or negative in %q", s)
		}
		return ByteSize(v * mult), nil
	}
	f, err := strconv.ParseFloat(numPart, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
		return 0, fmt.Errorf("schema: invalid byte size %q", s)
	}
	scaled := f * float64(mult)
	if math.IsNaN(scaled) || math.IsInf(scaled, 0) || scaled < 0 || scaled >= 0x1p63 {
		return 0, fmt.Errorf("schema: byte size overflow in %q", s)
	}
	v := int64(scaled)
	if v < 0 {
		return 0, fmt.Errorf("schema: byte size overflow in %q", s)
	}
	return ByteSize(v), nil
}

// MarshalText implements encoding.TextMarshaler.
func (b ByteSize) MarshalText() ([]byte, error) {
	if b < 0 {
		return nil, errors.New("schema: negative byte size")
	}
	return []byte(b.String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (b *ByteSize) UnmarshalText(text []byte) error {
	parsed, err := ParseByteSize(string(text))
	if err != nil {
		return err
	}
	*b = parsed
	return nil
}

// MarshalJSON implements json.Marshaler.
func (b ByteSize) MarshalJSON() ([]byte, error) {
	if b < 0 {
		return nil, errors.New("schema: negative byte size")
	}
	return json.Marshal(b.String())
}

// UnmarshalJSON implements json.Unmarshaler.
func (b *ByteSize) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return fmt.Errorf("schema: invalid byte size JSON string: %w", err)
		}
		return b.UnmarshalText([]byte(s))
	}
	var num json.Number
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&num); err != nil || dec.More() {
		return fmt.Errorf("schema: byte_size must be a string or non-negative integer bytes, got %s", string(trimmed))
	}
	v, err := strconv.ParseInt(num.String(), 10, 64)
	if err != nil {
		return fmt.Errorf("schema: byte_size integer invalid (%q): %w", num.String(), err)
	}
	if v < 0 {
		return fmt.Errorf("schema: byte_size must be non-negative, got %d", v)
	}
	*b = ByteSize(v)
	return nil
}

// JSONSchema returns the Draft 2020-12 schema for ByteSize.
func (ByteSize) JSONSchema() *jsonschema.Schema {
	return &jsonschema.Schema{
		OneOf: []*jsonschema.Schema{
			{
				Type:    "string",
				Pattern: `^[0-9]+(\.[0-9]+)?(B|KiB|MiB|GiB|TiB|KB|MB|GB|TB)$`,
			},
			{
				Type:    "integer",
				Minimum: json.Number("0"),
			},
		},
		Description: "Byte size string (e.g. \"1200B\", \"64KiB\", \"16MiB\", \"10MB\") or non-negative integer bytes",
	}
}

// CIDR wraps netip.Prefix with text/JSON marshaling and JSON Schema support.
type CIDR netip.Prefix

// ParseCIDR parses a CIDR prefix string (e.g. "127.0.0.0/8", "::1/128").
func ParseCIDR(s string) (CIDR, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil {
		return CIDR{}, fmt.Errorf("schema: invalid CIDR %q: %w", s, err)
	}
	return CIDR(p), nil
}

// Prefix returns the underlying netip.Prefix.
func (c CIDR) Prefix() netip.Prefix {
	return netip.Prefix(c)
}

// Contains reports whether the network prefix contains addr.
func (c CIDR) Contains(addr netip.Addr) bool {
	return netip.Prefix(c).Contains(addr)
}

// IsValid reports whether c holds a valid prefix.
func (c CIDR) IsValid() bool {
	return netip.Prefix(c).IsValid()
}

// String returns the string form of the CIDR prefix.
func (c CIDR) String() string {
	return netip.Prefix(c).String()
}

// MarshalText implements encoding.TextMarshaler.
func (c CIDR) MarshalText() ([]byte, error) {
	if !c.IsValid() {
		return []byte{}, nil
	}
	return []byte(netip.Prefix(c).String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (c *CIDR) UnmarshalText(text []byte) error {
	parsed, err := ParseCIDR(string(text))
	if err != nil {
		return err
	}
	*c = parsed
	return nil
}

// MarshalJSON implements json.Marshaler.
func (c CIDR) MarshalJSON() ([]byte, error) {
	if !c.IsValid() {
		return []byte("null"), nil
	}
	return json.Marshal(netip.Prefix(c).String())
}

// UnmarshalJSON implements json.Unmarshaler.
func (c *CIDR) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return fmt.Errorf("schema: invalid CIDR JSON: %w", err)
	}
	return c.UnmarshalText([]byte(s))
}

// JSONSchema returns the Draft 2020-12 schema for CIDR.
func (CIDR) JSONSchema() *jsonschema.Schema {
	return &jsonschema.Schema{
		Type:        "string",
		Description: "CIDR prefix (e.g. \"127.0.0.0/8\", \"::1/128\")",
	}
}

// CIDRList is a slice of CIDR prefixes with helper matching.
type CIDRList []CIDR

// Contains reports whether any CIDR in the list contains addr.
func (l CIDRList) Contains(addr netip.Addr) bool {
	for _, c := range l {
		if c.Contains(addr) {
			return true
		}
	}
	return false
}

// JSONSchema returns the Draft 2020-12 schema for CIDRList.
func (CIDRList) JSONSchema() *jsonschema.Schema {
	return &jsonschema.Schema{
		Type:        "array",
		Items:       (CIDR{}).JSONSchema(),
		Description: "List of CIDR prefixes",
	}
}

// SecretString holds sensitive configuration strings and redacts itself when formatted or logged.
type SecretString string

// Raw returns the plaintext secret string.
func (s SecretString) Raw() string {
	return string(s)
}

// String implements fmt.Stringer and always returns "[REDACTED]".
func (s SecretString) String() string {
	return "[REDACTED]"
}

// GoString implements fmt.GoStringer and always returns "[REDACTED]".
func (s SecretString) GoString() string {
	return "[REDACTED]"
}

// LogValue implements slog.LogValuer and always returns "[REDACTED]".
func (s SecretString) LogValue() slog.Value {
	return slog.StringValue("[REDACTED]")
}

// JSONSchema returns the Draft 2020-12 schema for SecretString.
func (SecretString) JSONSchema() *jsonschema.Schema {
	return &jsonschema.Schema{
		Type:        "string",
		Description: "Secret string value (redacted in logs)",
	}
}

// FilePath represents a configuration file path resolved relative to the top-level profile directory.
type FilePath string

// String returns the raw file path string.
func (f FilePath) String() string {
	return string(f)
}

// JSONSchema returns the Draft 2020-12 schema for FilePath.
func (FilePath) JSONSchema() *jsonschema.Schema {
	return &jsonschema.Schema{
		Type:        "string",
		Format:      "cwm-file-path",
		Description: "File path resolved relative to the top-level profile directory",
	}
}
