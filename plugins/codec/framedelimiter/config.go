package framedelimiter

import "fmt"

const (
	FramingLineLF   = "line_lf"
	FramingU16BELen = "u16be_len"
	FramingU32BELen = "u32be_len"

	DefaultMaxFrameBytes = 32768
	MinMaxFrameBytes     = 64
	MaxMaxFrameBytes     = 1048576
)

// Config configures codec.frame_delimiter (05 §7.2).
type Config struct {
	ExternalFraming string `json:"external_framing" jsonschema:"required,enum=line_lf,enum=u16be_len,enum=u32be_len,description=External byte-stream framing format (line_lf, u16be_len, or u32be_len)"`
	MaxFrameBytes   int    `json:"max_frame_bytes,omitempty" jsonschema:"default=32768,minimum=64,maximum=1048576,description=Maximum single frame payload size in bytes"`
}

// NewConfig returns a Config initialized with 05 §0.1 defaults.
func NewConfig() *Config {
	return &Config{
		MaxFrameBytes: DefaultMaxFrameBytes,
	}
}

// Validate checks framing mode and frame size bounds.
func (c *Config) Validate() error {
	switch c.ExternalFraming {
	case FramingLineLF, FramingU16BELen, FramingU32BELen:
	default:
		return fmt.Errorf("codec.frame_delimiter: external_framing must be one of %q, %q, %q (got %q)", FramingLineLF, FramingU16BELen, FramingU32BELen, c.ExternalFraming)
	}
	if c.MaxFrameBytes < MinMaxFrameBytes || c.MaxFrameBytes > MaxMaxFrameBytes {
		return fmt.Errorf("codec.frame_delimiter: max_frame_bytes must be between %d and %d (got %d)", MinMaxFrameBytes, MaxMaxFrameBytes, c.MaxFrameBytes)
	}
	return nil
}
