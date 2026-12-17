package schema_test

import (
	"encoding/json"
	"math"
	"testing"

	"ConnectWithMe/core/schema"
)

func TestChallenger_DurationBoundaries(t *testing.T) {
	validCases := []struct {
		raw  string
		want string
	}{
		{`"0"`, "0s"},
		{`"0s"`, "0s"},
		{`0`, "0s"},
		{`"500ms"`, "500ms"},
		{`"1m30s"`, "1m30s"},
		{`9223372036854`, "2562047h47m16.854s"}, // max int64 ms without overflow
	}
	for _, tc := range validCases {
		var d schema.Duration
		if err := json.Unmarshal([]byte(tc.raw), &d); err != nil {
			t.Fatalf("Duration(%s) unexpected error: %v", tc.raw, err)
		}
		if d.String() != tc.want {
			t.Fatalf("Duration(%s) = %s, want %s", tc.raw, d.String(), tc.want)
		}
	}

	invalidCases := []string{
		`"-1ms"`,
		`-1`,
		`1.5`,
		`9223372036855`, // overflows time.Duration in ms
		`"9223372036854775808ns"`,
		`"5d"`,
		`""`,
		`"abc"`,
		`true`,
	}
	for _, raw := range invalidCases {
		var d schema.Duration
		if err := json.Unmarshal([]byte(raw), &d); err == nil {
			t.Fatalf("Duration(%s) expected error, got %v", raw, d)
		}
	}
}

func TestChallenger_ByteSizeBoundaries(t *testing.T) {
	validCases := []struct {
		raw  string
		want int64
	}{
		{`"0B"`, 0},
		{`0`, 0},
		{`"1200B"`, 1200},
		{`"64KiB"`, 64 * 1024},
		{`"10KB"`, 10 * 1000},
		{`"1GiB"`, 1024 * 1024 * 1024},
		{`"9223372036854775807B"`, math.MaxInt64},
	}
	for _, tc := range validCases {
		var b schema.ByteSize
		if err := json.Unmarshal([]byte(tc.raw), &b); err != nil {
			t.Fatalf("ByteSize(%s) unexpected error: %v", tc.raw, err)
		}
		if b.Int64() != tc.want {
			t.Fatalf("ByteSize(%s) = %d, want %d", tc.raw, b.Int64(), tc.want)
		}
	}

	invalidCases := []string{
		`"-1B"`,
		`-1`,
		`1.5`,
		`"9223372036854775808B"`,     // integer 2^63 overflow
		`"8388608.0TiB"`,            // float 2^63 overflow (float64(MaxInt64) == 2^63!)
		`"9223372036854775808.0B"`,  // float 2^63 overflow
		`"8589934592.0GiB"`,         // float 2^63 overflow
		`"10XB"`,                    // invalid unit
		`"10"`,                      // missing unit
		`""`,
		`9223372036854775808`, // JSON integer > MaxInt64
	}
	for _, raw := range invalidCases {
		var b schema.ByteSize
		if err := json.Unmarshal([]byte(raw), &b); err == nil {
			t.Fatalf("ByteSize(%s) expected error, got %d (%s)", raw, b.Int64(), b.String())
		}
	}
}

func TestChallenger_CIDRBoundaries(t *testing.T) {
	validCases := []string{
		`"0.0.0.0/0"`,
		`"::/0"`,
		`"127.0.0.1/32"`,
		`"::1/128"`,
	}
	for _, raw := range validCases {
		var c schema.CIDR
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			t.Fatalf("CIDR(%s) unexpected error: %v", raw, err)
		}
		if !c.IsValid() {
			t.Fatalf("CIDR(%s) invalid prefix", raw)
		}
	}

	invalidCases := []string{
		`"127.0.0.1"`,
		`"127.0.0.1/33"`,
		`"::1/129"`,
		`"127.0.0.1/-1"`,
		`""`,
		`"not-a-cidr"`,
		`123`,
	}
	for _, raw := range invalidCases {
		var c schema.CIDR
		if err := json.Unmarshal([]byte(raw), &c); err == nil {
			t.Fatalf("CIDR(%s) expected error, got %v", raw, c)
		}
	}
}
