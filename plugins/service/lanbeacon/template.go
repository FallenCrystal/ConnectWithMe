package lanbeacon

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"ConnectWithMe/core/model"
)

// ErrBeaconPayloadTooLarge is returned when a rendered UDP beacon payload exceeds max_beacon_bytes.
var ErrBeaconPayloadTooLarge = errors.New("service.lan_beacon: rendered beacon payload exceeds max_beacon_bytes")

type templateVars struct {
	Host     string
	Port     int
	Addr     string
	Protocol string
	Desc     model.ServiceDescriptor
}

// renderPayload renders either the text payload_template or binary payload_hex_template,
// enforcing cfg.MaxBeaconBytes (capped at maxUDPPayloadBytes = 65507).
func renderPayload(cfg Config, vars templateVars) ([]byte, error) {
	maxBytes := cfg.MaxBeaconBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxBeaconBytes
	}
	if maxBytes > maxUDPPayloadBytes {
		maxBytes = maxUDPPayloadBytes
	}
	if cfg.PayloadTemplate != "" {
		s, err := renderTextTemplate(cfg.PayloadTemplate, vars, maxBytes)
		if err != nil {
			return nil, err
		}
		return []byte(s), nil
	}
	return renderHexTemplate(cfg.PayloadHexTemplate, vars, maxBytes)
}

func renderTextTemplate(tmpl string, vars templateVars, maxBytes int) (string, error) {
	return substitutePlaceholders(tmpl, maxBytes, func(expr string) (string, error) {
		return resolveTextExpr(expr, vars), nil
	})
}

func renderHexTemplate(tmpl string, vars templateVars, maxBytes int) ([]byte, error) {
	// Hex output is 2 hex chars per byte; allow whitespace padding inside template.
	maxChars := maxBytes*2 + len(tmpl)
	rendered, err := substitutePlaceholders(tmpl, maxChars, func(expr string) (string, error) {
		return resolveHexExpr(expr, vars)
	})
	if err != nil {
		return nil, err
	}
	cleaned := strings.Join(strings.Fields(rendered), "")
	if cleaned == "" {
		return nil, errors.New("rendered hex payload is empty")
	}
	if len(cleaned) > maxBytes*2 {
		return nil, ErrBeaconPayloadTooLarge
	}
	b, err := hex.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("decode rendered hex payload: %w", err)
	}
	if len(b) > maxBytes {
		return nil, ErrBeaconPayloadTooLarge
	}
	return b, nil
}

func validateHexTemplate(tmpl string) error {
	sample := templateVars{
		Host:     "127.0.0.1",
		Port:     12345,
		Addr:     "127.0.0.1:12345",
		Protocol: ProtocolTCP,
		Desc: model.ServiceDescriptor{
			ServiceID: "sample",
			OwnerNode: "n_sample",
			Kind:      "tcp.forward",
			Metadata:  map[string]any{"sample": "value"},
		},
	}
	_, err := renderHexTemplate(tmpl, sample, maxUDPPayloadBytes)
	return err
}

func substitutePlaceholders(tmpl string, maxLen int, fn func(expr string) (string, error)) (string, error) {
	var b strings.Builder
	initCap := len(tmpl) + 32
	if maxLen > 0 && initCap > maxLen {
		initCap = maxLen
	}
	b.Grow(initCap)

	writeBounded := func(s string) error {
		if maxLen > 0 && b.Len()+len(s) > maxLen {
			return ErrBeaconPayloadTooLarge
		}
		b.WriteString(s)
		return nil
	}

	i := 0
	for i < len(tmpl) {
		start := strings.Index(tmpl[i:], "{{")
		if start == -1 {
			if err := writeBounded(tmpl[i:]); err != nil {
				return "", err
			}
			break
		}
		if err := writeBounded(tmpl[i : i+start]); err != nil {
			return "", err
		}
		rest := tmpl[i+start+2:]
		end := strings.Index(rest, "}}")
		if end == -1 {
			if err := writeBounded(tmpl[i+start:]); err != nil {
				return "", err
			}
			break
		}
		expr := strings.TrimSpace(rest[:end])
		val, err := fn(expr)
		if err != nil {
			return "", err
		}
		if err := writeBounded(val); err != nil {
			return "", err
		}
		i = i + start + 2 + end + 2
	}
	return b.String(), nil
}

func resolveTextExpr(expr string, vars templateVars) string {
	switch expr {
	case "port":
		return strconv.Itoa(vars.Port)
	case "host":
		return vars.Host
	case "addr":
		return vars.Addr
	case "service_id":
		return string(vars.Desc.ServiceID)
	case "owner_node":
		return string(vars.Desc.OwnerNode)
	case "kind":
		return vars.Desc.Kind
	case "protocol":
		return vars.Protocol
	}
	if keyExpr, ok := strings.CutPrefix(expr, "meta."); ok {
		return resolveMetaExpr(keyExpr, vars.Desc.Metadata)
	}
	return ""
}

func resolveHexExpr(expr string, vars templateVars) (string, error) {
	switch expr {
	case "port_u16be":
		var buf [2]byte
		binary.BigEndian.PutUint16(buf[:], uint16(vars.Port))
		return hex.EncodeToString(buf[:]), nil
	case "port_u16le":
		var buf [2]byte
		binary.LittleEndian.PutUint16(buf[:], uint16(vars.Port))
		return hex.EncodeToString(buf[:]), nil
	case "port", "port_ascii_hex":
		return hex.EncodeToString([]byte(strconv.Itoa(vars.Port))), nil
	case "host_hex":
		return hex.EncodeToString([]byte(vars.Host)), nil
	case "addr_hex":
		return hex.EncodeToString([]byte(vars.Addr)), nil
	case "service_id_hex":
		return hex.EncodeToString([]byte(string(vars.Desc.ServiceID))), nil
	case "owner_node_hex":
		return hex.EncodeToString([]byte(string(vars.Desc.OwnerNode))), nil
	case "kind_hex":
		return hex.EncodeToString([]byte(vars.Desc.Kind)), nil
	case "protocol_hex":
		return hex.EncodeToString([]byte(vars.Protocol)), nil
	}
	if keyExpr, ok := strings.CutPrefix(expr, "meta_hex."); ok {
		val := resolveMetaExpr(keyExpr, vars.Desc.Metadata)
		return hex.EncodeToString([]byte(val)), nil
	}
	return "", fmt.Errorf("unknown hex template variable {{%s}}", expr)
}

func resolveMetaExpr(keyExpr string, metadata map[string]any) string {
	key, defVal, hasDefault := strings.Cut(keyExpr, ":-")
	if metadata != nil {
		if raw, exists := metadata[key]; exists && raw != nil {
			s := formatMetaValue(raw)
			if s != "" || !hasDefault {
				return s
			}
		}
	}
	if hasDefault {
		return defVal
	}
	return ""
}

func formatMetaValue(v any) string {
	switch val := v.(type) {
	case string:
		return val
	case int:
		return strconv.Itoa(val)
	case int64:
		return strconv.FormatInt(val, 10)
	case uint64:
		return strconv.FormatUint(val, 10)
	case float64:
		if !math.IsNaN(val) && !math.IsInf(val, 0) && val == math.Trunc(val) && val >= -9007199254740992 && val <= 9007199254740992 {
			return strconv.FormatInt(int64(val), 10)
		}
		return strconv.FormatFloat(val, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(val)
	default:
		return fmt.Sprint(v)
	}
}
