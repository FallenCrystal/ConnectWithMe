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

type templateVars struct {
	Host     string
	Port     int
	Addr     string
	Protocol string
	Desc     model.ServiceDescriptor
}

// renderPayload renders either the text payload_template or binary payload_hex_template.
func renderPayload(cfg Config, vars templateVars) ([]byte, error) {
	if cfg.PayloadTemplate != "" {
		return []byte(renderTextTemplate(cfg.PayloadTemplate, vars)), nil
	}
	return renderHexTemplate(cfg.PayloadHexTemplate, vars)
}

func renderTextTemplate(tmpl string, vars templateVars) string {
	return substitutePlaceholders(tmpl, func(expr string) (string, error) {
		val := resolveTextExpr(expr, vars)
		return val, nil
	})
}

func renderHexTemplate(tmpl string, vars templateVars) ([]byte, error) {
	var substErr error
	rendered := substitutePlaceholders(tmpl, func(expr string) (string, error) {
		val, err := resolveHexExpr(expr, vars)
		if err != nil && substErr == nil {
			substErr = err
		}
		return val, err
	})
	if substErr != nil {
		return nil, substErr
	}
	cleaned := strings.Join(strings.Fields(rendered), "")
	if cleaned == "" {
		return nil, errors.New("rendered hex payload is empty")
	}
	b, err := hex.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("decode rendered hex payload: %w", err)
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
	_, err := renderHexTemplate(tmpl, sample)
	return err
}

func substitutePlaceholders(tmpl string, fn func(expr string) (string, error)) string {
	var b strings.Builder
	b.Grow(len(tmpl) + 32)
	i := 0
	for i < len(tmpl) {
		start := strings.Index(tmpl[i:], "{{")
		if start == -1 {
			b.WriteString(tmpl[i:])
			break
		}
		b.WriteString(tmpl[i : i+start])
		rest := tmpl[i+start+2:]
		end := strings.Index(rest, "}}")
		if end == -1 {
			b.WriteString(tmpl[i+start:])
			break
		}
		expr := strings.TrimSpace(rest[:end])
		val, err := fn(expr)
		if err == nil {
			b.WriteString(val)
		}
		i = i + start + 2 + end + 2
	}
	return b.String()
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
