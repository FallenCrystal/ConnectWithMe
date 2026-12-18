package protocol

import (
	"encoding/json"
	"net/http"
	"strings"

	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
)

const redactedMarker = "[REDACTED]"

var sensitiveKeyTokens = []string{
	"private_key",
	"privkey",
	"priv_key",
	"secret",
	"password",
	"passwd",
	"token",
	"bearer",
	"authorization",
	"proxy-authorization",
	"cookie",
	"set-cookie",
	"api_key",
	"apikey",
	"x-api-key",
	"credential",
	"session_key",
	"cwmkey",
}

// defaultSafeClaims are standard transport claims forwarded to bridge decorators after redaction.
var defaultSafeClaims = []string{
	"transport.ws.http_headers",
	"transport.ws.host",
	"transport.ws.uri",
}

// IsSensitiveKey reports whether key names a sensitive secret, key, or auth header.
func IsSensitiveKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	if lower == "" {
		return false
	}
	for _, tok := range sensitiveKeyTokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

// RedactStringMap clones m and replaces values of sensitive keys with "[REDACTED]".
func RedactStringMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if IsSensitiveKey(k) {
			out[k] = redactedMarker
		} else {
			out[k] = v
		}
	}
	return out
}

// RedactMap recursively sanitizes a generic map for safe bridge export or logging.
func RedactMap(m map[string]any) map[string]any {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if IsSensitiveKey(k) {
			out[k] = redactedMarker
			continue
		}
		if sv, ok := sanitizeValue(v, 0); ok {
			out[k] = sv
		}
	}
	return out
}

// RedactHTTPHeaders converts http.Header to a plain map with sensitive headers redacted.
func RedactHTTPHeaders(h http.Header) map[string][]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string][]string, len(h))
	for k, vals := range h {
		if IsSensitiveKey(k) {
			out[k] = []string{redactedMarker}
			continue
		}
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[k] = cp
	}
	return out
}

func sanitizeValue(v any, depth int) (any, bool) {
	if v == nil || depth > 8 {
		return nil, false
	}
	switch x := v.(type) {
	case schema.SecretString:
		return redactedMarker, true
	case *schema.SecretString:
		if x == nil {
			return nil, false
		}
		return redactedMarker, true
	case http.Header:
		return RedactHTTPHeaders(x), true
	case map[string][]string:
		return RedactHTTPHeaders(http.Header(x)), true
	case map[string]string:
		return RedactStringMap(x), true
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if IsSensitiveKey(k) {
				out[k] = redactedMarker
				continue
			}
			if sv, ok := sanitizeValue(val, depth+1); ok {
				out[k] = sv
			}
		}
		return out, true
	case []any:
		out := make([]any, 0, len(x))
		for _, item := range x {
			if sv, ok := sanitizeValue(item, depth+1); ok {
				out = append(out, sv)
			}
		}
		return out, true
	case string, bool,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64,
		float32, float64, []string:
		return x, true
	default:
		// Only pass through JSON-serializable values; skip opaque runtime objects.
		raw, err := json.Marshal(x)
		if err != nil {
			return nil, false
		}
		var decoded any
		if err := json.Unmarshal(raw, &decoded); err != nil {
			return nil, false
		}
		return sanitizeValue(decoded, depth+1)
	}
}

// BuildLinkMetaDTO converts a model.LinkMeta into a strictly sanitized DTO.
// Only verified observations and non-sensitive whitelisted claims are exported.
func BuildLinkMetaDTO(meta *model.LinkMeta, extraClaimKeys []string) LinkMetaDTO {
	if meta == nil {
		return LinkMetaDTO{}
	}
	dir := "unknown"
	switch meta.Direction() {
	case model.DirectionInbound:
		dir = "inbound"
	case model.DirectionOutbound:
		dir = "outbound"
	}

	rawObs := meta.Observations()
	var obs []ObservedEndpointDTO
	for _, o := range rawObs {
		if !o.Verified {
			continue
		}
		obs = append(obs, ObservedEndpointDTO{
			Endpoint:       sanitizeEndpoint(o.Endpoint),
			Verified:       true,
			VerifierPlugin: o.VerifierPlugin,
			ObservedAt:     o.ObservedAt,
			Note:           o.Note,
		})
	}

	claims := make(map[string]any)
	collectClaim := func(k string) {
		if k == "" || IsSensitiveKey(k) {
			return
		}
		v, ok := meta.Claim(k)
		if !ok {
			return
		}
		if sv, ok := sanitizeValue(v, 0); ok {
			claims[k] = sv
		}
	}
	for _, k := range defaultSafeClaims {
		collectClaim(k)
	}
	for _, k := range extraClaimKeys {
		collectClaim(k)
	}
	if len(claims) == 0 {
		claims = nil
	}

	return LinkMetaDTO{
		LinkID:          uint64(meta.LinkID()),
		Direction:       dir,
		SourceID:        meta.SourceID(),
		CandidateID:     meta.CandidateID(),
		Local:           sanitizeEndpoint(meta.Local()),
		ImmediateRemote: sanitizeEndpoint(meta.ImmediateRemote()),
		EffectiveRemote: sanitizeEndpoint(meta.EffectiveRemote()),
		Observations:    obs,
		Capabilities:    meta.Capabilities(),
		Tags:            meta.Tags(),
		Claims:          claims,
	}
}

func sanitizeEndpoint(ep model.EndpointDesc) model.EndpointDesc {
	if len(ep.Attributes) == 0 {
		return ep
	}
	ep.Attributes = RedactStringMap(ep.Attributes)
	return ep
}
