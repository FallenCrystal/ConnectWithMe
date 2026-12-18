package events

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"strings"
)

// RedactedValue is the placeholder substituted for redacted secret values.
const RedactedValue = "[REDACTED]"

const maxMapScrubDepth = 16

var safeKeyAllowlist = map[string]struct{}{
	"public_key": {},
	"pub_key":    {},
	"pubkey":     {},
	"key_file":   {},
	"key_path":   {},
	"cert_file":  {},
	"cert_path":  {},
}

var sensitiveKeySubstrings = []string{
	"private_key",
	"priv_key",
	"privatekey",
	"privkey",
	"password",
	"passwd",
	"secret",
	"token",
	"authorization",
	"bearer",
	"api_key",
	"apikey",
	"credential",
}

func isSensitiveKey(key string) bool {
	norm := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(key)), "-", "_")
	if norm == "" {
		return false
	}
	if _, safe := safeKeyAllowlist[norm]; safe {
		return false
	}
	for _, sub := range sensitiveKeySubstrings {
		if strings.Contains(norm, sub) {
			return true
		}
	}
	return false
}

func isSensitiveMapKey(key string) bool {
	if isSensitiveKey(key) {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "cookie", "set-cookie", "proxy-authorization":
		return true
	default:
		return false
	}
}

type redactingHandler struct {
	next      slog.Handler
	redactAll bool
}

// NewRedactingHandler wraps next and scrubs sensitive attribute keys, nested groups,
// string-keyed maps (including http.Header), and slog.LogValuer secrets (such as
// schema.SecretString) to "[REDACTED]", while preserving explicitly allowlisted keys
// (public_key, key_file, key_path).
func NewRedactingHandler(next slog.Handler) slog.Handler {
	if next == nil {
		next = slog.DiscardHandler
	}
	return &redactingHandler{next: next}
}

func (h *redactingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *redactingHandler) Handle(ctx context.Context, r slog.Record) error {
	clean := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	r.Attrs(func(a slog.Attr) bool {
		clean.AddAttrs(scrubAttr(a, h.redactAll))
		return true
	})
	return h.next.Handle(ctx, clean)
}

func (h *redactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	clean := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		clean[i] = scrubAttr(a, h.redactAll)
	}
	return &redactingHandler{
		next:      h.next.WithAttrs(clean),
		redactAll: h.redactAll,
	}
}

func (h *redactingHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	return &redactingHandler{
		next:      h.next.WithGroup(name),
		redactAll: h.redactAll || isSensitiveKey(name),
	}
}

func scrubAttr(a slog.Attr, redactAll bool) slog.Attr {
	if a.Equal(slog.Attr{}) {
		return a
	}

	val := a.Value.Resolve()
	sensitive := redactAll || isSensitiveKey(a.Key)

	if val.Kind() == slog.KindGroup {
		children := val.Group()
		cleaned := make([]slog.Attr, len(children))
		for i, c := range children {
			cleaned[i] = scrubAttr(c, sensitive)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(cleaned...)}
	}

	if sensitive {
		return slog.Attr{Key: a.Key, Value: slog.StringValue(RedactedValue)}
	}

	if val.Kind() == slog.KindAny {
		if scrubbed, changed := scrubAnyValue(val.Any(), 0); changed {
			return slog.Attr{Key: a.Key, Value: slog.AnyValue(scrubbed)}
		}
	}

	return slog.Attr{Key: a.Key, Value: val}
}

func scrubAnyValue(v any, depth int) (any, bool) {
	if v == nil || depth >= maxMapScrubDepth {
		return v, false
	}

	// Fast paths for common Go map types without reflection.
	switch m := v.(type) {
	case map[string]string:
		var out map[string]string
		for k := range m {
			if isSensitiveMapKey(k) {
				if out == nil {
					out = make(map[string]string, len(m))
					for ck, cv := range m {
						out[ck] = cv
					}
				}
				out[k] = RedactedValue
			}
		}
		if out != nil {
			return out, true
		}
		return v, false

	case map[string][]string:
		var out map[string][]string
		for k, vals := range m {
			if isSensitiveMapKey(k) {
				if out == nil {
					out = make(map[string][]string, len(m))
					for ck, cv := range m {
						cp := make([]string, len(cv))
						copy(cp, cv)
						out[ck] = cp
					}
				}
				redacted := make([]string, len(vals))
				for i := range redacted {
					redacted[i] = RedactedValue
				}
				out[k] = redacted
			}
		}
		if out != nil {
			return out, true
		}
		return v, false

	case map[string]any:
		var out map[string]any
		ensureClone := func() {
			if out == nil {
				out = make(map[string]any, len(m))
				for ck, cv := range m {
					out[ck] = cv
				}
			}
		}
		for k, mv := range m {
			if isSensitiveMapKey(k) {
				ensureClone()
				out[k] = RedactedValue
				continue
			}
			if sub, changed := scrubAnyValue(mv, depth+1); changed {
				ensureClone()
				out[k] = sub
			}
		}
		if out != nil {
			return out, true
		}
		return v, false
	}

	// Handle named string-keyed map types (such as http.Header without importing net/http).
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Map || rv.IsNil() || rv.Type().Key().Kind() != reflect.String {
		return v, false
	}
	elemKind := rv.Type().Elem().Kind()
	iter := rv.MapRange()
	var cloned reflect.Value
	cloneMap := func() {
		if !cloned.IsValid() {
			cloned = reflect.MakeMapWithSize(rv.Type(), rv.Len())
			copyIter := rv.MapRange()
			for copyIter.Next() {
				cloned.SetMapIndex(copyIter.Key(), copyIter.Value())
			}
		}
	}
	for iter.Next() {
		keyStr := iter.Key().String()
		val := iter.Value()
		if isSensitiveMapKey(keyStr) {
			switch elemKind {
			case reflect.String:
				cloneMap()
				cloned.SetMapIndex(iter.Key(), reflect.ValueOf(RedactedValue).Convert(rv.Type().Elem()))
			case reflect.Slice:
				if rv.Type().Elem().Elem().Kind() == reflect.String {
					cloneMap()
					n := val.Len()
					redSlice := reflect.MakeSlice(rv.Type().Elem(), n, n)
					redVal := reflect.ValueOf(RedactedValue).Convert(rv.Type().Elem().Elem())
					for i := 0; i < n; i++ {
						redSlice.Index(i).Set(redVal)
					}
					cloned.SetMapIndex(iter.Key(), redSlice)
				}
			case reflect.Interface:
				cloneMap()
				cloned.SetMapIndex(iter.Key(), reflect.ValueOf(RedactedValue))
			}
			continue
		}
		if elemKind == reflect.Interface && !val.IsNil() {
			if sub, changed := scrubAnyValue(val.Interface(), depth+1); changed {
				cloneMap()
				cloned.SetMapIndex(iter.Key(), reflect.ValueOf(sub))
			}
		}
	}
	if cloned.IsValid() {
		return cloned.Interface(), true
	}
	return v, false
}

type fanoutHandler struct {
	handlers []slog.Handler
}

// NewFanoutHandler dispatches log records to all non-nil handlers whose level enables the record.
func NewFanoutHandler(handlers ...slog.Handler) slog.Handler {
	list := make([]slog.Handler, 0, len(handlers))
	for _, h := range handlers {
		if h != nil {
			list = append(list, h)
		}
	}
	return &fanoutHandler{handlers: list}
}

func (f *fanoutHandler) Enabled(ctx context.Context, level slog.Level) bool {
	for _, h := range f.handlers {
		if h.Enabled(ctx, level) {
			return true
		}
	}
	return false
}

func (f *fanoutHandler) Handle(ctx context.Context, r slog.Record) error {
	var errs []error
	for _, h := range f.handlers {
		if h.Enabled(ctx, r.Level) {
			if err := h.Handle(ctx, r.Clone()); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func (f *fanoutHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return f
	}
	next := make([]slog.Handler, len(f.handlers))
	for i, h := range f.handlers {
		next[i] = h.WithAttrs(attrs)
	}
	return &fanoutHandler{handlers: next}
}

func (f *fanoutHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return f
	}
	next := make([]slog.Handler, len(f.handlers))
	for i, h := range f.handlers {
		next[i] = h.WithGroup(name)
	}
	return &fanoutHandler{handlers: next}
}
