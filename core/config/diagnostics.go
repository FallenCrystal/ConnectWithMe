package config

import (
	"fmt"
	"slices"
	"strings"

	"ConnectWithMe/core/registry"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
)

func formatSchemaDiagnostics(
	verr *jsonschema.ValidationError,
	strictDoc map[string]any,
	root *trackedNode,
	reg *registry.Registry,
) ([]Diagnostic, []error) {
	var leaves []*jsonschema.ValidationError
	collectLeafValidationErrors(verr, &leaves)
	if len(leaves) == 0 {
		leaves = []*jsonschema.ValidationError{verr}
	}

	sentinels := []error{ErrSchemaViolation}
	hasUnknownPlugin := false
	diags := make([]Diagnostic, 0, len(leaves))
	seen := make(map[string]bool)

	for _, leaf := range leaves {
		ptrTokens := leaf.InstanceLocation
		ptr := formatJSONPointer(ptrTokens)
		orig := lookupOrigin(root, ptrTokens, false)
		msg := leafErrorString(leaf)

		switch ek := leaf.ErrorKind.(type) {
		case *kind.AdditionalProperties:
			allowed := allowedPropertiesAtSchemaURL(strictDoc, leaf.SchemaURL)
			for _, unknownProp := range ek.Properties {
				propTokens := append(slices.Clone(ptrTokens), unknownProp)
				propPtr := formatJSONPointer(propTokens)
				propOrig := lookupOrigin(root, propTokens, true)
				if propOrig.File == "" {
					propOrig = orig
				}
				m := fmt.Sprintf("property '%s' is not allowed", unknownProp)
				if suggestion, ok := suggestProperty(unknownProp, allowed); ok {
					m = fmt.Sprintf("property '%s' is not allowed (did you mean '%s'?)", unknownProp, suggestion)
				}
				key := fmt.Sprintf("%s|%d|%d|%s|%s", propOrig.File, propOrig.Line, propOrig.Column, propPtr, m)
				if !seen[key] {
					seen[key] = true
					diags = append(diags, Diagnostic{
						Stage:       StageJSONSchema,
						File:        propOrig.File,
						Line:        propOrig.Line,
						Column:      propOrig.Column,
						JSONPointer: propPtr,
						Message:     m,
					})
				}
			}
			continue

		case *kind.Enum:
			if len(ptrTokens) > 0 && ptrTokens[len(ptrTokens)-1] == "type" {
				if cat, ok := slotCategoryFromSchemaURL(leaf.SchemaURL); ok {
					if s, ok := ek.Got.(string); ok && reg != nil {
						if spec, exists := reg.Lookup(s); !exists {
							hasUnknownPlugin = true
							msg = fmt.Sprintf("unknown plugin type %q (not registered in this binary)", s)
						} else if string(spec.Category) != cat {
							sentinels = append(sentinels, ErrSlotCategory)
							msg = fmt.Sprintf("plugin %q has category %q, expected %q", s, spec.Category, cat)
						}
					}
				}
			}

		case *kind.Pattern:
			if len(ptrTokens) > 0 && ptrTokens[len(ptrTokens)-1] == "type" {
				if cat, ok := slotCategoryFromSchemaURL(leaf.SchemaURL); ok && reg != nil {
					s := ek.Got
					if spec, exists := reg.Lookup(s); !exists {
						hasUnknownPlugin = true
						msg = fmt.Sprintf("unknown or invalid plugin type %q", s)
					} else if string(spec.Category) != cat {
						sentinels = append(sentinels, ErrSlotCategory)
						msg = fmt.Sprintf("plugin %q has category %q, expected %q", s, spec.Category, cat)
					}
				}
			}
		}

		key := fmt.Sprintf("%s|%d|%d|%s|%s", orig.File, orig.Line, orig.Column, ptr, msg)
		if !seen[key] {
			seen[key] = true
			diags = append(diags, Diagnostic{
				Stage:       StageJSONSchema,
				File:        orig.File,
				Line:        orig.Line,
				Column:      orig.Column,
				JSONPointer: ptr,
				Message:     msg,
			})
		}
	}

	if hasUnknownPlugin {
		sentinels = append(sentinels, ErrUnknownPluginType)
	}
	return diags, sentinels
}

func leafErrorString(leaf *jsonschema.ValidationError) string {
	if leaf == nil {
		return ""
	}
	if leaf.ErrorKind != nil {
		single := &jsonschema.ValidationError{
			SchemaURL:        leaf.SchemaURL,
			InstanceLocation: leaf.InstanceLocation,
			ErrorKind:        leaf.ErrorKind,
		}
		if out := single.BasicOutput(); out != nil && out.Error != nil {
			return out.Error.String()
		}
	}
	return leaf.Error()
}

func slotCategoryFromSchemaURL(schemaURL string) (string, bool) {
	const marker = "#/$defs/slot."
	idx := strings.Index(schemaURL, marker)
	if idx == -1 {
		return "", false
	}
	rest := schemaURL[idx+len(marker):]
	if slash := strings.IndexByte(rest, '/'); slash != -1 {
		rest = rest[:slash]
	}
	if rest == "" {
		return "", false
	}
	return rest, true
}

func collectLeafValidationErrors(err *jsonschema.ValidationError, out *[]*jsonschema.ValidationError) {
	if err == nil {
		return
	}
	if len(err.Causes) == 0 {
		*out = append(*out, err)
		return
	}
	// For oneOf/anyOf where every branch failed, prefer specific sub-errors if there are non-wrapper causes,
	// or collect recursively while skipping pure Reference/Schema/Group/AllOf wrappers.
	for _, c := range err.Causes {
		collectLeafValidationErrors(c, out)
	}
}

func formatJSONPointer(tokens []string) string {
	if len(tokens) == 0 {
		return ""
	}
	var b strings.Builder
	for _, t := range tokens {
		b.WriteByte('/')
		t = strings.ReplaceAll(t, "~", "~0")
		t = strings.ReplaceAll(t, "/", "~1")
		b.WriteString(t)
	}
	return b.String()
}

func unescapeJSONPointerToken(t string) string {
	t = strings.ReplaceAll(t, "~1", "/")
	t = strings.ReplaceAll(t, "~0", "~")
	return t
}

func allowedPropertiesAtSchemaURL(doc map[string]any, schemaURL string) []string {
	if doc == nil {
		return nil
	}
	frag := ""
	if idx := strings.IndexByte(schemaURL, '#'); idx != -1 {
		frag = schemaURL[idx+1:]
	}
	node := any(doc)
	if frag != "" && frag != "/" {
		parts := strings.Split(strings.TrimPrefix(frag, "/"), "/")
		for _, rawTok := range parts {
			tok := unescapeJSONPointerToken(rawTok)
			switch cur := node.(type) {
			case map[string]any:
				next, ok := cur[tok]
				if !ok {
					return nil
				}
				node = next
			case []any:
				idx := parseArrayIdx(tok)
				if idx < 0 || idx >= len(cur) {
					return nil
				}
				node = cur[idx]
			default:
				return nil
			}
		}
	}
	m, ok := node.(map[string]any)
	if !ok {
		return nil
	}
	var allowed []string
	if props, ok := m["properties"].(map[string]any); ok {
		for k := range props {
			allowed = append(allowed, k)
		}
	}
	if allOf, ok := m["allOf"].([]any); ok {
		for _, sub := range allOf {
			if sm, ok := sub.(map[string]any); ok {
				if thenMap, ok := sm["then"].(map[string]any); ok {
					if props, ok := thenMap["properties"].(map[string]any); ok {
						for k := range props {
							allowed = append(allowed, k)
						}
					}
				}
			}
		}
	}
	slices.Sort(allowed)
	return slices.Compact(allowed)
}

func parseArrayIdx(s string) int {
	if s == "" {
		return -1
	}
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return -1
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func suggestProperty(unknown string, allowed []string) (string, bool) {
	if len(allowed) == 0 {
		return "", false
	}
	best := ""
	bestDist := 1 << 30
	uLower := strings.ToLower(unknown)
	for _, cand := range allowed {
		d := levenshtein(uLower, strings.ToLower(cand))
		if d < bestDist {
			bestDist = d
			best = cand
		}
	}
	maxDist := len(unknown) / 2
	if maxDist < 2 {
		maxDist = 2
	}
	if maxDist > 4 {
		maxDist = 4
	}
	if best != "" && bestDist <= maxDist {
		return best, true
	}
	return "", false
}

func levenshtein(a, b string) int {
	ra := []rune(a)
	rb := []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	prev := make([]int, lb+1)
	curr := make([]int, lb+1)
	for j := 0; j <= lb; j++ {
		prev[j] = j
	}
	for i := 1; i <= la; i++ {
		curr[0] = i
		for j := 1; j <= lb; j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			del := prev[j] + 1
			ins := curr[j-1] + 1
			sub := prev[j-1] + cost
			m := del
			if ins < m {
				m = ins
			}
			if sub < m {
				m = sub
			}
			curr[j] = m
		}
		prev, curr = curr, prev
	}
	return prev[lb]
}
