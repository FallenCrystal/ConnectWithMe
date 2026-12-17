package schema

import (
	"encoding/json"
	"errors"

	"github.com/invopop/jsonschema"
)

const (
	// PlaceholderPattern matches a standalone ${param.x}, ${env.X}, or ${env.X:-def} placeholder.
	PlaceholderPattern = `^\$\{(param|env)\.[A-Za-z0-9_]+(:-[^}]*)?\}$`
	// EmbeddedPlaceholderPattern matches a string containing at least one ${param.x} or ${env.X} placeholder.
	EmbeddedPlaceholderPattern = `\$\{(param|env)\.[A-Za-z0-9_]+(:-[^}]*)?\}`
)

func cloneSchema(s *jsonschema.Schema) (*jsonschema.Schema, error) {
	if s == nil {
		return nil, errors.New("schema: nil schema")
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	var out jsonschema.Schema
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ToEditorVariant transforms a strict schema into the Editor variant (cwm.schema.json),
// allowing ${param.*} and ${env.*} placeholders on non-string scalars, common types,
// and constrained strings.
func ToEditorVariant(strict *jsonschema.Schema) (*jsonschema.Schema, error) {
	ed, err := cloneSchema(strict)
	if err != nil {
		return nil, err
	}

	// Wrap common.* definitions directly so every $ref to common.* inherits placeholder support.
	for name, def := range ed.Definitions {
		switch name {
		case "common.Duration", "common.ByteSize", "common.CIDR", "common.SecretString":
			ed.Definitions[name] = wrapWithPlaceholder(def, false)
		case "common.FilePath":
			ed.Definitions[name] = wrapWithPlaceholder(def, true)
		case "ParamDecl":
			// Param declarations themselves define parameter schemas and are not interpolated.
			continue
		default:
			isSlot := len(name) > len("slot.") && name[:5] == "slot."
			rewriteSchemaForEditor(def, isSlot, false)
		}
	}

	rewriteSchemaForEditor(ed, false, true)
	return ed, nil
}

// ToTemplateVariant transforms an Editor schema into the Template variant
// (cwm.template.schema.json) by recursively removing "required" constraints
// outside conditional "if" clauses so partial configuration fragments validate cleanly.
func ToTemplateVariant(editor *jsonschema.Schema) (*jsonschema.Schema, error) {
	tmpl, err := cloneSchema(editor)
	if err != nil {
		return nil, err
	}
	stripRequired(tmpl, false)
	for _, def := range tmpl.Definitions {
		stripRequired(def, false)
	}
	return tmpl, nil
}

func isBooleanSchema(s *jsonschema.Schema) bool {
	if s == nil {
		return false
	}
	if s == jsonschema.TrueSchema || s == jsonschema.FalseSchema {
		return true
	}
	// Cloned boolean schemas have distinct pointers; MarshalJSON returns "true" or "false".
	if s.Type == "" && s.Ref == "" && s.Properties == nil && len(s.AllOf) == 0 && len(s.AnyOf) == 0 && len(s.OneOf) == 0 {
		b, err := json.Marshal(s)
		return err == nil && (string(b) == "true" || string(b) == "false")
	}
	return false
}

func rewriteSchemaForEditor(s *jsonschema.Schema, isSlot bool, isRoot bool) {
	if s == nil || isBooleanSchema(s) {
		return
	}

	if s.Properties != nil {
		for pair := s.Properties.Oldest(); pair != nil; pair = pair.Next() {
			propName := pair.Key
			propSchema := pair.Value
			if propSchema == nil || isBooleanSchema(propSchema) {
				continue
			}
			// Keep structural discriminator / meta fields strict in Editor schema.
			if isSlot && propName == "type" {
				continue
			}
			if isRoot && (propName == "$schema" || propName == "schema_version" || propName == "kind" || propName == "params") {
				continue
			}
			pair.Value = transformNodeForEditor(propSchema)
		}
	}

	if s.AdditionalProperties != nil && !isBooleanSchema(s.AdditionalProperties) {
		s.AdditionalProperties = transformNodeForEditor(s.AdditionalProperties)
	}
	if s.Items != nil && !isBooleanSchema(s.Items) {
		s.Items = transformNodeForEditor(s.Items)
	}
	for i, sub := range s.PrefixItems {
		s.PrefixItems[i] = transformNodeForEditor(sub)
	}
	for i, sub := range s.AllOf {
		// Never mutate "if" predicates; only transform "then" / "else" and non-conditional subschemas.
		if sub == nil || isBooleanSchema(sub) {
			continue
		}
		if sub.If != nil {
			rewriteSchemaForEditor(sub.Then, false, false)
			rewriteSchemaForEditor(sub.Else, false, false)
		} else {
			s.AllOf[i] = transformNodeForEditor(sub)
		}
	}
	for i, sub := range s.AnyOf {
		s.AnyOf[i] = transformNodeForEditor(sub)
	}
	for i, sub := range s.OneOf {
		s.OneOf[i] = transformNodeForEditor(sub)
	}
	for k, sub := range s.PatternProperties {
		s.PatternProperties[k] = transformNodeForEditor(sub)
	}
	for _, sub := range s.DependentSchemas {
		rewriteSchemaForEditor(sub, false, false)
	}
	if s.Then != nil {
		rewriteSchemaForEditor(s.Then, false, false)
	}
	if s.Else != nil {
		rewriteSchemaForEditor(s.Else, false, false)
	}
}

func transformNodeForEditor(s *jsonschema.Schema) *jsonschema.Schema {
	if s == nil || isBooleanSchema(s) {
		return s
	}
	if s.Const != nil || s.Ref != "" {
		// $ref targets (like common.*) are wrapped at their $defs entry if applicable.
		return s
	}

	// Recurse into composite schemas first.
	rewriteSchemaForEditor(s, false, false)

	switch s.Type {
	case "integer", "number", "boolean":
		return wrapWithPlaceholder(s, false)
	case "string":
		if s.Pattern != "" || s.Format != "" {
			return wrapWithPlaceholder(s, true)
		}
		if len(s.Enum) > 0 {
			return wrapWithPlaceholder(s, false)
		}
	}

	if len(s.OneOf) > 0 && s.Type == "" && s.Properties == nil {
		allScalar := true
		for _, sub := range s.OneOf {
			if sub == nil || (sub.Type != "string" && sub.Type != "integer" && sub.Type != "number" && sub.Type != "boolean") {
				allScalar = false
				break
			}
		}
		if allScalar {
			return wrapWithPlaceholder(s, false)
		}
	}

	return s
}

func wrapWithPlaceholder(s *jsonschema.Schema, allowEmbedded bool) *jsonschema.Schema {
	if s == nil {
		return nil
	}
	pattern := PlaceholderPattern
	if allowEmbedded {
		pattern = EmbeddedPlaceholderPattern
	}

	// Avoid double-wrapping if already wrapped with placeholder AnyOf.
	if len(s.AnyOf) == 2 && s.AnyOf[1] != nil && s.AnyOf[1].Type == "string" &&
		(s.AnyOf[1].Pattern == PlaceholderPattern || s.AnyOf[1].Pattern == EmbeddedPlaceholderPattern) {
		return s
	}

	desc := s.Description
	def := s.Default
	inner := *s
	inner.Description = ""
	inner.Default = nil

	return &jsonschema.Schema{
		Description: desc,
		Default:     def,
		AnyOf: []*jsonschema.Schema{
			&inner,
			{
				Type:    "string",
				Pattern: pattern,
			},
		},
	}
}

func stripRequired(s *jsonschema.Schema, inIf bool) {
	if s == nil || isBooleanSchema(s) {
		return
	}
	if !inIf {
		s.Required = nil
	}
	if s.Properties != nil {
		for pair := s.Properties.Oldest(); pair != nil; pair = pair.Next() {
			stripRequired(pair.Value, inIf)
		}
	}
	if s.AdditionalProperties != nil {
		stripRequired(s.AdditionalProperties, inIf)
	}
	if s.Items != nil {
		stripRequired(s.Items, inIf)
	}
	for _, sub := range s.PrefixItems {
		stripRequired(sub, inIf)
	}
	for _, sub := range s.AllOf {
		stripRequired(sub, inIf)
	}
	for _, sub := range s.AnyOf {
		stripRequired(sub, inIf)
	}
	for _, sub := range s.OneOf {
		stripRequired(sub, inIf)
	}
	stripRequired(s.Not, inIf)
	stripRequired(s.If, true)
	stripRequired(s.Then, inIf)
	stripRequired(s.Else, inIf)
	for _, sub := range s.PatternProperties {
		stripRequired(sub, inIf)
	}
	for _, sub := range s.DependentSchemas {
		stripRequired(sub, inIf)
	}
}
