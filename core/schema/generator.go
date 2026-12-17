package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/invopop/jsonschema"
	orderedmap "github.com/pb33f/ordered-map/v2"
	jv6 "github.com/santhosh-tekuri/jsonschema/v6"
)

// Draft202012Version is the JSON Schema Draft 2020-12 meta-schema URL.
const Draft202012Version = "https://json-schema.org/draft/2020-12/schema"

// AllCategories lists the nine fixed plugin slot categories in canonical order.
var AllCategories = []string{
	"outbound",
	"transport",
	"decorator",
	"auth",
	"discovery",
	"mux",
	"path",
	"codec",
	"service",
}

// ConnectorSchemaInput describes a candidate connector's configuration schemas
// without introducing a dependency on core/contract or core/registry.
type ConnectorSchemaInput struct {
	HandlerType  string
	DialSpec     any
	LocalOptions any
}

// PluginSchemaInput describes a registered plugin's configuration schemas
// without introducing a dependency on core/contract or core/registry.
type PluginSchemaInput struct {
	Type         string
	Category     string
	Summary      string
	ConfigSample any
	Connectors   []ConnectorSchemaInput
}

// SchemaBundle holds the three generated Draft 2020-12 JSON Schema variants.
type SchemaBundle struct {
	Strict   *jsonschema.Schema
	Editor   *jsonschema.Schema
	Template *jsonschema.Schema
}

// StrictJSON returns the indented JSON representation of the runtime strict schema.
func (b *SchemaBundle) StrictJSON() ([]byte, error) {
	return marshalIndentedSchema(b.Strict)
}

// EditorJSON returns the indented JSON representation of cwm.schema.json.
func (b *SchemaBundle) EditorJSON() ([]byte, error) {
	return marshalIndentedSchema(b.Editor)
}

// TemplateJSON returns the indented JSON representation of cwm.template.schema.json.
func (b *SchemaBundle) TemplateJSON() ([]byte, error) {
	return marshalIndentedSchema(b.Template)
}

func marshalIndentedSchema(s *jsonschema.Schema) ([]byte, error) {
	if s == nil {
		return nil, errors.New("schema: nil schema")
	}
	return json.MarshalIndent(s, "", "  ")
}

// CompileAndValidateDraft202012 compiles a generated schema using santhosh-tekuri/jsonschema/v6,
// verifying full compliance with the Draft 2020-12 meta-schema.
func CompileAndValidateDraft202012(s *jsonschema.Schema) (*jv6.Schema, error) {
	if s == nil {
		return nil, errors.New("schema: nil schema")
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, fmt.Errorf("schema: marshal schema: %w", err)
	}
	doc, err := jv6.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("schema: decode schema JSON: %w", err)
	}
	c := jv6.NewCompiler()
	c.DefaultDraft(jv6.Draft2020)
	const memURL = "mem://cwm/schema.json"
	if err := c.AddResource(memURL, doc); err != nil {
		return nil, fmt.Errorf("schema: add resource: %w", err)
	}
	compiled, err := c.Compile(memURL)
	if err != nil {
		return nil, fmt.Errorf("schema: compile Draft 2020-12 schema: %w", err)
	}
	return compiled, nil
}

// GenerateSchemas reflects rootSample and the provided plugin descriptors into
// the Strict, Editor (cwm.schema.json), and Template (cwm.template.schema.json)
// Draft 2020-12 JSON Schema variants.
func GenerateSchemas(rootSample any, plugins []PluginSchemaInput) (*SchemaBundle, error) {
	strict, err := GenerateStrictSchema(rootSample, plugins)
	if err != nil {
		return nil, err
	}
	editor, err := ToEditorVariant(strict)
	if err != nil {
		return nil, fmt.Errorf("schema: build editor variant: %w", err)
	}
	tmpl, err := ToTemplateVariant(editor)
	if err != nil {
		return nil, fmt.Errorf("schema: build template variant: %w", err)
	}
	return &SchemaBundle{
		Strict:   strict,
		Editor:   editor,
		Template: tmpl,
	}, nil
}

// GenerateStrictSchema builds the runtime strict Draft 2020-12 JSON Schema.
func GenerateStrictSchema(rootSample any, plugins []PluginSchemaInput) (*jsonschema.Schema, error) {
	if rootSample == nil {
		return nil, errors.New("schema: nil rootSample")
	}

	rootReflector := newReflector("")
	root := rootReflector.Reflect(rootSample)
	if root == nil {
		return nil, errors.New("schema: failed to reflect rootSample")
	}
	root.Version = Draft202012Version
	root.ID = ""
	if root.Definitions == nil {
		root.Definitions = jsonschema.Definitions{}
	}

	// Ensure all 6 common.* definitions exist in $defs even if unused by rootSample.
	ensureCommonDefs(root.Definitions)

	// Group plugins by category and sort deterministically.
	byCat := make(map[string][]PluginSchemaInput, len(AllCategories))
	for _, cat := range AllCategories {
		byCat[cat] = nil
	}

	var allConnectors []ConnectorSchemaInput
	seenConnectors := make(map[string]bool)

	sortedPlugins := slices.Clone(plugins)
	slices.SortFunc(sortedPlugins, func(a, b PluginSchemaInput) int {
		return strings.Compare(a.Type, b.Type)
	})

	for _, p := range sortedPlugins {
		if p.Type == "" || p.Category == "" {
			return nil, fmt.Errorf("schema: plugin input missing Type (%q) or Category (%q)", p.Type, p.Category)
		}
		if _, known := byCat[p.Category]; !known {
			return nil, fmt.Errorf("schema: unknown plugin category %q on %q", p.Category, p.Type)
		}
		byCat[p.Category] = append(byCat[p.Category], p)

		cfgSchema, err := reflectDefinitionSample(root.Definitions, p.Type, p.ConfigSample)
		if err != nil {
			return nil, fmt.Errorf("schema: reflect plugin %q config: %w", p.Type, err)
		}
		if p.Summary != "" && cfgSchema.Description == "" {
			cfgSchema.Description = p.Summary
		}
		root.Definitions["plugin."+p.Type] = cfgSchema

		for _, conn := range p.Connectors {
			if conn.HandlerType == "" {
				return nil, fmt.Errorf("schema: plugin %q has connector with empty HandlerType", p.Type)
			}
			if seenConnectors[conn.HandlerType] {
				return nil, fmt.Errorf("schema: duplicate connector HandlerType %q", conn.HandlerType)
			}
			seenConnectors[conn.HandlerType] = true
			allConnectors = append(allConnectors, conn)

			dialSchema, err := reflectDefinitionSample(root.Definitions, "dial."+conn.HandlerType, conn.DialSpec)
			if err != nil {
				return nil, fmt.Errorf("schema: reflect connector %q DialSpec: %w", conn.HandlerType, err)
			}
			root.Definitions["dialspec."+conn.HandlerType] = dialSchema

			localSchema, err := reflectDefinitionSample(root.Definitions, "local."+conn.HandlerType, conn.LocalOptions)
			if err != nil {
				return nil, fmt.Errorf("schema: reflect connector %q LocalOptions: %w", conn.HandlerType, err)
			}
			root.Definitions["localopts."+conn.HandlerType] = localSchema
		}
	}

	slices.SortFunc(allConnectors, func(a, b ConnectorSchemaInput) int {
		return strings.Compare(a.HandlerType, b.HandlerType)
	})

	// Build #/$defs/slot.<category> for all 9 categories.
	for _, cat := range AllCategories {
		root.Definitions["slot."+cat] = buildSlotSchema(cat, byCat[cat], root.Definitions)
	}

	// Attach candidate if/then discriminators to CandidateMount & DialProfile definitions if present.
	attachCandidateDiscriminators(root.Definitions, allConnectors)

	// Remove unused raw PluginEnvelope definition if all slots now point to #/$defs/slot.*.
	if !schemaReferencesDef(root, "PluginEnvelope") {
		delete(root.Definitions, "PluginEnvelope")
	}

	return root, nil
}

// GeneratePluginSchema builds a standalone JSON Schema document for a single plugin
// (used by `cwm schema dump --plugin <type>`).
func GeneratePluginSchema(p PluginSchemaInput) ([]byte, error) {
	if p.Type == "" {
		return nil, errors.New("schema: plugin Type is required")
	}
	defs := jsonschema.Definitions{}
	cfgSchema, err := reflectDefinitionSample(defs, p.Type, p.ConfigSample)
	if err != nil {
		return nil, fmt.Errorf("schema: reflect plugin %q config: %w", p.Type, err)
	}

	type connectorOut struct {
		HandlerType  string             `json:"handler_type"`
		DialSpec     *jsonschema.Schema `json:"dial_spec"`
		LocalOptions *jsonschema.Schema `json:"local_options"`
	}
	type pluginDoc struct {
		Schema      string                 `json:"$schema"`
		Type        string                 `json:"type"`
		Category    string                 `json:"category"`
		Summary     string                 `json:"summary,omitempty"`
		Config      *jsonschema.Schema     `json:"config"`
		Connectors  []connectorOut         `json:"connectors,omitempty"`
		Definitions jsonschema.Definitions `json:"$defs,omitempty"`
	}

	doc := pluginDoc{
		Schema:   Draft202012Version,
		Type:     p.Type,
		Category: p.Category,
		Summary:  p.Summary,
		Config:   cfgSchema,
	}

	for _, c := range p.Connectors {
		dialSchema, err := reflectDefinitionSample(defs, "dial."+c.HandlerType, c.DialSpec)
		if err != nil {
			return nil, fmt.Errorf("schema: reflect connector %q DialSpec: %w", c.HandlerType, err)
		}
		localSchema, err := reflectDefinitionSample(defs, "local."+c.HandlerType, c.LocalOptions)
		if err != nil {
			return nil, fmt.Errorf("schema: reflect connector %q LocalOptions: %w", c.HandlerType, err)
		}
		doc.Connectors = append(doc.Connectors, connectorOut{
			HandlerType:  c.HandlerType,
			DialSpec:     dialSchema,
			LocalOptions: localSchema,
		})
	}
	if len(defs) > 0 {
		doc.Definitions = defs
	}
	return json.MarshalIndent(doc, "", "  ")
}

func newReflector(nestedPrefix string) *jsonschema.Reflector {
	return &jsonschema.Reflector{
		RequiredFromJSONSchemaTags: true,
		ExpandedStruct:             true,
		Anonymous:                  true,
		Namer: func(t reflect.Type) string {
			if t.PkgPath() == "ConnectWithMe/core/schema" {
				switch t.Name() {
				case "Duration", "ByteSize", "CIDR", "CIDRList", "SecretString", "FilePath":
					return "common." + t.Name()
				}
			}
			if nestedPrefix != "" && t.Name() != "" {
				return sanitizeDefName(nestedPrefix + "." + t.Name())
			}
			return ""
		},
	}
}

func sanitizeDefName(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

func ensureCommonDefs(defs jsonschema.Definitions) {
	samples := []struct {
		name string
		val  any
	}{
		{"common.Duration", Duration(0)},
		{"common.ByteSize", ByteSize(0)},
		{"common.CIDR", CIDR{}},
		{"common.CIDRList", CIDRList(nil)},
		{"common.SecretString", SecretString("")},
		{"common.FilePath", FilePath("")},
	}
	r := newReflector("")
	for _, item := range samples {
		if _, exists := defs[item.name]; exists {
			continue
		}
		s := r.Reflect(item.val)
		if s != nil {
			s.Version = ""
			s.ID = ""
			s.Definitions = nil
			defs[item.name] = s
		}
	}
}

func reflectDefinitionSample(defs jsonschema.Definitions, prefix string, sample any) (*jsonschema.Schema, error) {
	if sample == nil {
		return &jsonschema.Schema{
			Type:                 "object",
			AdditionalProperties: jsonschema.FalseSchema,
		}, nil
	}
	rt := reflect.TypeOf(sample)
	for rt.Kind() == reflect.Pointer {
		rt = rt.Elem()
	}
	if rt.Kind() != reflect.Struct {
		return nil, fmt.Errorf("expected struct or pointer to struct, got %s", rt.Kind())
	}

	r := newReflector(prefix)
	s := r.Reflect(sample)
	if s == nil {
		return nil, errors.New("reflect returned nil schema")
	}

	for k, v := range s.Definitions {
		if _, exists := defs[k]; !exists {
			defs[k] = v
		}
	}
	s.Version = ""
	s.ID = ""
	s.Definitions = nil
	if s.Type == "" {
		s.Type = "object"
	}
	if s.Type == "object" && s.AdditionalProperties == nil {
		s.AdditionalProperties = jsonschema.FalseSchema
	}
	return s, nil
}

func buildSlotSchema(cat string, plugins []PluginSchemaInput, defs jsonschema.Definitions) *jsonschema.Schema {
	props := orderedmap.New[string, *jsonschema.Schema]()
	props.Set("id", &jsonschema.Schema{
		Type:        "string",
		Pattern:     `^[a-zA-Z0-9._-]{1,64}$`,
		Description: "Optional plugin instance identifier",
	})
	props.Set("enabled", &jsonschema.Schema{
		Type:        "boolean",
		Default:     true,
		Description: "Whether this plugin instance is enabled (default true)",
	})

	if len(plugins) > 0 {
		enumVals := make([]any, len(plugins))
		for i, p := range plugins {
			enumVals[i] = p.Type
		}
		props.Set("type", &jsonschema.Schema{
			Type:        "string",
			Enum:        enumVals,
			Description: fmt.Sprintf("Plugin type in category %q", cat),
		})
	} else {
		// Draft 2020-12 forbids "enum": []; emit pattern constraint instead.
		props.Set("type", &jsonschema.Schema{
			Type:        "string",
			Pattern:     fmt.Sprintf(`^%s\.[a-z][a-z0-9_]*$`, cat),
			Description: fmt.Sprintf("Plugin type in category %q", cat),
		})
	}

	props.Set("config", &jsonschema.Schema{
		Type:        "object",
		Description: "Plugin-specific configuration object",
	})

	slot := &jsonschema.Schema{
		Type:                 "object",
		AdditionalProperties: jsonschema.FalseSchema,
		Required:             []string{"type"},
		Properties:           props,
	}

	for _, p := range plugins {
		ifProps := orderedmap.New[string, *jsonschema.Schema]()
		ifProps.Set("type", &jsonschema.Schema{Const: p.Type})

		thenProps := orderedmap.New[string, *jsonschema.Schema]()
		thenProps.Set("config", &jsonschema.Schema{Ref: "#/$defs/plugin." + p.Type})

		thenSchema := &jsonschema.Schema{
			Properties: thenProps,
		}
		if cfgDef := defs["plugin."+p.Type]; cfgDef != nil && len(cfgDef.Required) > 0 {
			thenSchema.Required = []string{"config"}
		}

		slot.AllOf = append(slot.AllOf, &jsonschema.Schema{
			If: &jsonschema.Schema{
				Properties: ifProps,
				Required:   []string{"type"},
			},
			Then: thenSchema,
		})
	}

	return slot
}

func attachCandidateDiscriminators(defs jsonschema.Definitions, connectors []ConnectorSchemaInput) {
	if len(connectors) == 0 {
		return
	}
	if cand, ok := defs["CandidateMount"]; ok && cand != nil {
		for _, c := range connectors {
			ifProps := orderedmap.New[string, *jsonschema.Schema]()
			ifProps.Set("handler_type", &jsonschema.Schema{Const: c.HandlerType})

			thenProps := orderedmap.New[string, *jsonschema.Schema]()
			thenProps.Set("spec", &jsonschema.Schema{Ref: "#/$defs/dialspec." + c.HandlerType})
			thenProps.Set("local_options", &jsonschema.Schema{Ref: "#/$defs/localopts." + c.HandlerType})

			thenSchema := &jsonschema.Schema{
				Properties: thenProps,
			}
			if loDef := defs["localopts."+c.HandlerType]; loDef != nil && len(loDef.Required) > 0 {
				thenSchema.Required = []string{"local_options"}
			}

			cand.AllOf = append(cand.AllOf, &jsonschema.Schema{
				If: &jsonschema.Schema{
					Properties: ifProps,
					Required:   []string{"handler_type"},
				},
				Then: thenSchema,
			})
		}
	}

	if dp, ok := defs["DialProfile"]; ok && dp != nil {
		minOne := uint64(1)
		maxOne := uint64(1)
		for _, c := range connectors {
			ifProps := orderedmap.New[string, *jsonschema.Schema]()
			ifProps.Set("match_handler_types", &jsonschema.Schema{
				Type:     "array",
				MinItems: &minOne,
				MaxItems: &maxOne,
				Items:    &jsonschema.Schema{Const: c.HandlerType},
			})

			thenProps := orderedmap.New[string, *jsonschema.Schema]()
			thenProps.Set("local_options", &jsonschema.Schema{Ref: "#/$defs/localopts." + c.HandlerType})

			dp.AllOf = append(dp.AllOf, &jsonschema.Schema{
				If: &jsonschema.Schema{
					Properties: ifProps,
					Required:   []string{"match_handler_types"},
				},
				Then: &jsonschema.Schema{
					Properties: thenProps,
				},
			})
		}
	}
}

func schemaReferencesDef(root *jsonschema.Schema, defName string) bool {
	target := "#/$defs/" + defName
	found := false
	var walk func(s *jsonschema.Schema)
	walk = func(s *jsonschema.Schema) {
		if s == nil || found {
			return
		}
		if s.Ref == target {
			found = true
			return
		}
		for _, sub := range s.AllOf {
			walk(sub)
		}
		for _, sub := range s.AnyOf {
			walk(sub)
		}
		for _, sub := range s.OneOf {
			walk(sub)
		}
		walk(s.Not)
		walk(s.If)
		walk(s.Then)
		walk(s.Else)
		walk(s.Items)
		for _, sub := range s.PrefixItems {
			walk(sub)
		}
		walk(s.Contains)
		walk(s.AdditionalProperties)
		walk(s.PropertyNames)
		if s.Properties != nil {
			for pair := s.Properties.Oldest(); pair != nil; pair = pair.Next() {
				walk(pair.Value)
			}
		}
		for _, sub := range s.PatternProperties {
			walk(sub)
		}
		for _, sub := range s.DependentSchemas {
			walk(sub)
		}
	}
	walk(root)
	for name, def := range root.Definitions {
		if name == defName {
			continue
		}
		walk(def)
	}
	return found
}
