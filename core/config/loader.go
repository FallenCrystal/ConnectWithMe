package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
	jv6 "github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/tailscale/hujson"
)

// LoadOptions configures the 7-stage deterministic configuration loader.
type LoadOptions struct {
	ProfilePath    string
	Params         map[string]string
	ParamFile      string
	EnvLookup      func(string) (string, bool)
	BuiltinFS      fs.FS
	Registry       *registry.Registry
	CheckPrivilege func() bool
}

// BuildSchemaBundle adapts all registered plugins in reg into schema.PluginSchemaInput
// and generates the Strict, Editor (cwm.schema.json), and Template (cwm.template.schema.json)
// Draft 2020-12 JSON Schema variants.
func BuildSchemaBundle(reg *registry.Registry) (*schema.SchemaBundle, error) {
	if reg == nil {
		reg = registry.Default()
	}
	specs := reg.All()
	inputs := make([]schema.PluginSchemaInput, 0, len(specs))
	for _, spec := range specs {
		inputs = append(inputs, adaptPluginSpec(spec))
	}
	return schema.GenerateSchemas(&RootConfig{}, inputs)
}

// BuildPluginSchema builds a standalone JSON Schema document for a single registered plugin.
func BuildPluginSchema(reg *registry.Registry, pluginType string) ([]byte, error) {
	if reg == nil {
		reg = registry.Default()
	}
	spec, ok := reg.Lookup(pluginType)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownPluginType, pluginType)
	}
	return schema.GeneratePluginSchema(adaptPluginSpec(spec))
}

func adaptPluginSpec(spec contract.PluginSpec) schema.PluginSchemaInput {
	var cfgSample any
	if spec.NewConfig != nil {
		cfgSample = spec.NewConfig()
	}
	conns := make([]schema.ConnectorSchemaInput, 0, len(spec.Connectors))
	for _, c := range spec.Connectors {
		var ds, lo any
		if c.NewDialSpec != nil {
			ds = c.NewDialSpec()
		}
		if c.NewLocalOptions != nil {
			lo = c.NewLocalOptions()
		}
		conns = append(conns, schema.ConnectorSchemaInput{
			HandlerType:  c.HandlerType,
			DialSpec:     ds,
			LocalOptions: lo,
		})
	}
	return schema.PluginSchemaInput{
		Type:         spec.Type,
		Category:     string(spec.Category),
		Summary:      spec.Summary,
		ConfigSample: cfgSample,
		Connectors:   conns,
	}
}

// Load runs the 7-stage deterministic configuration loading pipeline per 02 §4.
func Load(opts LoadOptions) (*LoadResult, error) {
	if opts.ProfilePath == "" {
		return nil, newSingleError(ErrExtendsKind, StageJSONCParse, Origin{}, "", "profile path is required", nil)
	}
	if opts.EnvLookup == nil {
		opts.EnvLookup = os.LookupEnv
	}
	if opts.Registry == nil {
		opts.Registry = registry.Default()
	}

	absProfile, err := filepath.Abs(opts.ProfilePath)
	if err != nil {
		return nil, newSingleError(ErrJSONCSyntax, StageJSONCParse, Origin{File: opts.ProfilePath, Line: 1, Column: 1}, "", err.Error(), err)
	}

	// Stages 1 & 2: JSONC parse + recursive extends load and merge-by-ID.
	visiting := make(map[string]bool)
	loadedSet := make(map[string]bool)
	merged, err := loadAndMergeFile(absProfile, false, visiting, nil, loadedSet, opts)
	if err != nil {
		return nil, err
	}
	if opts.ParamFile != "" {
		if absParam, absErr := filepath.Abs(opts.ParamFile); absErr == nil {
			loadedSet[filepath.Clean(absParam)] = true
		} else {
			loadedSet[filepath.Clean(opts.ParamFile)] = true
		}
	}
	loadedFiles := make([]string, 0, len(loadedSet))
	for f := range loadedSet {
		loadedFiles = append(loadedFiles, f)
	}
	slices.Sort(loadedFiles)

	// Stage 3: Parameter binding and strongly typed interpolation.
	secretPtrs := make(map[string]bool)
	if err := runStage3ParamsAndInterpolate(merged, opts, secretPtrs); err != nil {
		return nil, err
	}

	// Stage 4: Slot default materialization.
	if err := materializeSlotDefaults(merged, opts.Registry); err != nil {
		return nil, err
	}

	// Stage 5: Strict Draft 2020-12 JSON Schema validation.
	bundle, err := BuildSchemaBundle(opts.Registry)
	if err != nil {
		return nil, fmt.Errorf("config: generate schema: %w", err)
	}
	stdJSON, err := validateStage5Schema(merged, bundle, opts.Registry)
	if err != nil {
		return nil, err
	}

	// Stage 6: Decode into Go structs + Validator.Validate().
	rootCfg, decodedNets, err := decodeStage6(stdJSON, merged, opts.Registry, secretPtrs)
	if err != nil {
		return nil, err
	}

	// Stage 7: Cross-reference & plugin-agnostic semantic validation.
	warnings, err := validateStage7(&rootCfg, decodedNets, merged, opts.Registry, opts)
	if err != nil {
		return nil, err
	}

	return &LoadResult{
		Root:         rootCfg,
		Networks:     decodedNets,
		Warnings:     warnings,
		ProfilePath:  absProfile,
		LoadedFiles:  loadedFiles,
		SchemaBundle: bundle,
		resolvedRoot: merged,
		secretPtrs:   secretPtrs,
		registry:     opts.Registry,
	}, nil
}

// InspectParams parses a profile or template (without requiring all params to be bound),
// recursively resolving and merging `extends`, and returns its merged param declarations.
func InspectParams(path string, builtinFS fs.FS) (map[string]ParamDecl, error) {
	_, _, params, err := InspectTemplateMeta(path, builtinFS)
	return params, err
}

// InspectTemplateMeta parses a profile or template, recursively resolving and merging
// `extends` (requiring extended targets to be "template" and checking for cycles),
// and returns its kind, optional profile_meta, and merged param declarations.
func InspectTemplateMeta(path string, builtinFS fs.FS) (kind string, meta *ProfileMeta, params map[string]ParamDecl, err error) {
	if path == "" {
		return "", nil, nil, newSingleError(ErrExtendsKind, StageJSONCParse, Origin{}, "", "template or profile path is required", nil)
	}
	opts := LoadOptions{
		ProfilePath: path,
		BuiltinFS:   builtinFS,
		EnvLookup:   os.LookupEnv,
		Registry:    registry.Default(),
	}

	var canonical string
	var raw []byte
	isBuiltin := strings.HasPrefix(path, "builtin:")
	if isBuiltin {
		name := strings.TrimPrefix(path, "builtin:")
		raw, canonical, err = readBuiltinTemplate(builtinFS, name)
		if err != nil {
			return "", nil, nil, newSingleError(ErrExtendsKind, StageExtends, Origin{File: path, Line: 1, Column: 1, FromExtends: true}, "", err.Error(), err)
		}
	} else {
		canonical, err = filepath.Abs(path)
		if err != nil {
			return "", nil, nil, newSingleError(ErrJSONCSyntax, StageJSONCParse, Origin{File: path, Line: 1, Column: 1}, "", err.Error(), err)
		}
		raw, err = os.ReadFile(canonical)
		if err != nil {
			return "", nil, nil, newSingleError(ErrJSONCSyntax, StageJSONCParse, Origin{File: canonical, Line: 1, Column: 1}, "", fmt.Sprintf("read %s: %v", canonical, err), err)
		}
	}

	node, err := parseTrackedJSONC(raw, canonical, isBuiltin)
	if err != nil {
		return "", nil, nil, err
	}
	if node.Kind != kindObject {
		return "", nil, nil, newSingleError(ErrSchemaViolation, StageJSONCParse, node.Origin, "", "root JSONC value must be an object", nil)
	}

	kindVal, kindOrig, hasKind := node.strField("kind")
	if !hasKind {
		return "", nil, nil, newSingleError(ErrExtendsKind, StageExtends, node.Origin, "/kind", "missing \"kind\" (expected \"profile\" or \"template\")", nil)
	}
	if isBuiltin && kindVal != KindTemplate {
		return "", nil, nil, newSingleError(ErrExtendsKind, StageExtends, kindOrig, "/kind", fmt.Sprintf("invalid \"kind\" %q in %s (expected %q)", kindVal, canonical, KindTemplate), nil)
	}
	if kindVal != KindProfile && kindVal != KindTemplate {
		return "", nil, nil, newSingleError(ErrExtendsKind, StageExtends, kindOrig, "/kind", fmt.Sprintf("invalid \"kind\" %q in %s (expected \"profile\" or \"template\")", kindVal, canonical), nil)
	}

	visiting := map[string]bool{canonical: true}
	stack := []string{canonical}
	merged, err := resolveExtendsNode(node, canonical, visiting, stack, nil, opts)
	if err != nil {
		return "", nil, nil, err
	}

	params, err = parseParamDecls(merged)
	if err != nil {
		return "", nil, nil, err
	}

	if pmNode, _, ok := merged.getMember("profile_meta"); ok && pmNode != nil && pmNode.Kind == kindObject {
		pmRaw, err := pmNode.toStandardJSON()
		if err == nil {
			var pm ProfileMeta
			if err := json.Unmarshal(pmRaw, &pm); err == nil {
				meta = &pm
			}
		}
	}
	return kindVal, meta, params, nil
}

func loadAndMergeFile(
	source string,
	isTemplate bool,
	visiting map[string]bool,
	stack []string,
	loadedSet map[string]bool,
	opts LoadOptions,
) (*trackedNode, error) {
	canonical := source
	var raw []byte
	var err error

	if strings.HasPrefix(source, "builtin:") {
		name := strings.TrimPrefix(source, "builtin:")
		raw, canonical, err = readBuiltinTemplate(opts.BuiltinFS, name)
		if err != nil {
			return nil, newSingleError(ErrExtendsKind, StageExtends, Origin{File: source, Line: 1, Column: 1, FromExtends: isTemplate}, "", err.Error(), err)
		}
	} else {
		canonical, err = filepath.Abs(source)
		if err != nil {
			return nil, newSingleError(ErrJSONCSyntax, StageJSONCParse, Origin{File: source, Line: 1, Column: 1, FromExtends: isTemplate}, "", err.Error(), err)
		}
		raw, err = os.ReadFile(canonical)
		if err != nil {
			stage := StageJSONCParse
			sentinel := ErrJSONCSyntax
			if isTemplate {
				stage = StageExtends
				sentinel = ErrExtendsKind
			}
			return nil, newSingleError(sentinel, stage, Origin{File: canonical, Line: 1, Column: 1, FromExtends: isTemplate}, "", fmt.Sprintf("read %s: %v", canonical, err), err)
		}
		if loadedSet != nil {
			loadedSet[filepath.Clean(canonical)] = true
		}
	}

	if visiting[canonical] {
		cycle := append(slices.Clone(stack), canonical)
		return nil, newSingleError(
			ErrCircularExtends,
			StageExtends,
			Origin{File: canonical, Line: 1, Column: 1, FromExtends: isTemplate},
			"/extends",
			fmt.Sprintf("circular extends detected: %s", strings.Join(cycle, " -> ")),
			nil,
		)
	}
	visiting[canonical] = true
	defer delete(visiting, canonical)
	nextStack := append(slices.Clone(stack), canonical)

	node, err := parseTrackedJSONC(raw, canonical, isTemplate)
	if err != nil {
		return nil, err
	}
	if node.Kind != kindObject {
		return nil, newSingleError(ErrSchemaViolation, StageJSONCParse, node.Origin, "", "root JSONC value must be an object", nil)
	}

	// Verify kind ("profile" for top-level, "template" for extended files).
	kindVal, kindOrig, hasKind := node.strField("kind")
	expectedKind := KindProfile
	if isTemplate {
		expectedKind = KindTemplate
	}
	if !hasKind {
		return nil, newSingleError(
			ErrExtendsKind,
			StageExtends,
			node.Origin,
			"/kind",
			fmt.Sprintf("missing \"kind\" (expected %q)", expectedKind),
			nil,
		)
	}
	if kindVal != expectedKind {
		return nil, newSingleError(
			ErrExtendsKind,
			StageExtends,
			kindOrig,
			"/kind",
			fmt.Sprintf("invalid \"kind\" %q in %s (expected %q)", kindVal, canonical, expectedKind),
			nil,
		)
	}

	// Recursively load and merge extends if present.
	return resolveExtendsNode(node, canonical, visiting, nextStack, loadedSet, opts)
}

func resolveExtendsNode(
	node *trackedNode,
	canonical string,
	visiting map[string]bool,
	stack []string,
	loadedSet map[string]bool,
	opts LoadOptions,
) (*trackedNode, error) {
	extNode, _, hasExtends := node.getMember("extends")
	if !hasExtends || extNode == nil || extNode.Kind == kindNull {
		return node, nil
	}
	if extNode.Kind != kindArray {
		return nil, newSingleError(ErrExtendsKind, StageExtends, extNode.Origin, "/extends", "\"extends\" must be an array of template paths", nil)
	}

	var base *trackedNode
	baseDir := ""
	if !strings.HasPrefix(canonical, "builtin:") {
		baseDir = filepath.Dir(canonical)
	}

	for i, el := range extNode.Elems {
		if el.Kind != kindString || el.Str == "" {
			return nil, newSingleError(
				ErrExtendsKind,
				StageExtends,
				el.Origin,
				formatJSONPointer([]string{"extends", strconv.Itoa(i)}),
				"extends entry must be a non-empty string",
				nil,
			)
		}
		target := el.Str
		if !strings.HasPrefix(target, "builtin:") && !filepath.IsAbs(target) {
			if baseDir == "" {
				return nil, newSingleError(
					ErrExtendsKind,
					StageExtends,
					el.Origin,
					formatJSONPointer([]string{"extends", strconv.Itoa(i)}),
					fmt.Sprintf("builtin template cannot extend relative path %q", target),
					nil,
				)
			}
			target = filepath.Join(baseDir, target)
		}
		tmplNode, err := loadAndMergeFile(target, true, visiting, stack, loadedSet, opts)
		if err != nil {
			// Preserve cycle origin on the referencing extends entry if cycle detected at root.
			var ce *ConfigError
			if errors.As(err, &ce) && errors.Is(err, ErrCircularExtends) && len(ce.Diagnostics) > 0 && ce.Diagnostics[0].File == target {
				ce.Diagnostics[0].File = el.Origin.File
				ce.Diagnostics[0].Line = el.Origin.Line
				ce.Diagnostics[0].Column = el.Origin.Column
			}
			return nil, err
		}
		if base == nil {
			base = tmplNode
		} else {
			base = mergeTrackedNodes(base, tmplNode)
		}
	}

	if base == nil {
		return node, nil
	}
	return mergeTrackedNodes(base, node), nil
}

func readBuiltinTemplate(bfs fs.FS, name string) ([]byte, string, error) {
	if bfs == nil {
		return nil, "", fmt.Errorf("builtin template %q requested, but no BuiltinFS configured", name)
	}
	candidates := []string{
		name,
		name + ".template.jsonc",
		name + ".jsonc",
		name + ".template.json",
		name + ".json",
	}
	for _, c := range candidates {
		b, err := fs.ReadFile(bfs, c)
		if err == nil {
			return b, "builtin:" + name, nil
		}
	}
	return nil, "", fmt.Errorf("builtin template %q not found", name)
}

type resolvedParam struct {
	Decl     ParamDecl
	Type     string
	AsString string
	RawJSON  []byte
	Kind     nodeKind
}

func parseParamDecls(root *trackedNode) (map[string]ParamDecl, error) {
	paramsNode, _, ok := root.getMember("params")
	if !ok || paramsNode == nil || paramsNode.Kind == kindNull {
		return nil, nil
	}
	if paramsNode.Kind != kindObject {
		return nil, newSingleError(ErrInvalidParam, StageParams, paramsNode.Origin, "/params", "\"params\" must be an object", nil)
	}
	raw, err := paramsNode.toStandardJSON()
	if err != nil {
		return nil, newSingleError(ErrInvalidParam, StageParams, paramsNode.Origin, "/params", err.Error(), err)
	}
	var decls map[string]ParamDecl
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&decls); err != nil {
		return nil, newSingleError(ErrInvalidParam, StageParams, paramsNode.Origin, "/params", fmt.Sprintf("invalid params declaration: %v", err), err)
	}
	return decls, nil
}

func loadParamFile(path string) (map[string]any, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, newSingleError(ErrInvalidParam, StageParams, Origin{File: path, Line: 1, Column: 1}, "", fmt.Sprintf("read param file: %v", err), err)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if trimmed[0] == '{' {
		std, err := hujson.Standardize(raw)
		if err != nil {
			return nil, newSingleError(ErrInvalidParam, StageParams, Origin{File: path, Line: 1, Column: 1}, "", fmt.Sprintf("parse param file JSONC: %v", err), err)
		}
		var out map[string]any
		dec := json.NewDecoder(bytes.NewReader(std))
		dec.UseNumber()
		if err := dec.Decode(&out); err != nil {
			return nil, newSingleError(ErrInvalidParam, StageParams, Origin{File: path, Line: 1, Column: 1}, "", fmt.Sprintf("decode param file: %v", err), err)
		}
		return out, nil
	}
	out := make(map[string]any)
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, newSingleError(ErrInvalidParam, StageParams, Origin{File: path, Line: i + 1, Column: 1}, "", "invalid param file line (expected key=value)", nil)
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out, nil
}

func runStage3ParamsAndInterpolate(root *trackedNode, opts LoadOptions, secretPtrs map[string]bool) error {
	decls, err := parseParamDecls(root)
	if err != nil {
		return err
	}
	fileParams, err := loadParamFile(opts.ParamFile)
	if err != nil {
		return err
	}

	paramsNode, _, _ := root.getMember("params")
	resolved := make(map[string]resolvedParam, len(decls))

	for name, decl := range decls {
		pOrigin := root.Origin
		if paramsNode != nil {
			if dn, ko, ok := paramsNode.getMember(name); ok {
				if dn != nil {
					pOrigin = dn.Origin
				} else {
					pOrigin = ko
				}
			}
		}
		pPtr := formatJSONPointer([]string{"params", name})

		// Priority: -p/--param > --param-file > CWM_PARAM_<UPPER> > default
		var rawVal any
		hasVal := false
		if opts.Params != nil {
			if v, ok := opts.Params[name]; ok {
				rawVal = v
				hasVal = true
			}
		}
		if !hasVal && fileParams != nil {
			if v, ok := fileParams[name]; ok {
				rawVal = v
				hasVal = true
			}
		}
		if !hasVal {
			envKey := "CWM_PARAM_" + strings.ToUpper(name)
			if v, ok := opts.EnvLookup(envKey); ok {
				rawVal = v
				hasVal = true
			}
		}
		if !hasVal && decl.Default != nil {
			rawVal = decl.Default
			hasVal = true
		}

		if !hasVal {
			return newSingleError(
				ErrMissingParam,
				StageParams,
				pOrigin,
				pPtr,
				fmt.Sprintf("missing required parameter %q", name),
				nil,
			)
		}

		rp, err := validateAndConvertParam(name, decl, rawVal, pOrigin, pPtr)
		if err != nil {
			return err
		}
		if decl.Secret && decl.Default != nil {
			secretPtrs[formatJSONPointer([]string{"params", name, "default"})] = true
		}
		resolved[name] = rp
	}

	return interpolateNode(root, nil, resolved, opts.EnvLookup, secretPtrs, true)
}

func validateAndConvertParam(name string, decl ParamDecl, raw any, orig Origin, ptr string) (resolvedParam, error) {
	switch decl.Type {
	case "string":
		var s string
		switch v := raw.(type) {
		case string:
			s = v
		default:
			return resolvedParam{}, newSingleError(ErrInvalidParam, StageParams, orig, ptr, fmt.Sprintf("param %q must be a string", name), nil)
		}
		if decl.Pattern != "" {
			re, err := regexp.Compile(decl.Pattern)
			if err != nil {
				return resolvedParam{}, newSingleError(ErrInvalidParam, StageParams, orig, ptr, fmt.Sprintf("param %q invalid pattern %q: %v", name, decl.Pattern, err), err)
			}
			if !re.MatchString(s) {
				return resolvedParam{}, newSingleError(ErrInvalidParam, StageParams, orig, ptr, fmt.Sprintf("param %q value %q does not match pattern %q", name, s, decl.Pattern), nil)
			}
		}
		if err := checkParamEnum(name, decl.Enum, s, orig, ptr); err != nil {
			return resolvedParam{}, err
		}
		b, _ := json.Marshal(s)
		return resolvedParam{Decl: decl, Type: "string", AsString: s, RawJSON: b, Kind: kindString}, nil

	case "integer":
		var iv int64
		switch v := raw.(type) {
		case string:
			parsed, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil {
				return resolvedParam{}, newSingleError(ErrInvalidParam, StageParams, orig, ptr, fmt.Sprintf("param %q must be an integer: %v", name, err), err)
			}
			iv = parsed
		case json.Number:
			parsed, err := v.Int64()
			if err != nil {
				return resolvedParam{}, newSingleError(ErrInvalidParam, StageParams, orig, ptr, fmt.Sprintf("param %q must be an integer: %v", name, err), err)
			}
			iv = parsed
		case int:
			iv = int64(v)
		case int64:
			iv = v
		case float64:
			if v != math.Trunc(v) {
				return resolvedParam{}, newSingleError(ErrInvalidParam, StageParams, orig, ptr, fmt.Sprintf("param %q must be an integer", name), nil)
			}
			iv = int64(v)
		default:
			return resolvedParam{}, newSingleError(ErrInvalidParam, StageParams, orig, ptr, fmt.Sprintf("param %q must be an integer", name), nil)
		}
		fv := float64(iv)
		if decl.Minimum != nil && fv < *decl.Minimum {
			return resolvedParam{}, newSingleError(ErrInvalidParam, StageParams, orig, ptr, fmt.Sprintf("param %q value %d is less than minimum %v", name, iv, *decl.Minimum), nil)
		}
		if decl.Maximum != nil && fv > *decl.Maximum {
			return resolvedParam{}, newSingleError(ErrInvalidParam, StageParams, orig, ptr, fmt.Sprintf("param %q value %d exceeds maximum %v", name, iv, *decl.Maximum), nil)
		}
		if err := checkParamEnum(name, decl.Enum, iv, orig, ptr); err != nil {
			return resolvedParam{}, err
		}
		str := strconv.FormatInt(iv, 10)
		return resolvedParam{Decl: decl, Type: "integer", AsString: str, RawJSON: []byte(str), Kind: kindNumber}, nil

	case "number":
		var fv float64
		switch v := raw.(type) {
		case string:
			parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
			if err != nil || math.IsNaN(parsed) || math.IsInf(parsed, 0) {
				return resolvedParam{}, newSingleError(ErrInvalidParam, StageParams, orig, ptr, fmt.Sprintf("param %q must be a finite number", name), err)
			}
			fv = parsed
		case json.Number:
			parsed, err := v.Float64()
			if err != nil || math.IsNaN(parsed) || math.IsInf(parsed, 0) {
				return resolvedParam{}, newSingleError(ErrInvalidParam, StageParams, orig, ptr, fmt.Sprintf("param %q must be a finite number", name), err)
			}
			fv = parsed
		case int:
			fv = float64(v)
		case int64:
			fv = float64(v)
		case float64:
			if math.IsNaN(v) || math.IsInf(v, 0) {
				return resolvedParam{}, newSingleError(ErrInvalidParam, StageParams, orig, ptr, fmt.Sprintf("param %q must be a finite number", name), nil)
			}
			fv = v
		default:
			return resolvedParam{}, newSingleError(ErrInvalidParam, StageParams, orig, ptr, fmt.Sprintf("param %q must be a number", name), nil)
		}
		if decl.Minimum != nil && fv < *decl.Minimum {
			return resolvedParam{}, newSingleError(ErrInvalidParam, StageParams, orig, ptr, fmt.Sprintf("param %q value %v is less than minimum %v", name, fv, *decl.Minimum), nil)
		}
		if decl.Maximum != nil && fv > *decl.Maximum {
			return resolvedParam{}, newSingleError(ErrInvalidParam, StageParams, orig, ptr, fmt.Sprintf("param %q value %v exceeds maximum %v", name, fv, *decl.Maximum), nil)
		}
		if err := checkParamEnum(name, decl.Enum, fv, orig, ptr); err != nil {
			return resolvedParam{}, err
		}
		b, _ := json.Marshal(fv)
		str := string(b)
		return resolvedParam{Decl: decl, Type: "number", AsString: str, RawJSON: b, Kind: kindNumber}, nil

	case "boolean":
		var bv bool
		switch v := raw.(type) {
		case string:
			parsed, err := strconv.ParseBool(strings.TrimSpace(v))
			if err != nil {
				return resolvedParam{}, newSingleError(ErrInvalidParam, StageParams, orig, ptr, fmt.Sprintf("param %q must be a boolean: %v", name, err), err)
			}
			bv = parsed
		case bool:
			bv = v
		default:
			return resolvedParam{}, newSingleError(ErrInvalidParam, StageParams, orig, ptr, fmt.Sprintf("param %q must be a boolean", name), nil)
		}
		if err := checkParamEnum(name, decl.Enum, bv, orig, ptr); err != nil {
			return resolvedParam{}, err
		}
		str := "false"
		if bv {
			str = "true"
		}
		return resolvedParam{Decl: decl, Type: "boolean", AsString: str, RawJSON: []byte(str), Kind: kindBool}, nil

	default:
		return resolvedParam{}, newSingleError(ErrInvalidParam, StageParams, orig, ptr, fmt.Sprintf("param %q has unsupported type %q", name, decl.Type), nil)
	}
}

func checkParamEnum(name string, enum []any, val any, orig Origin, ptr string) error {
	if len(enum) == 0 {
		return nil
	}
	for _, allowed := range enum {
		if enumValuesEqual(allowed, val) {
			return nil
		}
	}
	return newSingleError(ErrInvalidParam, StageParams, orig, ptr, fmt.Sprintf("param %q value %v is not in allowed enum %v", name, val, enum), nil)
}

func enumValuesEqual(a, b any) bool {
	if na, ok := toFloat(a); ok {
		if nb, ok := toFloat(b); ok {
			return na == nb
		}
	}
	return a == b
}

func toFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func interpolateNode(
	n *trackedNode,
	tokens []string,
	params map[string]resolvedParam,
	envLookup func(string) (string, bool),
	secretPtrs map[string]bool,
	isRoot bool,
) error {
	if n == nil {
		return nil
	}
	switch n.Kind {
	case kindObject:
		for i := range n.Members {
			if isRoot && n.Members[i].Key == "params" {
				continue
			}
			childTokens := append(slices.Clone(tokens), n.Members[i].Key)
			if err := interpolateNode(n.Members[i].Value, childTokens, params, envLookup, secretPtrs, false); err != nil {
				return err
			}
		}
	case kindArray:
		for i := range n.Elems {
			childTokens := append(slices.Clone(tokens), strconv.Itoa(i))
			if err := interpolateNode(n.Elems[i], childTokens, params, envLookup, secretPtrs, false); err != nil {
				return err
			}
		}
	case kindString:
		ptr := formatJSONPointer(tokens)
		s := n.Str
		if !strings.Contains(s, "${") && !strings.Contains(s, "$${") {
			return nil
		}

		// Strong-typed full-placeholder replacement for integer/number/boolean params.
		// Only match when the closing '}' of "${param.<name>}" is the very last byte of s
		// (so strings like "${param.host} {tag}" or "${param.a}}" fall through to interpolateString).
		if strings.HasPrefix(s, "${param.") && strings.IndexByte(s, '}') == len(s)-1 && !strings.Contains(s, "$${") {
			paramName := s[len("${param.") : len(s)-1]
			if !strings.ContainsRune(paramName, '{') {
				rp, ok := params[paramName]
				if !ok {
					return newSingleError(ErrMissingParam, StageParams, n.Origin, ptr, fmt.Sprintf("reference to undeclared parameter %q", paramName), nil)
				}
				if rp.Decl.Secret {
					secretPtrs[ptr] = true
				}
				if rp.Type == "integer" || rp.Type == "number" || rp.Type == "boolean" {
					n.Kind = rp.Kind
					n.Raw = slices.Clone(rp.RawJSON)
					n.Str = ""
					return nil
				}
				n.Str = rp.AsString
				n.Raw = slices.Clone(rp.RawJSON)
				return nil
			}
		}

		out, usedSecret, err := interpolateString(s, params, envLookup, n.Origin, ptr)
		if err != nil {
			return err
		}
		if usedSecret {
			secretPtrs[ptr] = true
		}
		b, err := json.Marshal(out)
		if err != nil {
			return err
		}
		n.Str = out
		n.Raw = b
	}
	return nil
}

func interpolateString(
	s string,
	params map[string]resolvedParam,
	envLookup func(string) (string, bool),
	orig Origin,
	ptr string,
) (string, bool, error) {
	var b strings.Builder
	b.Grow(len(s))
	usedSecret := false

	for i := 0; i < len(s); {
		if strings.HasPrefix(s[i:], "$${") {
			b.WriteString("${")
			i += 3
			continue
		}
		if strings.HasPrefix(s[i:], "${") {
			closeIdx := strings.IndexByte(s[i+2:], '}')
			if closeIdx < 0 {
				return "", false, newSingleError(ErrInvalidParam, StageParams, orig, ptr, fmt.Sprintf("unclosed interpolation expression in %q", s), nil)
			}
			expr := s[i+2 : i+2+closeIdx]
			i = i + 2 + closeIdx + 1

			switch {
			case strings.HasPrefix(expr, "param."):
				paramName := strings.TrimPrefix(expr, "param.")
				rp, ok := params[paramName]
				if !ok {
					return "", false, newSingleError(ErrMissingParam, StageParams, orig, ptr, fmt.Sprintf("reference to undeclared parameter %q", paramName), nil)
				}
				if rp.Decl.Secret {
					usedSecret = true
				}
				b.WriteString(rp.AsString)

			case strings.HasPrefix(expr, "env."):
				rest := strings.TrimPrefix(expr, "env.")
				if envName, defVal, hasDef := strings.Cut(rest, ":-"); hasDef {
					if val, ok := envLookup(envName); ok {
						b.WriteString(val)
					} else {
						b.WriteString(defVal)
					}
				} else {
					val, ok := envLookup(rest)
					if !ok {
						return "", false, newSingleError(ErrUndefinedEnv, StageParams, orig, ptr, fmt.Sprintf("environment variable %q is not defined", rest), nil)
					}
					b.WriteString(val)
				}

			default:
				return "", false, newSingleError(ErrInvalidParam, StageParams, orig, ptr, fmt.Sprintf("invalid interpolation expression %q", "${"+expr+"}"), nil)
			}
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String(), usedSecret, nil
}

func materializeSlotDefaults(root *trackedNode, reg *registry.Registry) error {
	netsNode, _, ok := root.getMember("networks")
	if !ok || netsNode == nil || netsNode.Kind != kindArray {
		return nil
	}
	defOrig := ensureDefaultOrigin()

	for i, netNode := range netsNode.Elems {
		if netNode == nil || netNode.Kind != kindObject {
			continue
		}
		if !netNode.boolFieldDefaultTrue("enabled") {
			continue
		}

		// mux
		if muxNode, _, exists := netNode.getMember("mux"); !exists || muxNode == nil || muxNode.Kind == kindNull {
			spec, ok := reg.SlotDefault(contract.CategoryMux)
			if !ok {
				return newSingleError(
					ErrNoSlotDefault,
					StageSlotDefaults,
					netNode.Origin,
					formatJSONPointer([]string{"networks", strconv.Itoa(i), "mux"}),
					"mux slot omitted and no SlotDefault registered for category \"mux\"",
					nil,
				)
			}
			netNode.setMember("mux", defOrig, makeObjectNode(defOrig, trackedMember{
				Key:       "type",
				KeyOrigin: defOrig,
				Value:     makeStringNode(spec.Type, defOrig),
			}))
		}

		// path_policy
		if pathNode, _, exists := netNode.getMember("path_policy"); !exists || pathNode == nil || pathNode.Kind == kindNull {
			spec, ok := reg.SlotDefault(contract.CategoryPathPolicy)
			if !ok {
				return newSingleError(
					ErrNoSlotDefault,
					StageSlotDefaults,
					netNode.Origin,
					formatJSONPointer([]string{"networks", strconv.Itoa(i), "path_policy"}),
					"path_policy slot omitted and no SlotDefault registered for category \"path\"",
					nil,
				)
			}
			netNode.setMember("path_policy", defOrig, makeObjectNode(defOrig, trackedMember{
				Key:       "type",
				KeyOrigin: defOrig,
				Value:     makeStringNode(spec.Type, defOrig),
			}))
		}

		// outbounds
		if obNode, _, exists := netNode.getMember("outbounds"); !exists || obNode == nil || obNode.Kind == kindNull {
			spec, ok := reg.SlotDefault(contract.CategoryOutbound)
			if !ok {
				return newSingleError(
					ErrNoSlotDefault,
					StageSlotDefaults,
					netNode.Origin,
					formatJSONPointer([]string{"networks", strconv.Itoa(i), "outbounds"}),
					"outbounds slot omitted and no SlotDefault registered for category \"outbound\"",
					nil,
				)
			}
			obObj := makeObjectNode(defOrig,
				trackedMember{Key: "id", KeyOrigin: defOrig, Value: makeStringNode("direct", defOrig)},
				trackedMember{Key: "type", KeyOrigin: defOrig, Value: makeStringNode(spec.Type, defOrig)},
			)
			netNode.setMember("outbounds", defOrig, makeArrayNode(defOrig, obObj))
		}
	}
	return nil
}

func validateStage5Schema(root *trackedNode, bundle *schema.SchemaBundle, reg *registry.Registry) ([]byte, error) {
	strictRaw, err := json.Marshal(bundle.Strict)
	if err != nil {
		return nil, fmt.Errorf("config: marshal strict schema: %w", err)
	}
	var strictDoc map[string]any
	if err := json.Unmarshal(strictRaw, &strictDoc); err != nil {
		return nil, fmt.Errorf("config: unmarshal strict schema doc: %w", err)
	}

	compiled, err := schema.CompileAndValidateDraft202012(bundle.Strict)
	if err != nil {
		return nil, fmt.Errorf("config: compile strict schema: %w", err)
	}

	stdJSON, err := root.toStandardJSON()
	if err != nil {
		return nil, err
	}
	inst, err := jv6.UnmarshalJSON(bytes.NewReader(stdJSON))
	if err != nil {
		return nil, newSingleError(ErrJSONCSyntax, StageJSONSchema, root.Origin, "", err.Error(), err)
	}

	if err := compiled.Validate(inst); err != nil {
		if verr, ok := err.(*jv6.ValidationError); ok {
			diags, sentinels := formatSchemaDiagnostics(verr, strictDoc, root, reg)
			return nil, &ConfigError{
				Sentinels:   sentinels,
				Diagnostics: diags,
				Cause:       verr,
			}
		}
		return nil, newSingleError(ErrSchemaViolation, StageJSONSchema, root.Origin, "", err.Error(), err)
	}

	return stdJSON, nil
}
