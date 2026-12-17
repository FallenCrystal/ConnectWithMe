package registry

import (
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
)

var pluginTypeRe = regexp.MustCompile(`^(outbound|transport|decorator|auth|discovery|mux|path|codec|service)\.[a-z][a-z0-9_]*$`)

var validCategories = map[contract.PluginCategory]bool{
	contract.CategoryOutbound:   true,
	contract.CategoryTransport:  true,
	contract.CategoryDecorator:  true,
	contract.CategoryAuth:       true,
	contract.CategoryDiscovery:  true,
	contract.CategoryMux:        true,
	contract.CategoryPathPolicy: true,
	contract.CategoryCodec:      true,
	contract.CategoryService:    true,
}

type connectorEntry struct {
	plugin    contract.PluginSpec
	connector contract.ConnectorSpec
}

// Registry is a thread-safe repository of registered PluginSpecs.
type Registry struct {
	mu           sync.RWMutex
	byType       map[string]contract.PluginSpec
	byCategory   map[contract.PluginCategory][]contract.PluginSpec
	slotDefaults map[contract.PluginCategory]contract.PluginSpec
	connectors   map[string]connectorEntry
	extFrames    map[model.ExtFrameID]string // ExtFrameID -> plugin Type
}

// New creates an empty Registry.
func New() *Registry {
	return &Registry{
		byType:       make(map[string]contract.PluginSpec),
		byCategory:   make(map[contract.PluginCategory][]contract.PluginSpec),
		slotDefaults: make(map[contract.PluginCategory]contract.PluginSpec),
		connectors:   make(map[string]connectorEntry),
		extFrames:    make(map[model.ExtFrameID]string),
	}
}

var defaultRegistry = New()

// Default returns the process-global plugin registry populated by plugin init() functions.
func Default() *Registry {
	return defaultRegistry
}

// Register registers spec into the default global registry and panics on validation failure.
func Register(spec contract.PluginSpec) {
	defaultRegistry.Register(spec)
}

// Register validates and registers spec, panicking on error.
func (r *Registry) Register(spec contract.PluginSpec) {
	if err := r.RegisterErr(spec); err != nil {
		panic(err)
	}
}

// RegisterErr validates and registers spec, returning an error if any registration rule is violated.
func (r *Registry) RegisterErr(spec contract.PluginSpec) error {
	// Rule 1 (stateless): Type format & Category prefix match
	if !validCategories[spec.Category] {
		return fmt.Errorf("registry: invalid plugin category %q for type %q", spec.Category, spec.Type)
	}
	if !pluginTypeRe.MatchString(spec.Type) {
		return fmt.Errorf("registry: invalid plugin type %q (must match <category>.<snake_case>)", spec.Type)
	}
	prefix, _, _ := strings.Cut(spec.Type, ".")
	if prefix != string(spec.Category) {
		return fmt.Errorf("registry: plugin type %q prefix %q does not match category %q", spec.Type, prefix, spec.Category)
	}

	// Rule 2 (stateless): SlotDefault category restriction
	if spec.SlotDefault {
		switch spec.Category {
		case contract.CategoryOutbound, contract.CategoryMux, contract.CategoryPathPolicy:
		default:
			return fmt.Errorf("registry: SlotDefault not permitted for category %q (plugin %q)", spec.Category, spec.Type)
		}
	}

	// Rule 6 (stateless): LinkKinds & OutboundCaps
	switch spec.Category {
	case contract.CategoryTransport:
		if spec.LinkKinds != contract.LinkKindStream && spec.LinkKinds != contract.LinkKindPacket {
			return fmt.Errorf("registry: transport %q must declare exactly one of LinkKindStream or LinkKindPacket (got %d)", spec.Type, spec.LinkKinds)
		}
	case contract.CategoryDecorator:
		validMask := contract.LinkKindStream | contract.LinkKindPacket
		if spec.LinkKinds == 0 || (spec.LinkKinds & ^validMask) != 0 {
			return fmt.Errorf("registry: decorator %q must declare non-zero valid LinkKinds (got %d)", spec.Type, spec.LinkKinds)
		}
	default:
		if spec.LinkKinds != 0 {
			return fmt.Errorf("registry: category %q (%q) must have LinkKinds == 0 (got %d)", spec.Category, spec.Type, spec.LinkKinds)
		}
	}

	if spec.Category == contract.CategoryOutbound {
		if !spec.OutboundCaps.Stream && !spec.OutboundCaps.Packet {
			return fmt.Errorf("registry: outbound %q must declare at least one OutboundCaps capability", spec.Type)
		}
	} else {
		if spec.OutboundCaps != (contract.OutboundCaps{}) {
			return fmt.Errorf("registry: category %q (%q) must have zero OutboundCaps", spec.Category, spec.Type)
		}
	}

	// Rule 5 (stateless): NewConfig / NewPlugin non-nil & struct tag validation
	if spec.NewPlugin == nil {
		return fmt.Errorf("registry: plugin %q must provide NewPlugin", spec.Type)
	}
	if spec.NewConfig == nil {
		return fmt.Errorf("registry: plugin %q must provide NewConfig", spec.Type)
	}
	cfgSample := spec.NewConfig()
	if err := validateStructPtr(cfgSample, spec.Type+".NewConfig"); err != nil {
		return err
	}

	// Rule 3 (stateless): Connectors validation
	if spec.Category == contract.CategoryTransport {
		if len(spec.Connectors) > 1 {
			return fmt.Errorf("registry: transport %q may declare at most 1 connector (got %d)", spec.Type, len(spec.Connectors))
		}
		if len(spec.Connectors) == 1 && spec.Connectors[0].HandlerType != spec.Type {
			return fmt.Errorf("registry: transport %q connector HandlerType %q must equal plugin Type", spec.Type, spec.Connectors[0].HandlerType)
		}
	}
	seenHandlers := make(map[string]bool, len(spec.Connectors))
	for i, c := range spec.Connectors {
		if c.HandlerType == "" {
			return fmt.Errorf("registry: plugin %q connector[%d] has empty HandlerType", spec.Type, i)
		}
		if seenHandlers[c.HandlerType] {
			return fmt.Errorf("registry: plugin %q declares duplicate HandlerType %q", spec.Type, c.HandlerType)
		}
		seenHandlers[c.HandlerType] = true
		if c.NewDialSpec == nil {
			return fmt.Errorf("registry: plugin %q connector %q must provide NewDialSpec", spec.Type, c.HandlerType)
		}
		if c.NewLocalOptions == nil {
			return fmt.Errorf("registry: plugin %q connector %q must provide NewLocalOptions", spec.Type, c.HandlerType)
		}
		if err := validateStructPtr(c.NewDialSpec(), fmt.Sprintf("%s.Connector(%s).NewDialSpec", spec.Type, c.HandlerType)); err != nil {
			return err
		}
		if err := validateStructPtr(c.NewLocalOptions(), fmt.Sprintf("%s.Connector(%s).NewLocalOptions", spec.Type, c.HandlerType)); err != nil {
			return err
		}
	}

	// Rule 4 (stateless): ExtFrames validation
	seenExt := make(map[model.ExtFrameID]bool, len(spec.ExtFrames))
	for _, ef := range spec.ExtFrames {
		if ef.ID == 0 {
			return fmt.Errorf("registry: plugin %q declares reserved ExtFrameID 0x0000 (%q)", spec.Type, ef.Name)
		}
		if seenExt[ef.ID] {
			return fmt.Errorf("registry: plugin %q declares duplicate ExtFrameID 0x%04x", spec.Type, uint16(ef.ID))
		}
		seenExt[ef.ID] = true
	}

	// Stateful uniqueness checks & atomic commit under write lock
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.byType[spec.Type]; exists {
		return fmt.Errorf("registry: duplicate plugin type %q", spec.Type)
	}
	if spec.SlotDefault {
		if existing, exists := r.slotDefaults[spec.Category]; exists {
			return fmt.Errorf("registry: category %q already has SlotDefault %q (cannot register %q)", spec.Category, existing.Type, spec.Type)
		}
	}
	for _, c := range spec.Connectors {
		if existing, exists := r.connectors[c.HandlerType]; exists {
			return fmt.Errorf("registry: duplicate connector HandlerType %q (already registered by %q)", c.HandlerType, existing.plugin.Type)
		}
	}
	for _, ef := range spec.ExtFrames {
		if owner, exists := r.extFrames[ef.ID]; exists {
			return fmt.Errorf("registry: duplicate ExtFrameID 0x%04x (already registered by %q)", uint16(ef.ID), owner)
		}
	}

	stored := cloneSpec(spec)
	r.byType[stored.Type] = stored
	r.byCategory[stored.Category] = append(r.byCategory[stored.Category], stored)
	slices.SortFunc(r.byCategory[stored.Category], func(a, b contract.PluginSpec) int {
		return strings.Compare(a.Type, b.Type)
	})
	if stored.SlotDefault {
		r.slotDefaults[stored.Category] = stored
	}
	for _, c := range stored.Connectors {
		r.connectors[c.HandlerType] = connectorEntry{plugin: stored, connector: c}
	}
	for _, ef := range stored.ExtFrames {
		r.extFrames[ef.ID] = stored.Type
	}
	return nil
}

func validateStructPtr(v any, label string) error {
	if v == nil {
		return fmt.Errorf("registry: %s returned nil", label)
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.IsNil() || rv.Elem().Kind() != reflect.Struct {
		return fmt.Errorf("registry: %s must return a non-nil pointer to struct", label)
	}
	if err := schema.ValidateStructTags(v); err != nil {
		return fmt.Errorf("registry: %s tag validation failed: %w", label, err)
	}
	return nil
}

func cloneSpec(s contract.PluginSpec) contract.PluginSpec {
	if s.Connectors != nil {
		s.Connectors = slices.Clone(s.Connectors)
	}
	if s.ExtFrames != nil {
		s.ExtFrames = slices.Clone(s.ExtFrames)
	}
	if s.Tools != nil {
		s.Tools = slices.Clone(s.Tools)
	}
	return s
}

// Lookup looks up a registered plugin by its Type.
func (r *Registry) Lookup(typ string) (contract.PluginSpec, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	spec, ok := r.byType[typ]
	if !ok {
		return contract.PluginSpec{}, false
	}
	return cloneSpec(spec), true
}

// ByCategory returns all registered plugins in cat, sorted by Type.
func (r *Registry) ByCategory(cat contract.PluginCategory) []contract.PluginSpec {
	r.mu.RLock()
	defer r.mu.RUnlock()
	list := r.byCategory[cat]
	out := make([]contract.PluginSpec, len(list))
	for i, s := range list {
		out[i] = cloneSpec(s)
	}
	return out
}

// SlotDefault returns the registered SlotDefault plugin for cat, if any.
func (r *Registry) SlotDefault(cat contract.PluginCategory) (contract.PluginSpec, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	spec, ok := r.slotDefaults[cat]
	if !ok {
		return contract.PluginSpec{}, false
	}
	return cloneSpec(spec), true
}

// Connector looks up the owning PluginSpec and ConnectorSpec for handlerType.
func (r *Registry) Connector(handlerType string) (contract.PluginSpec, contract.ConnectorSpec, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	entry, ok := r.connectors[handlerType]
	if !ok {
		return contract.PluginSpec{}, contract.ConnectorSpec{}, false
	}
	return cloneSpec(entry.plugin), entry.connector, true
}

// All returns all registered PluginSpecs sorted by Type.
func (r *Registry) All() []contract.PluginSpec {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]contract.PluginSpec, 0, len(r.byType))
	for _, s := range r.byType {
		out = append(out, cloneSpec(s))
	}
	slices.SortFunc(out, func(a, b contract.PluginSpec) int {
		return strings.Compare(a.Type, b.Type)
	})
	return out
}
