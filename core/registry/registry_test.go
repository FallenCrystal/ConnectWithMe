package registry_test

import (
	"encoding/json"
	"net/netip"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
)

type stubPlugin struct {
	typ string
}

func (p stubPlugin) Type() string { return p.typ }

type validConfig struct {
	ListenAddr string                 `json:"listen_addr" jsonschema:"description=Listen address"`
	Timeout    schema.Duration        `json:"timeout" jsonschema:"description=Operation timeout"`
	Limit      schema.ByteSize        `json:"limit" jsonschema:"description=Max bytes"`
	Allowed    schema.CIDRList        `json:"allowed" jsonschema:"description=Allowed CIDRs"`
	Secret     schema.SecretString    `json:"secret" jsonschema:"description=Shared secret"`
	KeyFile    schema.FilePath        `json:"key_file" jsonschema:"description=Key file path"`
	RawSpec    json.RawMessage        `json:"raw_spec" jsonschema:"description=Opaque JSON"`
	CreatedAt  time.Time              `json:"created_at" jsonschema:"description=Timestamp"`
	Prefix     netip.Prefix           `json:"prefix" jsonschema:"description=Prefix"`
	Nested     *validNested           `json:"nested" jsonschema:"description=Nested object"`
	Items      []validNested          `json:"items" jsonschema:"description=List of items"`
	Labels     map[string]validNested `json:"labels" jsonschema:"description=Map of items"`
	unexported string
}

type validNested struct {
	Name string `json:"name" jsonschema:"description=Item name"`
}

type validEmbeddedBase struct {
	EnableMetrics bool `json:"enable_metrics" jsonschema:"description=Enable metrics"`
}

type validEmbeddedConfig struct {
	validEmbeddedBase
	Port int `json:"port" jsonschema:"description=Port number"`
}

type validDialSpec struct {
	Address string `json:"address" jsonschema:"description=Target address"`
}

type validLocalOptions struct {
	contract.CommonLocalOptions
	BindIP string `json:"bind_ip" jsonschema:"description=Local bind IP"`
}

func makeValidSpec(cat contract.PluginCategory, typ string) contract.PluginSpec {
	spec := contract.PluginSpec{
		Type:      typ,
		Category:  cat,
		Summary:   "test plugin",
		NewConfig: func() any { return &contract.EmptyConfig{} },
		NewPlugin: func() contract.Plugin { return stubPlugin{typ: typ} },
	}
	switch cat {
	case contract.CategoryTransport:
		spec.LinkKinds = contract.LinkKindStream
	case contract.CategoryDecorator:
		spec.LinkKinds = contract.LinkKindStream | contract.LinkKindPacket
	case contract.CategoryOutbound:
		spec.OutboundCaps = contract.OutboundCaps{Stream: true}
	}
	return spec
}

func assertRegisterPanics(t *testing.T, r *registry.Registry, spec contract.PluginSpec) {
	t.Helper()
	defer func() {
		if rec := recover(); rec == nil {
			t.Fatalf("Register(%q) expected panic, got none", spec.Type)
		}
	}()
	r.Register(spec)
}

func TestRegistry_ValidationRules(t *testing.T) {
	type badCase struct {
		name string
		spec func() contract.PluginSpec
	}

	// Bad config types for Rule 5 tag checking
	type badCamelJSON struct {
		ListenAddr string `json:"listenAddr" jsonschema:"description=bad"`
	}
	type badMissingJSON struct {
		ListenAddr string `jsonschema:"description=bad"`
	}
	type badHyphenJSON struct {
		ListenAddr string `json:"listen-addr" jsonschema:"description=bad"`
	}
	type badLeadingDigitJSON struct {
		Field1 string `json:"1field" jsonschema:"description=bad"`
	}
	type badLeadingUnderscoreJSON struct {
		Field1 string `json:"_field" jsonschema:"description=bad"`
	}
	type badOmitEmptyOnly struct {
		Field1 string `json:",omitempty" jsonschema:"description=bad"`
	}
	type badDashJSON struct {
		Field1 string `json:"-" jsonschema:"description=bad"`
	}
	type badMissingJS struct {
		ListenAddr string `json:"listen_addr"`
	}
	type badEmptyDesc struct {
		ListenAddr string `json:"listen_addr" jsonschema:"description="`
	}
	type badWhitespaceDesc struct {
		ListenAddr string `json:"listen_addr" jsonschema:"description=   "`
	}
	type badWrongKeyDesc struct {
		ListenAddr string `json:"listen_addr" jsonschema:"xdescription=ok"`
	}
	type badNestedStruct struct {
		Inner badEmptyDesc `json:"inner" jsonschema:"description=ok"`
	}
	type badSliceStruct struct {
		Items []badMissingJSON `json:"items" jsonschema:"description=ok"`
	}
	type badMapStruct struct {
		Items map[string]badMissingJS `json:"items" jsonschema:"description=ok"`
	}

	cases := []badCase{
		// Rule 1: Type format & Category prefix match
		{
			name: "invalid category",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.PluginCategory("unknown"), "unknown.test")
				return s
			},
		},
		{
			name: "invalid type missing dot",
			spec: func() contract.PluginSpec {
				return makeValidSpec(contract.CategoryAuth, "auth_noise")
			},
		},
		{
			name: "invalid type uppercase",
			spec: func() contract.PluginSpec {
				return makeValidSpec(contract.CategoryAuth, "auth.Noise")
			},
		},
		{
			name: "invalid type hyphen",
			spec: func() contract.PluginSpec {
				return makeValidSpec(contract.CategoryAuth, "auth.my-plugin")
			},
		},
		{
			name: "invalid type leading digit in name",
			spec: func() contract.PluginSpec {
				return makeValidSpec(contract.CategoryAuth, "auth.1noise")
			},
		},
		{
			name: "category prefix mismatch",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryTransport, "outbound.tcp")
				return s
			},
		},

		// Rule 2: SlotDefault disallowed categories
		{
			name: "SlotDefault disallowed on transport",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryTransport, "transport.tcp")
				s.SlotDefault = true
				return s
			},
		},
		{
			name: "SlotDefault disallowed on decorator",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryDecorator, "decorator.acl")
				s.SlotDefault = true
				return s
			},
		},
		{
			name: "SlotDefault disallowed on auth",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryAuth, "auth.noise")
				s.SlotDefault = true
				return s
			},
		},
		{
			name: "SlotDefault disallowed on discovery",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryDiscovery, "discovery.relay")
				s.SlotDefault = true
				return s
			},
		},
		{
			name: "SlotDefault disallowed on codec",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryCodec, "codec.len")
				s.SlotDefault = true
				return s
			},
		},
		{
			name: "SlotDefault disallowed on service",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryService, "service.tcp")
				s.SlotDefault = true
				return s
			},
		},

		// Rule 3: Connectors
		{
			name: "transport with >1 connector",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryTransport, "transport.tcp")
				s.Connectors = []contract.ConnectorSpec{
					{HandlerType: "transport.tcp", NewDialSpec: func() any { return &validDialSpec{} }, NewLocalOptions: func() any { return &validLocalOptions{} }},
					{HandlerType: "transport.tcp2", NewDialSpec: func() any { return &validDialSpec{} }, NewLocalOptions: func() any { return &validLocalOptions{} }},
				}
				return s
			},
		},
		{
			name: "transport connector HandlerType != spec.Type",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryTransport, "transport.tcp")
				s.Connectors = []contract.ConnectorSpec{
					{HandlerType: "transport.udp", NewDialSpec: func() any { return &validDialSpec{} }, NewLocalOptions: func() any { return &validLocalOptions{} }},
				}
				return s
			},
		},
		{
			name: "connector empty HandlerType",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryDiscovery, "discovery.holepunch")
				s.Connectors = []contract.ConnectorSpec{
					{HandlerType: "", NewDialSpec: func() any { return &validDialSpec{} }, NewLocalOptions: func() any { return &validLocalOptions{} }},
				}
				return s
			},
		},
		{
			name: "duplicate HandlerType within same plugin",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryDiscovery, "discovery.holepunch")
				s.Connectors = []contract.ConnectorSpec{
					{HandlerType: "discovery.punch_v1", NewDialSpec: func() any { return &validDialSpec{} }, NewLocalOptions: func() any { return &validLocalOptions{} }},
					{HandlerType: "discovery.punch_v1", NewDialSpec: func() any { return &validDialSpec{} }, NewLocalOptions: func() any { return &validLocalOptions{} }},
				}
				return s
			},
		},
		{
			name: "connector nil NewDialSpec",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryDiscovery, "discovery.holepunch")
				s.Connectors = []contract.ConnectorSpec{
					{HandlerType: "discovery.punch_v1", NewDialSpec: nil, NewLocalOptions: func() any { return &validLocalOptions{} }},
				}
				return s
			},
		},
		{
			name: "connector nil NewLocalOptions",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryDiscovery, "discovery.holepunch")
				s.Connectors = []contract.ConnectorSpec{
					{HandlerType: "discovery.punch_v1", NewDialSpec: func() any { return &validDialSpec{} }, NewLocalOptions: nil},
				}
				return s
			},
		},
		{
			name: "connector invalid DialSpec tags",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryDiscovery, "discovery.holepunch")
				s.Connectors = []contract.ConnectorSpec{
					{HandlerType: "discovery.punch_v1", NewDialSpec: func() any { return &badCamelJSON{} }, NewLocalOptions: func() any { return &validLocalOptions{} }},
				}
				return s
			},
		},
		{
			name: "connector invalid LocalOptions tags",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryDiscovery, "discovery.holepunch")
				s.Connectors = []contract.ConnectorSpec{
					{HandlerType: "discovery.punch_v1", NewDialSpec: func() any { return &validDialSpec{} }, NewLocalOptions: func() any { return &badEmptyDesc{} }},
				}
				return s
			},
		},

		// Rule 4: ExtFrameID
		{
			name: "ExtFrameID zero reserved",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryDiscovery, "discovery.relay")
				s.ExtFrames = []contract.ExtFrameDecl{{Name: "zero", ID: 0}}
				return s
			},
		},
		{
			name: "duplicate ExtFrameID within same plugin",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryDiscovery, "discovery.relay")
				s.ExtFrames = []contract.ExtFrameDecl{
					{Name: "a", ID: 0x0010},
					{Name: "b", ID: 0x0010},
				}
				return s
			},
		},

		// Rule 5: NewConfig / NewPlugin & struct tags
		{
			name: "nil NewPlugin",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryAuth, "auth.noise")
				s.NewPlugin = nil
				return s
			},
		},
		{
			name: "nil NewConfig",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryAuth, "auth.noise")
				s.NewConfig = nil
				return s
			},
		},
		{
			name: "NewConfig returns nil",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryAuth, "auth.noise")
				s.NewConfig = func() any { return nil }
				return s
			},
		},
		{
			name: "NewConfig returns value struct instead of pointer",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryAuth, "auth.noise")
				s.NewConfig = func() any { return contract.EmptyConfig{} }
				return s
			},
		},
		{
			name: "NewConfig returns typed nil pointer",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryAuth, "auth.noise")
				s.NewConfig = func() any { return (*validNested)(nil) }
				return s
			},
		},
		{
			name: "NewConfig returns pointer to non-struct",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryAuth, "auth.noise")
				s.NewConfig = func() any { v := 42; return &v }
				return s
			},
		},
		{
			name: "tag camelCase json",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryAuth, "auth.noise")
				s.NewConfig = func() any { return &badCamelJSON{} }
				return s
			},
		},
		{
			name: "tag missing json",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryAuth, "auth.noise")
				s.NewConfig = func() any { return &badMissingJSON{} }
				return s
			},
		},
		{
			name: "tag hyphen json",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryAuth, "auth.noise")
				s.NewConfig = func() any { return &badHyphenJSON{} }
				return s
			},
		},
		{
			name: "tag leading digit json",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryAuth, "auth.noise")
				s.NewConfig = func() any { return &badLeadingDigitJSON{} }
				return s
			},
		},
		{
			name: "tag leading underscore json",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryAuth, "auth.noise")
				s.NewConfig = func() any { return &badLeadingUnderscoreJSON{} }
				return s
			},
		},
		{
			name: "tag omitempty without name",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryAuth, "auth.noise")
				s.NewConfig = func() any { return &badOmitEmptyOnly{} }
				return s
			},
		},
		{
			name: "tag dash json",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryAuth, "auth.noise")
				s.NewConfig = func() any { return &badDashJSON{} }
				return s
			},
		},
		{
			name: "tag missing jsonschema",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryAuth, "auth.noise")
				s.NewConfig = func() any { return &badMissingJS{} }
				return s
			},
		},
		{
			name: "tag empty description=",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryAuth, "auth.noise")
				s.NewConfig = func() any { return &badEmptyDesc{} }
				return s
			},
		},
		{
			name: "tag whitespace description=",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryAuth, "auth.noise")
				s.NewConfig = func() any { return &badWhitespaceDesc{} }
				return s
			},
		},
		{
			name: "tag wrong key prefix before description=",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryAuth, "auth.noise")
				s.NewConfig = func() any { return &badWrongKeyDesc{} }
				return s
			},
		},
		{
			name: "tag nested struct failure",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryAuth, "auth.noise")
				s.NewConfig = func() any { return &badNestedStruct{} }
				return s
			},
		},
		{
			name: "tag slice struct failure",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryAuth, "auth.noise")
				s.NewConfig = func() any { return &badSliceStruct{} }
				return s
			},
		},
		{
			name: "tag map struct failure",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryAuth, "auth.noise")
				s.NewConfig = func() any { return &badMapStruct{} }
				return s
			},
		},

		// Rule 6: LinkKinds & OutboundCaps per category
		{
			name: "transport LinkKinds == 0",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryTransport, "transport.tcp")
				s.LinkKinds = 0
				return s
			},
		},
		{
			name: "transport LinkKinds both stream and packet",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryTransport, "transport.tcp")
				s.LinkKinds = contract.LinkKindStream | contract.LinkKindPacket
				return s
			},
		},
		{
			name: "transport LinkKinds invalid bit",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryTransport, "transport.tcp")
				s.LinkKinds = contract.LinkKinds(4)
				return s
			},
		},
		{
			name: "decorator LinkKinds == 0",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryDecorator, "decorator.acl")
				s.LinkKinds = 0
				return s
			},
		},
		{
			name: "decorator LinkKinds invalid bit",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryDecorator, "decorator.acl")
				s.LinkKinds = contract.LinkKindStream | contract.LinkKinds(8)
				return s
			},
		},
		{
			name: "non-transport/decorator non-zero LinkKinds",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryAuth, "auth.noise")
				s.LinkKinds = contract.LinkKindStream
				return s
			},
		},
		{
			name: "outbound zero OutboundCaps",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryOutbound, "outbound.direct")
				s.OutboundCaps = contract.OutboundCaps{}
				return s
			},
		},
		{
			name: "non-outbound non-zero OutboundCaps",
			spec: func() contract.PluginSpec {
				s := makeValidSpec(contract.CategoryTransport, "transport.tcp")
				s.OutboundCaps = contract.OutboundCaps{Stream: true}
				return s
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := registry.New()
			spec := tc.spec()
			if err := r.RegisterErr(spec); err == nil {
				t.Fatalf("RegisterErr(%q) expected error, got nil", tc.name)
			}
			// Failed registration must not pollute registry.
			if len(r.All()) != 0 {
				t.Fatalf("failed registration polluted registry: %+v", r.All())
			}
			assertRegisterPanics(t, r, spec)
		})
	}
}

func TestRegistry_CrossPluginCollisionsAndValidCases(t *testing.T) {
	t.Run("transport 0 or 1 connector with matching HandlerType", func(t *testing.T) {
		r := registry.New()

		// 0 connectors is valid
		s0 := makeValidSpec(contract.CategoryTransport, "transport.passive")
		s0.LinkKinds = contract.LinkKindPacket
		if err := r.RegisterErr(s0); err != nil {
			t.Fatalf("transport with 0 connectors failed: %v", err)
		}

		// 1 connector with HandlerType == spec.Type is valid
		s1 := makeValidSpec(contract.CategoryTransport, "transport.tcp")
		s1.NewConfig = func() any { return &validConfig{} }
		s1.Connectors = []contract.ConnectorSpec{
			{
				HandlerType:     "transport.tcp",
				NewDialSpec:     func() any { return &validDialSpec{} },
				NewLocalOptions: func() any { return &validLocalOptions{} },
			},
		}
		if err := r.RegisterErr(s1); err != nil {
			t.Fatalf("transport with 1 matching connector failed: %v", err)
		}

		owner, conn, ok := r.Connector("transport.tcp")
		if !ok || owner.Type != "transport.tcp" || conn.HandlerType != "transport.tcp" {
			t.Fatalf("Connector lookup mismatch: ok=%v owner=%q conn=%q", ok, owner.Type, conn.HandlerType)
		}
	})

	t.Run("embedded struct flattening and valid SlotDefaults", func(t *testing.T) {
		r := registry.New()

		for _, tc := range []struct {
			cat contract.PluginCategory
			typ string
		}{
			{contract.CategoryOutbound, "outbound.direct"},
			{contract.CategoryMux, "mux.multipath"},
			{contract.CategoryPathPolicy, "path.latency_first"},
		} {
			s := makeValidSpec(tc.cat, tc.typ)
			s.SlotDefault = true
			s.NewConfig = func() any { return &validEmbeddedConfig{} }
			if err := r.RegisterErr(s); err != nil {
				t.Fatalf("RegisterErr(%q) failed: %v", tc.typ, err)
			}
			got, ok := r.SlotDefault(tc.cat)
			if !ok || got.Type != tc.typ {
				t.Fatalf("SlotDefault(%q) = (%q, %v), want %q", tc.cat, got.Type, ok, tc.typ)
			}
		}

		// Duplicate SlotDefault in same category must fail
		dupDefault := makeValidSpec(contract.CategoryOutbound, "outbound.socks5")
		dupDefault.SlotDefault = true
		if err := r.RegisterErr(dupDefault); err == nil {
			t.Fatal("duplicate SlotDefault in same category expected error, got nil")
		}
		assertRegisterPanics(t, r, dupDefault)
	})

	t.Run("duplicate Type, HandlerType, ExtFrameID across plugins", func(t *testing.T) {
		r := registry.New()

		p1 := makeValidSpec(contract.CategoryDiscovery, "discovery.host_relay")
		p1.Connectors = []contract.ConnectorSpec{
			{
				HandlerType:     "discovery.relay_v1",
				NewDialSpec:     func() any { return &validDialSpec{} },
				NewLocalOptions: func() any { return &validLocalOptions{} },
			},
		}
		p1.ExtFrames = []contract.ExtFrameDecl{{Name: "relay.v1", ID: 0x0001}}
		if err := r.RegisterErr(p1); err != nil {
			t.Fatalf("RegisterErr(p1) failed: %v", err)
		}

		// Duplicate Type
		dupType := makeValidSpec(contract.CategoryDiscovery, "discovery.host_relay")
		if err := r.RegisterErr(dupType); err == nil {
			t.Fatal("duplicate Type expected error, got nil")
		}
		assertRegisterPanics(t, r, dupType)

		// Duplicate HandlerType across plugins
		dupHandler := makeValidSpec(contract.CategoryDiscovery, "discovery.other")
		dupHandler.Connectors = []contract.ConnectorSpec{
			{
				HandlerType:     "discovery.relay_v1",
				NewDialSpec:     func() any { return &validDialSpec{} },
				NewLocalOptions: func() any { return &validLocalOptions{} },
			},
		}
		if err := r.RegisterErr(dupHandler); err == nil {
			t.Fatal("duplicate HandlerType across plugins expected error, got nil")
		}
		if _, ok := r.Lookup("discovery.other"); ok {
			t.Fatal("failed duplicate HandlerType plugin leaked into Registry")
		}
		assertRegisterPanics(t, r, dupHandler)

		// Duplicate ExtFrameID across plugins
		dupExt := makeValidSpec(contract.CategoryDiscovery, "discovery.punch")
		dupExt.ExtFrames = []contract.ExtFrameDecl{{Name: "punch.v1", ID: 0x0001}}
		if err := r.RegisterErr(dupExt); err == nil {
			t.Fatal("duplicate ExtFrameID across plugins expected error, got nil")
		}
		if _, ok := r.Lookup("discovery.punch"); ok {
			t.Fatal("failed duplicate ExtFrameID plugin leaked into Registry")
		}
		assertRegisterPanics(t, r, dupExt)
	})

	t.Run("queries sorted and return isolated copies", func(t *testing.T) {
		r := registry.New()
		r.Register(makeValidSpec(contract.CategoryDecorator, "decorator.xff"))
		r.Register(makeValidSpec(contract.CategoryDecorator, "decorator.acl"))
		r.Register(makeValidSpec(contract.CategoryAuth, "auth.noise"))

		decs := r.ByCategory(contract.CategoryDecorator)
		if len(decs) != 2 || decs[0].Type != "decorator.acl" || decs[1].Type != "decorator.xff" {
			t.Fatalf("ByCategory unexpected order/len: %+v", decs)
		}
		all := r.All()
		if len(all) != 3 || all[0].Type != "auth.noise" || all[1].Type != "decorator.acl" || all[2].Type != "decorator.xff" {
			t.Fatalf("All() unexpected order/len: %+v", all)
		}
		if _, ok := r.Lookup("nonexistent.plugin"); ok {
			t.Fatal("Lookup of missing plugin returned ok=true")
		}
		if _, _, ok := r.Connector("nonexistent.handler"); ok {
			t.Fatal("Connector of missing handler returned ok=true")
		}
	})

	t.Run("concurrent registration and lookup safety", func(t *testing.T) {
		r := registry.New()
		var wg sync.WaitGroup
		for i := 0; i < 12; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				name := "auth.plugin_" + string(rune('a'+idx))
				_ = r.RegisterErr(makeValidSpec(contract.CategoryAuth, name))
				_, _ = r.Lookup(name)
				_ = r.ByCategory(contract.CategoryAuth)
				_ = r.All()
			}(i)
		}
		wg.Wait()
		if got := len(r.ByCategory(contract.CategoryAuth)); got != 12 {
			t.Fatalf("concurrent RegisterErr count = %d, want 12", got)
		}
	})
}
