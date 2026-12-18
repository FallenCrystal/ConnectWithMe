package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
)

// DecodedPlugin holds a validated PluginEnvelope alongside its PluginSpec and decoded config struct.
type DecodedPlugin struct {
	Envelope PluginEnvelope
	Spec     contract.PluginSpec
	Config   any
}

// DecodedCandidate holds a validated CandidateMount alongside its decoded DialSpec, LocalOptions, and Decorators.
type DecodedCandidate struct {
	Mount        CandidateMount
	OwnerSpec    contract.PluginSpec
	DialSpec     any
	LocalOptions any
	Decorators   []DecodedPlugin
}

// DecodedUpstream holds a validated UpstreamMount and its decoded bootstrap candidates.
type DecodedUpstream struct {
	Mount      UpstreamMount
	Candidates []DecodedCandidate
}

// DecodedInbound holds a validated InboundMount and its decoded transport and decorator chain.
type DecodedInbound struct {
	Mount      InboundMount
	Transport  DecodedPlugin
	Decorators []DecodedPlugin
}

// DecodedService holds a validated ServiceMount and its decoded service and codec chain.
type DecodedService struct {
	Mount   ServiceMount
	Service DecodedPlugin
	Codecs  []DecodedPlugin
}

// DecodedDialProfile holds a validated DialProfile and its decoded local_options and decorators.
type DecodedDialProfile struct {
	Profile      DialProfile
	OwnerSpec    contract.PluginSpec
	LocalOptions any
	Decorators   []DecodedPlugin
}

// DecodedNetwork holds a fully decoded and Stage-7-validated network configuration.
type DecodedNetwork struct {
	Config       NetworkConfig
	Auth         DecodedPlugin
	Mux          DecodedPlugin
	PathPolicy   DecodedPlugin
	Outbounds    []DecodedPlugin
	Inbounds     []DecodedInbound
	Upstreams    []DecodedUpstream
	Discovery    []DecodedPlugin
	Services     []DecodedService
	DialProfiles []DecodedDialProfile
}

// LoadResult holds the output of the 7-stage deterministic configuration loader.
type LoadResult struct {
	Root         RootConfig
	Networks     []DecodedNetwork
	Warnings     []Diagnostic
	ProfilePath  string
	LoadedFiles  []string
	SchemaBundle *schema.SchemaBundle

	resolvedRoot *trackedNode
	secretPtrs   map[string]bool
	registry     *registry.Registry
}

// FilePathRef describes a non-empty schema.FilePath input asset reference in a loaded profile.
type FilePathRef struct {
	JSONPointer string
	Value       schema.FilePath
	ResolvedAbs string
}

// ResolvePath resolves p relative to the top-level profile's directory (02 §2, 03 §1.3).
func (r *LoadResult) ResolvePath(p schema.FilePath) string {
	s := string(p)
	if s == "" || filepath.IsAbs(s) {
		return s
	}
	if r == nil || r.ProfilePath == "" {
		return filepath.Clean(s)
	}
	return filepath.Clean(filepath.Join(filepath.Dir(r.ProfilePath), s))
}

// WatchFiles returns the sorted, deduplicated list of local filesystem paths whose
// modification should trigger a config reload (LoadedFiles ∪ CollectFilePaths, excluding log_file.path).
func (r *LoadResult) WatchFiles() []string {
	if r == nil {
		return nil
	}
	logPath := ""
	if r.Root.Runtime.LogFile.Path != "" {
		logPath = filepath.Clean(r.ResolvePath(r.Root.Runtime.LogFile.Path))
	}

	seen := make(map[string]bool)
	addPath := func(p string) {
		if p == "" || strings.HasPrefix(p, "builtin:") {
			return
		}
		clean := filepath.Clean(p)
		if logPath != "" && clean == logPath {
			return
		}
		seen[clean] = true
	}

	if r.ProfilePath != "" {
		addPath(r.ProfilePath)
	}
	for _, f := range r.LoadedFiles {
		addPath(f)
	}
	for _, ref := range r.CollectFilePaths() {
		addPath(ref.ResolvedAbs)
	}

	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// PrintResolved returns formatted JSON of the resolved configuration (post-extends,
// post-interpolation, post-slot-materialization), redacting SecretString fields and
// secret-marked parameter values unless showSecrets is true.
func (r *LoadResult) PrintResolved(showSecrets bool) ([]byte, error) {
	if r == nil || r.resolvedRoot == nil {
		return nil, fmt.Errorf("config: no resolved configuration available")
	}
	cp := r.resolvedRoot.clone()
	if !showSecrets {
		redactTrackedNode(cp, nil, r.secretPtrs)
	}
	return json.MarshalIndent(cp.toInterface(), "", "  ")
}

// CollectFilePaths inspects all enabled networks and decoded plugin/connector structs
// for non-empty schema.FilePath fields, returning references with JSON Pointers matching
// the original array indices in resolvedRoot. Root.Runtime.LogFile.Path is excluded.
func (r *LoadResult) CollectFilePaths() []FilePathRef {
	if r == nil {
		return nil
	}
	reg := r.registry
	if reg == nil {
		reg = registry.Default()
	}

	var refs []FilePathRef
	for ni, dn := range r.Networks {
		netCfg := dn.Config
		if !netCfg.IsEnabled() {
			continue
		}
		netTokens := []string{"networks", strconv.Itoa(ni)}

		// Auth, Mux, PathPolicy
		collectFilePathsFromValue(reflect.ValueOf(dn.Auth.Config), append(slices.Clone(netTokens), "auth", "config"), r, &refs)
		collectFilePathsFromValue(reflect.ValueOf(dn.Mux.Config), append(slices.Clone(netTokens), "mux", "config"), r, &refs)
		collectFilePathsFromValue(reflect.ValueOf(dn.PathPolicy.Config), append(slices.Clone(netTokens), "path_policy", "config"), r, &refs)

		// Outbounds
		enabledObIdx := -1
		for oi, rawOb := range netCfg.Outbounds {
			if !rawOb.IsEnabled() {
				continue
			}
			enabledObIdx++
			if enabledObIdx >= len(dn.Outbounds) {
				break
			}
			ob := dn.Outbounds[enabledObIdx]
			collectFilePathsFromValue(reflect.ValueOf(ob.Config), append(slices.Clone(netTokens), "outbounds", strconv.Itoa(oi), "config"), r, &refs)
		}

		// Inbounds & Decorators
		enabledInbIdx := -1
		for ii, rawInb := range netCfg.Inbounds {
			if !rawInb.IsEnabled() {
				continue
			}
			enabledInbIdx++
			if enabledInbIdx >= len(dn.Inbounds) {
				break
			}
			di := dn.Inbounds[enabledInbIdx]
			inbTokens := append(slices.Clone(netTokens), "inbounds", strconv.Itoa(ii))
			collectFilePathsFromValue(reflect.ValueOf(di.Transport.Config), append(slices.Clone(inbTokens), "transport", "config"), r, &refs)

			enabledDecIdx := -1
			for decIdx, rawDec := range rawInb.Decorators {
				if !rawDec.IsEnabled() {
					continue
				}
				enabledDecIdx++
				if enabledDecIdx >= len(di.Decorators) {
					break
				}
				dec := di.Decorators[enabledDecIdx]
				collectFilePathsFromValue(reflect.ValueOf(dec.Config), append(slices.Clone(inbTokens), "decorators", strconv.Itoa(decIdx), "config"), r, &refs)
			}
		}

		// Upstreams & BootstrapCandidates & Decorators
		enabledUpIdx := -1
		for ui, rawUp := range netCfg.Upstreams {
			if !rawUp.IsEnabled() {
				continue
			}
			enabledUpIdx++
			if enabledUpIdx >= len(dn.Upstreams) {
				break
			}
			du := dn.Upstreams[enabledUpIdx]
			upTokens := append(slices.Clone(netTokens), "upstreams", strconv.Itoa(ui))

			enabledCandIdx := -1
			for ci, rawCand := range rawUp.BootstrapCandidates {
				if !rawCand.IsEnabled() {
					continue
				}
				enabledCandIdx++
				if enabledCandIdx >= len(du.Candidates) {
					break
				}
				dc := du.Candidates[enabledCandIdx]
				cTokens := append(slices.Clone(upTokens), "bootstrap_candidates", strconv.Itoa(ci))
				collectFilePathsFromValue(reflect.ValueOf(dc.DialSpec), append(slices.Clone(cTokens), "spec"), r, &refs)
				collectFilePathsFromValue(reflect.ValueOf(dc.LocalOptions), append(slices.Clone(cTokens), "local_options"), r, &refs)

				enabledDecIdx := -1
				for decIdx, rawDec := range rawCand.Decorators {
					if !rawDec.IsEnabled() {
						continue
					}
					enabledDecIdx++
					if enabledDecIdx >= len(dc.Decorators) {
						break
					}
					dec := dc.Decorators[enabledDecIdx]
					collectFilePathsFromValue(reflect.ValueOf(dec.Config), append(slices.Clone(cTokens), "decorators", strconv.Itoa(decIdx), "config"), r, &refs)
				}
			}
		}

		// Discovery (including CandidateSpecProvider)
		enabledDiscIdx := -1
		for di, rawDisc := range netCfg.Discovery {
			if !rawDisc.IsEnabled() {
				continue
			}
			enabledDiscIdx++
			if enabledDiscIdx >= len(dn.Discovery) {
				break
			}
			disc := dn.Discovery[enabledDiscIdx]
			cfgTokens := append(slices.Clone(netTokens), "discovery", strconv.Itoa(di), "config")
			collectFilePathsFromValue(reflect.ValueOf(disc.Config), cfgTokens, r, &refs)

			if prov, ok := disc.Config.(contract.CandidateSpecProvider); ok {
				for ci, entry := range prov.CandidateSpecs() {
					_, connSpec, found := reg.Connector(entry.HandlerType)
					if !found || connSpec.NewDialSpec == nil {
						continue
					}
					dialSpec := connSpec.NewDialSpec()
					trimmed := bytes.TrimSpace(entry.Spec)
					if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
						trimmed = []byte("{}")
					}
					if err := json.Unmarshal(trimmed, dialSpec); err != nil {
						continue
					}
					specTokens := append(slices.Clone(cfgTokens), "candidates", strconv.Itoa(ci), "spec")
					collectFilePathsFromValue(reflect.ValueOf(dialSpec), specTokens, r, &refs)
				}
			}
		}

		// Services & Codecs
		enabledSvcIdx := -1
		for si, rawSvc := range netCfg.Services {
			if !rawSvc.IsEnabled() {
				continue
			}
			enabledSvcIdx++
			if enabledSvcIdx >= len(dn.Services) {
				break
			}
			ds := dn.Services[enabledSvcIdx]
			sTokens := append(slices.Clone(netTokens), "services", strconv.Itoa(si))
			collectFilePathsFromValue(reflect.ValueOf(ds.Service.Config), append(slices.Clone(sTokens), "service", "config"), r, &refs)

			enabledCodecIdx := -1
			for ci, rawCd := range rawSvc.Codecs {
				if !rawCd.IsEnabled() {
					continue
				}
				enabledCodecIdx++
				if enabledCodecIdx >= len(ds.Codecs) {
					break
				}
				cd := ds.Codecs[enabledCodecIdx]
				collectFilePathsFromValue(reflect.ValueOf(cd.Config), append(slices.Clone(sTokens), "codecs", strconv.Itoa(ci), "config"), r, &refs)
			}
		}

		// DialProfiles
		for pi, ddp := range dn.DialProfiles {
			pTokens := append(slices.Clone(netTokens), "connection", "candidate_policy", "dial_profiles", strconv.Itoa(pi))
			if ddp.LocalOptions != nil {
				collectFilePathsFromValue(reflect.ValueOf(ddp.LocalOptions), append(slices.Clone(pTokens), "local_options"), r, &refs)
			}
			enabledDecIdx := -1
			for decIdx, rawDec := range ddp.Profile.Decorators {
				if !rawDec.IsEnabled() {
					continue
				}
				enabledDecIdx++
				if enabledDecIdx >= len(ddp.Decorators) {
					break
				}
				dec := ddp.Decorators[enabledDecIdx]
				collectFilePathsFromValue(reflect.ValueOf(dec.Config), append(slices.Clone(pTokens), "decorators", strconv.Itoa(decIdx), "config"), r, &refs)
			}
		}
	}
	return refs
}

func collectFilePathsFromValue(v reflect.Value, tokens []string, r *LoadResult, out *[]FilePathRef) {
	if !v.IsValid() {
		return
	}
	for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return
		}
		v = v.Elem()
	}
	if v.Type() == filePathType {
		s := v.String()
		if s != "" {
			fp := schema.FilePath(s)
			*out = append(*out, FilePathRef{
				JSONPointer: formatJSONPointer(tokens),
				Value:       fp,
				ResolvedAbs: r.ResolvePath(fp),
			})
		}
		return
	}
	switch v.Kind() {
	case reflect.Struct:
		t := v.Type()
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			name, embed := structFieldJSONName(f)
			if name == "-" {
				continue
			}
			if embed {
				collectFilePathsFromValue(v.Field(i), tokens, r, out)
				continue
			}
			collectFilePathsFromValue(v.Field(i), append(slices.Clone(tokens), name), r, out)
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			collectFilePathsFromValue(v.Index(i), append(slices.Clone(tokens), strconv.Itoa(i)), r, out)
		}
	case reflect.Map:
		if v.Type().Key().Kind() == reflect.String {
			keys := v.MapKeys()
			slices.SortFunc(keys, func(a, b reflect.Value) int {
				return strings.Compare(a.String(), b.String())
			})
			for _, k := range keys {
				collectFilePathsFromValue(v.MapIndex(k), append(slices.Clone(tokens), k.String()), r, out)
			}
		}
	}
}

// ResolvedBundleJSON returns a self-contained resolved JSON configuration suitable for `cwm bundle`:
// extends and params are stripped, $schema is preserved, profile_meta.name is optionally overridden,
// and asset paths in rewrites (keyed by JSON Pointer) are replaced with the given values.
func (r *LoadResult) ResolvedBundleJSON(rewrites map[string]string, profileNameOverride string) ([]byte, error) {
	if r == nil || r.resolvedRoot == nil {
		return nil, fmt.Errorf("config: no resolved configuration available")
	}
	cp := r.resolvedRoot.clone()
	cp.deleteMember("extends")
	cp.deleteMember("params")

	if profileNameOverride != "" {
		if pm, pmOrig, ok := cp.getMember("profile_meta"); ok && pm != nil && pm.Kind == kindObject {
			pm.setMember("name", pmOrig, makeStringNode(profileNameOverride, pmOrig))
		} else {
			cp.setMember("profile_meta", cp.Origin, makeObjectNode(
				cp.Origin,
				trackedMember{Key: "name", KeyOrigin: cp.Origin, Value: makeStringNode(profileNameOverride, cp.Origin)},
			))
		}
	}

	if len(rewrites) > 0 {
		ptrs := make([]string, 0, len(rewrites))
		for ptr := range rewrites {
			ptrs = append(ptrs, ptr)
		}
		slices.Sort(ptrs)
		for _, ptr := range ptrs {
			if err := setTrackedStringAtPointer(cp, ptr, rewrites[ptr]); err != nil {
				return nil, err
			}
		}
	}

	return json.MarshalIndent(cp.toInterface(), "", "  ")
}

func setTrackedStringAtPointer(root *trackedNode, ptr, newVal string) error {
	if root == nil || !strings.HasPrefix(ptr, "/") {
		return fmt.Errorf("config: invalid rewrite JSON pointer %q", ptr)
	}
	rawTokens := strings.Split(strings.TrimPrefix(ptr, "/"), "/")
	cur := root
	for i := 0; i < len(rawTokens)-1; i++ {
		tok := unescapeJSONPointerToken(rawTokens[i])
		switch cur.Kind {
		case kindObject:
			next, _, ok := cur.getMember(tok)
			if !ok || next == nil {
				return fmt.Errorf("config: rewrite pointer %q: missing object key %q", ptr, tok)
			}
			cur = next
		case kindArray:
			idx := parseArrayIdx(tok)
			if idx < 0 || idx >= len(cur.Elems) {
				return fmt.Errorf("config: rewrite pointer %q: invalid array index %q", ptr, tok)
			}
			cur = cur.Elems[idx]
		default:
			return fmt.Errorf("config: rewrite pointer %q: cannot traverse non-container at %q", ptr, tok)
		}
	}

	lastTok := unescapeJSONPointerToken(rawTokens[len(rawTokens)-1])
	switch cur.Kind {
	case kindObject:
		existing, orig, ok := cur.getMember(lastTok)
		if !ok {
			return fmt.Errorf("config: rewrite pointer %q: missing target key %q", ptr, lastTok)
		}
		if existing != nil {
			orig = existing.Origin
		}
		cur.setMember(lastTok, orig, makeStringNode(newVal, orig))
		return nil
	case kindArray:
		idx := parseArrayIdx(lastTok)
		if idx < 0 || idx >= len(cur.Elems) {
			return fmt.Errorf("config: rewrite pointer %q: invalid target array index %q", ptr, lastTok)
		}
		cur.Elems[idx] = makeStringNode(newVal, cur.Elems[idx].Origin)
		return nil
	default:
		return fmt.Errorf("config: rewrite pointer %q: target parent is not object or array", ptr)
	}
}

func redactTrackedNode(n *trackedNode, tokens []string, secretPtrs map[string]bool) {
	if n == nil {
		return
	}
	ptr := formatJSONPointer(tokens)
	if secretPtrs[ptr] && n.Kind != kindNull {
		*n = *makeStringNode("[REDACTED]", n.Origin)
		return
	}
	switch n.Kind {
	case kindObject:
		for i := range n.Members {
			childTokens := append(slices.Clone(tokens), n.Members[i].Key)
			redactTrackedNode(n.Members[i].Value, childTokens, secretPtrs)
		}
	case kindArray:
		for i := range n.Elems {
			childTokens := append(slices.Clone(tokens), strconv.Itoa(i))
			redactTrackedNode(n.Elems[i], childTokens, secretPtrs)
		}
	}
}

func decodeStage6(
	stdJSON []byte,
	rootNode *trackedNode,
	reg *registry.Registry,
	secretPtrs map[string]bool,
) (RootConfig, []DecodedNetwork, error) {
	root := RootConfig{
		Runtime: DefaultRuntimeConfig(),
	}
	if err := json.Unmarshal(stdJSON, &root); err != nil {
		return RootConfig{}, nil, newSingleError(
			ErrSchemaViolation,
			StageDecode,
			rootNode.Origin,
			"",
			fmt.Sprintf("failed to decode root config: %v", err),
			err,
		)
	}

	decodedNets := make([]DecodedNetwork, 0, len(root.Networks))
	for ni := range root.Networks {
		netCfg := &root.Networks[ni]
		netBaseTokens := []string{"networks", strconv.Itoa(ni)}
		applyNetworkDefaults(netCfg, rootNode, netBaseTokens)

		if !netCfg.IsEnabled() {
			collectDisabledNetworkSecrets(*netCfg, reg, netBaseTokens, secretPtrs)
			decodedNets = append(decodedNets, DecodedNetwork{Config: *netCfg})
			continue
		}

		dn := DecodedNetwork{Config: *netCfg}
		var err error

		// Auth
		dn.Auth, err = decodeEnvelope(netCfg.Auth, contract.CategoryAuth, reg, rootNode, append(slices.Clone(netBaseTokens), "auth"), secretPtrs)
		if err != nil {
			return RootConfig{}, nil, err
		}

		// Mux
		if netCfg.Mux == nil {
			return RootConfig{}, nil, newSingleError(ErrNoSlotDefault, StageSlotDefaults, lookupOrigin(rootNode, netBaseTokens, false), formatJSONPointer(append(slices.Clone(netBaseTokens), "mux")), "missing mux slot", nil)
		}
		dn.Mux, err = decodeEnvelope(*netCfg.Mux, contract.CategoryMux, reg, rootNode, append(slices.Clone(netBaseTokens), "mux"), secretPtrs)
		if err != nil {
			return RootConfig{}, nil, err
		}

		// PathPolicy
		if netCfg.PathPolicy == nil {
			return RootConfig{}, nil, newSingleError(ErrNoSlotDefault, StageSlotDefaults, lookupOrigin(rootNode, netBaseTokens, false), formatJSONPointer(append(slices.Clone(netBaseTokens), "path_policy")), "missing path_policy slot", nil)
		}
		dn.PathPolicy, err = decodeEnvelope(*netCfg.PathPolicy, contract.CategoryPathPolicy, reg, rootNode, append(slices.Clone(netBaseTokens), "path_policy"), secretPtrs)
		if err != nil {
			return RootConfig{}, nil, err
		}

		// Outbounds
		for oi, ob := range netCfg.Outbounds {
			obTokens := append(slices.Clone(netBaseTokens), "outbounds", strconv.Itoa(oi))
			if !ob.IsEnabled() {
				collectEnvelopeSecrets(ob, reg, obTokens, secretPtrs)
				continue
			}
			dp, err := decodeEnvelope(ob, contract.CategoryOutbound, reg, rootNode, obTokens, secretPtrs)
			if err != nil {
				return RootConfig{}, nil, err
			}
			dn.Outbounds = append(dn.Outbounds, dp)
		}

		// Inbounds
		for ii, inb := range netCfg.Inbounds {
			inbTokens := append(slices.Clone(netBaseTokens), "inbounds", strconv.Itoa(ii))
			if !inb.IsEnabled() {
				collectEnvelopeSecrets(inb.Transport, reg, append(slices.Clone(inbTokens), "transport"), secretPtrs)
				for di, dec := range inb.Decorators {
					collectEnvelopeSecrets(dec, reg, append(slices.Clone(inbTokens), "decorators", strconv.Itoa(di)), secretPtrs)
				}
				continue
			}
			tr, err := decodeEnvelope(inb.Transport, contract.CategoryTransport, reg, rootNode, append(slices.Clone(inbTokens), "transport"), secretPtrs)
			if err != nil {
				return RootConfig{}, nil, err
			}
			var decs []DecodedPlugin
			for di, dec := range inb.Decorators {
				decTokens := append(slices.Clone(inbTokens), "decorators", strconv.Itoa(di))
				if !dec.IsEnabled() {
					collectEnvelopeSecrets(dec, reg, decTokens, secretPtrs)
					continue
				}
				d, err := decodeEnvelope(dec, contract.CategoryDecorator, reg, rootNode, decTokens, secretPtrs)
				if err != nil {
					return RootConfig{}, nil, err
				}
				decs = append(decs, d)
			}
			dn.Inbounds = append(dn.Inbounds, DecodedInbound{
				Mount:      inb,
				Transport:  tr,
				Decorators: decs,
			})
		}

		// Upstreams & BootstrapCandidates
		for ui, up := range netCfg.Upstreams {
			upTokens := append(slices.Clone(netBaseTokens), "upstreams", strconv.Itoa(ui))
			if !up.IsEnabled() {
				for ci, cand := range up.BootstrapCandidates {
					collectCandidateSecrets(cand, reg, append(slices.Clone(upTokens), "bootstrap_candidates", strconv.Itoa(ci)), secretPtrs)
				}
				continue
			}
			du := DecodedUpstream{Mount: up}
			for ci, cand := range up.BootstrapCandidates {
				cTokens := append(slices.Clone(upTokens), "bootstrap_candidates", strconv.Itoa(ci))
				if !cand.IsEnabled() {
					collectCandidateSecrets(cand, reg, cTokens, secretPtrs)
					continue
				}
				dc, err := decodeCandidate(cand, reg, rootNode, cTokens, secretPtrs)
				if err != nil {
					return RootConfig{}, nil, err
				}
				du.Candidates = append(du.Candidates, dc)
			}
			dn.Upstreams = append(dn.Upstreams, du)
		}

		// Discovery
		for di, disc := range netCfg.Discovery {
			dTokens := append(slices.Clone(netBaseTokens), "discovery", strconv.Itoa(di))
			if !disc.IsEnabled() {
				collectEnvelopeSecrets(disc, reg, dTokens, secretPtrs)
				continue
			}
			dp, err := decodeEnvelope(disc, contract.CategoryDiscovery, reg, rootNode, dTokens, secretPtrs)
			if err != nil {
				return RootConfig{}, nil, err
			}
			dn.Discovery = append(dn.Discovery, dp)
		}

		// Services
		for si, svc := range netCfg.Services {
			sTokens := append(slices.Clone(netBaseTokens), "services", strconv.Itoa(si))
			if !svc.IsEnabled() {
				collectEnvelopeSecrets(svc.Service, reg, append(slices.Clone(sTokens), "service"), secretPtrs)
				for ci, cd := range svc.Codecs {
					collectEnvelopeSecrets(cd, reg, append(slices.Clone(sTokens), "codecs", strconv.Itoa(ci)), secretPtrs)
				}
				continue
			}
			ds, err := decodeEnvelope(svc.Service, contract.CategoryService, reg, rootNode, append(slices.Clone(sTokens), "service"), secretPtrs)
			if err != nil {
				return RootConfig{}, nil, err
			}
			var codecs []DecodedPlugin
			for ci, cd := range svc.Codecs {
				cTokens := append(slices.Clone(sTokens), "codecs", strconv.Itoa(ci))
				if !cd.IsEnabled() {
					collectEnvelopeSecrets(cd, reg, cTokens, secretPtrs)
					continue
				}
				c, err := decodeEnvelope(cd, contract.CategoryCodec, reg, rootNode, cTokens, secretPtrs)
				if err != nil {
					return RootConfig{}, nil, err
				}
				codecs = append(codecs, c)
			}
			dn.Services = append(dn.Services, DecodedService{
				Mount:   svc,
				Service: ds,
				Codecs:  codecs,
			})
		}

		// DialProfiles
		for pi, dp := range netCfg.Connection.CandidatePolicy.DialProfiles {
			pTokens := append(slices.Clone(netBaseTokens), "connection", "candidate_policy", "dial_profiles", strconv.Itoa(pi))
			ddp, err := decodeDialProfile(dp, reg, rootNode, pTokens, secretPtrs)
			if err != nil {
				return RootConfig{}, nil, err
			}
			dn.DialProfiles = append(dn.DialProfiles, ddp)
		}

		decodedNets = append(decodedNets, dn)
	}

	collectSecretPointers(reflect.ValueOf(root), nil, secretPtrs)
	return root, decodedNets, nil
}

func applyNetworkDefaults(net *NetworkConfig, rootNode *trackedNode, netTokens []string) {
	defConn := DefaultConnectionConfig()
	if net.Connection.MaxConcurrentDials == 0 {
		net.Connection.MaxConcurrentDials = defConn.MaxConcurrentDials
	}
	if net.Connection.DialStagger == 0 {
		net.Connection.DialStagger = defConn.DialStagger
	}
	if net.Connection.CandidateRecheckInterval == 0 {
		net.Connection.CandidateRecheckInterval = defConn.CandidateRecheckInterval
	}
	if net.Connection.SessionIdleGrace == 0 {
		net.Connection.SessionIdleGrace = defConn.SessionIdleGrace
	}
	if net.Connection.PeerSessionIdleTimeout == 0 {
		net.Connection.PeerSessionIdleTimeout = defConn.PeerSessionIdleTimeout
	}

	denyTokens := append(slices.Clone(netTokens), "connection", "candidate_policy", "deny_remote_cidrs")
	if !rootNode.memberExists(denyTokens...) {
		net.Connection.CandidatePolicy.DenyRemoteCIDRs = DefaultDenyRemoteCIDRs()
	}

	defUp := DefaultUpstreamBackoff()
	for i := range net.Upstreams {
		if net.Upstreams[i].ReconnectBackoffMin == 0 {
			net.Upstreams[i].ReconnectBackoffMin = defUp.min
		}
		if net.Upstreams[i].ReconnectBackoffMax == 0 {
			net.Upstreams[i].ReconnectBackoffMax = defUp.max
		}
	}

	if net.DefaultOutbound == "" && len(net.Outbounds) > 0 {
		net.DefaultOutbound = net.Outbounds[0].ID
	}
}

func DefaultUpstreamBackoff() struct{ min, max schema.Duration } {
	return struct{ min, max schema.Duration }{
		min: schema.Duration(500 * 1e6),
		max: schema.Duration(15 * 1e9),
	}
}

func decodeEnvelope(
	env PluginEnvelope,
	expectedCat contract.PluginCategory,
	reg *registry.Registry,
	rootNode *trackedNode,
	tokens []string,
	secretPtrs map[string]bool,
) (DecodedPlugin, error) {
	spec, ok := reg.Lookup(env.Type)
	if !ok {
		typeTokens := append(slices.Clone(tokens), "type")
		return DecodedPlugin{}, newSingleError(
			ErrUnknownPluginType,
			StageDecode,
			lookupOrigin(rootNode, typeTokens, false),
			formatJSONPointer(typeTokens),
			fmt.Sprintf("unknown plugin type %q", env.Type),
			nil,
		)
	}
	if spec.Category != expectedCat {
		typeTokens := append(slices.Clone(tokens), "type")
		return DecodedPlugin{}, newSingleError(
			ErrSlotCategory,
			StageSemantic,
			lookupOrigin(rootNode, typeTokens, false),
			formatJSONPointer(typeTokens),
			fmt.Sprintf("plugin %q has category %q, expected %q", env.Type, spec.Category, expectedCat),
			nil,
		)
	}

	cfg := spec.NewConfig()
	cfgTokens := append(slices.Clone(tokens), "config")
	if trimmed := bytes.TrimSpace(env.Config); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if err := json.Unmarshal(trimmed, cfg); err != nil {
			return DecodedPlugin{}, newSingleError(
				ErrSchemaViolation,
				StageDecode,
				lookupOrigin(rootNode, cfgTokens, false),
				formatJSONPointer(cfgTokens),
				fmt.Sprintf("decode %s config: %v", env.Type, err),
				err,
			)
		}
	}
	if val, ok := cfg.(contract.Validator); ok {
		if err := val.Validate(); err != nil {
			return DecodedPlugin{}, newSingleError(
				ErrSchemaViolation,
				StageDecode,
				lookupOrigin(rootNode, cfgTokens, false),
				formatJSONPointer(cfgTokens),
				err.Error(),
				err,
			)
		}
	}

	collectSecretPointers(reflect.ValueOf(cfg), cfgTokens, secretPtrs)
	return DecodedPlugin{
		Envelope: env,
		Spec:     spec,
		Config:   cfg,
	}, nil
}

func decodeCandidate(
	cand CandidateMount,
	reg *registry.Registry,
	rootNode *trackedNode,
	tokens []string,
	secretPtrs map[string]bool,
) (DecodedCandidate, error) {
	ownerSpec, connSpec, ok := reg.Connector(cand.HandlerType)
	if !ok {
		htTokens := append(slices.Clone(tokens), "handler_type")
		return DecodedCandidate{}, newSingleError(
			ErrDanglingReference,
			StageSemantic,
			lookupOrigin(rootNode, htTokens, false),
			formatJSONPointer(htTokens),
			fmt.Sprintf("no connector registered for handler_type %q", cand.HandlerType),
			nil,
		)
	}

	dialSpec := connSpec.NewDialSpec()
	specTokens := append(slices.Clone(tokens), "spec")
	if trimmed := bytes.TrimSpace(cand.Spec); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if err := json.Unmarshal(trimmed, dialSpec); err != nil {
			return DecodedCandidate{}, newSingleError(
				ErrSchemaViolation,
				StageDecode,
				lookupOrigin(rootNode, specTokens, false),
				formatJSONPointer(specTokens),
				fmt.Sprintf("decode %s dial spec: %v", cand.HandlerType, err),
				err,
			)
		}
	}
	if val, ok := dialSpec.(contract.Validator); ok {
		if err := val.Validate(); err != nil {
			return DecodedCandidate{}, newSingleError(
				ErrSchemaViolation,
				StageDecode,
				lookupOrigin(rootNode, specTokens, false),
				formatJSONPointer(specTokens),
				err.Error(),
				err,
			)
		}
	}
	collectSecretPointers(reflect.ValueOf(dialSpec), specTokens, secretPtrs)

	localOpts := connSpec.NewLocalOptions()
	localTokens := append(slices.Clone(tokens), "local_options")
	if trimmed := bytes.TrimSpace(cand.LocalOptions); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if err := json.Unmarshal(trimmed, localOpts); err != nil {
			return DecodedCandidate{}, newSingleError(
				ErrSchemaViolation,
				StageDecode,
				lookupOrigin(rootNode, localTokens, false),
				formatJSONPointer(localTokens),
				fmt.Sprintf("decode %s local_options: %v", cand.HandlerType, err),
				err,
			)
		}
	}
	if val, ok := localOpts.(contract.Validator); ok {
		if err := val.Validate(); err != nil {
			return DecodedCandidate{}, newSingleError(
				ErrSchemaViolation,
				StageDecode,
				lookupOrigin(rootNode, localTokens, false),
				formatJSONPointer(localTokens),
				err.Error(),
				err,
			)
		}
	}
	collectSecretPointers(reflect.ValueOf(localOpts), localTokens, secretPtrs)

	var decs []DecodedPlugin
	for di, dec := range cand.Decorators {
		decTokens := append(slices.Clone(tokens), "decorators", strconv.Itoa(di))
		if !dec.IsEnabled() {
			collectEnvelopeSecrets(dec, reg, decTokens, secretPtrs)
			continue
		}
		d, err := decodeEnvelope(dec, contract.CategoryDecorator, reg, rootNode, decTokens, secretPtrs)
		if err != nil {
			return DecodedCandidate{}, err
		}
		decs = append(decs, d)
	}

	return DecodedCandidate{
		Mount:        cand,
		OwnerSpec:    ownerSpec,
		DialSpec:     dialSpec,
		LocalOptions: localOpts,
		Decorators:   decs,
	}, nil
}

func decodeDialProfile(
	dp DialProfile,
	reg *registry.Registry,
	rootNode *trackedNode,
	tokens []string,
	secretPtrs map[string]bool,
) (DecodedDialProfile, error) {
	out := DecodedDialProfile{Profile: dp}
	localTokens := append(slices.Clone(tokens), "local_options")
	if len(dp.MatchHandlerTypes) == 1 {
		ht := dp.MatchHandlerTypes[0]
		ownerSpec, connSpec, ok := reg.Connector(ht)
		if !ok {
			mTokens := append(slices.Clone(tokens), "match_handler_types", "0")
			return DecodedDialProfile{}, newSingleError(
				ErrDanglingReference,
				StageSemantic,
				lookupOrigin(rootNode, mTokens, false),
				formatJSONPointer(mTokens),
				fmt.Sprintf("no connector registered for handler_type %q", ht),
				nil,
			)
		}
		out.OwnerSpec = ownerSpec
		localOpts := connSpec.NewLocalOptions()
		if trimmed := bytes.TrimSpace(dp.LocalOptions); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
			if err := json.Unmarshal(trimmed, localOpts); err != nil {
				return DecodedDialProfile{}, newSingleError(
					ErrSchemaViolation,
					StageDecode,
					lookupOrigin(rootNode, localTokens, false),
					formatJSONPointer(localTokens),
					fmt.Sprintf("decode %s dial_profile local_options: %v", ht, err),
					err,
				)
			}
		}
		if val, ok := localOpts.(contract.Validator); ok {
			if err := val.Validate(); err != nil {
				return DecodedDialProfile{}, newSingleError(
					ErrSchemaViolation,
					StageDecode,
					lookupOrigin(rootNode, localTokens, false),
					formatJSONPointer(localTokens),
					err.Error(),
					err,
				)
			}
		}
		collectSecretPointers(reflect.ValueOf(localOpts), localTokens, secretPtrs)
		out.LocalOptions = localOpts
	}

	for di, dec := range dp.Decorators {
		decTokens := append(slices.Clone(tokens), "decorators", strconv.Itoa(di))
		if !dec.IsEnabled() {
			collectEnvelopeSecrets(dec, reg, decTokens, secretPtrs)
			continue
		}
		d, err := decodeEnvelope(dec, contract.CategoryDecorator, reg, rootNode, decTokens, secretPtrs)
		if err != nil {
			return DecodedDialProfile{}, err
		}
		out.Decorators = append(out.Decorators, d)
	}
	return out, nil
}

func collectDisabledNetworkSecrets(netCfg NetworkConfig, reg *registry.Registry, netTokens []string, secretPtrs map[string]bool) {
	collectEnvelopeSecrets(netCfg.Auth, reg, append(slices.Clone(netTokens), "auth"), secretPtrs)
	if netCfg.Mux != nil {
		collectEnvelopeSecrets(*netCfg.Mux, reg, append(slices.Clone(netTokens), "mux"), secretPtrs)
	}
	if netCfg.PathPolicy != nil {
		collectEnvelopeSecrets(*netCfg.PathPolicy, reg, append(slices.Clone(netTokens), "path_policy"), secretPtrs)
	}
	for oi, ob := range netCfg.Outbounds {
		collectEnvelopeSecrets(ob, reg, append(slices.Clone(netTokens), "outbounds", strconv.Itoa(oi)), secretPtrs)
	}
	for ii, inb := range netCfg.Inbounds {
		inbTokens := append(slices.Clone(netTokens), "inbounds", strconv.Itoa(ii))
		collectEnvelopeSecrets(inb.Transport, reg, append(slices.Clone(inbTokens), "transport"), secretPtrs)
		for di, dec := range inb.Decorators {
			collectEnvelopeSecrets(dec, reg, append(slices.Clone(inbTokens), "decorators", strconv.Itoa(di)), secretPtrs)
		}
	}
	for ui, up := range netCfg.Upstreams {
		upTokens := append(slices.Clone(netTokens), "upstreams", strconv.Itoa(ui))
		for ci, cand := range up.BootstrapCandidates {
			collectCandidateSecrets(cand, reg, append(slices.Clone(upTokens), "bootstrap_candidates", strconv.Itoa(ci)), secretPtrs)
		}
	}
	for di, disc := range netCfg.Discovery {
		collectEnvelopeSecrets(disc, reg, append(slices.Clone(netTokens), "discovery", strconv.Itoa(di)), secretPtrs)
	}
	for si, svc := range netCfg.Services {
		sTokens := append(slices.Clone(netTokens), "services", strconv.Itoa(si))
		collectEnvelopeSecrets(svc.Service, reg, append(slices.Clone(sTokens), "service"), secretPtrs)
		for ci, cd := range svc.Codecs {
			collectEnvelopeSecrets(cd, reg, append(slices.Clone(sTokens), "codecs", strconv.Itoa(ci)), secretPtrs)
		}
	}
	for pi, dp := range netCfg.Connection.CandidatePolicy.DialProfiles {
		pTokens := append(slices.Clone(netTokens), "connection", "candidate_policy", "dial_profiles", strconv.Itoa(pi))
		if len(dp.MatchHandlerTypes) == 1 {
			if _, connSpec, ok := reg.Connector(dp.MatchHandlerTypes[0]); ok {
				localOpts := connSpec.NewLocalOptions()
				if trimmed := bytes.TrimSpace(dp.LocalOptions); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
					_ = json.Unmarshal(trimmed, localOpts)
				}
				collectSecretPointers(reflect.ValueOf(localOpts), append(slices.Clone(pTokens), "local_options"), secretPtrs)
			}
		}
		for di, dec := range dp.Decorators {
			collectEnvelopeSecrets(dec, reg, append(slices.Clone(pTokens), "decorators", strconv.Itoa(di)), secretPtrs)
		}
	}
}

func collectEnvelopeSecrets(env PluginEnvelope, reg *registry.Registry, tokens []string, secretPtrs map[string]bool) {
	if reg == nil || env.Type == "" {
		return
	}
	spec, ok := reg.Lookup(env.Type)
	if !ok || spec.NewConfig == nil {
		return
	}
	cfg := spec.NewConfig()
	if trimmed := bytes.TrimSpace(env.Config); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		_ = json.Unmarshal(trimmed, cfg)
	}
	collectSecretPointers(reflect.ValueOf(cfg), append(slices.Clone(tokens), "config"), secretPtrs)
}

func collectCandidateSecrets(cand CandidateMount, reg *registry.Registry, tokens []string, secretPtrs map[string]bool) {
	if reg != nil && cand.HandlerType != "" {
		if _, connSpec, ok := reg.Connector(cand.HandlerType); ok {
			if connSpec.NewDialSpec != nil {
				ds := connSpec.NewDialSpec()
				if trimmed := bytes.TrimSpace(cand.Spec); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
					_ = json.Unmarshal(trimmed, ds)
				}
				collectSecretPointers(reflect.ValueOf(ds), append(slices.Clone(tokens), "spec"), secretPtrs)
			}
			if connSpec.NewLocalOptions != nil {
				lo := connSpec.NewLocalOptions()
				if trimmed := bytes.TrimSpace(cand.LocalOptions); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
					_ = json.Unmarshal(trimmed, lo)
				}
				collectSecretPointers(reflect.ValueOf(lo), append(slices.Clone(tokens), "local_options"), secretPtrs)
			}
		}
	}
	for di, dec := range cand.Decorators {
		collectEnvelopeSecrets(dec, reg, append(slices.Clone(tokens), "decorators", strconv.Itoa(di)), secretPtrs)
	}
}

func validateStage7(
	root *RootConfig,
	nets []DecodedNetwork,
	rootNode *trackedNode,
	reg *registry.Registry,
	opts LoadOptions,
) ([]Diagnostic, error) {
	var warnings []Diagnostic
	needsPrivilege := false

	// 1. Unique network IDs.
	seenNetIDs := make(map[string]bool, len(root.Networks))
	for ni, n := range root.Networks {
		if seenNetIDs[n.ID] {
			idTokens := []string{"networks", strconv.Itoa(ni), "id"}
			return nil, newSingleError(
				ErrDuplicateID,
				StageSemantic,
				lookupOrigin(rootNode, idTokens, false),
				formatJSONPointer(idTokens),
				fmt.Sprintf("duplicate network id %q", n.ID),
				nil,
			)
		}
		seenNetIDs[n.ID] = true
	}

	// Validate runtime.reload duration minimums (07 §0, §5.2).
	const (
		minReloadWatchInterval = 200 * time.Millisecond
		minReloadDebounce      = 50 * time.Millisecond
	)
	if wi := root.Runtime.Reload.WatchInterval.AsDuration(); wi < minReloadWatchInterval {
		wiTokens := []string{"runtime", "reload", "watch_interval"}
		return nil, newSingleError(
			ErrSchemaViolation,
			StageSemantic,
			lookupOrigin(rootNode, wiTokens, false),
			formatJSONPointer(wiTokens),
			fmt.Sprintf("runtime.reload.watch_interval (%s) must be >= %s", wi, minReloadWatchInterval),
			nil,
		)
	}
	if db := root.Runtime.Reload.Debounce.AsDuration(); db < minReloadDebounce {
		dbTokens := []string{"runtime", "reload", "debounce"}
		return nil, newSingleError(
			ErrSchemaViolation,
			StageSemantic,
			lookupOrigin(rootNode, dbTokens, false),
			formatJSONPointer(dbTokens),
			fmt.Sprintf("runtime.reload.debounce (%s) must be >= %s", db, minReloadDebounce),
			nil,
		)
	}

	// Collect relative FilePath warnings on root.Runtime.
	collectRelativeFilePathWarnings(reflect.ValueOf(root.Runtime), []string{"runtime"}, rootNode, &warnings)

	for ni, dn := range nets {
		netCfg := dn.Config
		if !netCfg.IsEnabled() {
			continue
		}
		netTokens := []string{"networks", strconv.Itoa(ni)}

		// Check unique IDs across all merge-by-ID arrays within this network.
		if err := checkUniqueIDsInNetwork(netCfg, netTokens, rootNode); err != nil {
			return nil, err
		}

		// Track outbounds & packet sockets by ID.
		outboundMap := make(map[string]DecodedPlugin)
		for _, ob := range dn.Outbounds {
			if ob.Envelope.ID != "" {
				outboundMap[ob.Envelope.ID] = ob
			}
			if ob.Spec.RequiresPrivilege {
				needsPrivilege = true
			}
		}

		socketSet := make(map[string]bool)
		for psi, ps := range netCfg.PacketSockets {
			if !ps.IsEnabled() {
				continue
			}
			socketSet[ps.ID] = true
			obID := ps.Outbound
			obTokens := append(slices.Clone(netTokens), "packet_sockets", strconv.Itoa(psi), "outbound")
			if obID == "" {
				obID = netCfg.DefaultOutbound
				obTokens = append(slices.Clone(netTokens), "packet_sockets", strconv.Itoa(psi))
			}
			ob, ok := outboundMap[obID]
			if !ok {
				return nil, newSingleError(
					ErrDanglingReference,
					StageSemantic,
					lookupOrigin(rootNode, obTokens, false),
					formatJSONPointer(obTokens),
					fmt.Sprintf("packet_socket %q references unknown outbound %q", ps.ID, obID),
					nil,
				)
			}
			if !ob.Spec.OutboundCaps.Packet {
				return nil, newSingleError(
					ErrIncompatibleLinkKind,
					StageSemantic,
					lookupOrigin(rootNode, obTokens, false),
					formatJSONPointer(obTokens),
					fmt.Sprintf("packet_socket %q requires Packet capability, but outbound %q (%s) does not support Packet", ps.ID, obID, ob.Spec.Type),
					nil,
				)
			}
		}

		// Explicit default_outbound must exist if specified (or if outbounds non-empty).
		if netCfg.DefaultOutbound != "" {
			if _, ok := outboundMap[netCfg.DefaultOutbound]; !ok {
				defTokens := append(slices.Clone(netTokens), "default_outbound")
				return nil, newSingleError(
					ErrDanglingReference,
					StageSemantic,
					lookupOrigin(rootNode, defTokens, false),
					formatJSONPointer(defTokens),
					fmt.Sprintf("default_outbound %q does not exist in outbounds", netCfg.DefaultOutbound),
					nil,
				)
			}
		}

		// Check outbound-to-outbound references and chain depth <= 4.
		for oi, ob := range dn.Outbounds {
			obTokens := append(slices.Clone(netTokens), "outbounds", strconv.Itoa(oi), "config")
			if err := checkOutboundRefs(ob.Config, ob.Spec.RequiredOutboundCaps, outboundMap, netCfg.DefaultOutbound, rootNode, obTokens); err != nil {
				return nil, err
			}
			if err := checkOutboundChainDepth(ob.Envelope.ID, outboundMap, rootNode, obTokens); err != nil {
				return nil, err
			}
			collectRelativeFilePathWarnings(reflect.ValueOf(ob.Config), obTokens, rootNode, &warnings)
		}

		// Check Auth
		if dn.Auth.Spec.RequiresPrivilege {
			needsPrivilege = true
		}
		authTokens := append(slices.Clone(netTokens), "auth", "config")
		if err := checkOutboundRefs(dn.Auth.Config, dn.Auth.Spec.RequiredOutboundCaps, outboundMap, netCfg.DefaultOutbound, rootNode, authTokens); err != nil {
			return nil, err
		}
		if err := checkSocketRefs(dn.Auth.Config, socketSet, rootNode, authTokens); err != nil {
			return nil, err
		}
		collectRelativeFilePathWarnings(reflect.ValueOf(dn.Auth.Config), authTokens, rootNode, &warnings)

		// Check Mux & PathPolicy
		if dn.Mux.Spec.RequiresPrivilege {
			needsPrivilege = true
		}
		muxTokens := append(slices.Clone(netTokens), "mux", "config")
		collectRelativeFilePathWarnings(reflect.ValueOf(dn.Mux.Config), muxTokens, rootNode, &warnings)
		if dn.PathPolicy.Spec.RequiresPrivilege {
			needsPrivilege = true
		}
		pathTokens := append(slices.Clone(netTokens), "path_policy", "config")
		collectRelativeFilePathWarnings(reflect.ValueOf(dn.PathPolicy.Config), pathTokens, rootNode, &warnings)

		var muxReq contract.MuxPayloadRequirementProvider
		if mr, ok := dn.Mux.Config.(contract.MuxPayloadRequirementProvider); ok {
			muxReq = mr
		}

		// Non-transport connector uniqueness across mounted plugins.
		mountedConnectors := make(map[string]string) // HandlerType -> plugin Type/ID
		recordMountedConnectors := func(dp DecodedPlugin, tokens []string) error {
			if dp.Spec.Category == contract.CategoryTransport {
				return nil
			}
			for _, c := range dp.Spec.Connectors {
				if prev, exists := mountedConnectors[c.HandlerType]; exists {
					return newSingleError(
						ErrDuplicateID,
						StageSemantic,
						lookupOrigin(rootNode, tokens, false),
						formatJSONPointer(tokens),
						fmt.Sprintf("connector handler_type %q is already provided by mounted plugin %q", c.HandlerType, prev),
						nil,
					)
				}
				mountedConnectors[c.HandlerType] = dp.Spec.Type
			}
			return nil
		}
		if err := recordMountedConnectors(dn.Auth, append(slices.Clone(netTokens), "auth")); err != nil {
			return nil, err
		}
		for oi, ob := range dn.Outbounds {
			if err := recordMountedConnectors(ob, append(slices.Clone(netTokens), "outbounds", strconv.Itoa(oi))); err != nil {
				return nil, err
			}
		}

		// Check Inbounds (LinkKinds, DirectionConstraint, Refs, Capacity).
		enabledInboundIdx := -1
		for ii, inb := range netCfg.Inbounds {
			if !inb.IsEnabled() {
				continue
			}
			enabledInboundIdx++
			di := dn.Inbounds[enabledInboundIdx]
			inbTokens := append(slices.Clone(netTokens), "inbounds", strconv.Itoa(ii))
			trTokens := append(slices.Clone(inbTokens), "transport", "config")

			if di.Transport.Spec.RequiresPrivilege {
				needsPrivilege = true
			}
			if err := checkOutboundRefs(di.Transport.Config, di.Transport.Spec.RequiredOutboundCaps, outboundMap, netCfg.DefaultOutbound, rootNode, trTokens); err != nil {
				return nil, err
			}
			if err := checkSocketRefs(di.Transport.Config, socketSet, rootNode, trTokens); err != nil {
				return nil, err
			}
			collectRelativeFilePathWarnings(reflect.ValueOf(di.Transport.Config), trTokens, rootNode, &warnings)

			// Reliable carrier capacity check.
			if muxReq != nil {
				if capProv, ok := di.Transport.Config.(contract.ReliableFrameCapacityProvider); ok {
					if maxBytes, configurable := capProv.MaxReliableFrameBytes(); configurable {
						minReq := muxReq.MinReliableCarrierBytes()
						if maxBytes < minReq {
							return nil, newSingleError(
								ErrInsufficientCapacity,
								StageSemantic,
								lookupOrigin(rootNode, trTokens, false),
								formatJSONPointer(trTokens),
								fmt.Sprintf("transport %q max frame bytes (%d) is less than mux minimum reliable carrier bytes (%d)", di.Transport.Spec.Type, maxBytes, minReq),
								nil,
							)
						}
					}
				}
			}

			// Decorators on inbound.
			enabledDecIdx := -1
			for decIdx, rawDec := range inb.Decorators {
				if !rawDec.IsEnabled() {
					continue
				}
				enabledDecIdx++
				dec := di.Decorators[enabledDecIdx]
				decTokens := append(slices.Clone(inbTokens), "decorators", strconv.Itoa(decIdx))
				if dec.Spec.RequiresPrivilege {
					needsPrivilege = true
				}
				if (dec.Spec.LinkKinds & di.Transport.Spec.LinkKinds) == 0 {
					return nil, newSingleError(
						ErrIncompatibleLinkKind,
						StageSemantic,
						lookupOrigin(rootNode, decTokens, false),
						formatJSONPointer(decTokens),
						fmt.Sprintf("decorator %q does not support transport %q link kind", dec.Spec.Type, di.Transport.Spec.Type),
						nil,
					)
				}
				if dc, ok := dec.Config.(contract.DirectionConstraint); ok {
					inOK, _ := dc.AllowedDirections()
					if !inOK {
						return nil, newSingleError(
							ErrIncompatibleLinkKind,
							StageSemantic,
							lookupOrigin(rootNode, decTokens, false),
							formatJSONPointer(decTokens),
							fmt.Sprintf("decorator %q is not permitted on inbound links", dec.Spec.Type),
							nil,
						)
					}
				}
				collectRelativeFilePathWarnings(reflect.ValueOf(dec.Config), append(slices.Clone(decTokens), "config"), rootNode, &warnings)
			}
		}

		// Check Discovery plugins.
		enabledDiscIdx := -1
		for di, rawDisc := range netCfg.Discovery {
			if !rawDisc.IsEnabled() {
				continue
			}
			enabledDiscIdx++
			disc := dn.Discovery[enabledDiscIdx]
			dTokens := append(slices.Clone(netTokens), "discovery", strconv.Itoa(di))
			if disc.Spec.RequiresPrivilege {
				needsPrivilege = true
			}
			if err := recordMountedConnectors(disc, dTokens); err != nil {
				return nil, err
			}
			cfgTokens := append(slices.Clone(dTokens), "config")
			if err := checkOutboundRefs(disc.Config, disc.Spec.RequiredOutboundCaps, outboundMap, netCfg.DefaultOutbound, rootNode, cfgTokens); err != nil {
				return nil, err
			}
			if err := checkSocketRefs(disc.Config, socketSet, rootNode, cfgTokens); err != nil {
				return nil, err
			}
			if err := checkCandidateSpecs(disc.Config, reg, rootNode, cfgTokens, &warnings); err != nil {
				return nil, err
			}
			collectRelativeFilePathWarnings(reflect.ValueOf(disc.Config), cfgTokens, rootNode, &warnings)
		}

		// Check Services & Codecs.
		enabledSvcIdx := -1
		for si, rawSvc := range netCfg.Services {
			if !rawSvc.IsEnabled() {
				continue
			}
			enabledSvcIdx++
			ds := dn.Services[enabledSvcIdx]
			sTokens := append(slices.Clone(netTokens), "services", strconv.Itoa(si))
			if ds.Service.Spec.RequiresPrivilege {
				needsPrivilege = true
			}
			if err := recordMountedConnectors(ds.Service, append(slices.Clone(sTokens), "service")); err != nil {
				return nil, err
			}
			sCfgTokens := append(slices.Clone(sTokens), "service", "config")
			if err := checkOutboundRefs(ds.Service.Config, ds.Service.Spec.RequiredOutboundCaps, outboundMap, netCfg.DefaultOutbound, rootNode, sCfgTokens); err != nil {
				return nil, err
			}
			if err := checkSocketRefs(ds.Service.Config, socketSet, rootNode, sCfgTokens); err != nil {
				return nil, err
			}
			collectRelativeFilePathWarnings(reflect.ValueOf(ds.Service.Config), sCfgTokens, rootNode, &warnings)

			enabledCodecIdx := -1
			for ci, rawCd := range rawSvc.Codecs {
				if !rawCd.IsEnabled() {
					continue
				}
				enabledCodecIdx++
				cd := ds.Codecs[enabledCodecIdx]
				if cd.Spec.RequiresPrivilege {
					needsPrivilege = true
				}
				collectRelativeFilePathWarnings(reflect.ValueOf(cd.Config), append(slices.Clone(sTokens), "codecs", strconv.Itoa(ci), "config"), rootNode, &warnings)
			}
		}

		// Check Upstreams & BootstrapCandidates.
		enabledUpIdx := -1
		for ui, rawUp := range netCfg.Upstreams {
			if !rawUp.IsEnabled() {
				continue
			}
			enabledUpIdx++
			du := dn.Upstreams[enabledUpIdx]
			upTokens := append(slices.Clone(netTokens), "upstreams", strconv.Itoa(ui))

			enabledCandIdx := -1
			for ci, rawCand := range rawUp.BootstrapCandidates {
				if !rawCand.IsEnabled() {
					continue
				}
				enabledCandIdx++
				dc := du.Candidates[enabledCandIdx]
				cTokens := append(slices.Clone(upTokens), "bootstrap_candidates", strconv.Itoa(ci))
				specTokens := append(slices.Clone(cTokens), "spec")
				localTokens := append(slices.Clone(cTokens), "local_options")

				if err := checkOutboundRefs(dc.LocalOptions, dc.OwnerSpec.RequiredOutboundCaps, outboundMap, netCfg.DefaultOutbound, rootNode, localTokens); err != nil {
					return nil, err
				}
				if err := checkSocketRefs(dc.LocalOptions, socketSet, rootNode, localTokens); err != nil {
					return nil, err
				}
				collectRelativeFilePathWarnings(reflect.ValueOf(dc.DialSpec), specTokens, rootNode, &warnings)
				collectRelativeFilePathWarnings(reflect.ValueOf(dc.LocalOptions), localTokens, rootNode, &warnings)

				enabledDecIdx := -1
				for decIdx, rawDec := range rawCand.Decorators {
					if !rawDec.IsEnabled() {
						continue
					}
					enabledDecIdx++
					dec := dc.Decorators[enabledDecIdx]
					decTokens := append(slices.Clone(cTokens), "decorators", strconv.Itoa(decIdx))
					if dec.Spec.RequiresPrivilege {
						needsPrivilege = true
					}
					if dc.OwnerSpec.LinkKinds != 0 && (dec.Spec.LinkKinds&dc.OwnerSpec.LinkKinds) == 0 {
						return nil, newSingleError(
							ErrIncompatibleLinkKind,
							StageSemantic,
							lookupOrigin(rootNode, decTokens, false),
							formatJSONPointer(decTokens),
							fmt.Sprintf("decorator %q does not support candidate handler %q link kind", dec.Spec.Type, rawCand.HandlerType),
							nil,
						)
					}
					if dcon, ok := dec.Config.(contract.DirectionConstraint); ok {
						_, outOK := dcon.AllowedDirections()
						if !outOK {
							return nil, newSingleError(
								ErrIncompatibleLinkKind,
								StageSemantic,
								lookupOrigin(rootNode, decTokens, false),
								formatJSONPointer(decTokens),
								fmt.Sprintf("decorator %q is not permitted on outbound links", dec.Spec.Type),
								nil,
							)
						}
					}
					collectRelativeFilePathWarnings(reflect.ValueOf(dec.Config), append(slices.Clone(decTokens), "config"), rootNode, &warnings)
				}
			}
		}

		// Check DialProfiles.
		for pi, ddp := range dn.DialProfiles {
			pTokens := append(slices.Clone(netTokens), "connection", "candidate_policy", "dial_profiles", strconv.Itoa(pi))
			localTokens := append(slices.Clone(pTokens), "local_options")
			if ddp.LocalOptions != nil {
				if err := checkOutboundRefs(ddp.LocalOptions, ddp.OwnerSpec.RequiredOutboundCaps, outboundMap, netCfg.DefaultOutbound, rootNode, localTokens); err != nil {
					return nil, err
				}
				if err := checkSocketRefs(ddp.LocalOptions, socketSet, rootNode, localTokens); err != nil {
					return nil, err
				}
				collectRelativeFilePathWarnings(reflect.ValueOf(ddp.LocalOptions), localTokens, rootNode, &warnings)
			}

			enabledDecIdx := -1
			for decIdx, rawDec := range ddp.Profile.Decorators {
				if !rawDec.IsEnabled() {
					continue
				}
				enabledDecIdx++
				dec := ddp.Decorators[enabledDecIdx]
				decTokens := append(slices.Clone(pTokens), "decorators", strconv.Itoa(decIdx))
				if dec.Spec.RequiresPrivilege {
					needsPrivilege = true
				}
				if dcon, ok := dec.Config.(contract.DirectionConstraint); ok {
					_, outOK := dcon.AllowedDirections()
					if !outOK {
						return nil, newSingleError(
							ErrIncompatibleLinkKind,
							StageSemantic,
							lookupOrigin(rootNode, decTokens, false),
							formatJSONPointer(decTokens),
							fmt.Sprintf("decorator %q is not permitted on outbound links", dec.Spec.Type),
							nil,
						)
					}
				}
				if len(ddp.Profile.MatchHandlerTypes) > 0 {
					compatible := false
					for _, ht := range ddp.Profile.MatchHandlerTypes {
						ownerSpec, _, ok := reg.Connector(ht)
						if !ok || ownerSpec.LinkKinds == 0 || (dec.Spec.LinkKinds&ownerSpec.LinkKinds) != 0 {
							compatible = true
							break
						}
					}
					if !compatible {
						return nil, newSingleError(
							ErrIncompatibleLinkKind,
							StageSemantic,
							lookupOrigin(rootNode, decTokens, false),
							formatJSONPointer(decTokens),
							fmt.Sprintf("decorator %q is incompatible with dial_profile match_handler_types %v", dec.Spec.Type, ddp.Profile.MatchHandlerTypes),
							nil,
						)
					}
				}
				collectRelativeFilePathWarnings(reflect.ValueOf(dec.Config), append(slices.Clone(decTokens), "config"), rootNode, &warnings)
			}
		}
	}

	if needsPrivilege && opts.CheckPrivilege != nil && !opts.CheckPrivilege() {
		return nil, newSingleError(
			ErrPrivilegeRequired,
			StageSemantic,
			rootNode.Origin,
			"",
			"enabled plugin requires elevated administrator/root privileges",
			nil,
		)
	}

	return warnings, nil
}

func checkUniqueIDsInNetwork(net NetworkConfig, netTokens []string, rootNode *trackedNode) error {
	checkEnvelopes := func(arrName string, items []PluginEnvelope) error {
		seen := make(map[string]bool, len(items))
		for i, item := range items {
			if item.ID == "" {
				continue
			}
			if seen[item.ID] {
				tokens := append(slices.Clone(netTokens), arrName, strconv.Itoa(i), "id")
				return newSingleError(ErrDuplicateID, StageSemantic, lookupOrigin(rootNode, tokens, false), formatJSONPointer(tokens), fmt.Sprintf("duplicate id %q in %s", item.ID, arrName), nil)
			}
			seen[item.ID] = true
		}
		return nil
	}

	if err := checkEnvelopes("outbounds", net.Outbounds); err != nil {
		return err
	}
	if err := checkEnvelopes("discovery", net.Discovery); err != nil {
		return err
	}

	seenSockets := make(map[string]bool, len(net.PacketSockets))
	for i, ps := range net.PacketSockets {
		if seenSockets[ps.ID] {
			tokens := append(slices.Clone(netTokens), "packet_sockets", strconv.Itoa(i), "id")
			return newSingleError(ErrDuplicateID, StageSemantic, lookupOrigin(rootNode, tokens, false), formatJSONPointer(tokens), fmt.Sprintf("duplicate id %q in packet_sockets", ps.ID), nil)
		}
		seenSockets[ps.ID] = true
	}

	seenInbounds := make(map[string]bool, len(net.Inbounds))
	for i, inb := range net.Inbounds {
		if seenInbounds[inb.ID] {
			tokens := append(slices.Clone(netTokens), "inbounds", strconv.Itoa(i), "id")
			return newSingleError(ErrDuplicateID, StageSemantic, lookupOrigin(rootNode, tokens, false), formatJSONPointer(tokens), fmt.Sprintf("duplicate id %q in inbounds", inb.ID), nil)
		}
		seenInbounds[inb.ID] = true
		seenDecs := make(map[string]bool, len(inb.Decorators))
		for di, dec := range inb.Decorators {
			if dec.ID == "" {
				continue
			}
			if seenDecs[dec.ID] {
				tokens := append(slices.Clone(netTokens), "inbounds", strconv.Itoa(i), "decorators", strconv.Itoa(di), "id")
				return newSingleError(ErrDuplicateID, StageSemantic, lookupOrigin(rootNode, tokens, false), formatJSONPointer(tokens), fmt.Sprintf("duplicate decorator id %q", dec.ID), nil)
			}
			seenDecs[dec.ID] = true
		}
	}

	seenUpstreams := make(map[string]bool, len(net.Upstreams))
	for i, up := range net.Upstreams {
		if seenUpstreams[up.ID] {
			tokens := append(slices.Clone(netTokens), "upstreams", strconv.Itoa(i), "id")
			return newSingleError(ErrDuplicateID, StageSemantic, lookupOrigin(rootNode, tokens, false), formatJSONPointer(tokens), fmt.Sprintf("duplicate id %q in upstreams", up.ID), nil)
		}
		seenUpstreams[up.ID] = true

		seenCands := make(map[string]bool, len(up.BootstrapCandidates))
		for ci, cand := range up.BootstrapCandidates {
			if seenCands[cand.ID] {
				tokens := append(slices.Clone(netTokens), "upstreams", strconv.Itoa(i), "bootstrap_candidates", strconv.Itoa(ci), "id")
				return newSingleError(ErrDuplicateID, StageSemantic, lookupOrigin(rootNode, tokens, false), formatJSONPointer(tokens), fmt.Sprintf("duplicate candidate id %q", cand.ID), nil)
			}
			seenCands[cand.ID] = true

			seenDecs := make(map[string]bool, len(cand.Decorators))
			for di, dec := range cand.Decorators {
				if dec.ID == "" {
					continue
				}
				if seenDecs[dec.ID] {
					tokens := append(slices.Clone(netTokens), "upstreams", strconv.Itoa(i), "bootstrap_candidates", strconv.Itoa(ci), "decorators", strconv.Itoa(di), "id")
					return newSingleError(ErrDuplicateID, StageSemantic, lookupOrigin(rootNode, tokens, false), formatJSONPointer(tokens), fmt.Sprintf("duplicate decorator id %q", dec.ID), nil)
				}
				seenDecs[dec.ID] = true
			}
		}
	}

	seenServices := make(map[string]bool, len(net.Services))
	for i, svc := range net.Services {
		if seenServices[svc.ID] {
			tokens := append(slices.Clone(netTokens), "services", strconv.Itoa(i), "id")
			return newSingleError(ErrDuplicateID, StageSemantic, lookupOrigin(rootNode, tokens, false), formatJSONPointer(tokens), fmt.Sprintf("duplicate id %q in services", svc.ID), nil)
		}
		seenServices[svc.ID] = true

		seenCodecs := make(map[string]bool, len(svc.Codecs))
		for ci, cd := range svc.Codecs {
			if cd.ID == "" {
				continue
			}
			if seenCodecs[cd.ID] {
				tokens := append(slices.Clone(netTokens), "services", strconv.Itoa(i), "codecs", strconv.Itoa(ci), "id")
				return newSingleError(ErrDuplicateID, StageSemantic, lookupOrigin(rootNode, tokens, false), formatJSONPointer(tokens), fmt.Sprintf("duplicate codec id %q", cd.ID), nil)
			}
			seenCodecs[cd.ID] = true
		}
	}

	seenProfiles := make(map[string]bool, len(net.Connection.CandidatePolicy.DialProfiles))
	for i, dp := range net.Connection.CandidatePolicy.DialProfiles {
		if dp.ID != "" {
			if seenProfiles[dp.ID] {
				tokens := append(slices.Clone(netTokens), "connection", "candidate_policy", "dial_profiles", strconv.Itoa(i), "id")
				return newSingleError(ErrDuplicateID, StageSemantic, lookupOrigin(rootNode, tokens, false), formatJSONPointer(tokens), fmt.Sprintf("duplicate dial_profile id %q", dp.ID), nil)
			}
			seenProfiles[dp.ID] = true
		}
		seenDecs := make(map[string]bool, len(dp.Decorators))
		for di, dec := range dp.Decorators {
			if dec.ID == "" {
				continue
			}
			if seenDecs[dec.ID] {
				tokens := append(slices.Clone(netTokens), "connection", "candidate_policy", "dial_profiles", strconv.Itoa(i), "decorators", strconv.Itoa(di), "id")
				return newSingleError(ErrDuplicateID, StageSemantic, lookupOrigin(rootNode, tokens, false), formatJSONPointer(tokens), fmt.Sprintf("duplicate decorator id %q", dec.ID), nil)
			}
			seenDecs[dec.ID] = true
		}
	}

	return nil
}

func checkOutboundRefs(
	cfg any,
	fallbackCaps contract.OutboundCaps,
	outboundMap map[string]DecodedPlugin,
	defaultOutbound string,
	rootNode *trackedNode,
	tokens []string,
) error {
	if cfg == nil {
		return nil
	}
	prov, ok := cfg.(contract.OutboundRefProvider)
	if !ok {
		return nil
	}
	for _, ref := range prov.ReferencedOutbounds() {
		id := ref.ID
		if id == "" {
			id = defaultOutbound
		}
		ob, exists := outboundMap[id]
		if !exists {
			return newSingleError(
				ErrDanglingReference,
				StageSemantic,
				lookupOrigin(rootNode, tokens, false),
				formatJSONPointer(tokens),
				fmt.Sprintf("referenced outbound %q does not exist", id),
				nil,
			)
		}
		req := ref.RequiredCaps
		if req == (contract.OutboundCaps{}) {
			req = fallbackCaps
		}
		if (req.Stream && !ob.Spec.OutboundCaps.Stream) || (req.Packet && !ob.Spec.OutboundCaps.Packet) {
			return newSingleError(
				ErrIncompatibleLinkKind,
				StageSemantic,
				lookupOrigin(rootNode, tokens, false),
				formatJSONPointer(tokens),
				fmt.Sprintf("outbound %q (%s) lacks required capabilities (stream=%v, packet=%v)", id, ob.Spec.Type, req.Stream, req.Packet),
				nil,
			)
		}
	}
	return nil
}

func checkOutboundChainDepth(
	startID string,
	outboundMap map[string]DecodedPlugin,
	rootNode *trackedNode,
	tokens []string,
) error {
	if startID == "" {
		return nil
	}
	const maxOutboundChainDepth = 4
	var walk func(curID string, depth int, visiting map[string]bool) error
	walk = func(curID string, depth int, visiting map[string]bool) error {
		if depth > maxOutboundChainDepth {
			return newSingleError(
				ErrDanglingReference,
				StageSemantic,
				lookupOrigin(rootNode, tokens, false),
				formatJSONPointer(tokens),
				fmt.Sprintf("outbound reference chain starting at %q exceeds maximum depth %d", startID, maxOutboundChainDepth),
				nil,
			)
		}
		if visiting[curID] {
			return newSingleError(
				ErrDanglingReference,
				StageSemantic,
				lookupOrigin(rootNode, tokens, false),
				formatJSONPointer(tokens),
				fmt.Sprintf("circular outbound reference involving %q", curID),
				nil,
			)
		}
		ob, ok := outboundMap[curID]
		if !ok {
			return nil
		}
		prov, ok := ob.Config.(contract.OutboundRefProvider)
		if !ok {
			return nil
		}
		visiting[curID] = true
		defer delete(visiting, curID)
		for _, ref := range prov.ReferencedOutbounds() {
			if ref.ID == "" {
				continue
			}
			if err := walk(ref.ID, depth+1, visiting); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(startID, 1, make(map[string]bool))
}

func checkSocketRefs(
	cfg any,
	socketSet map[string]bool,
	rootNode *trackedNode,
	tokens []string,
) error {
	if cfg == nil {
		return nil
	}
	prov, ok := cfg.(contract.SocketRefProvider)
	if !ok {
		return nil
	}
	for _, sockID := range prov.ReferencedSockets() {
		if sockID == "" {
			continue
		}
		if !socketSet[sockID] {
			return newSingleError(
				ErrDanglingReference,
				StageSemantic,
				lookupOrigin(rootNode, tokens, false),
				formatJSONPointer(tokens),
				fmt.Sprintf("referenced packet_socket %q does not exist", sockID),
				nil,
			)
		}
	}
	return nil
}

func checkCandidateSpecs(
	cfg any,
	reg *registry.Registry,
	rootNode *trackedNode,
	cfgTokens []string,
	warnings *[]Diagnostic,
) error {
	if cfg == nil {
		return nil
	}
	prov, ok := cfg.(contract.CandidateSpecProvider)
	if !ok {
		return nil
	}
	for i, entry := range prov.CandidateSpecs() {
		candTokens := append(slices.Clone(cfgTokens), "candidates", strconv.Itoa(i))
		htTokens := append(slices.Clone(candTokens), "handler_type")
		specTokens := append(slices.Clone(candTokens), "spec")

		_, connSpec, ok := reg.Connector(entry.HandlerType)
		if !ok {
			ptrTokens := cfgTokens
			if rootNode.memberExists(htTokens...) {
				ptrTokens = htTokens
			}
			return newSingleError(
				ErrDanglingReference,
				StageSemantic,
				lookupOrigin(rootNode, ptrTokens, false),
				formatJSONPointer(ptrTokens),
				fmt.Sprintf("no connector registered for handler_type %q", entry.HandlerType),
				nil,
			)
		}
		if connSpec.NewDialSpec == nil {
			continue
		}
		dialSpec := connSpec.NewDialSpec()
		trimmed := bytes.TrimSpace(entry.Spec)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			trimmed = []byte("{}")
		}
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		ptrTokens := cfgTokens
		if rootNode.memberExists(specTokens...) {
			ptrTokens = specTokens
		}
		if err := dec.Decode(dialSpec); err != nil {
			return newSingleError(
				ErrSchemaViolation,
				StageSemantic,
				lookupOrigin(rootNode, ptrTokens, false),
				formatJSONPointer(ptrTokens),
				fmt.Sprintf("decode %s dial spec: %v", entry.HandlerType, err),
				err,
			)
		}
		var trailing any
		if err := dec.Decode(&trailing); err == nil {
			return newSingleError(
				ErrSchemaViolation,
				StageSemantic,
				lookupOrigin(rootNode, ptrTokens, false),
				formatJSONPointer(ptrTokens),
				fmt.Sprintf("decode %s dial spec: unexpected trailing JSON value", entry.HandlerType),
				nil,
			)
		}
		if val, ok := dialSpec.(contract.Validator); ok {
			if err := val.Validate(); err != nil {
				return newSingleError(
					ErrSchemaViolation,
					StageSemantic,
					lookupOrigin(rootNode, ptrTokens, false),
					formatJSONPointer(ptrTokens),
					err.Error(),
					err,
				)
			}
		}
		collectRelativeFilePathWarnings(reflect.ValueOf(dialSpec), specTokens, rootNode, warnings)
	}
	return nil
}

var (
	secretStringType = reflect.TypeOf(schema.SecretString(""))
	filePathType     = reflect.TypeOf(schema.FilePath(""))
)

func collectSecretPointers(v reflect.Value, tokens []string, out map[string]bool) {
	if !v.IsValid() {
		return
	}
	for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return
		}
		v = v.Elem()
	}
	if v.Type() == secretStringType {
		if v.String() != "" {
			out[formatJSONPointer(tokens)] = true
		}
		return
	}
	switch v.Kind() {
	case reflect.Struct:
		t := v.Type()
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			name, embed := structFieldJSONName(f)
			if name == "-" {
				continue
			}
			if embed {
				collectSecretPointers(v.Field(i), tokens, out)
				continue
			}
			collectSecretPointers(v.Field(i), append(slices.Clone(tokens), name), out)
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			collectSecretPointers(v.Index(i), append(slices.Clone(tokens), strconv.Itoa(i)), out)
		}
	case reflect.Map:
		if v.Type().Key().Kind() == reflect.String {
			for _, k := range v.MapKeys() {
				collectSecretPointers(v.MapIndex(k), append(slices.Clone(tokens), k.String()), out)
			}
		}
	}
}

func collectRelativeFilePathWarnings(v reflect.Value, tokens []string, rootNode *trackedNode, warnings *[]Diagnostic) {
	if !v.IsValid() {
		return
	}
	for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return
		}
		v = v.Elem()
	}
	if v.Type() == filePathType {
		s := v.String()
		if s != "" && !filepath.IsAbs(s) {
			orig := lookupOrigin(rootNode, tokens, false)
			if orig.FromExtends {
				*warnings = append(*warnings, Diagnostic{
					Stage:       StageSemantic,
					File:        orig.File,
					Line:        orig.Line,
					Column:      orig.Column,
					JSONPointer: formatJSONPointer(tokens),
					Message:     fmt.Sprintf("relative file path %q inherited from template will resolve relative to the top-level profile directory", s),
				})
			}
		}
		return
	}
	switch v.Kind() {
	case reflect.Struct:
		t := v.Type()
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			name, embed := structFieldJSONName(f)
			if name == "-" {
				continue
			}
			if embed {
				collectRelativeFilePathWarnings(v.Field(i), tokens, rootNode, warnings)
				continue
			}
			collectRelativeFilePathWarnings(v.Field(i), append(slices.Clone(tokens), name), rootNode, warnings)
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			collectRelativeFilePathWarnings(v.Index(i), append(slices.Clone(tokens), strconv.Itoa(i)), rootNode, warnings)
		}
	case reflect.Map:
		if v.Type().Key().Kind() == reflect.String {
			for _, k := range v.MapKeys() {
				collectRelativeFilePathWarnings(v.MapIndex(k), append(slices.Clone(tokens), k.String()), rootNode, warnings)
			}
		}
	}
}

func structFieldJSONName(f reflect.StructField) (name string, embed bool) {
	tag, has := f.Tag.Lookup("json")
	if has {
		parts := strings.Split(tag, ",")
		if parts[0] == "-" {
			return "-", false
		}
		if parts[0] != "" {
			return parts[0], false
		}
	}
	if f.Anonymous {
		ft := f.Type
		for ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		if ft.Kind() == reflect.Struct {
			return "", true
		}
	}
	return f.Name, false
}
