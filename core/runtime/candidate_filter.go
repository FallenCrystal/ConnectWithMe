package runtime

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
)

const (
	dnsLookupTimeout = 3 * time.Second
	dnsCacheTTL      = 15 * time.Second
	dnsCacheMaxItems = 256
)

type ipLookupFunc func(ctx context.Context, host string) ([]net.IP, error)

func defaultIPLookup(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

type dnsCacheEntry struct {
	ips       []net.IP
	expiresAt time.Time
}

type dnsCache struct {
	ttl     time.Duration
	nowFn   func() time.Time
	mu      sync.Mutex
	entries map[string]dnsCacheEntry
}

func newDNSCache(ttl time.Duration) *dnsCache {
	if ttl <= 0 {
		ttl = dnsCacheTTL
	}
	return &dnsCache{
		ttl:     ttl,
		nowFn:   time.Now,
		entries: make(map[string]dnsCacheEntry),
	}
}

func (c *dnsCache) clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	clear(c.entries)
	c.mu.Unlock()
}

func (c *dnsCache) lookup(ctx context.Context, host string, base ipLookupFunc) ([]net.IP, error) {
	if base == nil {
		base = defaultIPLookup
	}
	if c == nil || host == "" {
		return base(ctx, host)
	}
	now := c.nowFn()
	c.mu.Lock()
	if ent, ok := c.entries[host]; ok && now.Before(ent.expiresAt) {
		ips := slices.Clone(ent.ips)
		c.mu.Unlock()
		return ips, nil
	}
	c.mu.Unlock()

	ips, err := base(ctx, host)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	if len(c.entries) >= dnsCacheMaxItems {
		for k, ent := range c.entries {
			if !now.Before(ent.expiresAt) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= dnsCacheMaxItems {
			clear(c.entries)
		}
	}
	c.entries[host] = dnsCacheEntry{
		ips:       slices.Clone(ips),
		expiresAt: now.Add(c.ttl),
	}
	c.mu.Unlock()
	return ips, nil
}

type provisionedCandidate struct {
	ID           string
	HandlerType  string
	Priority     int
	IsRelay      bool
	CostWeight   int
	Tags         []string
	DialSpec     any
	LocalOptions any
	Decorators   []contract.LinkDecoratorPlugin
}

type provisionedUpstream struct {
	ID                  string
	TargetNode          model.NodeID
	Bootstrap           []provisionedCandidate
	ReconnectBackoffMin time.Duration
	ReconnectBackoffMax time.Duration
}

type provisionedDialProfile struct {
	Profile      config.DialProfile
	LocalOptions any
	Decorators   []contract.LinkDecoratorPlugin
}

type resolvedDialCandidate struct {
	ID           string
	HandlerType  string
	Priority     int
	IsRelay      bool
	CostWeight   int
	IsBootstrap  bool
	Connector    contract.CandidateConnector
	DialSpec     any
	LocalOptions any
	Decorators   []contract.LinkDecoratorPlugin
}

func filterRemoteCandidates(
	ctx context.Context,
	rt *NetworkRuntime,
	target model.NodeID,
	lookup ipLookupFunc,
) []resolvedDialCandidate {
	if target == "" {
		return nil
	}
	recs := rt.Candidates.RemoteCandidatesWithMeta(target)
	if len(recs) == 0 {
		return nil
	}

	now := time.Now()
	rt.mu.RLock()
	policy := rt.ConnectionCfg.CandidatePolicy
	profiles := slices.Clone(rt.DialProfiles)
	decodeDial := rt.DecodeDialSpec
	decodeLocal := rt.DecodeLocalOptions
	rt.mu.RUnlock()

	out := make([]resolvedDialCandidate, 0, len(recs))
	for _, rec := range recs {
		c := rec.Candidate
		if c.TTLMs > 0 && now.Sub(rec.ReceivedAt) > time.Duration(c.TTLMs)*time.Millisecond {
			continue
		}

		conn, ok := rt.host.Connector(c.HandlerType)
		if !ok {
			if rt.Logger != nil {
				rt.Logger.Debug("skipping remote candidate: no connector for handler_type",
					"target", target, "candidate_id", c.ID, "handler_type", c.HandlerType)
			}
			continue
		}

		if len(policy.AllowHandlerTypes) > 0 && !slices.Contains(policy.AllowHandlerTypes, c.HandlerType) {
			if rt.Logger != nil {
				rt.Logger.Debug("skipping remote candidate: handler_type not in allow_handler_types",
					"target", target, "candidate_id", c.ID, "handler_type", c.HandlerType)
			}
			continue
		}

		var dialSpec any = c.Spec
		if decodeDial != nil {
			var err error
			dialSpec, err = decodeDial(c.HandlerType, c.Spec)
			if err != nil {
				if rt.Logger != nil {
					rt.Logger.Debug("rejecting remote candidate: invalid dial spec",
						"target", target, "candidate_id", c.ID, "handler_type", c.HandlerType, "err", err)
				}
				continue
			}
		}

		if len(policy.DenyRemoteCIDRs) > 0 {
			if !checkCandidateEndpointsAllowed(ctx, dialSpec, c.Spec, policy.DenyRemoteCIDRs, lookup) {
				if rt.Logger != nil {
					rt.Logger.Debug("rejecting remote candidate: hit deny_remote_cidrs or DNS failure",
						"target", target, "candidate_id", c.ID, "handler_type", c.HandlerType)
				}
				continue
			}
		}

		localOpts, decorators, ok := resolveDialProfile(c, profiles, decodeLocal)
		if !ok {
			if rt.Logger != nil {
				rt.Logger.Warn("rejecting remote candidate: failed to decode matched dial_profile local_options",
					"target", target, "candidate_id", c.ID, "handler_type", c.HandlerType)
			}
			continue
		}

		out = append(out, resolvedDialCandidate{
			ID:           c.ID,
			HandlerType:  c.HandlerType,
			Priority:     c.Priority,
			IsRelay:      c.IsRelay,
			CostWeight:   c.CostWeight,
			IsBootstrap:  false,
			Connector:    conn,
			DialSpec:     dialSpec,
			LocalOptions: localOpts,
			Decorators:   decorators,
		})
	}
	return out
}

func checkCandidateEndpointsAllowed(
	ctx context.Context,
	dialSpec any,
	rawSpec json.RawMessage,
	deny schema.CIDRList,
	lookup ipLookupFunc,
) bool {
	var eps []model.EndpointDesc
	if tep, ok := dialSpec.(contract.TargetEndpointProvider); ok {
		eps = tep.TargetEndpoints()
	} else {
		eps = extractFallbackEndpoints(rawSpec)
	}

	for _, ep := range eps {
		switch ep.Kind {
		case model.EndpointKindIP:
			addr, ok := ep.TryAddr()
			if !ok {
				return false
			}
			norm := addr.Unmap().WithZone("")
			if deny.Contains(norm) {
				return false
			}
		case model.EndpointKindHostPort:
			host := ep.Value
			if h, _, err := net.SplitHostPort(ep.Value); err == nil {
				host = h
			}
			if !checkHostAllowed(ctx, host, deny, lookup) {
				return false
			}
		case model.EndpointKindURL:
			u, err := url.Parse(ep.Value)
			if err != nil || u.Hostname() == "" {
				return false
			}
			if !checkHostAllowed(ctx, u.Hostname(), deny, lookup) {
				return false
			}
		default:
			// Non-IP/hostport/url endpoint kinds (relay, loopback, unix, opaque) bypass CIDR inspection.
		}
	}
	return true
}

func extractFallbackEndpoints(raw json.RawMessage) []model.EndpointDesc {
	if len(raw) == 0 {
		return nil
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil
	}
	var eps []model.EndpointDesc
	if addr, ok := obj["address"].(string); ok && addr != "" {
		kind := model.EndpointKindHostPort
		if _, err := netip.ParseAddrPort(addr); err == nil {
			kind = model.EndpointKindIP
		}
		eps = append(eps, model.EndpointDesc{Kind: kind, Value: addr})
	}
	if rawURL, ok := obj["url"].(string); ok && rawURL != "" {
		eps = append(eps, model.EndpointDesc{Kind: model.EndpointKindURL, Value: rawURL})
	}
	return eps
}

func checkHostAllowed(ctx context.Context, host string, deny schema.CIDRList, lookup ipLookupFunc) bool {
	if host == "" {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		norm := addr.Unmap().WithZone("")
		return !deny.Contains(norm)
	}
	if lookup == nil {
		lookup = defaultIPLookup
	}
	dnsCtx, cancel := context.WithTimeout(ctx, dnsLookupTimeout)
	defer cancel()
	ips, err := lookup(dnsCtx, host)
	if err != nil || len(ips) == 0 {
		return false
	}
	for _, rawIP := range ips {
		addr, ok := netip.AddrFromSlice(rawIP)
		if !ok {
			return false
		}
		norm := addr.Unmap().WithZone("")
		if deny.Contains(norm) {
			return false
		}
	}
	return true
}

func resolveDialProfile(
	c model.Candidate,
	profiles []provisionedDialProfile,
	decodeLocal func(string, json.RawMessage) (any, error),
) (any, []contract.LinkDecoratorPlugin, bool) {
	for _, dp := range profiles {
		if !dialProfileMatches(c, dp.Profile) {
			continue
		}
		if dp.LocalOptions != nil {
			return dp.LocalOptions, dp.Decorators, true
		}
		if decodeLocal != nil {
			lo, err := decodeLocal(c.HandlerType, dp.Profile.LocalOptions)
			if err != nil {
				return nil, nil, false
			}
			return lo, dp.Decorators, true
		}
		return nil, dp.Decorators, true
	}

	if decodeLocal != nil {
		lo, err := decodeLocal(c.HandlerType, nil)
		if err != nil {
			return nil, nil, true
		}
		return lo, nil, true
	}
	return nil, nil, true
}

func dialProfileMatches(c model.Candidate, p config.DialProfile) bool {
	if len(p.MatchHandlerTypes) > 0 && !slices.Contains(p.MatchHandlerTypes, c.HandlerType) {
		return false
	}
	if len(p.MatchTags) > 0 {
		matchedTag := false
		for _, tag := range c.Tags {
			if slices.Contains(p.MatchTags, tag) {
				matchedTag = true
				break
			}
		}
		if !matchedTag {
			return false
		}
	}
	return true
}
