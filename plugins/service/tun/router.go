package tun

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"ConnectWithMe/core/model"
)

// parseIPPacket validates an IPv4 or IPv6 header and returns (version, src, dst, ok).
func parseIPPacket(pkt []byte) (uint8, netip.Addr, netip.Addr, bool) {
	if len(pkt) == 0 {
		return 0, netip.Addr{}, netip.Addr{}, false
	}
	version := pkt[0] >> 4
	switch version {
	case 4:
		if len(pkt) < 20 {
			return 0, netip.Addr{}, netip.Addr{}, false
		}
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl {
			return 0, netip.Addr{}, netip.Addr{}, false
		}
		totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
		if totalLen < ihl || totalLen > len(pkt) {
			return 0, netip.Addr{}, netip.Addr{}, false
		}
		var srcBytes, dstBytes [4]byte
		copy(srcBytes[:], pkt[12:16])
		copy(dstBytes[:], pkt[16:20])
		return 4, netip.AddrFrom4(srcBytes), netip.AddrFrom4(dstBytes), true
	case 6:
		if len(pkt) < 40 {
			return 0, netip.Addr{}, netip.Addr{}, false
		}
		payloadLen := int(binary.BigEndian.Uint16(pkt[4:6]))
		if 40+payloadLen > len(pkt) {
			return 0, netip.Addr{}, netip.Addr{}, false
		}
		var srcBytes, dstBytes [16]byte
		copy(srcBytes[:], pkt[8:24])
		copy(dstBytes[:], pkt[24:40])
		src := netip.AddrFrom16(srcBytes)
		dst := netip.AddrFrom16(dstBytes)
		// Reject IPv4-mapped IPv6 addresses on the wire to prevent cross-family routing/anti-spoofing bypass.
		if src.Is4In6() || dst.Is4In6() {
			return 0, netip.Addr{}, netip.Addr{}, false
		}
		return 6, src, dst, true
	default:
		return 0, netip.Addr{}, netip.Addr{}, false
	}
}

// DeriveDeterministicIP deterministically derives a private host IP inside subnet from nodeID.
// For IPv4, the network and broadcast addresses are avoided. For IPv6, the all-zero host address is avoided.
func DeriveDeterministicIP(subnet netip.Prefix, nodeID model.NodeID) (netip.Addr, error) {
	if !subnet.IsValid() {
		return netip.Addr{}, fmt.Errorf("invalid auto_subnet")
	}
	if nodeID == "" {
		return netip.Addr{}, fmt.Errorf("empty node_id")
	}
	masked := subnet.Masked()
	h := sha256.Sum256([]byte("cwm.tun.v1:" + string(nodeID)))

	if masked.Addr().Is4() {
		bits := masked.Bits()
		if bits > 30 {
			return netip.Addr{}, fmt.Errorf("IPv4 subnet %s too small for deterministic host assignment", subnet)
		}
		hostBits := uint(32 - bits)
		// Usable host offsets are [1, (1<<hostBits)-2].
		usable := (uint64(1) << hostBits) - 2
		raw := binary.BigEndian.Uint64(h[0:8])
		offset := uint32((raw % usable) + 1)

		a4 := masked.Addr().As4()
		base := binary.BigEndian.Uint32(a4[:])
		ipVal := base | offset
		var out [4]byte
		binary.BigEndian.PutUint32(out[:], ipVal)
		return netip.AddrFrom4(out), nil
	}

	bits := masked.Bits()
	if bits > 126 {
		return netip.Addr{}, fmt.Errorf("IPv6 subnet %s too small for deterministic host assignment", subnet)
	}
	hostBits := uint(128 - bits)
	a16 := masked.Addr().As16()
	baseHi := binary.BigEndian.Uint64(a16[0:8])
	baseLo := binary.BigEndian.Uint64(a16[8:16])

	randHi := binary.BigEndian.Uint64(h[0:8])
	randLo := binary.BigEndian.Uint64(h[8:16])

	var hostMaskHi, hostMaskLo uint64
	if hostBits >= 64 {
		hostMaskLo = ^uint64(0)
		rem := hostBits - 64
		if rem >= 64 {
			hostMaskHi = ^uint64(0)
		} else if rem > 0 {
			hostMaskHi = (uint64(1) << rem) - 1
		}
	} else {
		hostMaskLo = (uint64(1) << hostBits) - 1
	}

	candHi := randHi & hostMaskHi
	candLo := randLo & hostMaskLo
	if candHi == 0 && candLo == 0 {
		candLo = 1
	}

	var out [16]byte
	binary.BigEndian.PutUint64(out[0:8], baseHi|candHi)
	binary.BigEndian.PutUint64(out[8:16], baseLo|candLo)
	return netip.AddrFrom16(out), nil
}

type routeEntry struct {
	prefix netip.Prefix
	peer   model.NodeID
	static bool
}

type routeTable struct {
	mu           sync.RWMutex
	localAddrs   map[netip.Addr]bool
	autoSubnet   netip.Prefix
	hasAutoSub   bool
	staticByNode map[model.NodeID][]netip.Prefix
	staticByName map[string][]netip.Prefix
	dynByNode    map[model.NodeID][]netip.Prefix
	knownPeers   map[model.NodeID]model.PeerIdentity
	routes       []routeEntry
}

func newRouteTable(localCIDRs []netip.Prefix, autoSubnet netip.Prefix, peers []PeerRouteConfig) *routeTable {
	rt := &routeTable{
		localAddrs:   make(map[netip.Addr]bool, len(localCIDRs)),
		autoSubnet:   autoSubnet,
		hasAutoSub:   autoSubnet.IsValid(),
		staticByNode: make(map[model.NodeID][]netip.Prefix),
		staticByName: make(map[string][]netip.Prefix),
		dynByNode:    make(map[model.NodeID][]netip.Prefix),
		knownPeers:   make(map[model.NodeID]model.PeerIdentity),
	}
	for _, p := range localCIDRs {
		if p.IsValid() {
			rt.localAddrs[p.Addr()] = true
		}
	}
	rt.loadStaticPeersLocked(peers)
	rt.rebuildLocked()
	return rt
}

func (rt *routeTable) loadStaticPeersLocked(peers []PeerRouteConfig) {
	rt.staticByNode = make(map[model.NodeID][]netip.Prefix)
	rt.staticByName = make(map[string][]netip.Prefix)
	for _, peer := range peers {
		prefixes := make([]netip.Prefix, 0, len(peer.AllowedCIDRs))
		for _, c := range peer.AllowedCIDRs {
			if c.IsValid() {
				prefixes = append(prefixes, c.Prefix().Masked())
			}
		}
		if peer.NodeID != "" {
			rt.staticByNode[peer.NodeID] = append(rt.staticByNode[peer.NodeID], prefixes...)
		} else if name := strings.TrimSpace(peer.PeerName); name != "" {
			rt.staticByName[name] = append(rt.staticByName[name], prefixes...)
		}
	}
}

// UpdateStaticPeers atomically replaces static peer route mappings and reconciles
// dynamic PeerName/auto_subnet bindings for known and active peers in place.
func (rt *routeTable) UpdateStaticPeers(peers []PeerRouteConfig, activePeers []model.PeerIdentity) {
	rt.mu.Lock()
	defer rt.mu.Unlock()

	rt.loadStaticPeersLocked(peers)

	identByNode := make(map[model.NodeID]model.PeerIdentity, len(rt.knownPeers)+len(activePeers))
	for id, ident := range rt.knownPeers {
		identByNode[id] = ident
	}
	for _, ident := range activePeers {
		if ident.NodeID == "" {
			continue
		}
		if prev, ok := identByNode[ident.NodeID]; ok && ident.DisplayName == "" && prev.DisplayName != "" {
			ident.DisplayName = prev.DisplayName
		}
		identByNode[ident.NodeID] = ident
	}

	rt.dynByNode = make(map[model.NodeID][]netip.Prefix)
	for nodeID, ident := range identByNode {
		if len(rt.staticByNode[nodeID]) > 0 {
			continue
		}
		if name := strings.TrimSpace(ident.DisplayName); name != "" {
			if cidrs, ok := rt.staticByName[name]; ok && len(cidrs) > 0 {
				rt.dynByNode[nodeID] = slices.Clone(cidrs)
				continue
			}
		}
		if rt.hasAutoSub {
			ip, err := DeriveDeterministicIP(rt.autoSubnet, nodeID)
			if err == nil && !rt.localAddrs[ip] {
				hostBits := 32
				if ip.Is6() {
					hostBits = 128
				}
				rt.dynByNode[nodeID] = []netip.Prefix{netip.PrefixFrom(ip, hostBits)}
			}
		}
	}

	rt.knownPeers = identByNode
	rt.rebuildLocked()
}

// RegisterPeer resolves PeerName static rules or deterministic auto_subnet IP for peer.
// Returns the effective allowed prefixes for this peer (nil if unauthorized/unmapped).
func (rt *routeTable) RegisterPeer(peer model.PeerIdentity) []netip.Prefix {
	if peer.NodeID == "" {
		return nil
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()

	if prev, ok := rt.knownPeers[peer.NodeID]; ok && peer.DisplayName == "" && prev.DisplayName != "" {
		peer.DisplayName = prev.DisplayName
	}
	rt.knownPeers[peer.NodeID] = peer

	// 1. Explicit static NodeID rules always take priority.
	if cidrs, ok := rt.staticByNode[peer.NodeID]; ok && len(cidrs) > 0 {
		return slices.Clone(cidrs)
	}

	// 2. Match static PeerName rules against authenticated DisplayName.
	if name := strings.TrimSpace(peer.DisplayName); name != "" {
		if cidrs, ok := rt.staticByName[name]; ok && len(cidrs) > 0 {
			rt.dynByNode[peer.NodeID] = slices.Clone(cidrs)
			rt.rebuildLocked()
			return slices.Clone(cidrs)
		}
	}

	// 3. Deterministic private IP assignment from auto_subnet.
	if rt.hasAutoSub {
		if existing, ok := rt.dynByNode[peer.NodeID]; ok && len(existing) > 0 {
			return slices.Clone(existing)
		}
		ip, err := DeriveDeterministicIP(rt.autoSubnet, peer.NodeID)
		if err == nil && !rt.localAddrs[ip] {
			hostBits := 32
			if ip.Is6() {
				hostBits = 128
			}
			prefix := netip.PrefixFrom(ip, hostBits)
			rt.dynByNode[peer.NodeID] = []netip.Prefix{prefix}
			rt.rebuildLocked()
			return []netip.Prefix{prefix}
		}
	}

	return nil
}

// UnregisterDynamicPeer removes dynamically derived routes for peer (preserving explicit static NodeID rules).
func (rt *routeTable) UnregisterDynamicPeer(nodeID model.NodeID) {
	rt.mu.Lock()
	delete(rt.knownPeers, nodeID)
	if _, ok := rt.dynByNode[nodeID]; ok {
		delete(rt.dynByNode, nodeID)
		rt.rebuildLocked()
	}
	rt.mu.Unlock()
}

// LookupDst performs family-strict longest-prefix match for dst.
// Returns ("", false) for local, IPv4-mapped IPv6, or unrouted addresses.
func (rt *routeTable) LookupDst(dst netip.Addr) (model.NodeID, bool) {
	if !dst.IsValid() || dst.Is4In6() {
		return "", false
	}
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	if rt.localAddrs[dst] {
		return "", false
	}
	for _, r := range rt.routes {
		if r.prefix.Addr().Is4() == dst.Is4() && r.prefix.Contains(dst) {
			return r.peer, true
		}
	}
	return "", false
}

// CheckPeerSource enforces family-strict source-IP anti-spoofing:
// returns true iff src falls within an allowed CIDR of peer of the same IP family.
func (rt *routeTable) CheckPeerSource(peer model.NodeID, src netip.Addr) bool {
	if !src.IsValid() || src.Is4In6() {
		return false
	}
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	if cidrs, ok := rt.staticByNode[peer]; ok {
		for _, p := range cidrs {
			if p.Addr().Is4() == src.Is4() && p.Contains(src) {
				return true
			}
		}
	}
	if cidrs, ok := rt.dynByNode[peer]; ok {
		for _, p := range cidrs {
			if p.Addr().Is4() == src.Is4() && p.Contains(src) {
				return true
			}
		}
	}
	return false
}

// PeerHasAllowedCIDRs reports whether peer has at least one static or dynamic allowed CIDR.
func (rt *routeTable) PeerHasAllowedCIDRs(peer model.NodeID) bool {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	return len(rt.staticByNode[peer]) > 0 || len(rt.dynByNode[peer]) > 0
}

// AllPeerRoutes returns all configured static route prefixes for OS-level route installation.
func (rt *routeTable) AllPeerRoutes() []netip.Prefix {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	seen := make(map[netip.Prefix]bool)
	var out []netip.Prefix
	for _, r := range rt.routes {
		if !seen[r.prefix] {
			seen[r.prefix] = true
			out = append(out, r.prefix)
		}
	}
	return out
}

func (rt *routeTable) rebuildLocked() {
	var routes []routeEntry
	for peer, cidrs := range rt.staticByNode {
		for _, p := range cidrs {
			routes = append(routes, routeEntry{prefix: p, peer: peer, static: true})
		}
	}
	for peer, cidrs := range rt.dynByNode {
		if _, hasStatic := rt.staticByNode[peer]; hasStatic {
			continue
		}
		for _, p := range cidrs {
			routes = append(routes, routeEntry{prefix: p, peer: peer, static: false})
		}
	}
	// Longest-prefix match first; break ties deterministically (static before dynamic, then peer NodeID).
	slices.SortFunc(routes, func(a, b routeEntry) int {
		if a.prefix.Bits() != b.prefix.Bits() {
			if a.prefix.Bits() > b.prefix.Bits() {
				return -1
			}
			return 1
		}
		if a.static != b.static {
			if a.static {
				return -1
			}
			return 1
		}
		return strings.Compare(string(a.peer), string(b.peer))
	})
	rt.routes = routes
}
