package model

import "net/netip"

const (
	EndpointKindIP       = "ip"       // Value: "203.0.113.10:17000" / "[2001:db8::1]:17000" / bare IP "203.0.113.10"
	EndpointKindHostPort = "hostport" // Value: "line1.example.com:7001"
	EndpointKindURL      = "url"      // Value: "wss://cdn.example.com/tunnel"
	EndpointKindLoopback = "loopback" // Value: "inproc://host-main"
	EndpointKindUnix     = "unix"     // Value: "/run/user/1000/cwm.sock"
	EndpointKindRelay    = "relay"    // Value: "relay://<via_node>/<target_node>"
	EndpointKindOpaque   = "opaque"   // Plugin-private opaque endpoint
)

// EndpointDesc describes a network location or access point in a protocol-agnostic way.
type EndpointDesc struct {
	Kind       string            `json:"kind"`
	Value      string            `json:"value"`
	Transport  string            `json:"transport,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// TryAddrPort returns (ap, true) only when Kind == "ip" and Value is a valid ip:port.
func (e EndpointDesc) TryAddrPort() (netip.AddrPort, bool) {
	if e.Kind != EndpointKindIP {
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(e.Value)
	if err != nil {
		return netip.AddrPort{}, false
	}
	return ap, true
}

// TryAddr returns (addr, true) only when Kind == "ip" (supporting both ip:port and bare ip).
func (e EndpointDesc) TryAddr() (netip.Addr, bool) {
	if e.Kind != EndpointKindIP {
		return netip.Addr{}, false
	}
	if ap, ok := e.TryAddrPort(); ok {
		return ap.Addr(), true
	}
	addr, err := netip.ParseAddr(e.Value)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr, true
}

// String returns a human-readable endpoint representation for logging and display.
func (e EndpointDesc) String() string {
	if e.Transport != "" {
		return e.Transport + ":" + e.Value
	}
	if e.Kind != "" {
		return e.Kind + ":" + e.Value
	}
	return e.Value
}
