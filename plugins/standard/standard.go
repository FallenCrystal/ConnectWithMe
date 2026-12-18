// Package standard registers all built-in standard ConnectWithMe plugins via blank imports.
// External binaries extending ConnectWithMe can blank-import this package instead of
// maintaining a manual list of individual plugin imports.
//
// Optional heavy or privileged plugins are registered in build-tag-guarded files and can
// be excluded individually to produce a lean client binary:
//   - -tags cwm_no_wasm    excludes plugins/bridge/wasm (drops wazero)
//   - -tags cwm_no_process excludes plugins/bridge/process
//   - -tags cwm_no_tun     excludes plugins/service/tun
package standard

import (
	// Standard outbound plugins
	_ "ConnectWithMe/plugins/outbound/direct"
	_ "ConnectWithMe/plugins/outbound/socks5"

	// Standard transport plugins
	_ "ConnectWithMe/plugins/transport/loopback"
	_ "ConnectWithMe/plugins/transport/tcp"
	_ "ConnectWithMe/plugins/transport/udp"
	_ "ConnectWithMe/plugins/transport/ws"

	// Standard decorator plugins
	_ "ConnectWithMe/plugins/decorator/httpforwarded"
	_ "ConnectWithMe/plugins/decorator/ipacl"
	_ "ConnectWithMe/plugins/decorator/proxyproto"
	_ "ConnectWithMe/plugins/decorator/tls"

	// Standard auth plugin
	_ "ConnectWithMe/plugins/auth/noise"

	// Standard discovery plugins
	_ "ConnectWithMe/plugins/discovery/hostrelay"
	_ "ConnectWithMe/plugins/discovery/reflexive"
	_ "ConnectWithMe/plugins/discovery/static"
	_ "ConnectWithMe/plugins/discovery/stun"
	_ "ConnectWithMe/plugins/discovery/udppunch"

	// Standard mux plugin
	_ "ConnectWithMe/plugins/mux/multipath"

	// Standard path policy plugin
	_ "ConnectWithMe/plugins/path/hysteresis"

	// Standard codec plugins
	_ "ConnectWithMe/plugins/codec/framedelimiter"
	_ "ConnectWithMe/plugins/codec/passthrough"

	// Standard unprivileged service plugins (tcpforward registers 2 specs, udpforward registers 2 specs)
	_ "ConnectWithMe/plugins/service/dynprobe"
	_ "ConnectWithMe/plugins/service/lanbeacon"
	_ "ConnectWithMe/plugins/service/tcpforward"
	_ "ConnectWithMe/plugins/service/udpforward"
)
