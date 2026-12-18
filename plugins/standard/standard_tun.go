//go:build !cwm_no_tun

package standard

import (
	// Standard privileged TUN L3 service plugin (registers 1 spec: service.tun).
	// Exclude with -tags cwm_no_tun.
	_ "ConnectWithMe/plugins/service/tun"
)
