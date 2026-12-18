//go:build !cwm_no_process

package standard

import (
	// Standard external-process bridge plugins (registers 3 specs: codec/decorator/service.external_process).
	// Exclude with -tags cwm_no_process.
	_ "ConnectWithMe/plugins/bridge/process"
)
