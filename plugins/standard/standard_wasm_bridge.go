//go:build !cwm_no_wasm

package standard

// Note: filename intentionally does NOT end in "_wasm.go" because Go treats
// *_wasm.go as implicitly constrained to GOARCH=wasm.

import (
	// Standard WASM bridge plugins (registers 3 specs: codec.wasm, decorator.wasm, service.wasm).
	// Exclude with -tags cwm_no_wasm to build without wazero.
	_ "ConnectWithMe/plugins/bridge/wasm"
)
