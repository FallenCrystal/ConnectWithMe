//go:build !cwm_no_wasm && !cwm_no_process && !cwm_no_tun

package standard_test

import (
	"testing"

	"ConnectWithMe/core/registry"
	_ "ConnectWithMe/plugins/standard"
)

func TestStandardPlugins_DefaultRegistersAll33(t *testing.T) {
	all := registry.Default().All()
	if len(all) != 33 {
		t.Fatalf("default build registered %d plugins, want 33", len(all))
	}

	wantOptional := []string{
		"codec.wasm",
		"decorator.wasm",
		"service.wasm",
		"codec.external_process",
		"decorator.external_process",
		"service.external_process",
		"service.tun",
	}
	for _, pt := range wantOptional {
		if _, ok := registry.Default().Lookup(pt); !ok {
			t.Fatalf("default build missing expected optional standard plugin %q", pt)
		}
	}
}
