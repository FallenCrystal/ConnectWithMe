//go:build cwm_no_wasm && cwm_no_process && cwm_no_tun

package standard_test

import (
	"testing"

	"ConnectWithMe/core/registry"
	_ "ConnectWithMe/plugins/standard"
)

func TestStandardPlugins_LeanBuildExcludesOptional(t *testing.T) {
	all := registry.Default().All()
	if len(all) != 26 {
		t.Fatalf("lean build registered %d plugins, want 26", len(all))
	}

	excluded := []string{
		"codec.wasm",
		"decorator.wasm",
		"service.wasm",
		"codec.external_process",
		"decorator.external_process",
		"service.external_process",
		"service.tun",
	}
	for _, pt := range excluded {
		if _, ok := registry.Default().Lookup(pt); ok {
			t.Fatalf("lean build must NOT register excluded plugin %q", pt)
		}
	}

	requiredCore := []string{
		"outbound.direct",
		"transport.tcp",
		"transport.udp",
		"auth.noise",
		"mux.multipath",
		"path.quality_hysteresis",
		"service.tcp_import",
		"service.udp_import",
	}
	for _, pt := range requiredCore {
		if _, ok := registry.Default().Lookup(pt); !ok {
			t.Fatalf("lean build missing core plugin %q", pt)
		}
	}
}
