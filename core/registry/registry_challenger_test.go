package registry_test

import (
	"sync"
	"testing"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/registry"
)

type validDummyCfg struct {
	Listen string `json:"listen" jsonschema:"required,description=Listen address"`
}

func TestChallenger_RegistryConcurrentReadsAndRejections(t *testing.T) {
	r := registry.New()

	// Concurrent RegisterErr + Lookup + ByCategory + All
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_ = r.RegisterErr(contract.PluginSpec{
				Type:        "mux.concurrent",
				Category:    contract.CategoryMux,
				SlotDefault: true,
				NewConfig:   func() any { return &validDummyCfg{} },
				NewPlugin:   func() contract.Plugin { return nil },
			})
			_, _ = r.Lookup("mux.concurrent")
			_ = r.ByCategory(contract.CategoryMux)
			_ = r.All()
			_, _ = r.SlotDefault(contract.CategoryMux)
		}(i)
	}
	wg.Wait()

	if all := r.All(); len(all) != 1 {
		t.Fatalf("expected exactly 1 registered plugin after concurrent duplicate registrations, got %d", len(all))
	}
}
