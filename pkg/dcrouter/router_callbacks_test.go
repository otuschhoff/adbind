package dcrouter

import (
	"fmt"
	"sync"
	"testing"

	"github.com/otuschhoff/adbind/pkg/persist"
)

func isolateRouterRegistry(t *testing.T) {
	t.Helper()
	registry.mu.Lock()
	savedRouters, savedDebug := registry.routers, registry.debugEnabled
	registry.routers, registry.debugEnabled = make(map[string]*Router), false
	registry.mu.Unlock()
	t.Cleanup(func() {
		registry.mu.Lock()
		registry.routers, registry.debugEnabled = savedRouters, savedDebug
		registry.mu.Unlock()
	})
}

func TestRouterGlobalDebugAndRegistration(t *testing.T) {
	isolateRouterRegistry(t)
	start := make(chan struct{})
	var workers sync.WaitGroup
	for worker := range 2 {
		workers.Go(func() {
			<-start
			for index := range 32 {
				GetDomainRouter(fmt.Sprintf("debug-%d-%d.invalid", worker, index))
				SetDCRouterDebug(index%2 == 0)
			}
		})
	}
	close(start)
	workers.Wait()
	SetDCRouterDebug(false)
	for _, domain := range GetKnownDomains() {
		r := GetDomainRouter(domain)
		enabled := r.DebugEnabled()
		if enabled {
			t.Fatalf("router %q missed the final global debug setting", domain)
		}
	}
}

func TestRouterRestoreInheritsGlobalDebug(t *testing.T) {
	isolateRouterRegistry(t)
	if err := persist.CloseGlobal(); err != nil {
		t.Fatal(err)
	}
	store, err := persist.InitializeGlobal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := persist.CloseGlobal(); err != nil {
			t.Error(err)
		}
	})
	if err := store.SetJSON(dcrouterRoutersKey, []persistedRouter{{Domain: "restore.invalid"}}); err != nil {
		t.Fatal(err)
	}
	SetDCRouterDebug(true)
	if err := RestoreStateFromPersist(); err != nil {
		t.Fatal(err)
	}
	r := GetDomainRouter("restore.invalid")
	enabled := r.DebugEnabled()
	if !enabled {
		t.Fatal("restored router missed the global debug policy")
	}
	SetDCRouterDebug(false)
}
