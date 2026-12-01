package dcrouter

import (
	"fmt"
	"sync"
	"testing"

	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestRouterOwnerDebugAndRegistration(t *testing.T) {
	routing := NewOwner(nil)
	start := make(chan struct{})
	var workers sync.WaitGroup
	for worker := range 2 {
		workers.Go(func() {
			<-start
			for index := range 32 {
				routing.GetDomainRouter(fmt.Sprintf("debug-%d-%d.invalid", worker, index))
				routing.SetDCRouterDebug(index%2 == 0)
			}
		})
	}
	close(start)
	workers.Wait()
	routing.SetDCRouterDebug(false)
	for _, domain := range routing.GetKnownDomains() {
		r := routing.GetDomainRouter(domain)
		enabled := r.DebugEnabled()
		if enabled {
			t.Fatalf("router %q missed the final owner debug setting", domain)
		}
	}
}

func TestRouterRestoreInheritsOwnerDebug(t *testing.T) {
	routing := NewOwner(nil)
	stores := new(persist.Owner)
	store, err := stores.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := stores.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := store.SetCBOR(dcrouterRoutersKey, []persistedRouter{{Domain: "restore.invalid"}}); err != nil {
		t.Fatal(err)
	}
	routing.SetDCRouterDebug(true)
	if err := routing.RestoreStateFromPersist(stores, nil); err != nil {
		t.Fatal(err)
	}
	r := routing.GetDomainRouter("restore.invalid")
	enabled := r.DebugEnabled()
	if !enabled {
		t.Fatal("restored router missed the owner debug policy")
	}
}
