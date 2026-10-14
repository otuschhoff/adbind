package dcrouter

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/persist"
)

func awaitRouterEvent[T any](t *testing.T, events <-chan T) T {
	t.Helper()
	select {
	case event := <-events:
		return event
	case <-time.After(5 * time.Second):
		t.Fatal("router callback or publication did not complete")
		var zero T
		return zero
	}
}

func runRouterPublication(t *testing.T, publish func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		publish()
		close(done)
	}()
	awaitRouterEvent(t, done)
}

func isolateRouterRegistry(t *testing.T) {
	t.Helper()
	routerMu.Lock()
	savedRouters, savedDebug := routers, debugEnabled
	routers, debugEnabled = make(map[string]*Router), false
	routerMu.Unlock()
	t.Cleanup(func() {
		routerMu.Lock()
		routers, debugEnabled = savedRouters, savedDebug
		routerMu.Unlock()
	})
}

func TestRouterConcurrentCallbackRegistration(t *testing.T) {
	r := NewRouter()
	const iterations = 256
	delivered := make(chan struct{}, 3*iterations)
	callback := func(string, *DC) { delivered <- struct{}{} }
	r.SetOnDcRoleAddLDAP(callback)
	r.SetOnDcRoleAddKRB(callback)
	r.SetOnDcRoleAddDNS(callback)
	start := make(chan struct{})
	var writer sync.WaitGroup
	writer.Go(func() {
		<-start
		for range iterations {
			r.SetOnDcAdd(callback)
			r.SetOnDcRemove(callback)
			r.SetOnDcRoleAddLDAP(callback)
			r.SetOnDcRoleAddKRB(callback)
			r.SetOnDcRoleAddDNS(callback)
			r.SetOnDcRoleRemoveLDAP(callback)
			r.SetOnDcRoleRemoveKRB(callback)
			r.SetOnDcRoleRemoveDNS(callback)
			r.AddOnDcRoleAddLDAP(func(string, *DC) {})()
			r.AddOnDcRoleAddKRB(func(string, *DC) {})()
		}
	})
	close(start)
	for range iterations {
		r.mu.Lock()
		r._ensureEntry("callback.invalid").dc.Roles = 0
		r.mu.Unlock()
		r.markDCRole("callback.invalid", DCRoleLDAP|DCRoleKRB|DCRoleDNS)
	}
	writer.Wait()
	for range 3 * iterations {
		awaitRouterEvent(t, delivered)
	}
}

func TestRouterRoleCallbackRegistrationSnapshot(t *testing.T) {
	r := NewRouter()
	delivered := make(chan string, 10)
	callback := func(name string) func(string, *DC) {
		return func(host string, _ *DC) {
			r.GetAllDCs()
			delivered <- name + ":" + host
		}
	}
	r.SetOnDcRoleAddLDAP(callback("old-ldap"))
	r.SetOnDcRoleAddKRB(callback("old-krb"))
	r.SetOnDcRoleAddDNS(callback("old-dns"))
	removeLDAP := r.AddOnDcRoleAddLDAP(callback("sub-ldap"))
	removeKRB := r.AddOnDcRoleAddKRB(callback("sub-krb"))
	var removeTopology func()
	removeTopology = r.OnTopology(func(TopologySnapshot) {
		removeTopology()
		r.SetOnDcRoleAddLDAP(callback("new-ldap"))
		r.SetOnDcRoleAddKRB(callback("new-krb"))
		r.SetOnDcRoleAddDNS(callback("new-dns"))
		removeLDAP()
		removeLDAP()
		removeKRB()
		removeKRB()
	})
	r.OnTopology(nil)()
	r.AddOnDcRoleAddLDAP(nil)()
	r.AddOnDcRoleAddKRB(nil)()
	for _, event := range []struct {
		host string
		want []string
	}{
		{"first.invalid", []string{"old-ldap", "old-krb", "old-dns", "sub-ldap", "sub-krb"}},
		{"next.invalid", []string{"new-ldap", "new-krb", "new-dns"}},
	} {
		done := make(chan struct{})
		go func() {
			r.markDCRole(event.host, DCRoleLDAP|DCRoleKRB|DCRoleDNS)
			close(done)
		}()
		awaitRouterEvent(t, done)
		want := make(map[string]bool, len(event.want))
		for _, name := range event.want {
			want[name+":"+event.host] = true
		}
		for range len(want) {
			got := awaitRouterEvent(t, delivered)
			if !want[got] {
				t.Fatalf("unexpected or duplicate notification %q", got)
			}
			delete(want, got)
		}
		r.markDCRole(event.host, DCRoleLDAP|DCRoleKRB|DCRoleDNS)
	}
	if len(delivered) != 0 {
		t.Fatal("unchanged roles or unsubscribed listeners received an extra event")
	}
}

func TestRouterRoleCallbackSnapshotsAreOwned(t *testing.T) {
	r := NewRouter()
	address := netip.MustParseAddr("192.0.2.10")
	r.SeedProtectedLDAP(DC{FQDN: "owned.invalid", IPs: []netip.Addr{address}})
	r.mu.Lock()
	r.entries["owned.invalid"].dc.Roles = 0
	r.mu.Unlock()
	delivered := make(chan *DC, 5)
	callback := func(_ string, dc *DC) { delivered <- dc }
	r.SetOnDcRoleAddLDAP(callback)
	r.SetOnDcRoleAddKRB(callback)
	r.SetOnDcRoleAddDNS(callback)
	r.AddOnDcRoleAddLDAP(callback)
	r.AddOnDcRoleAddKRB(callback)
	r.markDCRole("owned.invalid", DCRoleLDAP|DCRoleKRB|DCRoleDNS)
	seen := make(map[*DC]bool)
	var snapshots []*DC
	for range 5 {
		dc := awaitRouterEvent(t, delivered)
		if seen[dc] {
			t.Fatal("callbacks share a mutable DC pointer")
		}
		seen[dc] = true
		snapshots = append(snapshots, dc)
	}
	snapshots[0].FQDN = "mutated.invalid"
	snapshots[0].Roles = 0
	snapshots[0].IPs[0] = netip.MustParseAddr("192.0.2.99")
	for _, dc := range snapshots[1:] {
		if dc.FQDN != "owned.invalid" || dc.Roles != DCRoleLDAP|DCRoleKRB|DCRoleDNS || dc.IPs[0] != address {
			t.Fatalf("another listener's snapshot was mutated: %+v", dc)
		}
	}
	if dc, ok := r.GetDC(); !ok || dc.FQDN != "owned.invalid" || dc.IPs[0] != address || dc.Roles != DCRoleLDAP|DCRoleKRB|DCRoleDNS {
		t.Fatalf("callback changed router state: %+v, found=%t", dc, ok)
	}
}

func TestRouterNewDCCallbackOwnsItsInput(t *testing.T) {
	r := NewRouter()
	delivered := make(chan struct{}, 1)
	r.SetOnDcAdd(func(_ string, dc *DC) {
		r.SetOnDcAdd(nil)
		r.GetAllDCs()
		dc.FQDN = "mutated.invalid"
		delivered <- struct{}{}
	})
	dc := &DC{FQDN: "new.invalid"}
	r._fireNewDCCallbacks(dc.FQDN, dc)
	awaitRouterEvent(t, delivered)
	if dc.FQDN != "new.invalid" {
		t.Fatal("new-DC callback mutated its publisher's input")
	}
}

func TestRouterObserversReenterAndUnsubscribe(t *testing.T) {
	r := NewRouter()
	address := netip.MustParseAddr("192.0.2.10")
	r.SeedProtectedLDAP(DC{FQDN: "observer.invalid", IPs: []netip.Addr{address}})
	topology := make(chan netip.Addr, 2)
	for range 2 {
		var unsubscribe func()
		unsubscribe = r.OnTopology(func(snapshot TopologySnapshot) {
			r.GetAllDCs()
			r.SetDebug(false)
			unsubscribe()
			unsubscribe()
			topology <- snapshot.DCs[0].IPs[0]
			snapshot.DCs[0].IPs[0] = netip.MustParseAddr("192.0.2.99")
		})
	}
	runRouterPublication(t, r.publishTopology)
	for range 2 {
		if got := awaitRouterEvent(t, topology); got != address {
			t.Fatalf("topology observers share mutable state: %s", got)
		}
	}
	runRouterPublication(t, r.publishTopology)
	if len(topology) != 0 {
		t.Fatal("unsubscribed topology observers received an event")
	}
	if dc, ok := r.GetDC(); !ok || dc.IPs[0] != address {
		t.Fatal("topology observer changed router state")
	}

	health := make(chan bool, 2)
	for range 2 {
		var unsubscribe func()
		unsubscribe = r.OnHealth(func(snapshot HealthSnapshot) {
			current := r.Health(snapshot.Host, snapshot.Role)
			unsubscribe()
			unsubscribe()
			r.OnHealth(nil)()
			health <- current == snapshot && snapshot.Status == HealthHealthy
		})
	}
	for index := range 2 {
		attempt, ok := r.BeginAttempt("observer.invalid", DCRoleLDAP)
		if !ok {
			t.Fatal("healthy attempt was not admitted")
		}
		runRouterPublication(t, func() { r.FinishAttempt(attempt, nil) })
		if index == 0 {
			for range 2 {
				if !awaitRouterEvent(t, health) {
					t.Fatal("health observer did not see published state")
				}
			}
		}
	}
	if len(health) != 0 {
		t.Fatal("unsubscribed health observers received an event")
	}
}

func TestRouterRemovalCallbackReentersBeforeTopology(t *testing.T) {
	r := NewRouter()
	r.SeedProtectedLDAP(DC{FQDN: "old.invalid", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.10")}})
	r.SeedProtectedLDAP(DC{FQDN: "current.invalid", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.11")}})
	events := make(chan string, 2)
	r.SetOnDcRemove(func(host string, dc *DC) {
		r.SetOnDcRemove(nil)
		current := r.GetAllDCs()
		if host != "old.invalid" || dc.FQDN != host || len(current) != 1 || current[0].FQDN != "current.invalid" {
			events <- "invalid removal snapshot"
			return
		}
		dc.IPs[0] = netip.MustParseAddr("192.0.2.99")
		events <- "removed"
	})
	unsubscribe := r.OnTopology(func(TopologySnapshot) { events <- "topology" })
	runRouterPublication(t, func() {
		r.UpdateDomainSRV([]*net.SRV{{Target: "current.invalid."}}, func(string) ([]string, error) { return nil, nil })
	})
	unsubscribe()
	for _, want := range []string{"removed", "topology"} {
		if got := awaitRouterEvent(t, events); got != want {
			t.Fatalf("event order/state: got %q, want %q", got, want)
		}
	}
}

func TestRouterConcurrentDebugAndRouting(t *testing.T) {
	r := NewRouter()
	start := make(chan struct{})
	var writer sync.WaitGroup
	writer.Go(func() {
		<-start
		for range 256 {
			r.SetDebug(false)
		}
	})
	close(start)
	for range 256 {
		r.GetDCWithRole(DCRoleDNS)
		r.GetLocalSiteDcWithRole(DCRoleDNS)
		r.UpdateDomainSRV([]*net.SRV{{Target: "debug.invalid."}}, func(string) ([]string, error) { return nil, nil })
		markRoleAfterTCPCheck(r, "debug.invalid", 389, DCRoleLDAP, func(string, uint16) bool { return false })
		r.markDCRole("debug.invalid", DCRoleDNS)
	}
	writer.Wait()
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
		r.mu.RLock()
		enabled := r.debug
		r.mu.RUnlock()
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
	r.mu.RLock()
	enabled := r.debug
	r.mu.RUnlock()
	if !enabled {
		t.Fatal("restored router missed the global debug policy")
	}
	SetDCRouterDebug(false)
}
