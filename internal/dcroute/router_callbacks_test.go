package dcroute

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func awaitRouterEvent[T any](t *testing.T, events <-chan T) T { //nolint:ireturn // The result retains the concrete channel element type.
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
	entry := r.entries["owned.invalid"]
	if entry == nil {
		r.mu.Unlock()
		t.Fatal("protected seed did not create an entry")
		return
	}
	entry.dc.Roles = 0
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
	var snapshots [5]*DC
	for index := range snapshots {
		dc := awaitRouterEvent(t, delivered)
		if dc == nil || len(dc.IPs) == 0 {
			t.Fatal("callback returned an incomplete snapshot")
			return
		}
		if seen[dc] {
			t.Fatal("callbacks share a mutable DC pointer")
		}
		seen[dc] = true
		snapshots[index] = dc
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
		r.CheckRole(context.Background(), "debug.invalid", 389, DCRoleLDAP, func(context.Context, string, uint16) bool { return false })
		r.markDCRole("debug.invalid", DCRoleDNS)
	}
	writer.Wait()
	if r.DebugEnabled() {
		t.Fatal("routing changed the disabled debug setting")
	}
}

func TestRouterZeroValueNilReceiverAndCallbackPanicIsolation(t *testing.T) {
	t.Parallel()

	var nilRouter *Router
	nilRouter.SeedProtectedLDAP(DC{FQDN: "dc.invalid"})
	nilRouter.MarkRole("dc.invalid", DCRoleDNS)
	if _, ok := nilRouter.BeginAttempt("dc.invalid", DCRoleDNS); ok {
		t.Fatal("nil router admitted attempt")
	}
	if _, ok := nilRouter.HostForRoleAddr(netip.MustParseAddr("192.0.2.1"), DCRoleDNS); ok {
		t.Fatal("nil router resolved host")
	}

	var zero Router
	addr := netip.MustParseAddr("192.0.2.10")
	zero.SeedProtectedLDAP(DC{FQDN: "dc01.example.invalid", IPs: []netip.Addr{addr}})
	zero.MarkRole("dc01.example.invalid", DCRoleDNS)
	if host, ok := zero.HostForRoleAddr(addr, DCRoleDNS); !ok || host != "dc01.example.invalid" {
		t.Fatalf("zero router HostForRoleAddr = (%q, %t), want (dc01.example.invalid, true)", host, ok)
	}

	persisted := 0
	r := NewRouter(Options{Persist: func() { persisted++ }})
	r.SeedProtectedLDAP(DC{FQDN: "old.invalid", IPs: []netip.Addr{addr}})
	r.SetOnDcRemove(func(string, *DC) { panic("boom remove") })
	topoSeen := 0
	r.OnTopology(func(TopologySnapshot) { panic("boom topology") })
	r.OnTopology(func(TopologySnapshot) { topoSeen++ })
	healthSeen := 0
	r.OnHealth(func(HealthSnapshot) { panic("boom health") })
	r.OnHealth(func(HealthSnapshot) { healthSeen++ })

	r.UpdateDomainSRV([]*net.SRV{{Target: "keep.invalid."}}, func(string) ([]string, error) {
		return []string{"192.0.2.20"}, nil
	})
	if topoSeen == 0 || persisted == 0 {
		t.Fatalf("panicking callbacks aborted notification or persistence: topoSeen=%d persisted=%d", topoSeen, persisted)
	}
	attempt, ok := r.BeginAttempt("keep.invalid", DCRoleLDAP)
	if !ok {
		t.Fatal("expected attempt to be admitted")
	}
	r.FinishAttempt(attempt, nil)
	if healthSeen != 1 {
		t.Fatalf("panicking OnHealth aborted sibling observer: healthSeen=%d", healthSeen)
	}
}
