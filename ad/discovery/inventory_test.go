package discovery

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
)

func TestPublicInventoryDeclarations(t *testing.T) {
	var _ interface{ Inventory() Inventory } = (*Locator)(nil)
	for _, contract := range []struct {
		value  any
		fields []string
	}{
		{ServiceInventory{}, []string{"Role", "Discovered", "Generation", "ProtectionRevision", "Candidates"}},
		{Inventory{}, []string{"Domain", "Site", "Closed", "LDAP", "Kerberos"}},
		{InventoryEvent{}, []string{"Domain", "Site", "Scope", "Published", "Advertised", "Current", "Retired"}},
	} {
		declared := reflect.TypeOf(contract.value)
		if declared.NumField() != len(contract.fields) {
			t.Fatal("public discovery field inventory changed", declared)
		}
		for i, field := range contract.fields {
			if declared.Field(i).Name != field {
				t.Fatal(declared, field)
			}
		}
	}
}

func TestInventoryIsReadOnlyOwnedAndReportsAdvertisementsRetirement(t *testing.T) {
	var phase, calls atomic.Int32
	var mu sync.Mutex
	var events []InventoryEvent
	resolver := &fixtureResolver{
		srv: func(context.Context, string) ([]*net.SRV, error) {
			calls.Add(1)
			if phase.Load() == 2 {
				return []*net.SRV{{Target: "."}}, nil
			}
			if phase.Load() == 1 || phase.Load() == 3 {
				return []*net.SRV{fixtureSRV("dc2.example.test", 1389)}, nil
			}
			return []*net.SRV{
				fixtureSRV("dc1.example.test", 1389), fixtureSRV("dc2.example.test", 2389),
				fixtureSRV("unresolved.example.test", 3389),
			}, nil
		},
		host: func(_ context.Context, name string) ([]string, error) {
			calls.Add(1)
			if name == "unresolved.example.test" {
				return nil, errors.New("synthetic address failure")
			}
			if phase.Load() == 3 {
				return []string{"192.0.2.2"}, nil
			}
			return []string{"192.0.2.1", "2001:db8::1"}, nil
		},
	}
	locator := fixtureLocator(t, Options{Resolver: resolver, Inventory: func(event InventoryEvent) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, event)
	}})
	initial := locator.Inventory()
	if initial.LDAP.Discovered || initial.Kerberos.Discovered || calls.Load() != 0 || len(events) != 0 {
		t.Fatal("snapshot initiated discovery", initial, calls.Load())
	}
	for _, role := range []Role{RoleLDAP, RoleKerberos} {
		if _, err := locator.Locate(t.Context(), Request{Role: role}); err != nil {
			t.Fatal(err)
		}
	}
	current := locator.Inventory()
	if !current.LDAP.Discovered || !current.Kerberos.Discovered || len(current.LDAP.Candidates) != 2 ||
		len(current.Kerberos.Candidates) != 2 || current.LDAP.Generation >= current.Kerberos.Generation {
		t.Fatal(current)
	}
	for _, role := range []ServiceInventory{current.LDAP, current.Kerberos} {
		for _, candidate := range role.Candidates {
			if candidate.Role != role.Role || len(candidate.Addresses) != 2 ||
				candidate.Health.Status != HealthUnknown || candidate.Port < 1389 {
				t.Fatal("unattempted service gained reachability", candidate)
			}
		}
	}
	before := calls.Load()
	for range 4 {
		current.LDAP.Candidates[0].Addresses[0] = netip.MustParseAddr("203.0.113.1")
		current.LDAP.Candidates[0].FQDN = "changed.example.test"
		current = locator.Inventory()
		if current.LDAP.Candidates[0].FQDN != "dc1.example.test" ||
			current.LDAP.Candidates[0].Addresses[0].String() != "192.0.2.1" {
			t.Fatal("snapshot aliases owner state")
		}
	}
	if before != calls.Load() {
		t.Fatal("read-only inventory performed network work")
	}
	token, err := locator.BeginAttempt(current.LDAP.Candidates[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := locator.FinishAttempt(token, nil); err != nil {
		t.Fatal(err)
	}
	if locator.Inventory().LDAP.Candidates[0].Health.Status != HealthHealthy {
		t.Fatal("existing health evidence missing")
	}
	phase.Store(1)
	if _, err := locator.Locate(t.Context(), Request{Refresh: true}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(events) == 0 {
		mu.Unlock()
		t.Fatal("expected inventory events after refresh")
	}
	last := events[len(events)-1]
	firstAdvertisement := events[0]
	mu.Unlock()
	if !last.Published || len(last.Retired) != 2 || len(last.Current.Candidates) != 1 ||
		last.Retired[0].Health.Status != HealthHealthy || len(firstAdvertisement.Advertised) != 3 ||
		firstAdvertisement.Published || len(firstAdvertisement.Advertised[2].Addresses) != 0 {
		t.Fatal("history/advertisement evidence lost", last, firstAdvertisement)
	}
	last.Current.Candidates[0].Addresses[0] = netip.MustParseAddr("203.0.113.2")
	if locator.Inventory().LDAP.Candidates[0].Addresses[0].String() != "192.0.2.1" {
		t.Fatal("callback aliases owner state")
	}
	phase.Store(3)
	if _, err := locator.Locate(t.Context(), Request{Refresh: true}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(events) == 0 {
		mu.Unlock()
		t.Fatal("expected inventory events after address replacement")
	}
	replaced := events[len(events)-1]
	mu.Unlock()
	if !replaced.Published || len(replaced.Retired) != 1 || len(replaced.Current.Candidates) != 1 ||
		replaced.Retired[0].Addresses[0].String() != "192.0.2.1" ||
		replaced.Current.Candidates[0].Addresses[0].String() != "192.0.2.2" {
		t.Fatal("address replacement mixed historical and current candidates", replaced)
	}
	phase.Store(2)
	if _, err := locator.Locate(t.Context(), Request{Refresh: true}); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	empty := locator.Inventory()
	if !empty.LDAP.Discovered || len(empty.LDAP.Candidates) != 0 || empty.LDAP.Generation <= last.Current.Generation {
		t.Fatal("published absence indistinguishable from undiscovered", empty)
	}
	if err := locator.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	closed := locator.Inventory()
	if !closed.Closed || closed.Kerberos.Candidates[0].Health.Status != HealthStopped {
		t.Fatal("final diagnostic snapshot unavailable", closed)
	}
}

func TestInventoryConcurrentDiscoverySnapshotsAndClose(t *testing.T) {
	resolver := &fixtureResolver{srv: func(context.Context, string) ([]*net.SRV, error) {
		return []*net.SRV{fixtureSRV("dc.example.test", 389)}, nil
	}}
	locator := fixtureLocator(t, Options{Resolver: resolver})
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for range 8 {
				_, err := locator.Locate(t.Context(), Request{})
				if err != nil && !errors.Is(err, ErrClosed) && !errors.Is(err, context.Canceled) {
					t.Error(err)
				}
				snapshot := locator.Inventory()
				if len(snapshot.LDAP.Candidates) > 0 {
					snapshot.LDAP.Candidates[0].Addresses = nil
				}
			}
		})
	}
	workers.Go(func() {
		if err := locator.Close(t.Context()); err != nil {
			t.Error(err)
		}
	})
	workers.Wait()
	if !locator.Inventory().Closed {
		t.Fatal("Close not visible")
	}
}
