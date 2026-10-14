package dcrouter

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestRetirementPreservesSharedAddressesAndRejectsLateOutcomes(t *testing.T) {
	r := NewRouter()
	shared := netip.MustParseAddr("192.0.2.1")
	orphan := netip.MustParseAddr("192.0.2.2")
	r.entries["old.invalid"] = &dcEntry{dc: DC{FQDN: "old.invalid", Roles: DCRoleLDAP, IPs: []netip.Addr{shared, orphan}}}
	r.entries["keep.invalid"] = &dcEntry{dc: DC{FQDN: "keep.invalid", Roles: DCRoleLDAP, IPs: []netip.Addr{shared}}}
	old, _ := r.BeginAttempt("old.invalid", DCRoleLDAP)
	alias, _ := r.BeginAttempt(orphan.String(), DCRoleLDAP)
	kept, _ := r.BeginAttempt(shared.String(), DCRoleLDAP)
	r.FinishAttempt(kept, nil)
	r.UpdateDomainSRV([]*net.SRV{{Target: "keep.invalid.", Port: 389}}, func(string) ([]string, error) {
		return []string{shared.String()}, nil
	})
	r.FinishAttempt(old, syscall.ECONNRESET)
	r.FinishAttempt(alias, syscall.ECONNRESET)
	records, unrouted, retired, _ := r.HealthCapacity()
	if records != 1 || unrouted != 0 || retired != 2 || r.RouteHealth(DCRoleLDAP).Status != HealthHealthy {
		t.Fatalf("retirement damaged shared evidence: records=%d unrouted=%d retired=%d health=%+v", records, unrouted, retired, r.RouteHealth(DCRoleLDAP))
	}
	r.mu.Lock()
	r._addDC("old.invalid", []string{orphan.String()}, false, "fixture")
	r.entries["old.invalid"].dc.Roles = DCRoleLDAP
	r.mu.Unlock()
	replacement, _ := r.BeginAttempt(orphan.String(), DCRoleLDAP)
	if replacement.Generation <= alias.Generation {
		t.Fatal("retired alias generation reused")
	}
	r.FinishAttempt(alias, nil)
	if r.Health(orphan.String(), DCRoleLDAP).Status != HealthUnknown {
		t.Fatal("old alias completion changed replacement")
	}
	r.FinishAttempt(replacement, nil)
	if r.Health(orphan.String(), DCRoleLDAP).Status != HealthHealthy {
		t.Fatal("replacement could not establish health")
	}
}

func TestAddressReplacementAndRoleSpecificOwnership(t *testing.T) {
	r := NewRouter()
	oldIP := netip.MustParseAddr("192.0.2.1")
	r.entries["old.invalid"] = &dcEntry{dc: DC{FQDN: "old.invalid", Roles: DCRoleLDAP | DCRoleDNS, IPs: []netip.Addr{oldIP}}}
	r.entries["dns.invalid"] = &dcEntry{dc: DC{FQDN: "dns.invalid", Roles: DCRoleDNS, IPs: []netip.Addr{oldIP}}}
	for _, role := range []DCRole{DCRoleLDAP, DCRoleDNS} {
		attempt, _ := r.BeginAttempt(oldIP.String(), role)
		r.FinishAttempt(attempt, nil)
	}
	host, _ := r.BeginAttempt("old.invalid", DCRoleLDAP)
	r.FinishAttempt(host, nil)
	r.mu.Lock()
	r._addDC("old.invalid", []string{"192.0.2.2"}, false, "fixture")
	r.mu.Unlock()
	if r.Health(oldIP.String(), DCRoleLDAP).Status != HealthUnknown ||
		r.Health(oldIP.String(), DCRoleDNS).Status != HealthHealthy ||
		r.Health("old.invalid", DCRoleLDAP).Status != HealthUnknown {
		t.Fatal("address replacement retained an orphan or discarded another role's shared evidence")
	}
	r.FinishAttempt(host, syscall.ECONNRESET)
	if r.Health("old.invalid", DCRoleLDAP).Status != HealthUnknown {
		t.Fatal("old hostname completion changed new address generation")
	}
}

func TestBootstrapHistoryExpiresWithoutExpiringActiveOwners(t *testing.T) {
	r := NewRouter()
	now := time.Unix(100, 0)
	r.healthClock = func() time.Time { return now }
	r.entries["active.invalid"] = &dcEntry{dc: DC{FQDN: "active.invalid", Roles: DCRoleDNS}}
	active, _ := r.BeginAttempt("active.invalid", DCRoleDNS)
	r.FinishAttempt(active, nil)
	var retired Attempt
	for i := 0; i < 2048; i++ {
		retired, _ = r.BeginAttempt(fmt.Sprintf("bootstrap-%d.invalid", i), DCRoleDNS)
		r.FinishAttempt(retired, syscall.ECONNRESET)
	}
	if r.ServiceHealth(DCRoleDNS).Status != HealthDegraded || r.RouteHealth(DCRoleDNS).Status != HealthHealthy {
		t.Fatal("historical and current route health conflated")
	}
	now = now.Add(2 * healthStaleAfter)
	records, unrouted, _, expired := r.HealthCapacity()
	if records != 1 || unrouted != 0 || expired != 2048 || r.RouteHealth(DCRoleDNS).Status != HealthHealthy {
		t.Fatalf("bootstrap retention not bounded: records=%d unrouted=%d expired=%d", records, unrouted, expired)
	}
	r.FinishAttempt(retired, nil)
	if records, _, _, _ := r.HealthCapacity(); records != 1 {
		t.Fatal("expired completion recreated history")
	}
}

func TestConcurrentRetirementDoesNotResurrectHealth(t *testing.T) {
	r := NewRouter()
	var workers sync.WaitGroup
	for i := 0; i < 32; i++ {
		workers.Go(func() {
			host := fmt.Sprintf("dc-%d.invalid", i)
			r.mu.Lock()
			r.entries[host] = &dcEntry{dc: DC{FQDN: host, Roles: DCRoleLDAP}}
			r.mu.Unlock()
			attempt, _ := r.BeginAttempt(host, DCRoleLDAP)
			r.mu.Lock()
			delete(r.entries, host)
			r.retireHealthLocked([]DC{{FQDN: host}})
			r.mu.Unlock()
			r.FinishAttempt(attempt, nil)
		})
	}
	workers.Wait()
	if records, _, _, _ := r.HealthCapacity(); records != 0 {
		t.Fatalf("retired records resurrected: %d", records)
	}
}
