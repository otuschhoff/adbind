package dcrouter

import (
	"net/netip"
	"syscall"
	"testing"
)

func TestRouteHealthExcludesBootstrapAndRetiredEndpoints(t *testing.T) {
	router := NewRouter()
	router.entries["dc.test"] = &dcEntry{dc: DC{FQDN: "dc.test", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}, Roles: DCRoleDNS}}
	bootstrap, _ := router.BeginAttempt("192.0.2.254", DCRoleDNS)
	router.FinishAttempt(bootstrap, syscall.ECONNRESET)
	active, _ := router.BeginAttempt("dc.test", DCRoleDNS)
	router.FinishAttempt(active, nil)
	if router.ServiceHealth(DCRoleDNS).Status != HealthDegraded || router.RouteHealth(DCRoleDNS).Status != HealthHealthy {
		t.Fatal("bootstrap history poisoned current route health or changed legacy aggregation")
	}
	router.entries["other.test"] = &dcEntry{dc: DC{FQDN: "other.test", Roles: DCRoleDNS}}
	failed, _ := router.BeginAttempt("other.test", DCRoleDNS)
	router.FinishAttempt(failed, syscall.ECONNRESET)
	if router.RouteHealth(DCRoleDNS).Status != HealthDegraded {
		t.Fatal("failed current candidate was hidden")
	}
	delete(router.entries, "other.test")
	if router.RouteHealth(DCRoleDNS).Status != HealthHealthy {
		t.Fatal("retired candidate poisoned current routes")
	}
	if router.RouteHealth(DCRoleKRB).Status != HealthUnknown {
		t.Fatal("DNS evidence established Kerberos health")
	}
}

func TestRouteHealthCoalescesAliasEvidenceWithoutInventingSuccess(t *testing.T) {
	router := NewRouter()
	router.entries["dc.test"] = &dcEntry{dc: DC{FQDN: "dc.test", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}, Roles: DCRoleDNS}}
	if router.RouteHealth(DCRoleDNS).Status != HealthUnknown {
		t.Fatal("topology alone established healthy readiness")
	}
	alias, _ := router.BeginAttempt("192.0.2.1", DCRoleDNS)
	router.FinishAttempt(alias, syscall.ECONNRESET)
	active, _ := router.BeginAttempt("dc.test", DCRoleDNS)
	router.FinishAttempt(active, nil)
	if router.RouteHealth(DCRoleDNS).Status != HealthHealthy {
		t.Fatal("older alias failure overrode newer successful route evidence")
	}
	newer, _ := router.BeginAttempt("dc.test", DCRoleDNS)
	router.FinishAttempt(newer, syscall.ECONNRESET)
	if router.RouteHealth(DCRoleDNS).Status != HealthUnavailable {
		t.Fatal("new failure did not supersede old successful evidence")
	}
}
