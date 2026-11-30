package dcrouter

import (
	"net"
	"slices"
	"testing"

	"github.com/otuschhoff/adbind/pkg/persist"
)

const ownerTestDomain = "example.test"

func TestOwnersIsolateRoutesSitesAndPersistence(t *testing.T) {
	t.Parallel()

	left, right := NewOwner(nil), NewOwner(nil)
	leftStore, rightStore := new(persist.Owner), new(persist.Owner)
	for _, stores := range []*persist.Owner{leftStore, rightStore} {
		if _, err := stores.Open(t.TempDir()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := stores.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	releaseLeft, releaseRight := left.BindPersistence(leftStore), right.BindPersistence(rightStore)
	t.Cleanup(releaseLeft)
	t.Cleanup(releaseRight)

	seedOwnerRoutes(left, "dc-left.example.test", "192.0.2.1")
	seedOwnerRoutes(right, "dc-right.example.test", "192.0.2.2")
	left.SetDomainSitePreferenceWithMatchedIP(ownerTestDomain, "West", "192.0.2.10", nil)
	right.SetDomainSitePreferenceWithMatchedIP(ownerTestDomain, "East", "192.0.2.20", nil)
	releaseLeft()
	seedOwnerRoutes(left, "dc-new.example.test", "192.0.2.3")
	seedOwnerRoutes(right, "dc-east.example.test", "192.0.2.4")

	checkOwnerRoutes(t, left, "dc-new.example.test", "192.0.2.3", "West")
	checkOwnerRoutes(t, right, "dc-east.example.test", "192.0.2.4", "East")
	restoreLeft, restoreRight := NewOwner(nil), NewOwner(nil)
	if err := restoreLeft.RestoreStateFromPersist(leftStore, nil); err != nil {
		t.Fatal(err)
	}
	if err := restoreRight.RestoreStateFromPersist(rightStore, nil); err != nil {
		t.Fatal(err)
	}
	checkOwnerRoutes(t, restoreLeft, "dc-left.example.test", "192.0.2.1", "West")
	checkOwnerRoutes(t, restoreRight, "dc-east.example.test", "192.0.2.4", "East")
}

func seedOwnerRoutes(owner *Owner, host, ip string) {
	router := owner.GetDomainRouter(ownerTestDomain)
	router.UpdateDomainSRV([]*net.SRV{{Target: host + ".", Port: 389}}, func(string) ([]string, error) {
		return []string{ip}, nil
	})
	router.MarkRole(host, DCRoleLDAP)
	router.MarkRole(host, DCRoleDNS)
	router.MarkRole(host, DCRoleKRB)
}

func checkOwnerRoutes(t *testing.T, owner *Owner, host, ip, site string) {
	t.Helper()
	if got := owner.DNSProvider(ownerTestDomain).DNSServers(ownerTestDomain); !slices.Equal(got, []string{ip}) {
		t.Fatalf("DNS servers = %v, want %s", got, ip)
	}
	if got := owner.GetKRBServersForDomain(ownerTestDomain); !slices.Equal(got, []string{host}) {
		t.Fatalf("Kerberos servers = %v, want %s", got, host)
	}
	if got, ok := owner.GetDomainRouter(ownerTestDomain).GetDCWithRole(DCRoleLDAP); !ok || got.FQDN != host {
		t.Fatalf("LDAP route = %v, %v; want %s", got, ok, host)
	}
	if got := owner.GetDomainSite(ownerTestDomain); got != site {
		t.Fatalf("site = %q, want %q", got, site)
	}
}
