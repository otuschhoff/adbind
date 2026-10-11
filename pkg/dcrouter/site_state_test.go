package dcrouter

import (
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/persist"
)

func resetDCRouterTestState() {
	routerMu.Lock()
	routers = make(map[string]*Router)
	primaryDomain = ""
	routerMu.Unlock()

	siteMu.Lock()
	domainSiteName = make(map[string]string)
	domainSiteIP = make(map[string]string)
	siteDNSServers = make(map[string][]string)
	siteMu.Unlock()
}

func TestSitePreferencePersistenceAndRestore(t *testing.T) {
	_ = persist.CloseGlobal()
	resetDCRouterTestState()

	storeDir := t.TempDir()
	t.Cleanup(func() {
		if err := persist.CloseGlobal(); err != nil {
			t.Error(err)
		}
		resetDCRouterTestState()
	})
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	dns.InitializeGlobalResolver(dns.ResolverOptions{PrimaryDomain: "example.com"})
	dns.GetResolver().GetServerTierManager().SetOSServers(nil)

	SetDomainSitePreferenceWithMatchedIP("EXAMPLE.COM", "Site-A", "192.0.2.55")
	if got := GetDomainSite("example.com"); got != "Site-A" {
		t.Fatalf("GetDomainSite() = %q, want %q", got, "Site-A")
	}
	if got := GetDomainSiteMatchedIP("example.com"); got != "192.0.2.55" {
		t.Fatalf("GetDomainSiteMatchedIP() = %q, want %q", got, "192.0.2.55")
	}

	router := GetDomainRouter("example.com")
	router.mu.Lock()
	router.entries["dc1.example.com"] = &dcEntry{
		dc: DC{
			FQDN:  "dc1.example.com",
			IPs:   []netip.Addr{netip.MustParseAddr("192.0.2.10")},
			Roles: DCRoleLDAP | DCRoleKRB,
		},
		localSite: true,
	}
	router.order = []string{"dc1.example.com"}
	router.localSiteName = "site-a"
	router.mu.Unlock()

	PersistStateToPersistStore()

	resetDCRouterTestState()
	_ = persist.CloseGlobal()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() restore error = %v", err)
	}
	if err := RestoreStateFromPersist(); err != nil {
		t.Fatalf("RestoreStateFromPersist() error = %v", err)
	}

	if got := GetDomainSite("example.com"); got != "Site-A" {
		t.Fatalf("restored GetDomainSite() = %q, want %q", got, "Site-A")
	}
	if got := GetDomainSiteMatchedIP("example.com"); got != "192.0.2.55" {
		t.Fatalf("restored GetDomainSiteMatchedIP() = %q, want %q", got, "192.0.2.55")
	}

	restored := GetDomainRouter("example.com")
	restored.mu.RLock()
	defer restored.mu.RUnlock()

	if got := restored.localSiteName; got != "site-a" {
		t.Fatalf("restored localSiteName = %q, want %q", got, "site-a")
	}
	entry, ok := restored.entries["dc1.example.com"]
	if !ok {
		t.Fatal("restored router is missing dc1.example.com")
	}
	if !entry.localSite {
		t.Fatal("restored dc1.example.com should remain marked as local-site")
	}
	if !entry.dc.HasRole(DCRoleLDAP) || !entry.dc.HasRole(DCRoleKRB) {
		t.Fatalf("restored dc1.example.com roles = %v, want LDAP and KRB", entry.dc.Roles)
	}
}
