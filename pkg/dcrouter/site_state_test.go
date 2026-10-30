package dcrouter

import (
	"net/netip"
	"path/filepath"
	"testing"

	routeadapter "github.com/otuschhoff/adbind/ad/compat/router"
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
	router.Restore(routeadapter.State{Domain: "example.com", Site: "site-a", Order: []string{"dc1.example.com"}, DCs: []routeadapter.SavedDC{{
		DC: DC{
			FQDN:  "dc1.example.com",
			IPs:   []netip.Addr{netip.MustParseAddr("192.0.2.10")},
			Roles: DCRoleLDAP | DCRoleKRB,
		},
		LocalSite: true,
	}}})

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
	state := restored.State()

	if got := state.Site; got != "site-a" {
		t.Fatalf("restored localSiteName = %q, want %q", got, "site-a")
	}
	var entry *routeadapter.SavedDC
	for index := range state.DCs {
		if state.DCs[index].DC.FQDN == "dc1.example.com" {
			entry = &state.DCs[index]
		}
	}
	if entry == nil {
		t.Fatal("restored router is missing dc1.example.com")
	}
	if !entry.LocalSite {
		t.Fatal("restored dc1.example.com should remain marked as local-site")
	}
	if !entry.DC.HasRole(DCRoleLDAP) || !entry.DC.HasRole(DCRoleKRB) {
		t.Fatalf("restored dc1.example.com roles = %v, want LDAP and KRB", entry.DC.Roles)
	}
}
