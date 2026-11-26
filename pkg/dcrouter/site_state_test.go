package dcrouter

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	routeadapter "github.com/otuschhoff/adbind/ad/compat/router"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/persist"
)

type siteLookupStub struct {
	srv  func(context.Context, string) (string, []*net.SRV, error)
	host func(context.Context, string) ([]string, error)
}

func (s siteLookupStub) LookupSRV(ctx context.Context, name string) (string, []*net.SRV, error) {
	return s.srv(ctx, name)
}

func (s siteLookupStub) LookupHost(ctx context.Context, name string) ([]string, error) {
	return s.host(ctx, name)
}

func TestSiteRefreshJoinsAndDoesNotPublishCanceledAnswers(t *testing.T) {
	for _, mode := range []string{"caller cancellation", "total deadline"} {
		t.Run(mode, func(t *testing.T) {
			resetDCRouterTestState()
			t.Cleanup(resetDCRouterTestState)
			synctest.Test(t, func(t *testing.T) {
				const domain = "site-cancel.invalid"
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				deadline, _ := ctx.Deadline()
				records := make([]*net.SRV, 12)
				for index := range records {
					records[index] = &net.SRV{Target: fmt.Sprintf("dc%d.%s.", index, domain)}
				}
				var started, finished atomic.Int32
				release := make(chan struct{})
				resolver := siteLookupStub{
					srv: func(ctx context.Context, name string) (string, []*net.SRV, error) {
						if got, _ := ctx.Deadline(); got != deadline || name != "_ldap._tcp.New._sites.dc._msdcs."+domain {
							t.Errorf("srv deadline/name = %v/%q", got, name)
						}
						time.Sleep(400 * time.Millisecond)
						return "", records, nil
					},
					host: func(ctx context.Context, _ string) ([]string, error) {
						if got, _ := ctx.Deadline(); got != deadline {
							t.Errorf("target deadline = %v, want %v", got, deadline)
						}
						started.Add(1)
						<-ctx.Done()
						<-release
						finished.Add(1)
						return []string{"192.0.2.19"}, nil // Late success must be discarded.
					},
				}
				siteMu.Lock()
				storeDomainSitePreference(domain, "Old", "192.0.2.5")
				siteDNSServers[domain] = []string{"192.0.2.6"}
				siteMu.Unlock()
				done := make(chan error, 1)
				go func() {
					done <- refreshSitePreference(ctx, domain, "New", "192.0.2.9",
						func(ctx context.Context, domain, site string) (siteAnswer, error) {
							return lookupSite(ctx, domain, site, resolver)
						})
				}()
				time.Sleep(400 * time.Millisecond)
				synctest.Wait()
				if got := started.Load(); got != 8 {
					t.Errorf("started %d lookups before cancellation, want 8", got)
				}
				want := context.Canceled
				if mode == "total deadline" {
					time.Sleep(600 * time.Millisecond)
					want = context.DeadlineExceeded
				} else {
					cancel()
				}
				synctest.Wait()
				select {
				case err := <-done:
					t.Errorf("refresh returned before joining workers: %v", err)
					done <- err
				default:
				}
				close(release)
				if err := <-done; !errors.Is(err, want) || started.Load() != 8 || finished.Load() != 8 {
					t.Fatalf("refresh = %v, started=%d finished=%d, want %v and 8/8", err, started.Load(), finished.Load(), want)
				}
				if GetDomainSite(domain) != "Old" || GetDomainSiteMatchedIP(domain) != "192.0.2.5" ||
					!slices.Equal(GetSiteDNSServers(domain), []string{"192.0.2.6"}) {
					t.Fatal("canceled refresh overwrote prior preference or addresses")
				}
				if router, _ := registry.lookup(domain); router != nil {
					t.Fatal("canceled refresh published router state")
				}
			})
		})
	}
}

func TestSiteRefreshDeduplicatesAndPreservesAnswerOrder(t *testing.T) {
	resetDCRouterTestState()
	t.Cleanup(resetDCRouterTestState)
	const domain = "example.invalid"
	router := routeadapter.NewRouter(routeadapter.Options{Domain: domain})
	registry.mu.Lock()
	registry.routers[domain] = router
	registry.mu.Unlock()
	var calls atomic.Int32
	resolver := siteLookupStub{
		srv: func(context.Context, string) (string, []*net.SRV, error) {
			return "", []*net.SRV{
				{Target: "DC2.example.invalid."},
				nil,
				{Target: "."},
				{Target: "dc1.example.invalid."},
				{Target: "dc2.example.invalid.", Priority: 1},
			}, nil
		},
		host: func(_ context.Context, name string) ([]string, error) {
			calls.Add(1)
			if name == "dc2.example.invalid" {
				return []string{"192.0.2.2"}, nil
			}
			return []string{"192.0.2.1"}, nil
		},
	}
	err := refreshSitePreference(t.Context(), domain, "Site", "192.0.2.3",
		func(ctx context.Context, domain, site string) (siteAnswer, error) {
			return lookupSite(ctx, domain, site, resolver)
		})
	addresses := GetSiteDNSServers(domain)
	if err != nil || calls.Load() != 2 || !slices.Equal(addresses, []string{"192.0.2.2", "192.0.2.1"}) {
		t.Fatalf("refresh = %v, %v, with %d target calls", addresses, err, calls.Load())
	}
	state := router.State()
	if GetDomainSite(domain) != "Site" || GetDomainSiteMatchedIP(domain) != "192.0.2.3" ||
		!strings.EqualFold(state.Site, "Site") || len(state.DCs) != 2 {
		t.Fatalf("refresh did not publish preference and resolved router targets: %+v", state)
	}
}

func resetDCRouterTestState() {
	registry.mu.Lock()
	registry.routers = make(map[string]*Router)
	registry.primaryDomain = ""
	registry.mu.Unlock()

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
	tiers := dns.GetResolver().GetServerTierManager()
	if tiers == nil {
		t.Fatal("initialized resolver has no server tier manager")
	}
	tiers.SetOSServers(nil)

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
