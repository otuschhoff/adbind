package dcrouter

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	routeadapter "github.com/otuschhoff/adbind/ad/compat/router"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/persist"
)

const (
	dcrouterRoutersKey = "dcrouter:routers:v1"
	dcrouterSiteKey    = "dcrouter:site:v1"
)

type persistedDC struct {
	FQDN      string   `json:"fqdn"`
	IPs       []string `json:"ips"`
	Roles     uint32   `json:"roles"`
	LocalSite bool     `json:"local_site"`
}

type persistedRouter struct {
	Domain        string        `json:"domain"`
	LocalSiteName string        `json:"local_site_name"`
	Order         []string      `json:"order"`
	DCs           []persistedDC `json:"dcs"`
	UpdatedAt     time.Time     `json:"updated_at"`
}

type persistedSiteState struct {
	DomainSiteName map[string]string   `json:"domain_site_name"`
	DomainSiteIP   map[string]string   `json:"domain_site_ip"`
	SiteDNSServers map[string][]string `json:"site_dns_servers"`
	UpdatedAt      time.Time           `json:"updated_at"`
}

type persistenceBinding struct {
	stores *persist.Owner
}

// BindPersistence connects the shared topology registry's background writes to
// the runtime that owns the store. Release detaches only this binding.
func BindPersistence(stores *persist.Owner) func() {
	binding := &persistenceBinding{stores: stores}
	registry.mu.Lock()
	registry.persistence = binding
	registry.mu.Unlock()
	return func() {
		registry.mu.Lock()
		if registry.persistence == binding {
			registry.persistence = nil
		}
		registry.mu.Unlock()
	}
}

// RestoreStateFromPersist hydrates dcrouter internal state from the persistent store.
// Best-effort: it never returns an error for missing data.
func RestoreStateFromPersist(stores *persist.Owner, resolver DiscoveryResolver) error {
	store := stores.Active()
	if store == nil {
		return nil
	}

	var routersSnapshot []persistedRouter
	found, err := store.GetJSON(dcrouterRoutersKey, &routersSnapshot)
	if err != nil {
		return fmt.Errorf("read persisted domain site state: %w", err)
	}
	if found {
		restorePersistedRouters(routersSnapshot)
	}

	var siteSnap persistedSiteState
	siteFound, err := store.GetJSON(dcrouterSiteKey, &siteSnap)
	if err != nil {
		return fmt.Errorf("read persisted controller router state: %w", err)
	}
	if siteFound {
		restorePersistedSite(siteSnap, resolver)
	}

	return nil
}

func restorePersistedSite(siteSnap persistedSiteState, resolver DiscoveryResolver) {
	sites := &registry.sites
	sites.mu.Lock()
	sites.names = make(map[string]string, len(siteSnap.DomainSiteName))
	for k, v := range siteSnap.DomainSiteName {
		kk := strings.ToLower(strings.TrimSpace(k))
		if kk == "" {
			continue
		}
		sites.names[kk] = v
	}
	sites.ips = make(map[string]string, len(siteSnap.DomainSiteIP))
	for k, v := range siteSnap.DomainSiteIP {
		kk := strings.ToLower(strings.TrimSpace(k))
		if kk == "" {
			continue
		}
		sites.ips[kk] = strings.TrimSpace(v)
	}
	sites.servers = make(map[string][]string, len(siteSnap.SiteDNSServers))
	for k, v := range siteSnap.SiteDNSServers {
		kk := strings.ToLower(strings.TrimSpace(k))
		if kk == "" {
			continue
		}
		cp := append([]string(nil), v...)
		sites.servers[kk] = cp
	}
	domains := make([]string, 0, len(sites.names))
	for domain := range sites.names {
		domains = append(domains, domain)
	}
	sites.mu.Unlock()

	for _, domain := range domains {
		UpdateRouterSite(domain, GetDomainRouter(domain), resolver)
	}

	logging.Infof("[DCROUTER] Restored site state from persistent cache")
}

func restorePersistedRouters(snapshots []persistedRouter) {
	restored := make(map[string]*Router, len(snapshots))
	for _, snap := range snapshots {
		domain := normalizeDomain(snap.Domain)
		if domain == "" {
			continue
		}
		r := newRouter(domain, false)
		r.Restore(persistedRouteState(domain, snap))
		restored[domain] = r
	}

	registry.mu.Lock()
	for domain, r := range restored {
		r.InitializeDebug(registry.debugEnabled)
		registry.routers[domain] = r
	}
	registry.mu.Unlock()

	logging.Infof("[DCROUTER] Restored %d domain router(s) from persistent cache", len(restored))
}

func persistedRouteState(domain string, snap persistedRouter) routeadapter.State {
	state := routeadapter.State{Domain: domain, Site: strings.ToLower(strings.TrimSpace(snap.LocalSiteName))}
	entries := make(map[string]routeadapter.SavedDC, len(snap.DCs))
	for _, pdc := range snap.DCs {
		host := strings.ToLower(strings.TrimSpace(pdc.FQDN))
		if host == "" {
			continue
		}
		ips := make([]netip.Addr, 0, len(pdc.IPs))
		for _, ipStr := range pdc.IPs {
			ip, parseErr := netip.ParseAddr(strings.TrimSpace(ipStr))
			if parseErr != nil {
				continue
			}
			ips = append(ips, ip)
		}
		entries[host] = routeadapter.SavedDC{DC: DC{FQDN: pdc.FQDN, IPs: ips, Roles: DCRole(pdc.Roles)}, LocalSite: pdc.LocalSite}
	}
	state.Order = persistedHostOrder(snap.Order, entries)
	for _, entry := range entries {
		state.DCs = append(state.DCs, entry)
	}
	return state
}

// Restore order if it matches known hosts; otherwise rebuild from entries.
func persistedHostOrder(savedOrder []string, entries map[string]routeadapter.SavedDC) []string {
	order := make([]string, 0, len(savedOrder))
	seen := make(map[string]struct{}, len(savedOrder))
	for _, host := range savedOrder {
		hostKey := strings.ToLower(strings.TrimSpace(host))
		if hostKey == "" {
			continue
		}
		if _, ok := entries[hostKey]; !ok {
			continue
		}
		if _, ok := seen[hostKey]; ok {
			continue
		}
		seen[hostKey] = struct{}{}
		order = append(order, hostKey)
	}
	if len(order) == 0 {
		for host := range entries {
			order = append(order, host)
		}
		sort.Strings(order)
	}
	return order
}

// PersistStateToPersistStore stores the current dcrouter state into the persistent store.
// Best-effort: no-op if persistence is disabled.
func PersistStateToPersistStore() {
	registry.mu.RLock()
	binding := registry.persistence
	registry.mu.RUnlock()
	if binding == nil {
		return
	}
	store := binding.stores.Active()
	if store == nil {
		return
	}

	registry.mu.RLock()
	routes := make(map[string]*Router, len(registry.routers))
	for k, v := range registry.routers {
		routes[k] = v
	}
	registry.mu.RUnlock()

	snaps := make([]persistedRouter, 0, len(routes))
	for domain, r := range routes {
		if r == nil {
			continue
		}
		state := r.State()
		p := persistedRouter{Domain: domain, LocalSiteName: state.Site, UpdatedAt: time.Now().UTC(), Order: state.Order}
		p.DCs = make([]persistedDC, 0, len(state.DCs))
		for _, entry := range state.DCs {
			ips := make([]string, 0, len(entry.DC.IPs))
			for _, ip := range entry.DC.IPs {
				ips = append(ips, ip.String())
			}
			p.DCs = append(p.DCs, persistedDC{FQDN: entry.DC.FQDN, IPs: ips, Roles: uint32(entry.DC.Roles), LocalSite: entry.LocalSite})
		}
		snaps = append(snaps, p)
	}
	sort.Slice(snaps, func(i, j int) bool { return snaps[i].Domain < snaps[j].Domain })
	_ = store.SetJSON(dcrouterRoutersKey, snaps)

	sites := &registry.sites
	sites.mu.RLock()
	siteSnap := persistedSiteState{
		DomainSiteName: make(map[string]string, len(sites.names)),
		DomainSiteIP:   make(map[string]string, len(sites.ips)),
		SiteDNSServers: make(map[string][]string, len(sites.servers)),
		UpdatedAt:      time.Now().UTC(),
	}
	for k, v := range sites.names {
		siteSnap.DomainSiteName[k] = v
	}
	for k, v := range sites.ips {
		siteSnap.DomainSiteIP[k] = v
	}
	for k, v := range sites.servers {
		siteSnap.SiteDNSServers[k] = append([]string(nil), v...)
	}
	sites.mu.RUnlock()
	_ = store.SetJSON(dcrouterSiteKey, siteSnap)
}
