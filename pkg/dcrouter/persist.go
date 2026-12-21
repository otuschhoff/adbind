package dcrouter

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	routeadapter "github.com/otuschhoff/adbind/internal/dcroute"
	"github.com/otuschhoff/adbind/internal/domainname"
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

// BindPersistence connects this owner's background topology writes to
// the runtime that owns the store. Release detaches only this binding.
func (o *Owner) BindPersistence(stores *persist.Owner) func() {
	if o == nil {
		return func() {}
	}
	binding := &persistenceBinding{stores: stores}
	o.mu.Lock()
	o.persistence = binding
	o.mu.Unlock()
	return func() {
		o.mu.Lock()
		if o.persistence == binding {
			o.persistence = nil
		}
		o.mu.Unlock()
	}
}

// RestoreStateFromPersist hydrates dcrouter internal state from the persistent store.
// Best-effort: it never returns an error for missing data.
func (o *Owner) RestoreStateFromPersist(stores *persist.Owner, resolver DiscoveryResolver) error {
	if o == nil || stores == nil {
		return nil
	}
	store := stores.Active()
	if store == nil {
		return nil
	}

	var routersSnapshot []persistedRouter
	found, err := store.GetCBOR(dcrouterRoutersKey, &routersSnapshot)
	if err != nil {
		return fmt.Errorf("read persisted controller router state: %w", err)
	}
	if found {
		o.restorePersistedRouters(routersSnapshot)
	}

	var siteSnap persistedSiteState
	siteFound, err := store.GetCBOR(dcrouterSiteKey, &siteSnap)
	if err != nil {
		return fmt.Errorf("read persisted domain site state: %w", err)
	}
	if siteFound {
		o.restorePersistedSite(siteSnap, resolver)
	}

	return nil
}

func (o *Owner) restorePersistedSite(siteSnap persistedSiteState, resolver DiscoveryResolver) {
	sites := &o.sites
	sites.mu.Lock()
	sites.names = make(map[string]string, len(siteSnap.DomainSiteName))
	for k, v := range siteSnap.DomainSiteName {
		kk := domainname.Normalize(k)
		if kk == "" {
			continue
		}
		sites.names[kk] = v
	}
	sites.ips = make(map[string]string, len(siteSnap.DomainSiteIP))
	for k, v := range siteSnap.DomainSiteIP {
		kk := domainname.Normalize(k)
		if kk == "" {
			continue
		}
		sites.ips[kk] = strings.TrimSpace(v)
	}
	sites.servers = make(map[string][]string, len(siteSnap.SiteDNSServers))
	for k, v := range siteSnap.SiteDNSServers {
		kk := domainname.Normalize(k)
		if kk == "" {
			continue
		}
		sites.servers[kk] = slices.Clone(v)
	}
	domains := make([]string, 0, len(sites.names))
	for domain := range sites.names {
		domains = append(domains, domain)
	}
	sites.mu.Unlock()

	for _, domain := range domains {
		o.UpdateRouterSite(domain, o.GetDomainRouter(domain), resolver)
	}

	if o.logger != nil {
		o.logger.Infof("[DCROUTER] Restored site state from persistent cache")
	}
}

func (o *Owner) restorePersistedRouters(snapshots []persistedRouter) {
	restored := make(map[string]*Router, len(snapshots))
	for _, snap := range snapshots {
		domain := domainname.Normalize(snap.Domain)
		if domain == "" {
			continue
		}
		r := newRouter(o.logger, domain, false, o)
		r.Restore(persistedRouteState(domain, snap))
		restored[domain] = r
	}

	o.mu.Lock()
	for domain, r := range restored {
		r.InitializeDebug(o.debugEnabled)
		o.routers[domain] = r
	}
	o.mu.Unlock()

	if o.logger != nil {
		o.logger.Infof("[DCROUTER] Restored %d domain router(s) from persistent cache", len(restored))
	}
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
		slices.Sort(order)
	}
	return order
}

// PersistStateToPersistStore stores the current dcrouter state into the persistent store.
// Best-effort: no-op if persistence is disabled.
func (o *Owner) PersistStateToPersistStore() {
	if o == nil {
		return
	}
	o.mu.RLock()
	binding := o.persistence
	o.mu.RUnlock()
	if binding == nil || binding.stores == nil {
		return
	}
	store := binding.stores.Active()
	if store == nil {
		return
	}

	if err := store.SetCBOR(dcrouterRoutersKey, o.snapshotPersistedRouters()); err != nil && o.logger != nil {
		o.logger.Debugf("[DCROUTER] Persist controller router state failed: %v", err)
	}
	if err := store.SetCBOR(dcrouterSiteKey, o.snapshotPersistedSite()); err != nil && o.logger != nil {
		o.logger.Debugf("[DCROUTER] Persist domain site state failed: %v", err)
	}
}

func (o *Owner) snapshotPersistedRouters() []persistedRouter {
	o.mu.RLock()
	routes := make(map[string]*Router, len(o.routers))
	maps.Copy(routes, o.routers)
	o.mu.RUnlock()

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
	slices.SortFunc(snaps, func(a, b persistedRouter) int { return cmp.Compare(a.Domain, b.Domain) })
	return snaps
}

func (o *Owner) snapshotPersistedSite() persistedSiteState {
	sites := &o.sites
	sites.mu.RLock()
	defer sites.mu.RUnlock()
	siteSnap := persistedSiteState{
		DomainSiteName: make(map[string]string, len(sites.names)),
		DomainSiteIP:   make(map[string]string, len(sites.ips)),
		SiteDNSServers: make(map[string][]string, len(sites.servers)),
		UpdatedAt:      time.Now().UTC(),
	}
	maps.Copy(siteSnap.DomainSiteName, sites.names)
	maps.Copy(siteSnap.DomainSiteIP, sites.ips)
	for k, v := range sites.servers {
		siteSnap.SiteDNSServers[k] = slices.Clone(v)
	}
	return siteSnap
}
