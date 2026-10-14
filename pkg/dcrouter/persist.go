package dcrouter

import (
	"net/netip"
	"sort"
	"strings"
	"time"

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

// RestoreStateFromPersist hydrates dcrouter internal state from the persistent store.
// Best-effort: it never returns an error for missing data.
func RestoreStateFromPersist() error {
	store := persist.Global()
	if store == nil {
		return nil
	}

	var routersSnapshot []persistedRouter
	found, err := store.GetJSON(dcrouterRoutersKey, &routersSnapshot)
	if err != nil {
		return err
	}
	if found {
		restored := make(map[string]*Router, len(routersSnapshot))
		for _, snap := range routersSnapshot {
			domain := normalizeDomain(snap.Domain)
			if domain == "" {
				continue
			}
			r := NewRouter()
			r.domain = domain
			r.localSiteName = strings.ToLower(strings.TrimSpace(snap.LocalSiteName))
			r.entries = make(map[string]*dcEntry, len(snap.DCs))
			for _, pdc := range snap.DCs {
				host := strings.ToLower(strings.TrimSpace(pdc.FQDN))
				if host == "" {
					continue
				}
				ips := make([]netip.Addr, 0, len(pdc.IPs))
				for _, ipStr := range pdc.IPs {
					ipStr = strings.TrimSpace(ipStr)
					ip, parseErr := netip.ParseAddr(ipStr)
					if parseErr != nil {
						continue
					}
					ips = append(ips, ip)
				}
				r.entries[host] = &dcEntry{dc: DC{FQDN: pdc.FQDN, IPs: ips, Roles: DCRole(pdc.Roles)}, localSite: pdc.LocalSite}
			}

			// Restore order if it matches known hosts; otherwise rebuild from entries.
			order := make([]string, 0, len(snap.Order))
			seen := make(map[string]struct{}, len(snap.Order))
			for _, host := range snap.Order {
				hostKey := strings.ToLower(strings.TrimSpace(host))
				if hostKey == "" {
					continue
				}
				if _, ok := r.entries[hostKey]; !ok {
					continue
				}
				if _, ok := seen[hostKey]; ok {
					continue
				}
				seen[hostKey] = struct{}{}
				order = append(order, hostKey)
			}
			if len(order) == 0 {
				for host := range r.entries {
					order = append(order, host)
				}
				sort.Strings(order)
			}
			r.order = order

			restored[domain] = r
		}

		routerMu.Lock()
		for domain, r := range restored {
			r.debug = debugEnabled
			routers[domain] = r
		}
		routerMu.Unlock()

		logging.Infof("[DCROUTER] Restored %d domain router(s) from persistent cache", len(restored))
	}

	var siteSnap persistedSiteState
	siteFound, err := store.GetJSON(dcrouterSiteKey, &siteSnap)
	if err != nil {
		return err
	}
	if siteFound {
		siteMu.Lock()
		domainSiteName = make(map[string]string, len(siteSnap.DomainSiteName))
		for k, v := range siteSnap.DomainSiteName {
			kk := strings.ToLower(strings.TrimSpace(k))
			if kk == "" {
				continue
			}
			domainSiteName[kk] = v
		}
		domainSiteIP = make(map[string]string, len(siteSnap.DomainSiteIP))
		for k, v := range siteSnap.DomainSiteIP {
			kk := strings.ToLower(strings.TrimSpace(k))
			if kk == "" {
				continue
			}
			domainSiteIP[kk] = strings.TrimSpace(v)
		}
		siteDNSServers = make(map[string][]string, len(siteSnap.SiteDNSServers))
		for k, v := range siteSnap.SiteDNSServers {
			kk := strings.ToLower(strings.TrimSpace(k))
			if kk == "" {
				continue
			}
			cp := append([]string(nil), v...)
			siteDNSServers[kk] = cp
		}
		siteMu.Unlock()

		for domain := range domainSiteName {
			UpdateRouterSite(domain, GetDomainRouter(domain))
		}

		logging.Infof("[DCROUTER] Restored site state from persistent cache")
	}

	return nil
}

// PersistStateToPersistStore stores the current dcrouter state into the persistent store.
// Best-effort: no-op if persistence is disabled.
func PersistStateToPersistStore() {
	store := persist.Global()
	if store == nil {
		return
	}

	routerMu.RLock()
	routes := make(map[string]*Router, len(routers))
	for k, v := range routers {
		routes[k] = v
	}
	routerMu.RUnlock()

	snaps := make([]persistedRouter, 0, len(routes))
	for domain, r := range routes {
		if r == nil {
			continue
		}
		r.mu.RLock()
		p := persistedRouter{Domain: domain, LocalSiteName: r.localSiteName, UpdatedAt: time.Now().UTC()}
		p.Order = append([]string(nil), r.order...)
		p.DCs = make([]persistedDC, 0, len(r.entries))
		for _, entry := range r.entries {
			if entry == nil {
				continue
			}
			ips := make([]string, 0, len(entry.dc.IPs))
			for _, ip := range entry.dc.IPs {
				ips = append(ips, ip.String())
			}
			p.DCs = append(p.DCs, persistedDC{FQDN: entry.dc.FQDN, IPs: ips, Roles: uint32(entry.dc.Roles), LocalSite: entry.localSite})
		}
		r.mu.RUnlock()
		snaps = append(snaps, p)
	}
	sort.Slice(snaps, func(i, j int) bool { return snaps[i].Domain < snaps[j].Domain })
	_ = store.SetJSON(dcrouterRoutersKey, snaps)

	siteMu.RLock()
	siteSnap := persistedSiteState{DomainSiteName: make(map[string]string, len(domainSiteName)), DomainSiteIP: make(map[string]string, len(domainSiteIP)), SiteDNSServers: make(map[string][]string, len(siteDNSServers)), UpdatedAt: time.Now().UTC()}
	for k, v := range domainSiteName {
		siteSnap.DomainSiteName[k] = v
	}
	for k, v := range domainSiteIP {
		siteSnap.DomainSiteIP[k] = v
	}
	for k, v := range siteDNSServers {
		siteSnap.SiteDNSServers[k] = append([]string(nil), v...)
	}
	siteMu.RUnlock()
	_ = store.SetJSON(dcrouterSiteKey, siteSnap)
}
