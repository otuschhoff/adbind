package sitemanager

import (
	"fmt"
	"strings"
	"sync"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dnscache"
)

var (
	// Router management for per-domain DC selection
	dcRouterMu = sync.RWMutex{}
	dcRouters  = make(map[string]*dcrouter.Router)

	// Site preferences and DNS servers
	siteMu         = sync.RWMutex{}
	siteDNSServers = make(map[string][]string)
	domainSiteName = make(map[string]string)
)

// GetDomainRouter returns the DC router for a domain, creating one if needed.
// Router manages domain controller selection and preferencing.
func GetDomainRouter(dnsDomain string) *dcrouter.Router {
	if dnsDomain == "" {
		return dcrouter.NewRouter()
	}
	key := strings.ToLower(dnsDomain)
	dcRouterMu.Lock()
	defer dcRouterMu.Unlock()
	if router, ok := dcRouters[key]; ok {
		return router
	}
	router := dcrouter.NewRouter()
	dcRouters[key] = router
	return router
}

// GetDomainSite returns the site name for a domain.
func GetDomainSite(dnsDomain string) string {
	if dnsDomain == "" {
		return ""
	}
	key := strings.ToLower(dnsDomain)
	siteMu.RLock()
	defer siteMu.RUnlock()
	return domainSiteName[key]
}

// UpdateRouterSite discovers site-scoped DCs and adds them to the router.
// The site is determined by the domain's site preference.
func UpdateRouterSite(dnsDomain string, router *dcrouter.Router, resolveDCIPs func(string) ([]string, error), getDNSServersForName func(string) []string) {
	if router == nil || dnsDomain == "" {
		return
	}
	site := GetDomainSite(dnsDomain)
	if site == "" {
		return
	}
	service := fmt.Sprintf("_ldap._tcp.%s._sites.dc._msdcs.%s", site, dnsDomain)
	servers := getDNSServersForName(service)
	_, addrs, err := dnscache.LookupSRVWithServers(service, servers)
	if err != nil || len(addrs) == 0 {
		return
	}
	router.UpdateSiteSRV(site, addrs, resolveDCIPs)
}

// SetDomainSitePreference records the client site name and discovers site-scoped DNS servers.
// This should be called to establish site affinity for a domain.
func SetDomainSitePreference(domain string, site string, defaultDNSServers []string, getDNSServersForName func(string) []string) {
	if domain == "" || site == "" {
		return
	}
	lowerDomain := strings.ToLower(domain)
	siteMu.Lock()
	domainSiteName[lowerDomain] = site
	siteMu.Unlock()
	UpdateSiteDNSServersFromSRV(lowerDomain, site, defaultDNSServers, getDNSServersForName)
}

// UpdateSiteDNSServersFromSRV discovers DNS servers for a site and caches them.
// Performs SRV lookup for site-scoped LDAP records and resolves the targets to IPs.
func UpdateSiteDNSServersFromSRV(dnsDomain string, site string, defaultDNSServers []string, getDNSServersForName func(string) []string) {
	if dnsDomain == "" || site == "" {
		return
	}
	service := fmt.Sprintf("_ldap._tcp.%s._sites.dc._msdcs.%s", site, dnsDomain)
	servers := getDNSServersForName(service)
	_, addrs, err := dnscache.LookupSRVWithServers(service, servers)
	if err != nil || len(addrs) == 0 {
		return
	}

	seenHost := make(map[string]struct{})
	resolved := []string{}
	for _, addr := range addrs {
		host := strings.TrimSuffix(addr.Target, ".")
		if host == "" {
			continue
		}
		if _, ok := seenHost[host]; ok {
			continue
		}
		seenHost[host] = struct{}{}
		ips, err := dnscache.LookupHostWithServers(host, defaultDNSServers)
		if err != nil {
			continue
		}
		resolved = append(resolved, ips...)
	}
	if len(resolved) == 0 {
		return
	}
	siteMu.Lock()
	siteDNSServers[strings.ToLower(dnsDomain)] = resolved
	siteMu.Unlock()
}

// GetSiteDNSServers returns the known DNS servers for a site.
// Used internally for DNS lookups scoped to a site.
func GetSiteDNSServers(dnsDomain string) []string {
	if dnsDomain == "" {
		return nil
	}
	key := strings.ToLower(dnsDomain)
	siteMu.RLock()
	defer siteMu.RUnlock()
	if servers, ok := siteDNSServers[key]; ok {
		return servers
	}
	return nil
}

// RemoveServers filters out unwanted servers from a source list.
// Returns a new list with servers from remove list excluded.
func RemoveServers(source []string, remove []string) []string {
	if len(source) == 0 {
		return nil
	}
	if len(remove) == 0 {
		return source
	}
	removeSet := make(map[string]struct{}, len(remove))
	for _, server := range remove {
		removeSet[server] = struct{}{}
	}
	result := make([]string, 0, len(source))
	for _, server := range source {
		if _, ok := removeSet[server]; ok {
			continue
		}
		result = append(result, server)
	}
	return result
}
