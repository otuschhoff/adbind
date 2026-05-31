package dcrouter

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/otuschhoff/adbind/pkg/dns"
)

var (
	siteMu         = sync.RWMutex{}
	siteDNSServers = make(map[string][]string)
	domainSiteName = make(map[string]string)
	domainSiteIP   = make(map[string]string)
)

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

// GetDomainSiteMatchedIP returns the local IP that was matched when the site was detected.
func GetDomainSiteMatchedIP(dnsDomain string) string {
	if dnsDomain == "" {
		return ""
	}
	key := strings.ToLower(dnsDomain)
	siteMu.RLock()
	defer siteMu.RUnlock()
	return domainSiteIP[key]
}

// SetDomainSitePreference records the client site name and discovers site-scoped DNS servers.
// This should be called to establish site affinity for a domain.
func SetDomainSitePreference(domain string, site string) {
	SetDomainSitePreferenceWithMatchedIP(domain, site, "")
}

// SetDomainSitePreferenceWithMatchedIP records the client site name and matched local IP,
// then refreshes site-scoped DNS servers and router-local site DCs.
func SetDomainSitePreferenceWithMatchedIP(domain string, site string, matchedIP string) {
	if domain == "" || site == "" {
		return
	}
	lowerDomain := storeDomainSitePreference(domain, site, matchedIP)
	UpdateSiteDNSServersFromSRV(lowerDomain, site)
	UpdateRouterSite(lowerDomain, GetDomainRouter(lowerDomain))
	PersistStateToPersistStore()
}

func storeDomainSitePreference(domain string, site string, matchedIP string) string {
	lowerDomain := strings.ToLower(domain)
	if lowerDomain == "" || site == "" {
		return ""
	}
	siteMu.Lock()
	domainSiteName[lowerDomain] = site
	if matchedIP = strings.TrimSpace(matchedIP); matchedIP != "" {
		domainSiteIP[lowerDomain] = matchedIP
	} else {
		delete(domainSiteIP, lowerDomain)
	}
	siteMu.Unlock()
	PersistStateToPersistStore()
	return lowerDomain
}

// UpdateSiteDNSServersFromSRV discovers DNS servers for a site and caches them.
// Performs SRV lookup for site-scoped LDAP records and resolves the targets to IPs.
func UpdateSiteDNSServersFromSRV(dnsDomain string, site string) {
	if dnsDomain == "" || site == "" {
		return
	}
	service := fmt.Sprintf("_ldap._tcp.%s._sites.dc._msdcs.%s", site, dnsDomain)
	ctx, cancel := context.WithTimeout(context.Background(), dns.LookupTimeout)
	defer cancel()
	if !dns.IsResolverInitialized() {
		return
	}
	resolver := dns.GetResolver()
	_, addrs, err := resolver.LookupSRV(ctx, service)
	if err != nil || len(addrs) == 0 {
		return
	}

	seenHost := make(map[string]struct{})
	hosts := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		host := strings.TrimSuffix(addr.Target, ".")
		if host == "" {
			continue
		}
		if _, ok := seenHost[host]; ok {
			continue
		}
		seenHost[host] = struct{}{}
		hosts = append(hosts, host)
	}

	type hostLookupResult struct {
		host string
		ips  []string
		err  error
	}

	results := make(chan hostLookupResult, len(hosts))
	var wg sync.WaitGroup
	concurrency := 8
	if len(hosts) < concurrency {
		concurrency = len(hosts)
	}
	if concurrency < 1 {
		concurrency = 1
	}
	sem := make(chan struct{}, concurrency)

	for _, host := range hosts {
		host := host
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			ctx, cancel := context.WithTimeout(context.Background(), dns.LookupTimeout)
			ips, err := resolver.LookupHost(ctx, host)
			cancel()
			<-sem
			results <- hostLookupResult{host: host, ips: ips, err: err}
		}()
	}

	wg.Wait()
	close(results)

	ipByHost := make(map[string][]string, len(hosts))
	for result := range results {
		if result.err != nil {
			continue
		}
		ipByHost[result.host] = result.ips
	}

	resolved := []string{}
	for _, host := range hosts {
		if ips, ok := ipByHost[host]; ok {
			resolved = append(resolved, ips...)
		}
	}
	if len(resolved) == 0 {
		return
	}
	siteMu.Lock()
	siteDNSServers[strings.ToLower(dnsDomain)] = resolved
	siteMu.Unlock()
	PersistStateToPersistStore()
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

// UpdateRouterSite discovers site-scoped DCs and adds them to the router.
// The site is determined by the domain's site preference.
func UpdateRouterSite(dnsDomain string, router *Router) {
	if router == nil || dnsDomain == "" {
		return
	}
	site := GetDomainSite(dnsDomain)
	if site == "" {
		return
	}
	service := fmt.Sprintf("_ldap._tcp.%s._sites.dc._msdcs.%s", site, dnsDomain)
	ctx, cancel := context.WithTimeout(context.Background(), dns.LookupTimeout)
	defer cancel()
	if !dns.IsResolverInitialized() {
		return
	}
	resolver := dns.GetResolver()
	_, addrs, err := resolver.LookupSRV(ctx, service)
	if err != nil || len(addrs) == 0 {
		return
	}
	router.UpdateSiteSRV(site, addrs)
}
