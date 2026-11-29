package dcrouter

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	routeadapter "github.com/otuschhoff/adbind/ad/compat/router"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/logging"
)

type siteState struct {
	mu      sync.RWMutex
	servers map[string][]string
	names   map[string]string
	ips     map[string]string
}

// GetDomainSite returns the site name for a domain.
func GetDomainSite(dnsDomain string) string {
	if dnsDomain == "" {
		return ""
	}
	key := strings.ToLower(dnsDomain)
	sites := &registry.sites
	sites.mu.RLock()
	defer sites.mu.RUnlock()
	return sites.names[key]
}

// GetDomainSiteMatchedIP returns the local IP that was matched when the site was detected.
func GetDomainSiteMatchedIP(dnsDomain string) string {
	if dnsDomain == "" {
		return ""
	}
	key := strings.ToLower(dnsDomain)
	sites := &registry.sites
	sites.mu.RLock()
	defer sites.mu.RUnlock()
	return sites.ips[key]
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
	ctx, cancel := context.WithTimeout(context.Background(), dns.LookupTimeout)
	defer cancel()
	if err := RefreshSitePreference(ctx, domain, site, matchedIP); err != nil {
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() != nil {
			// The compatibility setter records local detection even if DNS times out.
			sites := &registry.sites
			sites.mu.Lock()
			sites.storePreference(strings.ToLower(domain), site, matchedIP)
			sites.mu.Unlock()
			PersistStateToPersistStore()
		}
		logging.Debugf("Site preference DNS refresh for %s: %v", domain, err)
	}
}

// RefreshSitePreference uses the caller's budget for discovery and publishes
// the detected preference only if that budget is still live.
func RefreshSitePreference(ctx context.Context, domain, site, matchedIP string) error {
	if domain == "" || site == "" {
		return nil
	}
	return refreshSitePreference(ctx, domain, site, matchedIP, lookupGlobalSite)
}

func refreshSitePreference(ctx context.Context, domain, site, matchedIP string, lookup func(context.Context, string, string) (siteAnswer, error)) error {
	key := strings.ToLower(domain)
	answer, lookupErr := lookup(ctx, key, site)
	sites := &registry.sites
	sites.mu.Lock()
	if err := ctx.Err(); err != nil {
		sites.mu.Unlock()
		return fmt.Errorf("publish site preference: %w", err)
	}
	// A non-cancellation lookup error does not invalidate the locally detected site.
	sites.storePreference(key, site, matchedIP)
	sites.storeAddresses(key, answer)
	sites.mu.Unlock()
	if len(answer.records) > 0 {
		GetDomainRouter(key).UpdateResolvedSiteSRV(site, answer.records, answer.addresses)
	}
	PersistStateToPersistStore()
	return lookupErr
}

// Caller holds sites.mu.
func (sites *siteState) storePreference(key, site, matchedIP string) {
	sites.names[key] = site
	if matchedIP = strings.TrimSpace(matchedIP); matchedIP != "" {
		sites.ips[key] = matchedIP
	} else {
		delete(sites.ips, key)
	}
}

// UpdateSiteDNSServersFromSRV discovers DNS servers for a site and caches them.
// Performs SRV lookup for site-scoped LDAP records and resolves the targets to IPs.
func UpdateSiteDNSServersFromSRV(dnsDomain string, site string) {
	if dnsDomain == "" || site == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), dns.LookupTimeout)
	defer cancel()
	answer, err := lookupGlobalSite(ctx, dnsDomain, site)
	if err != nil {
		logging.Debugf("Site DNS refresh for %s: %v", dnsDomain, err)
		return
	}
	sites := &registry.sites
	sites.mu.Lock()
	if ctx.Err() != nil {
		sites.mu.Unlock()
		return
	}
	sites.storeAddresses(strings.ToLower(dnsDomain), answer)
	sites.mu.Unlock()
	PersistStateToPersistStore()
}

// DiscoveryResolver supplies service records and controller addresses for discovery.
type DiscoveryResolver interface {
	LookupSRV(context.Context, string) (string, []*net.SRV, error)
	LookupHost(context.Context, string) ([]string, error)
}

type siteAnswer struct {
	records   []*net.SRV
	addresses map[string][]string
	ordered   []string
}

func lookupGlobalSite(ctx context.Context, domain, site string) (siteAnswer, error) {
	var resolver DiscoveryResolver
	if dns.IsResolverInitialized() {
		resolver = dns.GetResolver()
	}
	return lookupSite(ctx, domain, site, resolver)
}

func lookupSite(ctx context.Context, domain, site string, resolver DiscoveryResolver) (siteAnswer, error) {
	if err := ctx.Err(); err != nil {
		return siteAnswer{}, fmt.Errorf("start site lookup: %w", err)
	}
	if resolver == nil {
		return siteAnswer{}, nil
	}
	service := fmt.Sprintf("_ldap._tcp.%s._sites.dc._msdcs.%s", site, domain)
	_, records, err := resolver.LookupSRV(ctx, service)
	if cancelErr := ctx.Err(); cancelErr != nil {
		return siteAnswer{}, fmt.Errorf("lookup site srv: %w", cancelErr)
	}
	if err != nil {
		return siteAnswer{}, fmt.Errorf("lookup site srv: %w", err)
	}
	answer := siteAnswer{records: uniqueSRVRecords(records), addresses: make(map[string][]string)}
	hosts := make([]string, 0, len(answer.records))
	for _, record := range answer.records {
		if host := strings.TrimSuffix(strings.ToLower(record.Target), "."); host != "" {
			hosts = append(hosts, host)
		}
	}
	results := routeadapter.ResolveHosts(ctx, hosts, resolver.LookupHost)
	if err := ctx.Err(); err != nil {
		return siteAnswer{}, fmt.Errorf("resolve site srv targets: %w", err)
	}
	for _, host := range hosts {
		if _, seen := answer.addresses[host]; seen {
			continue
		}
		result := results[host]
		answer.addresses[host] = nil
		if result.Err == nil {
			answer.addresses[host] = result.Addresses
			answer.ordered = append(answer.ordered, result.Addresses...)
		}
	}
	return answer, nil
}

// Caller holds sites.mu.
func (sites *siteState) storeAddresses(key string, answer siteAnswer) {
	if len(answer.ordered) > 0 {
		sites.servers[key] = answer.ordered
	}
}

// GetSiteDNSServers returns the known DNS servers for a site.
// Used internally for DNS lookups scoped to a site.
func GetSiteDNSServers(dnsDomain string) []string {
	if dnsDomain == "" {
		return nil
	}
	key := strings.ToLower(dnsDomain)
	sites := &registry.sites
	sites.mu.RLock()
	defer sites.mu.RUnlock()
	if servers, ok := sites.servers[key]; ok {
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
	ctx, cancel := context.WithTimeout(context.Background(), dns.LookupTimeout)
	defer cancel()
	answer, err := lookupGlobalSite(ctx, dnsDomain, site)
	if err != nil {
		logging.Debugf("Site router refresh for %s: %v", dnsDomain, err)
		return
	}
	if ctx.Err() != nil || len(answer.records) == 0 {
		return
	}
	router.UpdateResolvedSiteSRV(site, answer.records, answer.addresses)
}
