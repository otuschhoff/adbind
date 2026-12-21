package dcrouter

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"

	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/internal/domainname"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

type siteState struct {
	mu      sync.RWMutex
	servers map[string][]string
	names   map[string]string
	ips     map[string]string
}

// GetDomainSite returns the site name for a domain.
func (o *Owner) GetDomainSite(dnsDomain string) string {
	key := domainname.Normalize(dnsDomain)
	if o == nil || key == "" {
		return ""
	}
	sites := &o.sites
	sites.mu.RLock()
	defer sites.mu.RUnlock()
	return sites.names[key]
}

// GetDomainSiteMatchedIP returns the local IP that was matched when the site was detected.
func (o *Owner) GetDomainSiteMatchedIP(dnsDomain string) string {
	key := domainname.Normalize(dnsDomain)
	if o == nil || key == "" {
		return ""
	}
	sites := &o.sites
	sites.mu.RLock()
	defer sites.mu.RUnlock()
	return sites.ips[key]
}

// SetDomainSitePreference records the client site name and discovers site-scoped DNS servers.
// This should be called to establish site affinity for a domain.
func (o *Owner) SetDomainSitePreference(domain string, site string, resolver DiscoveryResolver) {
	o.SetDomainSitePreferenceWithMatchedIP(domain, site, "", resolver)
}

// SetDomainSitePreferenceWithMatchedIP records the client site name and matched local IP,
// then refreshes site-scoped DNS servers and router-local site DCs.
func (o *Owner) SetDomainSitePreferenceWithMatchedIP(domain string, site string, matchedIP string, resolver DiscoveryResolver) {
	key := domainname.Normalize(domain)
	if o == nil || key == "" || site == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), dns.LookupTimeout)
	defer cancel()
	if err := o.RefreshSitePreference(ctx, key, site, matchedIP, resolver); err != nil {
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() != nil {
			// The compatibility setter records local detection even if DNS times out.
			sites := &o.sites
			sites.mu.Lock()
			sites.storePreference(key, site, matchedIP)
			sites.mu.Unlock()
			o.PersistStateToPersistStore()
		}
		if o.logger != nil {
			o.logger.Debugf("Site preference DNS refresh for %s: %v", domain, err)
		}
	}
}

// RefreshSitePreference uses the caller's budget for discovery and publishes
// the detected preference only if that budget is still live.
func (o *Owner) RefreshSitePreference(ctx context.Context, domain, site, matchedIP string, resolver DiscoveryResolver) error {
	if o == nil {
		return errors.New("dcrouter owner is nil")
	}
	if ctx == nil {
		return errors.New("site preference refresh requires context")
	}
	key := domainname.Normalize(domain)
	if key == "" || site == "" {
		return nil
	}
	answer, lookupErr := lookupSite(ctx, key, site, resolver)
	sites := &o.sites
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
		updateResolvedSite(o.logger, o.GetDomainRouter(key), site, answer, resolver, o.LoopGuard())
	}
	o.PersistStateToPersistStore()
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
func (o *Owner) UpdateSiteDNSServersFromSRV(dnsDomain string, site string, resolver DiscoveryResolver) {
	key := domainname.Normalize(dnsDomain)
	if o == nil || key == "" || site == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), dns.LookupTimeout)
	defer cancel()
	answer, err := lookupSite(ctx, key, site, resolver)
	if err != nil {
		if o.logger != nil {
			o.logger.Debugf("Site DNS refresh for %s: %v", dnsDomain, err)
		}
		return
	}
	sites := &o.sites
	sites.mu.Lock()
	if ctx.Err() != nil {
		sites.mu.Unlock()
		return
	}
	sites.storeAddresses(key, answer)
	sites.mu.Unlock()
	o.PersistStateToPersistStore()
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

func updateResolvedSite(appLogger *logging.Logger, router *Router, site string, answer siteAnswer, resolver DiscoveryResolver, guard *netutil.LoopGuard) {
	if router == nil {
		return
	}
	known := dnsProbeBaseline(router)
	router.UpdateResolvedSiteSRV(site, answer.records, answer.addresses)
	probeNewDNSControllers(appLogger, router, answer.records, known, resolver, guard)
}

func lookupSite(ctx context.Context, domain, site string, resolver DiscoveryResolver) (siteAnswer, error) {
	if ctx == nil {
		return siteAnswer{}, errors.New("site lookup requires context")
	}
	if err := ctx.Err(); err != nil {
		return siteAnswer{}, fmt.Errorf("start site lookup: %w", err)
	}
	if resolver == nil {
		return siteAnswer{}, nil
	}
	service := fmt.Sprintf(siteLDAPSRVFormat, site, domain)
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
	results := discovery.ResolveHosts(ctx, hosts, resolver.LookupHost)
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
func (o *Owner) GetSiteDNSServers(dnsDomain string) []string {
	key := domainname.Normalize(dnsDomain)
	if o == nil || key == "" {
		return nil
	}
	sites := &o.sites
	sites.mu.RLock()
	defer sites.mu.RUnlock()
	if servers, ok := sites.servers[key]; ok {
		return slices.Clone(servers)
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
func (o *Owner) UpdateRouterSite(dnsDomain string, router *Router, resolver DiscoveryResolver) {
	key := domainname.Normalize(dnsDomain)
	if o == nil || router == nil || key == "" {
		return
	}
	site := o.GetDomainSite(key)
	if site == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), dns.LookupTimeout)
	defer cancel()
	answer, err := lookupSite(ctx, key, site, resolver)
	if err != nil {
		if o.logger != nil {
			o.logger.Debugf("Site router refresh for %s: %v", dnsDomain, err)
		}
		return
	}
	if ctx.Err() != nil || len(answer.records) == 0 {
		return
	}
	updateResolvedSite(o.logger, router, site, answer, resolver, o.LoopGuard())
}
