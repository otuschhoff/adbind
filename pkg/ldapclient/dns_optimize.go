package ldapclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/ldap/v3"
)

// OptimizeDNSServersForDomain discovers domain DCs and sets them as DNS servers.
// This should be called after successful LDAP connection to optimize DNS lookups
// by using domain DCs instead of OS-supplied DNS servers.
func (c *ADClient) OptimizeDNSServersForDomain() error {
	if c.dnsDomain == "" {
		return errors.New("domain DNS name is required for DNS optimization")
	}

	// Query the Sites/Configuration container for server objects.
	// This is the correct way to discover domain controllers from the AD topology.
	sitesPath := "CN=Sites,CN=Configuration," + c.baseDN

	searchRequest := &ldap.SearchRequest{
		BaseDN:       sitesPath,
		Scope:        ldap.ScopeWholeSubtree,
		DerefAliases: ldap.NeverDerefAliases,
		SizeLimit:    0,
		TimeLimit:    topologyQuerySeconds,
		TypesOnly:    false,
		Filter:       "(objectClass=server)",
		Attributes:   []string{"dNSHostName"},
	}

	logLDAPSearchRequest(c.logger, c.debugLDAP, c.serverHost, searchRequest)
	sr, err := c.Search(searchRequest)
	if err != nil {
		c.logger.Warnf("Failed to discover domain controllers for DNS optimization: %v", err)
		return err
	}
	c.cacheWriter.SaveEntries(c.serverHost, sr.Entries)

	if len(sr.Entries) == 0 {
		c.logger.Warnf("No domain controllers found for DNS optimization")
		return errors.New("no domain controllers found")
	}

	// Extract DNS names and resolve them to IPs
	availableServers := make(map[string]bool)
	for _, entry := range sr.Entries {
		dnsHostName := entry.GetAttributeValue("dNSHostName")
		if dnsHostName != "" {
			availableServers[dnsHostName] = true
		}
	}

	if len(availableServers) == 0 {
		c.logger.Warnf("No DNS hostnames found in domain controllers")
		return errors.New("no DNS hostnames found")
	}

	resolvedIPs := resolveDNSHostnames(c.logger, availableServers)
	if len(resolvedIPs) == 0 {
		c.logger.Warnf("Could not resolve any domain controller hostnames")
		return errors.New("could not resolve domain controller hostnames")
	}

	// Set discovered DCs as the preferred DNS servers for the domain
	if c.resolver == nil {
		return nil
	}
	tiers := c.resolver.GetServerTierManager()
	tiers.SetDomainServers(c.dnsDomain, resolvedIPs)
	// Since OptimizeDNSServersForDomain() is only called for the primary domain ADClient,
	// always set it as the default lookup domain when DCs are discovered and configured
	tiers.SetDefaultLookupDomain(c.dnsDomain)
	c.logger.Infof("DNS optimization: Discovered %d domain controllers for %s via Sites/Configuration topology (%d IP addresses)",
		len(sr.Entries), c.dnsDomain, len(resolvedIPs))

	return nil
}

func resolveDNSHostnames(appLogger *logging.Logger, hostnames map[string]bool) []string {
	resolvedIPs := make([]string, 0)
	seen := make(map[string]bool)
	for hostname := range hostnames {
		addrs, err := net.LookupHost(hostname)
		if err != nil {
			appLogger.Debugf("Failed to resolve %s: %v", hostname, err)
			continue
		}
		for _, addr := range addrs {
			if !seen[addr] {
				resolvedIPs = append(resolvedIPs, addr)
				seen[addr] = true
			}
		}
	}
	return resolvedIPs
}

// OptimizeDNSServersForSite discovers site-local domain DCs and sets them as preferred DNS servers.
// This should be called after site detection to optimize DNS lookups by using local DCs first.
func (c *ADClient) OptimizeDNSServersForSite(siteName string) error {
	parent := c.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, dns.LookupTimeout)
	defer cancel()
	return c.OptimizeDNSServersForSiteContext(ctx, siteName)
}

// OptimizeDNSServersForSiteContext uses the caller's budget for the LDAP
// search, address lookups, and admission to DNS tier publication.
func (c *ADClient) OptimizeDNSServersForSiteContext(ctx context.Context, siteName string) error {
	var tiers *dns.ServerTierManager
	if c.resolver != nil {
		tiers = c.resolver.GetServerTierManager()
	}
	return c.optimizeSiteDNS(ctx, siteName, net.DefaultResolver.LookupHost, tiers)
}

func (c *ADClient) optimizeSiteDNS(
	ctx context.Context,
	siteName string,
	lookup func(context.Context, string) ([]string, error),
	tiers *dns.ServerTierManager,
) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("start site dns optimization: %w", err)
	}
	if c.dnsDomain == "" {
		return errors.New("domain DNS name is required for DNS optimization")
	}

	if siteName == "" {
		return errors.New("site name is required for site-specific DNS optimization")
	}

	sr, availableServers, err := c.querySiteServersForDNS(ctx, siteName)
	if err != nil {
		return err
	}
	resolvedIPs, err := resolveSiteDNS(ctx, c.logger, c.dnsDomain, availableServers, lookup)
	if err != nil {
		return err
	}
	if tiers == nil {
		return errors.New("dns resolver is not initialized")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("publish site dns tiers: %w", err)
	}
	tiers.SetSiteServers(c.dnsDomain, siteName, resolvedIPs)
	if err := tiers.SetSitePreference(c.dnsDomain, siteName); err != nil {
		return fmt.Errorf("set site dns preference: %w", err)
	}
	c.cacheWriter.SaveEntries(c.serverHost, sr.Entries)
	c.logger.Infof("DNS optimization: Discovered %d site-local domain controllers for %s in site %s",
		len(resolvedIPs), c.dnsDomain, siteName)
	return nil
}

func (c *ADClient) querySiteServersForDNS(ctx context.Context, siteName string) (*ldap.SearchResult, map[string]struct{}, error) {
	sitePath := fmt.Sprintf("CN=Servers,CN=%s,CN=Sites,CN=Configuration,%s", ldap.EscapeDN(siteName), c.baseDN)
	searchRequest := &ldap.SearchRequest{
		BaseDN:       sitePath,
		Scope:        ldap.ScopeSingleLevel,
		DerefAliases: ldap.NeverDerefAliases,
		TimeLimit:    topologyQuerySeconds,
		Filter:       "(objectClass=server)",
		Attributes:   []string{"serverReferenceBL"},
	}
	searcher := newPersistentSearcher(c.logger, c.conn, c.serverHost, c.debugLDAP, c.metrics, c.cacheWriter)
	searcher.noCacheWrites = true
	sr, err := searcher.SearchContext(ctx, searchRequest)
	if err != nil {
		return nil, nil, fmt.Errorf("query site %q for dns optimization: %w", siteName, err)
	}
	if len(sr.Entries) == 0 {
		c.logger.Warnf("No servers found in site %s for DNS optimization", siteName)
		return nil, nil, fmt.Errorf("no servers found in site %s", siteName)
	}
	availableServers := siteServerNames(sr.Entries)
	if len(availableServers) == 0 {
		c.logger.Warnf("Could not extract server names from site %s", siteName)
		return nil, nil, fmt.Errorf("no server names found in site %s", siteName)
	}
	return sr, availableServers, nil
}

func siteServerNames(entries []*ldap.Entry) map[string]struct{} {
	servers := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if entry == nil {
			continue
		}
		first, _, _ := strings.Cut(entry.DN, ",")
		if name, ok := strings.CutPrefix(first, "CN="); ok && name != "" {
			servers[name] = struct{}{}
		}
	}
	return servers
}

func resolveSiteDNS(ctx context.Context, appLogger *logging.Logger, domain string, servers map[string]struct{}, lookup func(context.Context, string) ([]string, error)) ([]string, error) {
	resolvedIPs := make([]string, 0)
	seen := make(map[string]bool)
	for serverName := range servers {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("resolve site server: %w", err)
		}
		hostname := serverName + "." + domain
		addrs, err := lookup(ctx, hostname)
		if cancelErr := ctx.Err(); cancelErr != nil {
			return nil, fmt.Errorf("resolve site server: %w", cancelErr)
		}
		if err != nil {
			appLogger.Debugf("Failed to resolve site server %s: %v", hostname, err)
			continue
		}

		for _, addr := range addrs {
			if !seen[addr] {
				resolvedIPs = append(resolvedIPs, addr)
				seen[addr] = true
			}
		}
	}

	if len(resolvedIPs) == 0 {
		return nil, errors.New("could not resolve site-local server hostnames")
	}
	return resolvedIPs, nil
}
