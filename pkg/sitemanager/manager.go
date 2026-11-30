// Package sitemanager exposes domain controller routing and site preferences.
package sitemanager

import "github.com/otuschhoff/adbind/pkg/dcrouter"

// GetDomainRouter returns the DC router for a domain, creating one if needed.
func GetDomainRouter(routing *dcrouter.Owner, dnsDomain string) *dcrouter.Router {
	return routing.GetDomainRouter(dnsDomain)
}

// GetDomainSite returns the site name for a domain.
func GetDomainSite(routing *dcrouter.Owner, dnsDomain string) string {
	return routing.GetDomainSite(dnsDomain)
}

// UpdateRouterSite discovers site-scoped DCs and adds them to the router.
// The site is determined by the domain's site preference.
func UpdateRouterSite(routing *dcrouter.Owner, dnsDomain string, router *dcrouter.Router, resolver dcrouter.DiscoveryResolver) {
	routing.UpdateRouterSite(dnsDomain, router, resolver)
}

// SetDomainSitePreference records the client site name and primes site-scoped DNS servers.
func SetDomainSitePreference(routing *dcrouter.Owner, domain string, site string, resolver dcrouter.DiscoveryResolver) {
	routing.SetDomainSitePreference(domain, site, resolver)
}

// SetDomainSitePreferenceWithMatchedIP records the client site name and matched local IP.
func SetDomainSitePreferenceWithMatchedIP(
	routing *dcrouter.Owner, domain, site, matchedIP string, resolver dcrouter.DiscoveryResolver,
) {
	routing.SetDomainSitePreferenceWithMatchedIP(domain, site, matchedIP, resolver)
}

// UpdateSiteDNSServersFromSRV discovers DNS servers for a site and caches them.
func UpdateSiteDNSServersFromSRV(routing *dcrouter.Owner, dnsDomain string, site string, resolver dcrouter.DiscoveryResolver) {
	routing.UpdateSiteDNSServersFromSRV(dnsDomain, site, resolver)
}

// GetSiteDNSServers returns the known DNS servers for a site.
func GetSiteDNSServers(routing *dcrouter.Owner, dnsDomain string) []string {
	return routing.GetSiteDNSServers(dnsDomain)
}

// RemoveServers filters out unwanted servers from a source list.
func RemoveServers(source []string, remove []string) []string {
	return dcrouter.RemoveServers(source, remove)
}
