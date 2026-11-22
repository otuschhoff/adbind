// Package sitemanager exposes domain controller routing and site preferences.
package sitemanager

import "github.com/otuschhoff/adbind/pkg/dcrouter"

// GetDomainRouter returns the DC router for a domain, creating one if needed.
func GetDomainRouter(dnsDomain string) *dcrouter.Router {
	return dcrouter.GetDomainRouter(dnsDomain)
}

// GetDomainSite returns the site name for a domain.
func GetDomainSite(dnsDomain string) string {
	return dcrouter.GetDomainSite(dnsDomain)
}

// UpdateRouterSite discovers site-scoped DCs and adds them to the router.
// The site is determined by the domain's site preference.
// The resolver callbacks are retained for compatibility and are not called.
func UpdateRouterSite(
	dnsDomain string,
	router *dcrouter.Router,
	_ func(string) ([]string, error),
	_ func(string) []string,
) {
	dcrouter.UpdateRouterSite(dnsDomain, router)
}

// SetDomainSitePreference records the client site name and primes site-scoped DNS servers.
// The DNS server list and resolver callback are ignored.
func SetDomainSitePreference(domain string, site string, _ []string, _ func(string) []string) {
	dcrouter.SetDomainSitePreference(domain, site)
}

// SetDomainSitePreferenceWithMatchedIP records the client site name and matched local IP.
func SetDomainSitePreferenceWithMatchedIP(domain string, site string, matchedIP string) {
	dcrouter.SetDomainSitePreferenceWithMatchedIP(domain, site, matchedIP)
}

// UpdateSiteDNSServersFromSRV discovers DNS servers for a site and caches them.
// The DNS server list and resolver callback are ignored.
func UpdateSiteDNSServersFromSRV(dnsDomain string, site string, _ []string, _ func(string) []string) {
	dcrouter.UpdateSiteDNSServersFromSRV(dnsDomain, site)
}

// GetSiteDNSServers returns the known DNS servers for a site.
func GetSiteDNSServers(dnsDomain string) []string {
	return dcrouter.GetSiteDNSServers(dnsDomain)
}

// RemoveServers filters out unwanted servers from a source list.
func RemoveServers(source []string, remove []string) []string {
	return dcrouter.RemoveServers(source, remove)
}
