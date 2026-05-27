package handlers

import (
	"context"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/logging"
)

// backgroundDCLookupScanner runs periodically to refresh cached DC lists per domain
func (h *Handler) backgroundDCLookupScanner() {
	logging.Infof("Starting background DC lookup scanner (rescan interval: %d minutes)", h.config.Domain.DCRescanMins)

	// Initial scan on startup
	if len(h.getTrustDomainsFromCache()) == 0 {
		h.scanTrustDomains()
	}
	h.scanDomainDCs()

	rescanMinutes := time.Duration(h.config.Domain.DCRescanMins)
	ticker := time.NewTicker(rescanMinutes * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			logging.Infof("Refreshing DC cache (interval: %d minutes)", h.config.Domain.DCRescanMins)
			h.scanDomainDCs()
		case <-h.dcLookupStopChan:
			logging.Infof("Stopping DC lookup scanner")
			return
		}
	}
}

type domainInfoTarget struct {
	domain string
	online bool
	joined bool
}

func (h *Handler) backgroundDomainInfoScanner() {
	if h.adClient == nil {
		logging.Infof("Domain info scanner disabled: AD client is nil")
		return
	}

	logging.Infof("Starting domain info scanner (site refresh interval: %d minutes)", h.config.Domain.SiteRescanMins)

	if len(h.getTrustDomainsFromCache()) == 0 {
		h.scanTrustDomains()
	}

	h.refreshDomainInfo()

	interval := time.Duration(h.config.Domain.SiteRescanMins) * time.Minute
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			logging.Infof("Refreshing domain site info (interval: %d minutes)", h.config.Domain.SiteRescanMins)
			h.refreshDomainInfo()
		case <-h.domainInfoStopChan:
			logging.Infof("Stopping domain info scanner")
			return
		}
	}
}

func (h *Handler) refreshDomainInfo() {
	targets := h.getDomainsForInfoLookup()
	if len(targets) == 0 {
		logging.Infof("No domains available for domain info lookup")
		return
	}

	interval := time.Duration(h.config.Domain.SiteRescanMins) * time.Minute
	var wg sync.WaitGroup
	for _, target := range targets {
		wg.Add(1)
		go func(t domainInfoTarget) {
			defer wg.Done()
			h.refreshDomainInfoForDomain(t, interval)
		}(target)
	}

	wg.Wait()
}

func (h *Handler) refreshDomainInfoForDomain(target domainInfoTarget, siteInterval time.Duration) {
	key := normalizeDomainKey(target.domain)
	if key == "" {
		return
	}

	snapshot := h.getDomainInfoSnapshot(key)

	if !snapshot.GUIDFetched {
		var guid string
		var err error
		if target.joined {
			guid, err = h.adClient.GetDomainGUID(target.domain)
		} else {
			guid, err = h.adClient.GetTrustedDomainGUID(target.domain)
		}
		if err != nil {
			logging.Infof("Failed to fetch domain GUID for %s: %v", target.domain, err)
		} else {
			h.updateDomainInfo(key, func(info *domainInfo) {
				info.GUID = guid
				info.GUIDFetched = true
			})
			logging.Infof("Cached domain GUID: domain=%s guid=%s", target.domain, guid)
		}
	}

	if !snapshot.ForestFetched {
		forest := ""
		if target.joined {
			localForest, err := h.adClient.GetForestName()
			if err != nil {
				logging.Infof("Failed to fetch forest name for %s: %v", target.domain, err)
			} else {
				forest = localForest
			}
		} else {
			localForest, err := h.adClient.GetForestName()
			if err != nil {
				logging.Infof("Failed to fetch local forest name for %s: %v", target.domain, err)
			} else if localForest != "" && strings.HasSuffix(strings.ToLower(target.domain), strings.ToLower(localForest)) {
				forest = localForest
			} else {
				forest = target.domain
			}
		}

		if forest != "" {
			h.updateDomainInfo(key, func(info *domainInfo) {
				info.Forest = forest
				info.ForestFetched = true
			})
			logging.Infof("Cached forest name: domain=%s forest=%s", target.domain, forest)
		}
	}

	if !target.online {
		return
	}

	if !snapshot.SitesLastScan.IsZero() && time.Since(snapshot.SitesLastScan) < siteInterval {
		return
	}

	var sites []string
	var err error
	if target.joined {
		sites, err = h.adClient.ListSites()
	} else {
		sites, err = h.adClient.GetTrustedDomainSites(target.domain)
	}
	if err != nil {
		logging.Infof("Failed to list sites for %s: %v", target.domain, err)
		return
	}

	clientSite := ""
	method := "none"
	subnetDetect := func() {
		if ip, err := getLocalIPv4(); err == nil {
			if site, err := h.adClient.DetectClientSiteBySubnet(ip); err == nil {
				clientSite = site
				method = "SUBNET"
				logging.Infof("Detected client site for %s via subnet match (%s): %s", target.domain, ip.String(), clientSite)
			} else {
				logging.Infof("Subnet site detection failed for %s (%s): %v", target.domain, ip.String(), err)
			}
		} else {
			logging.Infof("Subnet site detection skipped for %s: %v", target.domain, err)
		}
	}
	if target.joined {
		if h.config.Domain.EnableCLDAP {
			// Try to detect client site using CLDAP first, then fall back to LDAP
			// Attempt to determine local IP address for better site detection
			// by connecting to the AD server and checking the local address
			var localAddr string

			// Get local address from hostname resolution or use empty string
			// The CLDAP code will handle it appropriately
			if hostname, err := os.Hostname(); err == nil {
				// Try to resolve hostname to get local IP (using cached lookup)
				if addrs, err := dns.LookupHostCached(hostname); err == nil && len(addrs) > 0 {
					localAddr = addrs[0]
				}
			}

			method, clientSite, err = h.adClient.GetClientSiteWithFallback(localAddr)
			if err != nil {
				logging.Infof("Failed to fetch client site name for %s (tried: %s): %v", target.domain, method, err)
			} else if clientSite != "" {
				logging.Infof("Detected client site for %s via %s: %s", target.domain, method, clientSite)
			}

			if clientSite == "" {
				subnetDetect()
			}
		} else {
			logging.Infof("CLDAP site detection disabled; using subnet scan for %s", target.domain)
			subnetDetect()
		}
	}

	if target.joined && clientSite != "" {
		ldapclient.SetDomainSitePreference(target.domain, clientSite)

		// Optimize DNS servers for the site by discovering site-local domain controllers
		if err := h.adClient.OptimizeDNSServersForSite(clientSite); err != nil {
			logging.Warnf("Failed to optimize DNS servers for site %s: %v", clientSite, err)
			// Continue anyway - this is not a critical error
		}
	}

	updatedAt := time.Now()
	h.updateDomainInfo(key, func(info *domainInfo) {
		info.Sites = sites
		info.ClientSite = clientSite
		info.SitesLastScan = updatedAt
	})
	logging.Infof("Cached domain sites: domain=%s sites=%v client_site=%s (detected via %s)", target.domain, sites, clientSite, method)
}

func (h *Handler) getDomainsForInfoLookup() []domainInfoTarget {
	seen := make(map[string]domainInfoTarget)

	if h.dnsDomain != "" {
		key := normalizeDomainKey(h.dnsDomain)
		seen[key] = domainInfoTarget{domain: h.dnsDomain, online: true, joined: true}
	}

	trusted := h.getTrustDomainsFromCache()
	for _, td := range trusted {
		if td.DNSDomain == "" {
			continue
		}
		key := normalizeDomainKey(td.DNSDomain)
		if existing, ok := seen[key]; ok {
			existing.online = existing.online || td.Online
			seen[key] = existing
			continue
		}
		seen[key] = domainInfoTarget{domain: td.DNSDomain, online: td.Online, joined: false}
	}

	result := make([]domainInfoTarget, 0, len(seen))
	for _, target := range seen {
		result = append(result, target)
	}

	return result
}

func (h *Handler) getDomainInfoSnapshot(domainKey string) domainInfo {
	h.domainInfoCacheMu.RLock()
	defer h.domainInfoCacheMu.RUnlock()

	info, ok := h.domainInfoCache[domainKey]
	if !ok || info == nil {
		return domainInfo{}
	}

	snapshot := *info
	snapshot.Sites = append([]string(nil), info.Sites...)
	return snapshot
}

func (h *Handler) updateDomainInfo(domainKey string, update func(*domainInfo)) {
	h.domainInfoCacheMu.Lock()
	defer h.domainInfoCacheMu.Unlock()

	info, ok := h.domainInfoCache[domainKey]
	if !ok || info == nil {
		info = &domainInfo{}
		h.domainInfoCache[domainKey] = info
	}
	update(info)
}

func normalizeDomainKey(domain string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
}

func (h *Handler) scanDomainDCs() {
	domains := h.getDomainsForDCLookup()
	if len(domains) == 0 {
		logging.Infof("No domains available for DC lookup")
		return
	}

	logging.Infof("Refreshing DC cache for %d domains", len(domains))

	oldCache := h.copyDCCache()
	results := make(chan struct {
		domain string
		dcs    []dcInfo
	}, len(domains))

	var wg sync.WaitGroup
	for _, domain := range domains {
		wg.Add(1)
		go func(d string) {
			defer wg.Done()
			results <- struct {
				domain string
				dcs    []dcInfo
			}{domain: d, dcs: h.lookupDomainDCs(d)}
		}(domain)
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	newCache := make(map[string][]dcInfo, len(domains))
	for res := range results {
		if len(res.dcs) > 0 {
			newCache[res.domain] = res.dcs
			continue
		}
		if cached, ok := oldCache[res.domain]; ok {
			newCache[res.domain] = cached
		} else {
			newCache[res.domain] = nil
		}
	}

	h.dcCacheMu.Lock()
	h.dcCache = newCache
	h.dcCacheLastScan = time.Now()
	h.dcCacheMu.Unlock()

	// Update DC routers for each domain with newly discovered DCs
	h.updateDCRotters(oldCache, newCache, domains)
}

// updateDCRotters synchronizes the DC routers with the latest DC discovery results
// and announces changes to domain routers when DC sets change
func (h *Handler) updateDCRotters(oldCache, newCache map[string][]dcInfo, domains []string) {
	for _, domain := range domains {
		newDCs := newCache[domain]
		if len(newDCs) == 0 {
			continue
		}

		// Get or create the router for this domain
		router := dcrouter.GetDomainRouter(domain)

		// Convert dcInfo to SRV records for router update
		// This integrates DC health tracking into the router
		srvAddrs := make([]*net.SRV, 0, len(newDCs))
		for _, dc := range newDCs {
			srvAddrs = append(srvAddrs, &net.SRV{
				Target: dc.Name + ".",
				Port:   389, // Default LDAP port
			})
		}

		// Update router with discovered DCs and their IP addresses
		router.UpdateDomainSRV(srvAddrs, func(host string) ([]string, error) {
			// Resolve hostname from cache
			for _, dc := range newDCs {
				if dc.Name == host {
					return []string{dc.IP}, nil
				}
			}
			return nil, nil
		})

		// Check if DC set changed and log for monitoring
		oldDCs := oldCache[domain]
		if h.dcSetChanged(oldDCs, newDCs) {
			logging.Infof("DC set changed for domain %s: was %d DCs, now %d DCs", domain, len(oldDCs), len(newDCs))

			// Announce the DC change to the router (this could trigger health checks or preference updates)
			// Example: notify watchers or trigger site re-detection
			h.announceDCChange(domain, newDCs)
		}
	}
}

// dcSetChanged detects if the DC set for a domain has changed
func (h *Handler) dcSetChanged(oldDCs, newDCs []dcInfo) bool {
	if len(oldDCs) != len(newDCs) {
		return true
	}

	oldMap := make(map[string]string, len(oldDCs))
	for _, dc := range oldDCs {
		oldMap[strings.ToLower(dc.Name)] = strings.ToLower(dc.IP)
	}

	for _, dc := range newDCs {
		if oldIP, exists := oldMap[strings.ToLower(dc.Name)]; !exists || oldIP != strings.ToLower(dc.IP) {
			return true
		}
	}

	return false
}

// announceDCChange notifies interested parties of changes to the DC set for a domain
// This can trigger actions like health checks, preference re-evaluation, or site re-detection
func (h *Handler) announceDCChange(domain string, dcs []dcInfo) {
	// Log the change details for monitoring
	dcNames := make([]string, 0, len(dcs))
	for _, dc := range dcs {
		dcNames = append(dcNames, dc.Name)
	}
	logging.Infof("DC change announcement for %s: %v", domain, dcNames)

	// Future enhancements could trigger:
	// - Health check updates for new DCs
	// - Preference re-evaluation if a preferred DC is no longer available
	// - Site re-detection if site-local DCs changed
	// - Notification to downstream consumers of DC information
}

func (h *Handler) lookupDomainDCs(domain string) []dcInfo {
	if domain == "" {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	service := "_ldap._tcp.dc._msdcs." + domain
	resolver := &net.Resolver{}
	_, addrs, err := resolver.LookupSRV(ctx, "", "", service)
	if err != nil || len(addrs) == 0 {
		return nil
	}

	dcMap := make(map[string]dcInfo, len(addrs))
	for _, srv := range addrs {
		name := strings.TrimSuffix(srv.Target, ".")
		if name == "" {
			continue
		}

		ipAddrs, err := resolver.LookupIPAddr(ctx, name)
		if err != nil || len(ipAddrs) == 0 {
			continue
		}

		ip := ipAddrs[0].IP
		for _, addr := range ipAddrs {
			if addr.IP.To4() != nil {
				ip = addr.IP
				break
			}
		}

		key := strings.ToLower(name)
		dcMap[key] = dcInfo{Name: name, IP: ip.String()}
	}

	if len(dcMap) == 0 {
		return nil
	}

	result := make([]dcInfo, 0, len(dcMap))
	for _, dc := range dcMap {
		result = append(result, dc)
	}

	return result
}

func (h *Handler) getDomainsForDCLookup() []string {
	domainSet := make(map[string]struct{})

	if h.dnsDomain != "" {
		key := strings.ToLower(strings.TrimSuffix(h.dnsDomain, "."))
		domainSet[key] = struct{}{}
	}

	trusted := h.getTrustDomainsFromCache()
	for _, td := range trusted {
		if td.DNSDomain == "" {
			continue
		}
		key := strings.ToLower(strings.TrimSuffix(td.DNSDomain, "."))
		domainSet[key] = struct{}{}
	}

	result := make([]string, 0, len(domainSet))
	for domain := range domainSet {
		result = append(result, domain)
	}

	return result
}

func (h *Handler) normalizeDomainForLookup(domainRequested string) string {
	trimmed := strings.TrimSpace(domainRequested)
	if trimmed == "" {
		return strings.ToLower(strings.TrimSuffix(h.dnsDomain, "."))
	}

	if strings.Contains(trimmed, ".") {
		return strings.ToLower(strings.TrimSuffix(trimmed, "."))
	}

	if strings.EqualFold(trimmed, h.domain) {
		return strings.ToLower(strings.TrimSuffix(h.dnsDomain, "."))
	}
	if h.config.Domain.NetbiosName != "" && strings.EqualFold(trimmed, h.config.Domain.NetbiosName) {
		return strings.ToLower(strings.TrimSuffix(h.dnsDomain, "."))
	}

	trusted := h.getTrustDomainsFromCache()
	for _, td := range trusted {
		if strings.EqualFold(trimmed, td.Domain) && td.DNSDomain != "" {
			return strings.ToLower(strings.TrimSuffix(td.DNSDomain, "."))
		}
		if strings.EqualFold(trimmed, td.DNSDomain) {
			return strings.ToLower(strings.TrimSuffix(td.DNSDomain, "."))
		}
	}

	return strings.ToLower(strings.TrimSuffix(trimmed, "."))
}

func (h *Handler) getDCsFromCache(domain string) []dcInfo {
	if domain == "" {
		return nil
	}

	h.dcCacheMu.RLock()
	defer h.dcCacheMu.RUnlock()

	entries, ok := h.dcCache[domain]
	if !ok || len(entries) == 0 {
		return nil
	}

	result := make([]dcInfo, len(entries))
	copy(result, entries)
	return result
}

func (h *Handler) copyDCCache() map[string][]dcInfo {
	h.dcCacheMu.RLock()
	defer h.dcCacheMu.RUnlock()

	result := make(map[string][]dcInfo, len(h.dcCache))
	for domain, entries := range h.dcCache {
		if len(entries) == 0 {
			result[domain] = nil
			continue
		}
		copyEntries := make([]dcInfo, len(entries))
		copy(copyEntries, entries)
		result[domain] = copyEntries
	}

	return result
}

// backgroundTrustDomainScanner runs periodically to scan trust domain online status
func (h *Handler) backgroundTrustDomainScanner() {
	logging.Infof("Starting background trust domain scanner (rescan interval: %d minutes)", h.config.Domain.TrustDomainRescanMins)

	// Initial scan on startup
	h.scanTrustDomains()

	// Rescan on interval
	rescanMinutes := time.Duration(h.config.Domain.TrustDomainRescanMins)
	ticker := time.NewTicker(rescanMinutes * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			logging.Infof("Rescanning trust domain status (interval: %d minutes)", h.config.Domain.TrustDomainRescanMins)
			h.scanTrustDomains()
		case <-h.trustDomainStopChan:
			logging.Infof("Stopping trust domain scanner")
			return
		}
	}
}

// scanTrustDomains queries AD for trust domains and checks their online status in parallel
func (h *Handler) scanTrustDomains() {
	if h.domainObj != nil {
		h.domainObj.RefreshTrustedDomains()
		return
	}

	h.trustDomainScanMu.Lock()
	if h.trustDomainScanning {
		for h.trustDomainScanning {
			h.trustDomainScanCond.Wait()
		}
		h.trustDomainScanMu.Unlock()
		return
	}
	h.trustDomainScanning = true
	h.trustDomainScanMu.Unlock()
	defer func() {
		h.trustDomainScanMu.Lock()
		h.trustDomainScanning = false
		h.trustDomainScanMu.Unlock()
		h.trustDomainScanCond.Broadcast()
	}()

	if h.adClient == nil {
		logging.Infof("Cannot scan trust domains: AD client is nil")
		return
	}

	previousTrusted := h.getTrustDomainsFromCache()

	logging.Infof("Scanning trust domains from AD...")
	trusted, err := h.adClient.ListTrustedDomains()
	if err != nil {
		logging.Infof("Failed to list trusted domains during background scan: %v", err)
		return
	}

	logging.Infof("Found %d trust domains (%s), checking online status...", len(trusted), formatTrustDomains(trusted))

	// Check online status for each domain in parallel using goroutines
	// This ensures one stalling domain doesn't block others
	var wg sync.WaitGroup
	for i := range trusted {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			trusted[idx].Online = h.checkDomainOnline(trusted[idx].DNSDomain)
		}(i)
	}
	wg.Wait()

	// Update the cache
	h.trustDomainCacheMu.Lock()
	h.trustDomainCache = trusted
	h.trustDomainLastScan = time.Now()
	h.trustDomainCacheMu.Unlock()

	h.processNewTrustedDomains(previousTrusted, trusted)

	logging.Infof("Updated trust domain cache: %d domains, scanned at %s", len(trusted), h.trustDomainLastScan.Format(time.RFC3339))
}

func (h *Handler) processNewTrustedDomains(previous, current []ldapclient.TrustedDomainInfo) {
	if h.adClient == nil {
		return
	}

	known := make(map[string]struct{}, len(previous))
	for _, td := range previous {
		key := normalizeDomainKey(td.DNSDomain)
		if key == "" {
			continue
		}
		known[key] = struct{}{}
	}

	for _, td := range current {
		domain := normalizeDomainKey(td.DNSDomain)
		if domain == "" {
			continue
		}
		if _, existed := known[domain]; existed {
			continue
		}
		if _, alreadyStarted := h.trustedWarmups.LoadOrStore(domain, struct{}{}); alreadyStarted {
			continue
		}

		logging.Infof("Discovered new trusted domain %s: starting DC/Kerberos warmup", domain)
		go h.adClient.WarmupTrustedDomain(domain)
	}
}

func formatTrustDomains(trusted []ldapclient.TrustedDomainInfo) string {
	if len(trusted) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(trusted))
	for _, td := range trusted {
		name := td.DNSDomain
		if name == "" {
			name = td.Domain
		}
		if name == "" {
			name = "unknown"
		}
		parts = append(parts, name)
	}
	return strings.Join(parts, ", ")
}

// checkDomainOnline attempts to verify if a domain is online using DNS lookup with timeout
func (h *Handler) checkDomainOnline(dnsDomain string) bool {
	if dnsDomain == "" {
		return true // Local domain, assume online
	}

	// Try DNS SRV lookup with 5 second timeout
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	service := "_ldap._tcp.dc._msdcs." + dnsDomain

	// Uncached OS resolver check (intentional): this probes the environment directly.
	resolver := &net.Resolver{}
	_, addrs, err := resolver.LookupSRV(ctx, "", "", service)
	return err == nil && len(addrs) > 0
}

// getTrustDomainsFromCache returns the cached trust domains
func (h *Handler) getTrustDomainsFromCache() []ldapclient.TrustedDomainInfo {
	if h.domainObj != nil {
		return h.domainObj.TrustedDomainsSnapshot()
	}

	h.trustDomainCacheMu.RLock()
	defer h.trustDomainCacheMu.RUnlock()

	// Return a copy of the cache
	result := make([]ldapclient.TrustedDomainInfo, len(h.trustDomainCache))
	copy(result, h.trustDomainCache)
	return result
}

// Stop signals the background scanner to stop
func (h *Handler) Stop() {
	select {
	case h.trustDomainStopChan <- struct{}{}:
	default:
	}
	select {
	case h.dcLookupStopChan <- struct{}{}:
	default:
	}
	select {
	case h.domainInfoStopChan <- struct{}{}:
	default:
	}
}
