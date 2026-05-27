package handlers

import (
	"context"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/logging"
)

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

	if h.domainObj != nil && len(h.getTrustDomainsFromCache()) == 0 {
		h.domainObj.RefreshTrustedDomains()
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
	if h.domainObj != nil {
		if info, ok := h.domainObj.DomainInfoSnapshot(domainKey); ok {
			return domainInfo{
				GUID:          info.GUID,
				GUIDFetched:   info.GUIDFetched,
				Forest:        info.Forest,
				ForestFetched: info.ForestFetched,
				Sites:         append([]string(nil), info.Sites...),
				ClientSite:    info.ClientSite,
				SitesLastScan: info.SitesLastScan,
			}
		}
		return domainInfo{}
	}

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
	if h.domainObj != nil {
		return
	}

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

	if h.domainObj != nil {
		entries := h.domainObj.DCSnapshot(domain)
		if len(entries) == 0 {
			return nil
		}
		result := make([]dcInfo, 0, len(entries))
		for _, entry := range entries {
			result = append(result, dcInfo{Name: entry.Name, IP: entry.IP})
		}
		return result
	}

	if h.dcLookupOverride != nil {
		return h.dcLookupOverride(domain)
	}

	return h.lookupDomainDCs(domain)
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

		dcMap[strings.ToLower(name)] = dcInfo{Name: name, IP: ip.String()}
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

func (h *Handler) getTrustDomainsFromCache() []ldapclient.TrustedDomainInfo {
	if h.domainObj != nil {
		return h.domainObj.TrustedDomainsSnapshot()
	}
	return nil
}

// Stop signals the background scanner to stop
func (h *Handler) Stop() {
	select {
	case h.domainInfoStopChan <- struct{}{}:
	default:
	}
}
