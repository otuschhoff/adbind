package handlers

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapclient"
)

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

func (h *Handler) getDomainInfoSnapshot(domainKey string) domainInfo {
	if h.domainObj != nil {
		if info, ok := h.domainObj.DomainInfoSnapshot(domainKey); ok {
			return info
		}

		key := normalizeDomainKey(domainKey)
		if key == "" {
			return domainInfo{}
		}

		joined := key == normalizeDomainKey(h.dnsDomain)
		info := domainInfo{}
		if joined {
			if guid, err := h.domainObj.GetDomainGUID(); err == nil && guid != "" {
				info.GUID = guid
				info.GUIDFetched = true
			}
			if forest, err := h.domainObj.GetForestName(); err == nil && forest != "" {
				info.Forest = forest
				info.ForestFetched = true
			}
			if sites, err := h.domainObj.ListSites(); err == nil && len(sites) > 0 {
				info.Sites = sites
				info.SitesLastScan = time.Now().UTC()
			}
		} else {
			if guid, err := h.domainObj.GetTrustedDomainGUID(key); err == nil && guid != "" {
				info.GUID = guid
				info.GUIDFetched = true
			}
			if sites, err := h.domainObj.GetTrustedDomainSites(key); err == nil && len(sites) > 0 {
				info.Sites = sites
				info.SitesLastScan = time.Now().UTC()
			}
			if forest, err := h.domainObj.GetForestName(); err == nil && forest != "" {
				if strings.HasSuffix(strings.ToLower(key), strings.ToLower(forest)) {
					info.Forest = forest
				} else {
					info.Forest = key
				}
				info.ForestFetched = true
			}
		}
		return info
	}

	if h.domainInfoOverride != nil {
		if info, ok := h.domainInfoOverride(domainKey); ok {
			return info
		}
	}

	if h.adClient == nil {
		return domainInfo{}
	}

	key := normalizeDomainKey(domainKey)
	if key == "" {
		return domainInfo{}
	}

	joined := key == normalizeDomainKey(h.dnsDomain)
	info := domainInfo{}
	if joined {
		if guid, err := h.adClient.GetDomainGUID(key); err == nil && guid != "" {
			info.GUID = guid
			info.GUIDFetched = true
		}
		if forest, err := h.adClient.GetForestName(); err == nil && forest != "" {
			info.Forest = forest
			info.ForestFetched = true
		}
		if sites, err := h.adClient.ListSites(); err == nil && len(sites) > 0 {
			info.Sites = sites
			info.SitesLastScan = time.Now().UTC()
		}
	} else {
		if guid, err := h.adClient.GetTrustedDomainGUID(key); err == nil && guid != "" {
			info.GUID = guid
			info.GUIDFetched = true
		}
		if sites, err := h.adClient.GetTrustedDomainSites(key); err == nil && len(sites) > 0 {
			info.Sites = sites
			info.SitesLastScan = time.Now().UTC()
		}
		if forest, err := h.adClient.GetForestName(); err == nil && forest != "" {
			if strings.HasSuffix(strings.ToLower(key), strings.ToLower(forest)) {
				info.Forest = forest
			} else {
				info.Forest = key
			}
			info.ForestFetched = true
		}
	}
	return info
}
