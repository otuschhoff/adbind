package handlers

import (
	"strings"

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

	if h.domainObj == nil {
		return nil
	}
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

func (h *Handler) getTrustDomainsFromCache() []ldapclient.TrustedDomainInfo {
	if h.domainObj != nil {
		return h.domainObj.TrustedDomainsSnapshot()
	}
	return nil
}

func (h *Handler) getDomainInfoSnapshot(domainKey string) domainInfo {
	if h.domainObj != nil {
		return h.domainObj.GetDomainInfo(domainKey)
	}
	return domainInfo{}
}
