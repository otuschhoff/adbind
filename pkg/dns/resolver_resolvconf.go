package dns

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
)

const defaultResolvConfPath = "/etc/resolv.conf"

var (
	resolvConfMu            sync.Mutex
	resolverServiceRunning  bool
	localResolvConfFilePath = defaultResolvConfPath
)

func setResolverServiceRunning(running bool) {
	resolvConfMu.Lock()
	resolverServiceRunning = running
	resolvConfMu.Unlock()
}

// SyncLocalResolvConfForResolver updates /etc/resolv.conf when the local DNS service is active.
// It prepends localhost as nameserver and updates search domains with primary first, then trusted domains.
func SyncLocalResolvConfForResolver(primaryDomain string) error {
	primary := normalizeResolvDomain(primaryDomain)
	if primary == "" {
		return fmt.Errorf("primary domain is required")
	}

	resolvConfMu.Lock()
	defer resolvConfMu.Unlock()

	if !resolverServiceRunning {
		return fmt.Errorf("dns resolver service is not running")
	}

	originalContent, err := os.ReadFile(localResolvConfFilePath)
	if err != nil {
		return fmt.Errorf("failed to read %s: %w", localResolvConfFilePath, err)
	}

	nameservers, searchDomains, passthrough := parseResolvConf(string(originalContent))
	updatedNameservers := prependProxyNameserver(nameservers)
	updatedSearch := buildOrderedSearchDomains(primary, searchDomains)

	newContent := renderResolvConf(passthrough, updatedNameservers, updatedSearch)
	if err := os.WriteFile(localResolvConfFilePath, []byte(newContent), 0644); err != nil {
		return fmt.Errorf("failed to write %s: %w", localResolvConfFilePath, err)
	}

	return nil
}

func parseResolvConf(content string) (nameservers []string, searchDomains []string, passthrough []string) {
	seenNS := make(map[string]struct{})
	seenSearch := make(map[string]struct{})

	lines := strings.Split(content, "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			passthrough = append(passthrough, line)
			continue
		}
		if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			passthrough = append(passthrough, line)
			continue
		}

		fields := strings.Fields(trimmed)
		if len(fields) == 0 {
			passthrough = append(passthrough, line)
			continue
		}

		switch fields[0] {
		case "nameserver":
			if len(fields) < 2 {
				continue
			}
			ns := strings.TrimSpace(fields[1])
			if ns == "" {
				continue
			}
			key := strings.ToLower(ns)
			if _, ok := seenNS[key]; ok {
				continue
			}
			seenNS[key] = struct{}{}
			nameservers = append(nameservers, ns)

		case "search":
			for _, domain := range fields[1:] {
				normalized := normalizeResolvDomain(domain)
				if normalized == "" {
					continue
				}
				if _, ok := seenSearch[normalized]; ok {
					continue
				}
				seenSearch[normalized] = struct{}{}
				searchDomains = append(searchDomains, normalized)
			}

		case "domain":
			if len(fields) < 2 {
				continue
			}
			normalized := normalizeResolvDomain(fields[1])
			if normalized == "" {
				continue
			}
			if _, ok := seenSearch[normalized]; ok {
				continue
			}
			seenSearch[normalized] = struct{}{}
			searchDomains = append(searchDomains, normalized)

		default:
			passthrough = append(passthrough, line)
		}
	}

	return nameservers, searchDomains, passthrough
}

func prependProxyNameserver(existing []string) []string {
	result := make([]string, 0, len(existing)+1)
	result = append(result, "0")

	seen := map[string]struct{}{"0": {}}
	for _, ns := range existing {
		key := strings.ToLower(strings.TrimSpace(ns))
		if key == "" {
			continue
		}
		if key == "localhost" || key == "127.0.0.1" || key == "::1" {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, ns)
	}

	return result
}

func buildOrderedSearchDomains(primary string, existing []string) []string {
	result := []string{primary}
	seen := map[string]struct{}{primary: {}}

	trustedSet := make(map[string]struct{})
	for domain, servers := range GetAllDomainDNSServers() {
		normalized := normalizeResolvDomain(domain)
		if normalized == "" || normalized == primary || len(servers) == 0 {
			continue
		}
		trustedSet[normalized] = struct{}{}
	}

	trusted := make([]string, 0, len(trustedSet))
	for domain := range trustedSet {
		trusted = append(trusted, domain)
	}
	sort.Strings(trusted)

	for _, domain := range trusted {
		if _, ok := seen[domain]; ok {
			continue
		}
		seen[domain] = struct{}{}
		result = append(result, domain)
	}

	for _, domain := range existing {
		normalized := normalizeResolvDomain(domain)
		if normalized == "" {
			continue
		}
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		result = append(result, normalized)
	}

	return result
}

func renderResolvConf(passthrough, nameservers, searchDomains []string) string {
	b := &strings.Builder{}
	if len(passthrough) > 0 {
		for _, line := range passthrough {
			b.WriteString(line)
			b.WriteString("\n")
		}
	}

	for _, ns := range nameservers {
		b.WriteString("nameserver ")
		b.WriteString(ns)
		b.WriteString("\n")
	}

	if len(searchDomains) > 0 {
		b.WriteString("search ")
		b.WriteString(strings.Join(searchDomains, " "))
		b.WriteString("\n")
	}

	return b.String()
}

func normalizeResolvDomain(domain string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
}

// RemoveProxyNameserverFromResolvConf removes "nameserver 0" entries from /etc/resolv.conf.
// This is best-effort cleanup for shutdown; it preserves all other lines and ordering.
func RemoveProxyNameserverFromResolvConf() error {
	resolvConfMu.Lock()
	defer resolvConfMu.Unlock()

	content, err := os.ReadFile(localResolvConfFilePath)
	if err != nil {
		return fmt.Errorf("failed to read %s: %w", localResolvConfFilePath, err)
	}

	updated, changed := removeProxyNameserverFromContent(string(content))
	if !changed {
		return nil
	}

	if err := os.WriteFile(localResolvConfFilePath, []byte(updated), 0644); err != nil {
		return fmt.Errorf("failed to write %s: %w", localResolvConfFilePath, err)
	}
	return nil
}

func removeProxyNameserverFromContent(content string) (string, bool) {
	lines := strings.Split(content, "\n")
	changed := false
	kept := make([]string, 0, len(lines))

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		fields := strings.Fields(trimmed)
		if len(fields) >= 2 && fields[0] == "nameserver" && fields[1] == "0" {
			changed = true
			continue
		}
		kept = append(kept, line)
	}

	return strings.Join(kept, "\n"), changed
}
