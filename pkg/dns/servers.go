package dns

import (
	"bufio"
	"os"
	"sort"
	"strings"
	"sync"
)

type DCRouterDNSProvider interface {
	Domains() []string
	DNSServers(domain string) []string
}

// TopologyDNSProvider exposes domain->DNS server snapshots to dns lookup planning.
type TopologyDNSProvider interface {
	Domains() []string
	DNSServers(domain string) []string
}

type DNSHealthProvider interface {
	BeginDNSAttempt(query, server string) (func(error), bool)
}

func beginDNSAttempt(query, server string) (func(error), bool) {
	if provider, ok := getTopologyDNSProvider().(DNSHealthProvider); ok {
		return provider.BeginDNSAttempt(query, server)
	}
	return func(error) {}, true
}

var (
	dnsServerMu         sync.RWMutex
	defaultDNSServers   []string
	primaryDNSDomain    string
	defaultLookupDomain string
	topologyProvider    TopologyDNSProvider
)

func init() {
	defaultDNSServers = LoadOSDNSServers()
}

// LoadOSDNSServers reads OS resolver configuration and returns nameserver IPs.
func LoadOSDNSServers() []string {
	file, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	defer file.Close()

	servers := []string{}
	seen := make(map[string]struct{})
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			addr := fields[1]
			if _, ok := seen[addr]; ok {
				continue
			}
			seen[addr] = struct{}{}
			servers = append(servers, addr)
		}
	}
	return servers
}

// DefaultDNSServers returns the configured OS DNS servers.
func DefaultDNSServers() []string {
	dnsServerMu.RLock()
	defer dnsServerMu.RUnlock()
	servers := make([]string, 0, len(defaultDNSServers))
	servers = append(servers, defaultDNSServers...)
	return servers
}

func SetTopologyDNSProvider(provider TopologyDNSProvider) {
	dnsServerMu.Lock()
	topologyProvider = provider
	dnsServerMu.Unlock()
}

func getTopologyDNSProvider() TopologyDNSProvider {
	dnsServerMu.RLock()
	provider := topologyProvider
	dnsServerMu.RUnlock()
	return provider
}

// SetDCRouterDNSProvider is a compatibility alias for SetTopologyDNSProvider.
func SetDCRouterDNSProvider(provider DCRouterDNSProvider) {
	SetTopologyDNSProvider(provider)
}

// getDCRouterDNSProvider is a compatibility alias for getTopologyDNSProvider.
func getDCRouterDNSProvider() DCRouterDNSProvider {
	provider := getTopologyDNSProvider()
	if provider == nil {
		return nil
	}
	return provider
}

// SetPrimaryDNSDomain sets the primary DNS domain used for PTR lookups.
func SetPrimaryDNSDomain(domain string) {
	dnsServerMu.Lock()
	primaryDNSDomain = strings.ToLower(domain)
	dnsServerMu.Unlock()
}

// GetPrimaryDNSDomain returns the primary DNS domain.
func GetPrimaryDNSDomain() string {
	dnsServerMu.RLock()
	defer dnsServerMu.RUnlock()
	return primaryDNSDomain
}

// SetDefaultLookupDomain sets a default domain for lookups without a domain match.
func SetDefaultLookupDomain(domain string) {
	dnsServerMu.Lock()
	defaultLookupDomain = strings.TrimSuffix(strings.ToLower(domain), ".")
	dnsServerMu.Unlock()
}

// GetDefaultLookupDomain returns the default lookup domain.
func GetDefaultLookupDomain() string {
	dnsServerMu.RLock()
	defer dnsServerMu.RUnlock()
	return defaultLookupDomain
}

// SetDomainDNSServers sets DNS servers for a specific domain.
func SetDomainDNSServers(domain string, servers []string) {
	// Deprecated: DNS servers are sourced dynamically from DCRouter.
	// This method is retained for API compatibility only.
	_, _ = domain, servers
}

// GetDomainDNSServers returns the DNS servers configured for a specific domain.
func GetDomainDNSServers(domain string) []string {
	if domain == "" {
		return nil
	}
	provider := getTopologyDNSProvider()
	if provider == nil {
		return nil
	}
	servers := provider.DNSServers(strings.TrimSuffix(strings.ToLower(domain), "."))
	result := make([]string, len(servers))
	copy(result, servers)
	return result
}

// GetAllDomainDNSServers returns all configured domain-to-servers mappings.
func GetAllDomainDNSServers() map[string][]string {
	provider := getTopologyDNSProvider()
	if provider == nil {
		return map[string][]string{}
	}
	result := make(map[string][]string)
	domains := provider.Domains()
	sort.Strings(domains)
	for _, domain := range domains {
		servers := provider.DNSServers(domain)
		if len(servers) == 0 {
			continue
		}
		copied := make([]string, len(servers))
		copy(copied, servers)
		result[domain] = copied
	}
	return result
}

// ClearDomainDNSServers clears all domain-specific DNS server mappings.
func ClearDomainDNSServers() {
	// Deprecated: DNS servers are sourced dynamically from DCRouter.
}
