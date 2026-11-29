package dns

import (
	"sort"
	"strings"
	"sync"
)

// DCRouterDNSProvider exposes the domain DNS topology required by the legacy router integration.
type DCRouterDNSProvider interface {
	Domains() []string
	DNSServers(domain string) []string
}

// TopologyDNSProvider exposes domain->DNS server snapshots to dns lookup planning.
type TopologyDNSProvider interface {
	Domains() []string
	DNSServers(domain string) []string
}

// DNSHealthProvider can record the outcome and admission of DNS lookup attempts.
type DNSHealthProvider interface {
	BeginDNSAttempt(query, server string) (func(error), bool)
}

func beginDNSAttempt(query, server string) (func(error), bool) {
	if provider, ok := snapshotTopology().provider.(DNSHealthProvider); ok {
		return provider.BeginDNSAttempt(query, server)
	}
	return func(error) {}, true
}

type dnsServerState struct {
	mu                  sync.RWMutex
	defaultDNSServers   []string
	primaryDNSDomain    string
	defaultLookupDomain string
	topologyProvider    TopologyDNSProvider
}

var dnsServers = dnsServerState{defaultDNSServers: LoadOSDNSServers()}

// LoadOSDNSServers reads the platform resolver configuration.
func LoadOSDNSServers() []string {
	return loadOSDNSServers()
}

// DefaultDNSServers returns the configured OS DNS servers.
func DefaultDNSServers() []string {
	dnsServers.mu.RLock()
	defer dnsServers.mu.RUnlock()
	servers := make([]string, 0, len(dnsServers.defaultDNSServers))
	servers = append(servers, dnsServers.defaultDNSServers...)
	return servers
}

// SetTopologyDNSProvider replaces the domain DNS topology and health provider used for lookup planning.
func SetTopologyDNSProvider(provider TopologyDNSProvider) {
	dnsServers.mu.Lock()
	dnsServers.topologyProvider = provider
	dnsServers.mu.Unlock()
}

type topologySnapshot struct {
	provider      TopologyDNSProvider
	primaryDomain string
	lookupDomain  string
}

func snapshotTopology() topologySnapshot {
	dnsServers.mu.RLock()
	defer dnsServers.mu.RUnlock()
	return topologySnapshot{
		provider:      dnsServers.topologyProvider,
		primaryDomain: dnsServers.primaryDNSDomain,
		lookupDomain:  dnsServers.defaultLookupDomain,
	}
}

// SetDCRouterDNSProvider is a compatibility alias for SetTopologyDNSProvider.
func SetDCRouterDNSProvider(provider DCRouterDNSProvider) {
	SetTopologyDNSProvider(provider)
}

// SetPrimaryDNSDomain sets the primary DNS domain used for PTR lookups.
func SetPrimaryDNSDomain(domain string) {
	dnsServers.mu.Lock()
	dnsServers.primaryDNSDomain = strings.ToLower(domain)
	dnsServers.mu.Unlock()
}

// GetPrimaryDNSDomain returns the primary DNS domain.
func GetPrimaryDNSDomain() string {
	dnsServers.mu.RLock()
	defer dnsServers.mu.RUnlock()
	return dnsServers.primaryDNSDomain
}

// SetDefaultLookupDomain sets a default domain for lookups without a domain match.
func SetDefaultLookupDomain(domain string) {
	dnsServers.mu.Lock()
	dnsServers.defaultLookupDomain = strings.TrimSuffix(strings.ToLower(domain), ".")
	dnsServers.mu.Unlock()
}

// GetDefaultLookupDomain returns the default lookup domain.
func GetDefaultLookupDomain() string {
	dnsServers.mu.RLock()
	defer dnsServers.mu.RUnlock()
	return dnsServers.defaultLookupDomain
}

// SetDomainDNSServers sets DNS servers for a specific domain.
func SetDomainDNSServers(domain string, servers []string) {
	// Deprecated: DNS servers are sourced dynamically from DCRouter.
	// This method is retained for API compatibility only.
	_, _ = domain, servers
}

// GetDomainDNSServers returns the DNS servers configured for a specific domain.
func GetDomainDNSServers(domain string) []string {
	return snapshotTopology().domainServers(domain)
}

func (s topologySnapshot) domainServers(domain string) []string {
	if domain == "" || s.provider == nil {
		return nil
	}
	servers := s.provider.DNSServers(strings.TrimSuffix(strings.ToLower(domain), "."))
	result := make([]string, len(servers))
	copy(result, servers)
	return result
}

// GetAllDomainDNSServers returns all configured domain-to-servers mappings.
func GetAllDomainDNSServers() map[string][]string {
	return snapshotTopology().allDomainServers()
}

func (s topologySnapshot) allDomainServers() map[string][]string {
	provider := s.provider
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
