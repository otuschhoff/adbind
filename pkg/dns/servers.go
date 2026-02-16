package dns

import (
	"bufio"
	"os"
	"strings"
	"sync"
)

var (
	dnsServerMu       sync.RWMutex
	defaultDNSServers []string
	domainDNSServers  = make(map[string][]string)
	primaryDNSDomain  string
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

// SetDomainDNSServers sets DNS servers for a specific domain.
func SetDomainDNSServers(domain string, servers []string) {
	if domain == "" || len(servers) == 0 {
		return
	}
	unique := []string{}
	seen := make(map[string]struct{})
	for _, server := range servers {
		if server == "" {
			continue
		}
		if _, ok := seen[server]; ok {
			continue
		}
		seen[server] = struct{}{}
		unique = append(unique, server)
	}
	if len(unique) == 0 {
		return
	}
	dnsServerMu.Lock()
	domainDNSServers[strings.ToLower(domain)] = unique
	dnsServerMu.Unlock()
}

// GetDomainDNSServers returns the DNS servers configured for a specific domain.
func GetDomainDNSServers(domain string) []string {
	dnsServerMu.RLock()
	defer dnsServerMu.RUnlock()
	if domain == "" {
		return nil
	}
	servers, ok := domainDNSServers[strings.ToLower(domain)]
	if !ok {
		return nil
	}
	result := make([]string, len(servers))
	copy(result, servers)
	return result
}

// GetAllDomainDNSServers returns all configured domain-to-servers mappings.
func GetAllDomainDNSServers() map[string][]string {
	dnsServerMu.RLock()
	defer dnsServerMu.RUnlock()
	result := make(map[string][]string)
	for k, v := range domainDNSServers {
		servers := make([]string, len(v))
		copy(servers, v)
		result[k] = servers
	}
	return result
}

// ClearDomainDNSServers clears all domain-specific DNS server mappings.
func ClearDomainDNSServers() {
	dnsServerMu.Lock()
	domainDNSServers = make(map[string][]string)
	dnsServerMu.Unlock()
}
