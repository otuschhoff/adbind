package dns

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

type staticDNSProvider struct {
	domains map[string][]string
}

func (p *staticDNSProvider) Domains() []string {
	result := make([]string, 0, len(p.domains))
	for domain := range p.domains {
		result = append(result, domain)
	}
	return result
}

func (p *staticDNSProvider) DNSServers(domain string) []string {
	servers := p.domains[normalizeDomainKey(domain)]
	result := make([]string, len(servers))
	copy(result, servers)
	return result
}

// TestMemoryCache_PositiveHit tests positive cache hits.
func TestMemoryCache_PositiveHit(t *testing.T) {
	cache := NewMemoryCache(1 * time.Hour)

	servers := []*net.SRV{
		{Target: "dc1.example.com", Port: 389},
		{Target: "dc2.example.com", Port: 389},
	}
	cache.Set("_ldap._tcp.dc._msdcs.example.com", servers, 1*time.Hour)

	records, isNegative, isExpired := cache.Get("_ldap._tcp.dc._msdcs.example.com")
	if isExpired || isNegative {
		t.Fatal("expected positive cache hit")
	}
	if len(records) != 2 {
		t.Fatalf("expected 2 records, got %d", len(records))
	}
}

// TestMemoryCache_NegativeHit tests negative cache hits.
func TestMemoryCache_NegativeHit(t *testing.T) {
	cache := NewMemoryCache(1 * time.Hour)

	cache.SetNegative("_ldap._tcp.dc._msdcs.invalid.com", 1*time.Hour)

	records, isNegative, isExpired := cache.Get("_ldap._tcp.dc._msdcs.invalid.com")
	if isExpired {
		t.Fatal("expected cache entry to be valid")
	}
	if !isNegative {
		t.Fatal("expected negative cache hit")
	}
	if records != nil {
		t.Fatal("expected nil records for negative hit")
	}
}

// TestMemoryCache_Expiry tests cache expiration.
func TestMemoryCache_Expiry(t *testing.T) {
	cache := NewMemoryCache(1 * time.Hour)

	servers := []*net.SRV{{Target: "dc1.example.com", Port: 389}}
	cache.Set("test", servers, 100*time.Millisecond)

	// Immediate check should hit
	records, _, isExpired := cache.Get("test")
	if isExpired || records == nil {
		t.Fatal("expected valid cache hit")
	}

	// Wait for expiry
	time.Sleep(150 * time.Millisecond)

	records, _, isExpired = cache.Get("test")
	if !isExpired {
		t.Fatal("expected cache to be expired")
	}
}

// TestMemoryCache_Remove tests cache removal.
func TestMemoryCache_Remove(t *testing.T) {
	cache := NewMemoryCache(1 * time.Hour)

	servers := []*net.SRV{{Target: "dc1.example.com", Port: 389}}
	cache.Set("test", servers, 1*time.Hour)

	cache.Remove("test")

	records, _, _ := cache.Get("test")
	if records != nil {
		t.Fatal("expected cache entry to be removed")
	}
}

// TestMemoryCache_Clear tests clearing all cache entries.
func TestMemoryCache_Clear(t *testing.T) {
	cache := NewMemoryCache(1 * time.Hour)

	servers := []*net.SRV{{Target: "dc1.example.com", Port: 389}}
	cache.Set("test1", servers, 1*time.Hour)
	cache.Set("test2", servers, 1*time.Hour)

	cache.Clear()

	if r, _, _ := cache.Get("test1"); r != nil {
		t.Fatal("expected cache to be cleared")
	}
	if r, _, _ := cache.Get("test2"); r != nil {
		t.Fatal("expected cache to be cleared")
	}
}

// TestMemoryHostCache_PositiveHit tests positive host cache hits.
func TestMemoryHostCache_PositiveHit(t *testing.T) {
	cache := NewMemoryHostCache(1 * time.Hour)

	addresses := []string{"192.168.1.1", "192.168.1.2"}
	cache.Set("dc1.example.com", addresses, 1*time.Hour)

	addrs, isNegative, isExpired := cache.Get("dc1.example.com")
	if isExpired || isNegative {
		t.Fatal("expected positive cache hit")
	}
	if len(addrs) != 2 {
		t.Fatalf("expected 2 addresses, got %d", len(addrs))
	}
}

// TestMemoryHostCache_NegativeHit tests negative host cache hits.
func TestMemoryHostCache_NegativeHit(t *testing.T) {
	cache := NewMemoryHostCache(1 * time.Hour)

	cache.SetNegative("invalid.example.com", 1*time.Hour)

	addrs, isNegative, isExpired := cache.Get("invalid.example.com")
	if isExpired {
		t.Fatal("expected cache entry to be valid")
	}
	if !isNegative {
		t.Fatal("expected negative cache hit")
	}
	if addrs != nil {
		t.Fatal("expected nil addresses for negative hit")
	}
}

// TestServerTierManager_OSServers tests OS server management.
func TestServerTierManager_OSServers(t *testing.T) {
	tm := NewServerTierManager(20 * time.Millisecond)

	osServers := []string{"8.8.8.8", "8.8.4.4"}
	tm.SetOSServers(osServers)

	if len(tm.OSServers()) != 2 {
		t.Fatalf("expected 2 OS servers, got %d", len(tm.OSServers()))
	}
}

// TestServerTierManager_DomainServers tests domain server management.
func TestServerTierManager_DomainServers(t *testing.T) {
	tm := NewServerTierManager(20 * time.Millisecond)

	domain := "example.com"
	servers := []string{"192.168.1.10", "192.168.1.11"}
	tm.SetDomainServers(domain, servers)

	retrieved := tm.DomainServers(domain)
	if len(retrieved) != 2 {
		t.Fatalf("expected 2 domain servers, got %d", len(retrieved))
	}
}

// TestServerTierManager_LookupPlan_NoSite tests lookup plan without site preference.
func TestServerTierManager_LookupPlan_NoSite(t *testing.T) {
	tm := NewServerTierManager(20 * time.Millisecond)

	osServers := []string{"8.8.8.8"}
	domainServers := []string{"192.168.1.10", "192.168.1.11"}

	tm.SetOSServers(osServers)
	tm.SetDomainServers("example.com", domainServers)

	preferred, fallback := tm.LookupPlan("example.com")

	if len(preferred) != 2 {
		t.Fatalf("expected 2 preferred servers, got %d", len(preferred))
	}
	if len(fallback) != 0 {
		t.Fatalf("expected 0 fallback servers, got %d", len(fallback))
	}
}

// TestServerTierManager_LookupPlan_WithSite tests lookup plan remains domain-wide even with site preference set.
func TestServerTierManager_LookupPlan_WithSite(t *testing.T) {
	tm := NewServerTierManager(20 * time.Millisecond)

	osServers := []string{"8.8.8.8"}
	domainServers := []string{"192.168.1.10", "192.168.1.11"}
	siteServers := []string{"192.168.1.5"}

	tm.SetOSServers(osServers)
	tm.SetDomainServers("example.com", domainServers)
	tm.SetSiteServers("example.com", "SITE-A", siteServers)
	tm.SetSitePreference("example.com", "SITE-A")

	preferred, fallback := tm.LookupPlan("example.com")

	if len(preferred) != 2 || preferred[0] != "192.168.1.10" || preferred[1] != "192.168.1.11" {
		t.Fatalf("expected domain servers as preferred, got %v", preferred)
	}
	if len(fallback) != 0 {
		t.Fatalf("expected 0 fallback servers, got %d", len(fallback))
	}
}

// TestServerTierManager_SetSitePreference tests setting site preference.
func TestServerTierManager_SetSitePreference(t *testing.T) {
	tm := NewServerTierManager(20 * time.Millisecond)

	err := tm.SetSitePreference("example.com", "SITE-A")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestResolver_CacheIntegration tests resolver cache integration.
func TestResolver_CacheIntegration(t *testing.T) {
	cache := NewMemoryCache(1 * time.Hour)
	hostCache := NewMemoryHostCache(1 * time.Hour)
	tiers := NewServerTierManager(20 * time.Millisecond)

	cfg := &Config{
		NegativeTTL:    1 * time.Hour,
		FallbackWaitMs: 20,
		DebugCache:     false,
		DebugLookups:   false,
	}
	resolver := NewResolver(cache, hostCache, tiers, cfg)

	// First lookup should miss cache
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// This will fail because no servers are configured, but tests the flow
	_, _, err := resolver.LookupSRV(ctx, "_ldap._tcp.dc._msdcs.example.com")
	if err == nil {
		t.Logf("expected error (no servers configured), but got success")
	}
}

func TestNormalizeDNSServerEndpoint(t *testing.T) {
	tests := []struct {
		name     string
		server   string
		expected string
	}{
		{name: "ipv4 no port", server: "192.168.1.10", expected: "192.168.1.10:53"},
		{name: "ipv4 with port", server: "192.168.1.10:1053", expected: "192.168.1.10:1053"},
		{name: "ipv6 no port", server: "2001:db8::53", expected: "[2001:db8::53]:53"},
		{name: "ipv6 bracket no port", server: "[2001:db8::53]", expected: "[2001:db8::53]:53"},
		{name: "ipv6 with port", server: "[2001:db8::53]:1053", expected: "[2001:db8::53]:1053"},
		{name: "hostname no port", server: "dns.example.com", expected: "dns.example.com:53"},
		{name: "hostname with port", server: "dns.example.com:2053", expected: "dns.example.com:2053"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := normalizeDNSServerEndpoint(tc.server, "53")
			if got != tc.expected {
				t.Fatalf("normalizeDNSServerEndpoint(%q): expected %q, got %q", tc.server, tc.expected, got)
			}
		})
	}
}

func TestFilterDialableDNSServers_NoIPv6Interfaces(t *testing.T) {
	origDetector := hasIPv6InterfacesFunc
	origOnce := ipv6DetectOnce
	origCached := hasIPv6Cached
	defer func() {
		hasIPv6InterfacesFunc = origDetector
		ipv6DetectOnce = origOnce
		hasIPv6Cached = origCached
	}()

	hasIPv6InterfacesFunc = func() bool { return false }
	ipv6DetectOnce = sync.Once{}
	hasIPv6Cached = false

	servers := []string{"192.168.1.10", "2001:db8::53", "[2001:db8::54]:53", "dns.example.com"}
	filtered := filterDialableDNSServers(servers)

	if len(filtered) != 2 {
		t.Fatalf("expected 2 dialable servers when IPv6 unavailable, got %v", filtered)
	}
	if filtered[0] != "192.168.1.10" || filtered[1] != "dns.example.com" {
		t.Fatalf("unexpected filtered servers: %v", filtered)
	}
}

func TestFilterDialableDNSServers_WithIPv6Interfaces(t *testing.T) {
	origDetector := hasIPv6InterfacesFunc
	origOnce := ipv6DetectOnce
	origCached := hasIPv6Cached
	defer func() {
		hasIPv6InterfacesFunc = origDetector
		ipv6DetectOnce = origOnce
		hasIPv6Cached = origCached
	}()

	hasIPv6InterfacesFunc = func() bool { return true }
	ipv6DetectOnce = sync.Once{}
	hasIPv6Cached = false

	servers := []string{"192.168.1.10", "2001:db8::53", "[2001:db8::54]:53", "dns.example.com"}
	filtered := filterDialableDNSServers(servers)

	if len(filtered) != 4 {
		t.Fatalf("expected all servers dialable when IPv6 available, got %v", filtered)
	}
}

// TestRemoveServers tests the removeServers helper function.
func TestRemoveServers(t *testing.T) {
	source := []string{"dc1.example.com", "dc2.example.com", "dc3.example.com"}
	remove := []string{"dc2.example.com"}

	result := removeServers(source, remove)

	if len(result) != 2 {
		t.Fatalf("expected 2 servers, got %d", len(result))
	}

	// Verify dc2 was removed
	for _, s := range result {
		if s == "dc2.example.com" {
			t.Fatal("dc2 should have been removed")
		}
	}
}

// TestRemoveServers_EmptyRemove tests removeServers with empty remove list.
func TestRemoveServers_EmptyRemove(t *testing.T) {
	source := []string{"dc1.example.com", "dc2.example.com"}
	remove := []string{}

	result := removeServers(source, remove)

	if len(result) != 2 {
		t.Fatalf("expected 2 servers, got %d", len(result))
	}
}

// TestRemoveServers_CaseInsensitive tests that removeServers is case-insensitive.
func TestRemoveServers_CaseInsensitive(t *testing.T) {
	source := []string{"DC1.example.com", "dc2.example.com"}
	remove := []string{"dc1.example.com"}

	result := removeServers(source, remove)

	if len(result) != 1 {
		t.Fatalf("expected 1 server after case-insensitive removal, got %d", len(result))
	}
}

// BenchmarkMemoryCache_Get benchmarks cache get operations.
func BenchmarkMemoryCache_Get(b *testing.B) {
	cache := NewMemoryCache(1 * time.Hour)
	servers := []*net.SRV{{Target: "dc1.example.com", Port: 389}}
	cache.Set("test", servers, 1*time.Hour)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cache.Get("test")
	}
}

// BenchmarkMemoryCache_Set benchmarks cache set operations.
func BenchmarkMemoryCache_Set(b *testing.B) {
	cache := NewMemoryCache(1 * time.Hour)
	servers := []*net.SRV{{Target: "dc1.example.com", Port: 389}}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cache.Set("test", servers, 1*time.Hour)
	}
}

// BenchmarkServerTierManager_LookupPlan benchmarks lookup plan generation.
func BenchmarkServerTierManager_LookupPlan(b *testing.B) {
	tm := NewServerTierManager(20 * time.Millisecond)
	tm.SetOSServers([]string{"8.8.8.8"})
	tm.SetDomainServers("example.com", []string{"192.168.1.10", "192.168.1.11"})
	tm.SetSiteServers("example.com", "SITE-A", []string{"192.168.1.5"})
	tm.SetSitePreference("example.com", "SITE-A")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tm.LookupPlan("example.com")
	}
}

// TestServerTierManager_SiteServers tests site server retrieval.
func TestServerTierManager_SiteServers(t *testing.T) {
	tm := NewServerTierManager(20 * time.Millisecond)

	domain := "example.com"
	site := "SITE-A"
	servers := []string{"192.168.1.5", "192.168.1.6"}

	tm.SetSiteServers(domain, site, servers)

	retrieved := tm.SiteServers(domain, site)
	if len(retrieved) != 2 {
		t.Fatalf("expected 2 site servers, got %d", len(retrieved))
	}

	// Test non-existent site
	empty := tm.SiteServers(domain, "NON-EXISTENT")
	if len(empty) != 0 {
		t.Fatalf("expected 0 servers for non-existent site, got %d", len(empty))
	}
}

// TestServerTierManager_LookupPlan_SitePreferenceNonExistent tests lookup plan with non-existent site.
func TestServerTierManager_LookupPlan_SitePreferenceNonExistent(t *testing.T) {
	tm := NewServerTierManager(20 * time.Millisecond)

	osServers := []string{"8.8.8.8"}
	domainServers := []string{"192.168.1.10", "192.168.1.11"}

	tm.SetOSServers(osServers)
	tm.SetDomainServers("example.com", domainServers)
	// Set preference to non-existent site
	tm.SetSitePreference("example.com", "NON-EXISTENT")

	preferred, _ := tm.LookupPlan("example.com")

	// Should fall back to domain servers since site doesn't exist
	if len(preferred) != 2 {
		t.Fatalf("expected 2 preferred servers (domain), got %d", len(preferred))
	}
}

// TestMemoryHostCache_Clear tests clearing host cache entries.
func TestMemoryHostCache_Clear(t *testing.T) {
	cache := NewMemoryHostCache(1 * time.Hour)

	addresses := []string{"192.168.1.1", "192.168.1.2"}
	cache.Set("dc1.example.com", addresses, 1*time.Hour)
	cache.Set("dc2.example.com", addresses, 1*time.Hour)

	cache.Clear()

	if addrs, _, _ := cache.Get("dc1.example.com"); addrs != nil {
		t.Fatal("expected cache to be cleared")
	}
	if addrs, _, _ := cache.Get("dc2.example.com"); addrs != nil {
		t.Fatal("expected cache to be cleared")
	}
}

// TestMemoryHostCache_Remove tests removing specific host cache entries.
func TestMemoryHostCache_Remove(t *testing.T) {
	cache := NewMemoryHostCache(1 * time.Hour)

	addresses := []string{"192.168.1.1"}
	cache.Set("dc1.example.com", addresses, 1*time.Hour)

	cache.Remove("dc1.example.com")

	addrs, _, _ := cache.Get("dc1.example.com")
	if addrs != nil {
		t.Fatal("expected host cache entry to be removed")
	}
}

// TestServerTierManager_MultiDomain tests handling multiple domains.
func TestServerTierManager_MultiDomain(t *testing.T) {
	tm := NewServerTierManager(20 * time.Millisecond)

	tm.SetOSServers([]string{"8.8.8.8"})
	tm.SetDomainServers("example.com", []string{"192.168.1.10"})
	tm.SetDomainServers("other.com", []string{"192.168.2.10"})

	exampleServers := tm.DomainServers("example.com")
	if len(exampleServers) != 1 || exampleServers[0] != "192.168.1.10" {
		t.Fatal("expected example.com servers")
	}

	otherServers := tm.DomainServers("other.com")
	if len(otherServers) != 1 || otherServers[0] != "192.168.2.10" {
		t.Fatal("expected other.com servers")
	}
}

// TestResolver_DebugConfiguration tests resolver debug settings.
func TestResolver_DebugConfiguration(t *testing.T) {
	cache := NewMemoryCache(1 * time.Hour)
	hostCache := NewMemoryHostCache(1 * time.Hour)
	tiers := NewServerTierManager(20 * time.Millisecond)

	cfg := &Config{
		NegativeTTL:    1 * time.Hour,
		FallbackWaitMs: 20,
		DebugCache:     true,
		DebugLookups:   true,
		PrimaryDomain:  "example.com",
	}
	resolver := NewResolver(cache, hostCache, tiers, cfg)

	// Verify resolver is created with debug settings
	if resolver == nil {
		t.Fatal("expected resolver to be created")
	}
}

// TestResolver_ConfigWithPrimaryDomain tests resolver configuration with primary domain.
func TestResolver_ConfigWithPrimaryDomain(t *testing.T) {
	cache := NewMemoryCache(1 * time.Hour)
	hostCache := NewMemoryHostCache(1 * time.Hour)
	tiers := NewServerTierManager(20 * time.Millisecond)

	cfg := &Config{
		NegativeTTL:    1 * time.Hour,
		FallbackWaitMs: 20,
		DebugCache:     false,
		DebugLookups:   false,
		PrimaryDomain:  "example.com",
	}
	resolver := NewResolver(cache, hostCache, tiers, cfg)

	if resolver == nil {
		t.Fatal("expected resolver to be created with primary domain")
	}
}

// TestMemoryCache_Attributes tests cache attribute handling.
func TestMemoryCache_Attributes(t *testing.T) {
	cache := NewMemoryCache(1 * time.Hour)

	// Test setting and retrieving cache items
	servers := []*net.SRV{
		{Target: "dc1.example.com", Port: 389, Priority: 0, Weight: 100},
		{Target: "dc2.example.com", Port: 389, Priority: 0, Weight: 100},
	}
	cache.Set("_ldap._tcp.dc._msdcs.example.com", servers, 30*time.Minute)

	retrieved, negative, expired := cache.Get("_ldap._tcp.dc._msdcs.example.com")
	if expired || negative || len(retrieved) != 2 {
		t.Fatal("expected valid cache hit with 2 servers")
	}

	// Verify server details
	if retrieved[0].Target != "dc1.example.com" || retrieved[0].Port != 389 {
		t.Fatal("expected correct server attributes")
	}
}

// TestServerTierManager_RemoveServers_MultipleMatches tests removing multiple matching servers.
func TestServerTierManager_RemoveServers_MultipleMatches(t *testing.T) {
	source := []string{"dc1.example.com", "dc2.example.com", "dc3.example.com", "dc4.example.com"}
	remove := []string{"dc2.example.com", "dc4.example.com"}

	result := removeServers(source, remove)

	if len(result) != 2 {
		t.Fatalf("expected 2 servers after removal, got %d", len(result))
	}

	// Verify correct servers remain
	for _, s := range result {
		if s == "dc2.example.com" || s == "dc4.example.com" {
			t.Fatalf("server %s should have been removed", s)
		}
	}
}

// TestServerTierManager_LookupPlan_EmptyDomainServers tests lookup plan with empty domain servers.
func TestServerTierManager_LookupPlan_EmptyDomainServers(t *testing.T) {
	tm := NewServerTierManager(20 * time.Millisecond)

	osServers := []string{"8.8.8.8", "8.8.4.4"}
	tm.SetOSServers(osServers)

	// Query for domain with no servers set
	preferred, fallback := tm.LookupPlan("empty.com")

	// Should return OS servers directly as preferred.
	if len(preferred) != 2 {
		t.Fatalf("expected 2 preferred bootstrap servers, got %d", len(preferred))
	}
	if len(fallback) != 0 {
		t.Fatalf("expected 0 fallback servers, got %d", len(fallback))
	}
}

// TestMemoryCache_NegativeExpiry tests negative cache expiration.
func TestMemoryCache_NegativeExpiry(t *testing.T) {
	cache := NewMemoryCache(1 * time.Hour)

	cache.SetNegative("_invalid._tcp.dc._msdcs.test.com", 50*time.Millisecond)

	// Immediate check should hit
	_, isNegative, isExpired := cache.Get("_invalid._tcp.dc._msdcs.test.com")
	if isExpired || !isNegative {
		t.Fatal("expected valid negative cache hit")
	}

	// Wait for expiry
	time.Sleep(150 * time.Millisecond)

	_, isNegative, isExpired = cache.Get("_invalid._tcp.dc._msdcs.test.com")
	if !isExpired {
		t.Fatal("expected negative cache entry to expire")
	}
}

// TestResolver_GetServerTierManager tests accessing tier manager from resolver.
func TestResolver_GetServerTierManager(t *testing.T) {
	cache := NewMemoryCache(1 * time.Hour)
	hostCache := NewMemoryHostCache(1 * time.Hour)
	tiers := NewServerTierManager(20 * time.Millisecond)

	cfg := &Config{
		NegativeTTL:    1 * time.Hour,
		FallbackWaitMs: 20,
		DebugCache:     false,
		DebugLookups:   false,
	}
	resolver := NewResolver(cache, hostCache, tiers, cfg)

	// Test that we can get the tier manager back
	retrievedTiers := resolver.GetServerTierManager()
	if retrievedTiers == nil {
		t.Fatal("expected non-nil tier manager")
	}

	// Verify we can use the returned tier manager
	osServers := []string{"8.8.8.8"}
	retrievedTiers.SetOSServers(osServers)
	if len(retrievedTiers.OSServers()) != 1 {
		t.Fatal("expected tier manager to be functional")
	}
}

// BenchmarkMemoryHostCache_Get benchmarks host cache get operations.
func BenchmarkMemoryHostCache_Get(b *testing.B) {
	cache := NewMemoryHostCache(1 * time.Hour)
	addrs := []string{"192.168.1.1", "192.168.1.2"}
	cache.Set("dc.example.com", addrs, 1*time.Hour)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cache.Get("dc.example.com")
	}
}

// BenchmarkMemoryHostCache_Set benchmarks host cache set operations.
func BenchmarkMemoryHostCache_Set(b *testing.B) {
	cache := NewMemoryHostCache(1 * time.Hour)
	addrs := []string{"192.168.1.1", "192.168.1.2"}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cache.Set("dc.example.com", addrs, 1*time.Hour)
	}
}

// TestGetDNSServersForName tests DNS server selection by hostname.
func TestGetDNSServersForName(t *testing.T) {
	SetDCRouterDNSProvider(&staticDNSProvider{domains: map[string][]string{
		"example.com": {"192.168.1.10", "192.168.1.11"},
	}})
	defer SetDCRouterDNSProvider(nil)
	defer SetDefaultLookupDomain("")
	SetDefaultLookupDomain("example.com")

	servers := GetDNSServersForName("test.example.com")
	if len(servers) != 2 {
		t.Fatalf("expected 2 servers for test.example.com, got %d", len(servers))
	}

	// Unknown names should use default lookup domain when available.
	servers = GetDNSServersForName("unknown.test")
	if len(servers) != 2 {
		t.Fatalf("expected default lookup domain servers for unknown host, got %v", servers)
	}
}

// TestGetDNSServersForAddr tests DNS server selection for reverse lookups.
func TestGetDNSServersForAddr(t *testing.T) {
	servers := GetDNSServersForAddr()
	// Should return OS DNS servers by default
	if len(servers) == 0 {
		t.Logf("expected at least some default DNS servers")
	}
}

// TestSetAndGetPrimaryDNSDomain tests primary DNS domain configuration.
func TestSetAndGetPrimaryDNSDomain(t *testing.T) {
	// Save and restore primary domain
	oldDomain := GetPrimaryDNSDomain()
	defer SetPrimaryDNSDomain(oldDomain)

	// Set primary domain
	testDomain := "test.example.com"
	SetPrimaryDNSDomain(testDomain)

	retrieved := GetPrimaryDNSDomain()
	if retrieved != testDomain {
		t.Fatalf("expected primary domain %s, got %s", testDomain, retrieved)
	}
}

// TestSetAndGetDomainDNSServers tests domain DNS server configuration.
func TestSetAndGetDomainDNSServers(t *testing.T) {
	domain := "example.com"
	servers := []string{"192.168.1.10", "192.168.1.11"}
	SetDCRouterDNSProvider(&staticDNSProvider{domains: map[string][]string{
		domain: servers,
	}})
	defer SetDCRouterDNSProvider(nil)

	retrieved := GetDomainDNSServers(domain)
	if len(retrieved) != 2 {
		t.Fatalf("expected 2 servers, got %d", len(retrieved))
	}

	if retrieved[0] != servers[0] || retrieved[1] != servers[1] {
		t.Fatal("retrieved servers don't match configured servers")
	}
}

// TestGetAllDomainDNSServers tests retrieval of all configured domain servers.
func TestGetAllDomainDNSServers(t *testing.T) {
	SetDCRouterDNSProvider(&staticDNSProvider{domains: map[string][]string{
		"example.com": {"192.168.1.10"},
		"test.com":    {"192.168.2.10"},
	}})
	defer SetDCRouterDNSProvider(nil)

	all := GetAllDomainDNSServers()
	if len(all) < 2 {
		t.Fatalf("expected at least 2 domains, got %d", len(all))
	}

	if _, ok := all["example.com"]; !ok {
		t.Fatal("expected example.com in domain servers")
	}
}

// TestClearDomainDNSServers tests clearing all domain servers.
func TestClearDomainDNSServers(t *testing.T) {
	SetDCRouterDNSProvider(&staticDNSProvider{domains: map[string][]string{
		"example.com": {"192.168.1.10"},
		"test.com":    {"192.168.2.10"},
	}})
	defer SetDCRouterDNSProvider(nil)

	// Deprecated API is intentionally a no-op under DCRouter-backed server management.
	ClearDomainDNSServers()

	all := GetAllDomainDNSServers()
	if len(all) != 2 {
		t.Fatalf("expected provider-backed servers to remain available, got %d", len(all))
	}
}

// TestDefaultDNSServers tests default DNS server retrieval.
func TestDefaultDNSServers(t *testing.T) {
	servers := DefaultDNSServers()
	// Should return at least the fallback default, or OS servers
	if len(servers) == 0 {
		t.Fatal("expected default DNS servers")
	}
}

// TestLoadOSDNSServers tests loading OS DNS servers.
func TestLoadOSDNSServers(t *testing.T) {
	servers := LoadOSDNSServers()
	// Should have some servers (from /etc/resolv.conf or defaults)
	if len(servers) == 0 {
		t.Logf("no OS DNS servers found (may be running in limited environment)")
	} else {
		// Verify servers are valid IP addresses
		for _, s := range servers {
			if s == "0" {
				// Reserved local-proxy marker used by adbind DNS resolver service.
				continue
			}
			addr := net.ParseIP(s)
			if addr == nil {
				t.Fatalf("invalid IP in OS servers: %s", s)
			}
		}
	}
}

// TestDNSLookupPlanForName_DomainMatching tests domain suffix matching in lookup plan.
func TestDNSLookupPlanForName_DomainMatching(t *testing.T) {
	SetDCRouterDNSProvider(&staticDNSProvider{domains: map[string][]string{
		"example.com":     {"192.168.1.10"},
		"sub.example.com": {"192.168.2.10"},
	}})
	defer SetDCRouterDNSProvider(nil)

	// Test exact match
	preferred, _ := GetDNSLookupPlanForName("test.example.com")
	if len(preferred) != 1 || preferred[0] != "192.168.1.10" {
		t.Fatal("expected exact domain match")
	}

	// Test longest suffix match
	preferred, _ = GetDNSLookupPlanForName("deep.sub.example.com")
	if len(preferred) != 1 || preferred[0] != "192.168.2.10" {
		t.Fatal("expected longest suffix match")
	}
}

// TestDNSLookupPlanForName_CaseInsensitive tests case-insensitive domain matching.
func TestDNSLookupPlanForName_CaseInsensitive(t *testing.T) {
	SetDCRouterDNSProvider(&staticDNSProvider{domains: map[string][]string{
		"example.com": {"192.168.1.10"},
	}})
	defer SetDCRouterDNSProvider(nil)

	// Test with uppercase
	preferred, _ := GetDNSLookupPlanForName("TEST.EXAMPLE.COM")
	if len(preferred) != 1 {
		t.Fatal("expected case-insensitive domain matching")
	}
}

// TestDNSLookupPlanForAddr tests address lookup plan with primary domain.
func TestDNSLookupPlanForAddr(t *testing.T) {
	oldDomain := GetPrimaryDNSDomain()
	defer func() {
		SetPrimaryDNSDomain(oldDomain)
	}()
	defer SetDCRouterDNSProvider(nil)

	// Set up primary domain with servers
	SetPrimaryDNSDomain("example.com")
	SetDCRouterDNSProvider(&staticDNSProvider{domains: map[string][]string{
		"example.com": {"192.168.1.10"},
	}})

	preferred, _ := GetDNSLookupPlanForAddr()

	if len(preferred) != 1 {
		t.Fatalf("expected 1 preferred server, got %d", len(preferred))
	}
	if preferred[0] != "192.168.1.10" {
		t.Fatal("expected configured domain server")
	}
}

func TestDNSLookupPlanForName_TrustedDomainPoolsPrimaryAndTrusted(t *testing.T) {
	oldPrimary := GetPrimaryDNSDomain()
	defer SetPrimaryDNSDomain(oldPrimary)
	defer SetDCRouterDNSProvider(nil)

	SetPrimaryDNSDomain("primary.example.com")
	SetDCRouterDNSProvider(&staticDNSProvider{domains: map[string][]string{
		"primary.example.com": {"198.51.100.1", "198.51.100.2"},
		"trusted.example.net": {"203.0.113.1"},
	}})

	preferred, _ := GetDNSLookupPlanForName("host.trusted.example.net")
	if len(preferred) != 3 {
		t.Fatalf("expected pooled primary+trusted DNS servers, got %v", preferred)
	}
	if preferred[0] != "198.51.100.1" || preferred[1] != "198.51.100.2" || preferred[2] != "203.0.113.1" {
		t.Fatalf("unexpected pooled server ordering/content: %v", preferred)
	}
}

func TestDNSLookupPlanForName_UsesBootstrapWhenNoDNSRoleDCs(t *testing.T) {
	defer SetDCRouterDNSProvider(nil)
	defer SetDefaultLookupDomain("")

	SetDCRouterDNSProvider(&staticDNSProvider{domains: map[string][]string{}})
	SetDefaultLookupDomain("example.com")

	preferred, _ := GetDNSLookupPlanForName("host.example.com")
	if len(preferred) == 0 {
		t.Fatal("expected bootstrap DNS servers when no DNS-capable DCs are available")
	}
}

// TestResolverOptions_Default tests resolver initialization with default options.
func TestResolverOptions_Default(t *testing.T) {
	opts := ResolverOptions{
		NegativeTTL:  1 * time.Hour,
		FallbackWait: 20 * time.Millisecond,
	}

	resolver := NewResolverWithOptions(opts)
	if resolver == nil {
		t.Fatal("expected resolver to be created")
	}

	// Verify tier manager was initialized
	tiers := resolver.GetServerTierManager()
	if tiers == nil {
		t.Fatal("expected tier manager to be initialized")
	}
}

// TestResolverOptions_WithDebug tests resolver with debug options enabled.
func TestResolverOptions_WithDebug(t *testing.T) {
	opts := ResolverOptions{
		NegativeTTL:   1 * time.Hour,
		FallbackWait:  20 * time.Millisecond,
		DebugCache:    true,
		DebugLookups:  true,
		PrimaryDomain: "example.com",
	}

	resolver := NewResolverWithOptions(opts)
	if resolver == nil {
		t.Fatal("expected resolver to be created with debug options")
	}
}

// TestDNSConfigurationLifecycle_5Stages tests the full 5-stage DNS configuration lifecycle.
// This simulates: 1) bootstrap DNS, 2) domain DC discovery, 3) site detection,
// 4) trusted domain lookup, 5) trusted domain DC discovery.
func TestDNSConfigurationLifecycle_5Stages(t *testing.T) {
	// === SETUP ===
	joinedDomain := "example.com"
	trustedDomain := "trusted.com"
	localSite := "SITE-LOCAL"

	// Bootstrap DNS servers (OS-configured)
	bootstrapDNS := []string{"8.8.8.8", "8.8.4.4"}

	// Domain controller IPs (real domains would have these resolved from hostnames)
	joinedDomainDCs := []string{"192.168.1.10", "192.168.1.11", "192.168.1.12", "192.168.1.13", "192.168.1.14"}
	siteLocalDCs := []string{"192.168.1.10", "192.168.1.11"} // Subset in local site
	trustedDomainDCs := []string{"198.51.100.10", "198.51.100.11", "198.51.100.12"}

	// Create tier manager starting with bootstrap servers
	tm := NewServerTierManager(20 * time.Millisecond)
	tm.SetOSServers(bootstrapDNS)

	// === STAGE 1: Bootstrap Phase ===
	// At startup, we use OS DNS servers to discover DCs
	preferred, fallback := tm.LookupPlan(joinedDomain)

	// Before domain discovery, should use OS/bootstrap servers directly
	if len(preferred) != 2 {
		t.Fatalf("Stage 1: expected 2 bootstrap DNS servers, got %d", len(preferred))
	}
	if preferred[0] != bootstrapDNS[0] || preferred[1] != bootstrapDNS[1] {
		t.Fatal("Stage 1: expected bootstrap DNS servers in preferred")
	}
	if len(fallback) != 0 {
		t.Fatalf("Stage 1: expected 0 fallback servers, got %d", len(fallback))
	}
	t.Log("✓ Stage 1: Bootstrap DNS servers ready for _ldap._tcp.dc._msdcs.example.com lookup")

	// === STAGE 2: Domain Discovery ===
	// After discovering all DCs of joined domain, configure them as preferred servers
	tm.SetDomainServers(joinedDomain, joinedDomainDCs)

	preferred, fallback = tm.LookupPlan(joinedDomain)

	// After domain discovery, domain DCs should be preferred
	if len(preferred) != 5 {
		t.Fatalf("Stage 2: expected 5 domain servers, got %d", len(preferred))
	}
	// Verify they match the configured DCs
	for i, ip := range joinedDomainDCs {
		if preferred[i] != ip {
			t.Fatalf("Stage 2: expected DC %s at position %d, got %s", ip, i, preferred[i])
		}
	}
	if len(fallback) != 0 {
		t.Fatalf("Stage 2: expected 0 fallback servers, got %d", len(fallback))
	}
	t.Log("✓ Stage 2: Domain DC discovery - now using 5 domain DCs instead of bootstrap DNS")

	// === STAGE 3: Site Detection & Preference ===
	// Site metadata can still be recorded, but default lookup remains domain-wide.
	tm.SetSiteServers(joinedDomain, localSite, siteLocalDCs)
	tm.SetSitePreference(joinedDomain, localSite)

	preferred, fallback = tm.LookupPlan(joinedDomain)

	// Domain-wide DNS selection should still return all domain DCs.
	if len(preferred) != 5 {
		t.Fatalf("Stage 3: expected 5 domain servers as preferred, got %d", len(preferred))
	}
	// Verify they match the configured domain DCs.
	for i, ip := range joinedDomainDCs {
		if preferred[i] != ip {
			t.Fatalf("Stage 3: expected domain DC %s at position %d, got %s", ip, i, preferred[i])
		}
	}
	if len(fallback) != 0 {
		t.Fatalf("Stage 3: expected 0 fallback servers, got %d", len(fallback))
	}
	t.Log("✓ Stage 3: Site detection recorded; still using 5 domain DCs by default")

	// === STAGE 4: Trusted Domain Lookup ===
	// When looking up a trusted domain (no explicit config yet),
	// we should still use joined domain DCs
	preferred, fallback = tm.LookupPlan(trustedDomain)

	// Should use bootstrap DNS directly since trusted domain not configured.
	if len(preferred) != 2 {
		t.Fatalf("Stage 4: expected 2 bootstrap DNS servers as preferred, got %d", len(preferred))
	}
	if len(fallback) != 0 {
		t.Fatalf("Stage 4: expected 0 fallback servers, got %d", len(fallback))
	}
	t.Log("✓ Stage 4: Trusted domain lookup without explicit config uses bootstrap DNS (OS servers)")

	// === STAGE 5: Trusted Domain Discovery ===
	// After discovering DCs of trusted domain, configure them
	tm.SetDomainServers(trustedDomain, trustedDomainDCs)

	// Verify joined domain lookup remains domain-wide
	preferred, fallback = tm.LookupPlan(joinedDomain)
	if len(preferred) != 5 {
		t.Fatalf("Stage 5a: expected 5 domain servers for joined domain, got %d", len(preferred))
	}

	// Verify trusted domain lookup now uses discovered DCs
	preferred, fallback = tm.LookupPlan(trustedDomain)
	if len(preferred) != 3 {
		t.Fatalf("Stage 5b: expected 3 trusted domain servers, got %d", len(preferred))
	}
	for i, ip := range trustedDomainDCs {
		if preferred[i] != ip {
			t.Fatalf("Stage 5b: expected trusted DC %s at position %d, got %s", ip, i, preferred[i])
		}
	}

	t.Log("✓ Stage 5: Trusted domain discovery - now using 3 trusted domain DCs for trusted.com lookups")
	t.Log("✓ Stage 5: Joined domain lookups remain domain-wide by default")

	// === VERIFICATION ===
	t.Log("\n=== LIFECYCLE SUMMARY ===")
	t.Log("Stage 1 (Bootstrap): Using 2 OS DNS servers for discovery")
	t.Log("Stage 2 (Domain):    Using 5 joined domain DCs instead of OS DNS")
	t.Log("Stage 3 (Site):      Site data recorded; still using 5 joined domain DCs")
	t.Log("Stage 4 (Trusted):   Trusted domain lookups use 2 OS DNS servers directly")
	t.Log("Stage 5 (TrustedDC): Trusted domain now uses 3 trusted domain DCs, joined domain remains domain-wide")
}

// TestDNSLookupPlan_DomainSpecific tests that lookup plans correctly select domain-specific servers.
func TestDNSLookupPlan_DomainSpecific(t *testing.T) {
	tm := NewServerTierManager(20 * time.Millisecond)

	osServers := []string{"8.8.8.8"}
	domain1Servers := []string{"192.168.1.10", "192.168.1.11"}
	domain2Servers := []string{"198.51.100.10", "198.51.100.11"}

	tm.SetOSServers(osServers)
	tm.SetDomainServers("example.com", domain1Servers)
	tm.SetDomainServers("other.com", domain2Servers)

	// Verify each domain gets its own servers
	preferred, _ := tm.LookupPlan("example.com")
	if len(preferred) != 2 || preferred[0] != domain1Servers[0] {
		t.Fatal("expected domain1 servers for example.com")
	}

	preferred, _ = tm.LookupPlan("other.com")
	if len(preferred) != 2 || preferred[0] != domain2Servers[0] {
		t.Fatal("expected domain2 servers for other.com")
	}

	// Unknown domain should use OS servers
	preferred, fallback := tm.LookupPlan("unknown.com")
	if len(preferred) != 1 || preferred[0] != osServers[0] || len(fallback) != 0 {
		t.Fatal("expected OS servers for unknown domain")
	}
}

// TestDNSLookupPlan_Site_DoesNotOverrideDomain tests that default selection remains domain-wide.
func TestDNSLookupPlan_Site_DoesNotOverrideDomain(t *testing.T) {
	tm := NewServerTierManager(20 * time.Millisecond)

	osServers := []string{"8.8.8.8"}
	domainServers := []string{"192.168.1.10", "192.168.1.11", "192.168.1.12"}
	siteServers := []string{"192.168.1.10"}

	tm.SetOSServers(osServers)
	tm.SetDomainServers("example.com", domainServers)
	tm.SetSiteServers("example.com", "SITE-A", siteServers)

	// Before setting site preference, should use domain servers
	preferred, _ := tm.LookupPlan("example.com")
	if len(preferred) != 3 {
		t.Fatal("expected domain servers without site preference")
	}

	// After setting site preference, default behavior should still use all domain servers
	tm.SetSitePreference("example.com", "SITE-A")
	preferred, fallback := tm.LookupPlan("example.com")

	if len(preferred) != 3 {
		t.Fatal("expected domain servers to remain preferred")
	}
	for i, ip := range domainServers {
		if preferred[i] != ip {
			t.Fatalf("expected domain server %s at position %d, got %s", ip, i, preferred[i])
		}
	}
	if len(fallback) != 0 {
		t.Fatalf("expected 0 fallback servers, got %d", len(fallback))
	}
}

// BenchmarkRemoveServers benchmarks the removeServers function.
func BenchmarkRemoveServers(b *testing.B) {
	source := []string{
		"dc1.example.com", "dc2.example.com", "dc3.example.com",
		"dc4.example.com", "dc5.example.com",
	}
	remove := []string{"dc2.example.com", "dc4.example.com"}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		removeServers(source, remove)
	}
}
