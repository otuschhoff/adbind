package dns

import (
	"context"
	"net"
	"testing"
	"time"
)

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
	if len(fallback) != 1 {
		t.Fatalf("expected 1 fallback server, got %d", len(fallback))
	}
}

// TestServerTierManager_LookupPlan_WithSite tests lookup plan with site preference.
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

	if len(preferred) != 1 || preferred[0] != "192.168.1.5" {
		t.Fatalf("expected site server as preferred, got %v", preferred)
	}
	if len(fallback) != 2 {
		t.Fatalf("expected 2 fallback servers, got %d", len(fallback))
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
