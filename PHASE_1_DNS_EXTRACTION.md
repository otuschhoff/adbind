# Phase 1: DNS Subsystem Extraction - Technical Guide

> Historical guide. Superseded by [REFACTORING.md](REFACTORING.md), the single active assessment and implementation roadmap as of 2026-09-10.

## Overview
Extract 30+ DNS-related functions from `pkg/ldapclient/ad_client.go` into a focused `pkg/dns/` package. This enables unit testing of DNS logic without LDAP/Kerberos setup.

## Current DNS Functions in ad_client.go

### Caching Functions (8)
- `getDNSCacheKey()` - builds cache key
- `formatExpiryDuration()` - formats TTL for logging
- `dnsCacheEntry.isValid()` - checks cache validity
- `getCachedDNSEntry()` - retrieves SRV records from cache
- `getCachedDNSAddresses()` - retrieves A/AAAA records from cache
- `updateNegativeDNSCache()` - stores failed lookups
- `updateDomainDNSServersFromSRV()` - caches DC IPs
- `updateSiteDNSServersFromSRV()` - caches site DC IPs

### Server Tracking Functions (6)
- `loadOSDNSServers()` - reads /etc/resolv.conf
- `setDomainDNSServers()` - stores discovered DC servers
- `getDNSServersForName()` - returns best server list for query
- `getDNSServersForAddr()` - returns servers for PTR queries
- `getDNSLookupPlanForName()` - site-first tier planning
- `getDNSLookupPlanForAddr()` - addr-specific tier planning

### Resolution Functions (8)
- `resolverForServer()` - creates net.Resolver for specific server
- `lookupSRVWithServers()` - queries SRV with explicit servers
- `lookupHostWithServers()` - queries A/AAAA with explicit servers
- `lookupAddrWithServers()` - queries PTR with explicit servers
- `lookupSRVWithFallback()` - SRV with fallback timing
- `lookupHostWithFallback()` - A/AAAA with fallback timing
- `lookupAddrWithFallback()` - PTR with fallback timing
- `removeServers()` - helper to remove subset from list

### Configuration Functions (6)
- `SetDNSCacheDebug()` - enable debug logging
- `SetDNSLookupsDebug()` - enable per-server tracing
- `SetPrimaryDNSDomain()` - set query domain
- `SetDNSCacheNegativeTTL()` - configure negative cache TTL
- `SetDNSFallbackWait()` - configure tier promotion delay
- `SetDomainSitePreference()` - trigger site preference setup

### Global State (to be refactored)
```go
// Current global variables
var (
    dnsServerMu         sync.RWMutex
    defaultDNSServers   []string
    domainDNSServers    map[string][]string
    siteDNSServers      map[string][]string
    domainSiteName      map[string]string
    dnsFallbackWait     time.Duration
    
    dnsCacheMu          sync.RWMutex
    dnsCacheMap         map[string]*dnsCacheEntry
    debugDNSCache       bool
    debugDNSLookups     bool
    negDNSCacheTTL      time.Duration
)
```

## Proposed pkg/dns/ Structure

### 1. dns/types.go (Interfaces and Data Types)
```go
package dns

import "net"

// Cache provides access to cached DNS records
type Cache interface {
    // Get retrieves cached DNS records
    Get(key string) ([]*net.SRV, bool, error)
    
    // Set stores DNS records with TTL
    Set(key string, records []*net.SRV, ttl time.Duration)
    
    // Remove deletes entry from cache
    Remove(key string)
    
    // Clear removes all entries
    Clear()
}

// HostCache provides access to cached A/AAAA records
type HostCache interface {
    Get(hostname string) ([]string, bool, error)
    Set(hostname string, addresses []string, ttl time.Duration)
    Remove(hostname string)
    Clear()
}

// ServerTierManager manages stratified DNS servers (OS → Domain → Site)
type ServerTierManager interface {
    // OSServers returns OS-configured DNS servers
    OSServers() []string
    
    // SetOSServers updates OS server list
    SetOSServers(servers []string)
    
    // DomainServers returns servers for a domain
    DomainServers(domain string) []string
    
    // SetDomainServers updates domain server list
    SetDomainServers(domain string, servers []string)
    
    // SiteServers returns site-specific servers
    SiteServers(domain, site string) []string
    
    // SetSiteServers updates site server list
    SetSiteServers(domain, site string, servers []string)
    
    // LookupPlan returns (preferred, fallback) server lists
    LookupPlan(domain string) (preferred, fallback []string)
    
    // SetSitePreference configures site-first lookup
    SetSitePreference(domain, site string) error
}

// Resolver performs DNS lookups with caching and fallback
type Resolver interface {
    // LookupSRV queries SRV records
    LookupSRV(ctx context.Context, service string) (cname string, addrs []*net.SRV, err error)
    
    // LookupHost queries A/AAAA records
    LookupHost(ctx context.Context, hostname string) (addrs []string, err error)
    
    // LookupAddr queries PTR records
    LookupAddr(ctx context.Context, ipAddr string) (names []string, err error)
}

// Config holds DNS resolver configuration
type Config struct {
    NegativeTTL     time.Duration
    FallbackWaitMs  int
    DebugCache      bool
    DebugLookups    bool
    PrimaryDomain   string
}
```

### 2. dns/cache.go (Cache Implementation)
```go
package dns

import (
    "net"
    "sync"
    "time"
)

type cacheEntry struct {
    records   []*net.SRV
    expiry    time.Time
    negative  bool
}

type memoryCache struct {
    mu    sync.RWMutex
    data  map[string]*cacheEntry
    ttl   time.Duration
}

func NewMemoryCache(negativeTTL time.Duration) Cache {
    return &memoryCache{
        data: make(map[string]*cacheEntry),
        ttl:  negativeTTL,
    }
}

func (c *memoryCache) Get(key string) ([]*net.SRV, bool, error) {
    c.mu.RLock()
    defer c.mu.RUnlock()
    
    entry, ok := c.data[key]
    if !ok {
        return nil, false, nil
    }
    
    if time.Now().After(entry.expiry) {
        return nil, false, nil
    }
    
    if entry.negative {
        return nil, true, nil // Negative cache hit
    }
    
    return entry.records, true, nil
}

// ... similar for HostCache
```

### 3. dns/server_tier.go (ServerTierManager Implementation)
```go
package dns

import (
    "sync"
)

type serverTierManager struct {
    mu      sync.RWMutex
    
    osServers   []string
    domainServers map[string][]string
    siteServers   map[string][]string
    siteName      map[string]string // domain -> site
    fallbackWait  time.Duration
}

func NewServerTierManager(fallbackWait time.Duration) ServerTierManager {
    return &serverTierManager{
        domainServers: make(map[string][]string),
        siteServers:   make(map[string][]string),
        siteName:      make(map[string]string),
        fallbackWait:  fallbackWait,
    }
}

func (tm *serverTierManager) LookupPlan(domain string) (preferred, fallback []string) {
    tm.mu.RLock()
    defer tm.mu.RUnlock()
    
    // If site is configured, return site servers as preferred
    if site, ok := tm.siteName[domain]; ok {
        siteKey := domain + ":" + site
        preferred = tm.siteServers[siteKey]
        fallback = tm.domainServers[domain]
        return
    }
    
    // Otherwise, domain servers are primary, OS as fallback
    preferred = tm.domainServers[domain]
    fallback = tm.osServers
    return
}

// ... more methods
```

### 4. dns/resolver.go (Resolver Implementation)
```go
package dns

import (
    "context"
    "net"
    "time"
)

type resolver struct {
    cache     Cache
    hostCache HostCache
    tiers     ServerTierManager
    fallback  time.Duration
    debug     bool
}

func NewResolver(cache Cache, hostCache HostCache, tiers ServerTierManager, cfg *Config) Resolver {
    return &resolver{
        cache:     cache,
        hostCache: hostCache,
        tiers:     tiers,
        fallback:  time.Duration(cfg.FallbackWaitMs) * time.Millisecond,
        debug:     cfg.DebugLookups,
    }
}

func (r *resolver) LookupSRV(ctx context.Context, service string) (string, []*net.SRV, error) {
    // 1. Check cache
    // 2. Get server tier plan
    // 3. Race preferred servers
    // 4. On timeout, race fallback servers
    // 5. Cache and return result
}

// ... similar for LookupHost, LookupAddr
```

### 5. dns/dns_test.go (Unit Tests)
```go
package dns

import (
    "context"
    "testing"
    "time"
)

func TestMemoryCache_Positive(t *testing.T) {
    cache := NewMemoryCache(1 * time.Hour)
    
    // Test positive cache hit
    servers := []*net.SRV{{Target: "dc1.example.com", Port: 389}}
    cache.Set("_ldap._tcp.dc._msdcs.example.com", servers, 1*time.Hour)
    
    result, hit, err := cache.Get("_ldap._tcp.dc._msdcs.example.com")
    if !hit || err != nil {
        t.Fatal("expected cache hit")
    }
    if len(result) != 1 {
        t.Fatalf("expected 1 result, got %d", len(result))
    }
}

func TestMemoryCache_Negative(t *testing.T) {
    cache := NewMemoryCache(1 * time.Hour)
    
    // Test negative cache hit
    cache.SetNegative("_ldap._tcp.dc._msdcs.invalid.com", 1*time.Hour)
    
    result, hit, err := cache.Get("_ldap._tcp.dc._msdcs.invalid.com")
    if !hit || result != nil {
        t.Fatal("expected negative cache hit")
    }
}

func TestServerTierManager_SitePreference(t *testing.T) {
    tm := NewServerTierManager(20 * time.Millisecond)
    
    tm.SetOSServers([]string{"8.8.8.8"})
    tm.SetDomainServers("example.com", []string{"dc1.example.com", "dc2.example.com"})
    tm.SetSiteServers("example.com", "SITE-A", []string{"dc1-site-a.example.com"})
    tm.SetSitePreference("example.com", "SITE-A")
    
    preferred, fallback := tm.LookupPlan("example.com")
    
    if len(preferred) != 1 || preferred[0] != "dc1-site-a.example.com" {
        t.Fatalf("expected site servers as preferred, got %v", preferred)
    }
    if len(fallback) != 2 {
        t.Fatalf("expected domain servers as fallback, got %v", fallback)
    }
}

func TestResolver_WithFallback(t *testing.T) {
    cache := NewMemoryCache(1 * time.Hour)
    tm := NewServerTierManager(20 * time.Millisecond)
    
    // Mock resolver that returns result from fallback tier after delay
    resolver := NewResolver(cache, nil, tm, &Config{
        FallbackWaitMs: 20,
    })
    
    // Test that fallback servers are queried if primary times out
    // (requires mock DNS server or recorder)
}
```

## Integration Points

### Update ad_client.go
```go
// OLD: Functions remain but now call dns package
func discoverDC(domain string, useTLS bool) (string, error) {
    // Create or get resolver from singleton
    resolver := getDNSResolver()
    
    service := "_ldap._tcp.dc._msdcs." + domain
    _, addrs, err := resolver.LookupSRV(context.Background(), service)
    // ... rest of logic
}

// NEW: Injected resolver
type ADClient struct {
    resolver dns.Resolver
    tiers    dns.ServerTierManager
    // ... other fields
}
```

### Update handlers/handler.go
```go
// Inject DNS resolver when creating ADClient
resolver := dns.NewResolver(
    dns.NewMemoryCache(cfg.DNSCache.NegativeTTL),
    dns.NewMemoryCache(cfg.DNSCache.NegativeTTL),
    dns.NewServerTierManager(time.Duration(cfg.DNSCache.DNSFallbackWaitMS)*time.Millisecond),
    &dns.Config{
        DebugCache:    cfg.DebugDNSCache,
        DebugLookups:  cfg.DebugDNSLookups,
        PrimaryDomain: cfg.Domain,
    },
)

client := ldapclient.NewADClient(
    resolver,
    // ... other args
)
```

## Testing Benefits

### Before (Integration Test Required)
```go
// Must have AD environment, DNS working, etc.
func TestGetUser(t *testing.T) {
    handler := setupRealADConnection() // slow setup
    user, err := handler.GetUser("username@example.com")
    // Hard to test error cases
}
```

### After (Unit Test with Mock)
```go
type mockResolver struct {
    srvFunc  func(ctx context.Context, service string) (string, []*net.SRV, error)
}

func TestGetUser_InvalidDomain(t *testing.T) {
    mockRes := &mockResolver{
        srvFunc: func(ctx context.Context, service string) (string, []*net.SRV, error) {
            return "", nil, errors.New("NXDOMAIN")
        },
    }
    
    handler := &Handler{resolver: mockRes}
    _, err := handler.GetUser("user@invalid.com")
    
    // Now we can test error handling without AD setup
    if !strings.Contains(err.Error(), "NXDOMAIN") {
        t.Fail()
    }
}
```

## Success Metrics

After Phase 1:
- [ ] `pkg/dns/` package with 4 focused modules
- [ ] 95%+ test coverage on dns package
- [ ] All dns unit tests pass in <500ms
- [ ] `ad_client.go` reduced by ~500 lines
- [ ] No functional changes to external behavior
- [ ] Integration tests still pass
