# Refactoring Quick Reference Checklist

> Historical checklist. Superseded by [REFACTORING.md](REFACTORING.md), the single active assessment and implementation roadmap as of 2026-09-10.

## Phase 1: DNS Subsystem Extraction (2-3 days)

### Before Starting
- [ ] Ensure all integration tests pass
- [ ] Create new branch: `git checkout -b refactor/phase1-dns`
- [ ] Have PHASE_1_DNS_EXTRACTION.md open for reference

### Directory Setup
- [ ] Create `pkg/dns/` directory
- [ ] Create `pkg/dns/types.go`
- [ ] Create `pkg/dns/cache.go`
- [ ] Create `pkg/dns/server_tier.go`
- [ ] Create `pkg/dns/resolver.go`
- [ ] Create `pkg/dns/dns_test.go`

### Extract Code (ad_client.go → dns/)

#### types.go (interfaces)
- [ ] Copy `Cache` interface definition
- [ ] Copy `HostCache` interface definition
- [ ] Copy `ServerTierManager` interface definition
- [ ] Copy `Resolver` interface definition
- [ ] Copy `Config` struct definition

#### cache.go (cache implementation)
- [ ] Move `dnsCacheEntry` struct
- [ ] Move `memoryCache` struct (or create new)
- [ ] Move/refactor `getCachedDNSEntry()`
- [ ] Move/refactor `getCachedDNSAddresses()`
- [ ] Move/refactor `updateNegativeDNSCache()`
- [ ] Move/refactor `getDNSCacheKey()`
- [ ] Move/refactor `formatExpiryDuration()`
- [ ] Implement `Cache.Set()`, `Cache.Get()`, `Cache.Remove()`, `Cache.Clear()`
- [ ] Implement `HostCache` equivalents

#### server_tier.go (server management)
- [ ] Move `serverTierManager` struct
- [ ] Move/refactor `loadOSDNSServers()`
- [ ] Move/refactor `setDomainDNSServers()`
- [ ] Move/refactor `updateDomainDNSServersFromSRV()`
- [ ] Move/refactor `updateSiteDNSServersFromSRV()`
- [ ] Move/refactor `SetDomainSitePreference()`
- [ ] Implement `LookupPlan()`
- [ ] Implement `SetSitePreference()`

#### resolver.go (resolution logic)
- [ ] Move `resolverForServer()`
- [ ] Move/refactor `lookupSRVWithServers()`
- [ ] Move/refactor `lookupHostWithServers()`
- [ ] Move/refactor `lookupAddrWithServers()`
- [ ] Move/refactor `lookupSRVWithFallback()` → implement `Resolver.LookupSRV()`
- [ ] Move/refactor `lookupHostWithFallback()` → implement `Resolver.LookupHost()`
- [ ] Move/refactor `lookupAddrWithFallback()` → implement `Resolver.LookupAddr()`
- [ ] Move/refactor `removeServers()`

#### dns_test.go (comprehensive tests)
- [ ] Test `NewMemoryCache()` creation
- [ ] Test `Cache.Get()` positive hits
- [ ] Test `Cache.Get()` negative hits (negative caching)
- [ ] Test `Cache.Get()` expiry
- [ ] Test `Cache.Set()` with TTL
- [ ] Test `ServerTierManager.LookupPlan()` without site
- [ ] Test `ServerTierManager.LookupPlan()` with site preference
- [ ] Test `ServerTierManager.SetSitePreference()` error cases
- [ ] Test `Resolver.LookupSRV()` with mock servers
- [ ] Test `Resolver.LookupHost()` with fallback
- [ ] Test concurrent access to cache (race conditions)
- [ ] Test cache cleanup on expiry

### Update ad_client.go

#### Global variables cleanup
- [ ] Keep only: `var dnsResolver dns.Resolver` and `var dnsServers dns.ServerTierManager`
- [ ] Remove: all individual cache maps, server maps, debug flags (moved to Config)
- [ ] Remove: lock variables (now in dns package)

#### Function updates
- [ ] Update `init()` to initialize DNS subsystem
- [ ] Update `SetDNSCacheDebug()` to call `dns.NewConfig()`
- [ ] Update `SetDNSLookupsDebug()` to call `dns.NewConfig()`
- [ ] Update `SetPrimaryDNSDomain()` to call `dns.ServerTierManager`
- [ ] Update `SetDNSCacheNegativeTTL()` to call `dns.NewCache()`
- [ ] Update `SetDNSFallbackWait()` to call `dns.ServerTierManager`
- [ ] Update `SetDomainSitePreference()` to call `dns.ServerTierManager`
- [ ] Remove all moved DNS functions (check they're duplicated, not just moved)

#### LDAP functions
- [ ] Update `discoverDC()` to use `dnsResolver`
- [ ] Update `discoverKDC()` to use `dnsResolver`
- [ ] Update other functions that call DNS lookups

### Update handlers/handler.go

#### Initialization
- [ ] Create DNS cache in handler setup
- [ ] Create DNS server manager in handler setup
- [ ] Create DNS resolver in handler setup
- [ ] Inject resolver into `ldapclient.ADClient`

#### Example:
```go
// In NewHandler()
cache := dns.NewMemoryCache(cfg.DNSCache.NegativeTTL)
tiers := dns.NewServerTierManager(time.Duration(cfg.DNSCache.DNSFallbackWaitMS) * time.Millisecond)
resolver := dns.NewResolver(cache, cache, tiers, &dns.Config{
    DebugCache:   cfg.DebugDNSCache,
    DebugLookups: cfg.DebugDNSLookups,
})
h.adClient = ldapclient.NewADClientWithDependencies(resolver, ...)
```

### Update ldapclient.ADClient

#### Constructor changes
- [ ] Add `resolver dns.Resolver` field to `ADClient` struct
- [ ] Add `tiers dns.ServerTierManager` field to `ADClient` struct
- [ ] Update `NewADClient()` to accept resolver parameter
- [ ] OR create `NewADClientWithDependencies()` for injection

#### Method updates
- [ ] All methods using `lookupSRVWithFallback()` → use `resolver.LookupSRV()`
- [ ] All methods using `getDNSServersForName()` → use `tiers.LookupPlan()`
- [ ] All methods using DNS cache → use `resolver` (cache is encapsulated)

### Testing

#### Unit tests
- [ ] All `pkg/dns/` tests pass
- [ ] Test coverage >95% for dns package
- [ ] Run: `go test ./pkg/dns/... -v`

#### Integration tests
- [ ] All existing integration tests still pass
- [ ] No functional changes from user perspective
- [ ] Run: `go test ./...`

#### Performance
- [ ] DNS unit tests complete in <500ms
- [ ] No performance regression in integration tests
- [ ] Measure: `go test ./pkg/dns/... -bench=.`

### Code Review

#### Checklist
- [ ] All moved functions are properly imported in tests
- [ ] No orphaned global variables left in ad_client.go
- [ ] Error handling preserves original behavior
- [ ] Logging preserved and improved
- [ ] No breaking changes to public API
- [ ] New interfaces documented with examples

#### Refactoring patterns used
- [ ] Dependency injection via constructors
- [ ] Interface-based abstraction
- [ ] Concrete implementations separate from interfaces
- [ ] Mock-friendly design (no unexported globals)

### Cleanup

#### Before merging
- [ ] Remove any duplicate code
- [ ] Update go.sum if any new dependencies added
- [ ] Run `go fmt ./...`
- [ ] Run `go vet ./...`
- [ ] Run `golangci-lint run` if available
- [ ] Update CHANGELOG.md with refactoring note

#### Commit strategy
```bash
# Separate commits for clarity
git commit -m "refactor: extract dns caching logic into pkg/dns/cache.go"
git commit -m "refactor: extract server tier management into pkg/dns/server_tier.go"
git commit -m "refactor: extract DNS resolver into pkg/dns/resolver.go"
git commit -m "test: add comprehensive unit tests for pkg/dns/"
git commit -m "refactor: update ad_client.go to use dns subsystem"
git commit -m "refactor: inject dns resolver in handlers"
```

### After Phase 1 Complete

- [ ] Create pull request with clear description
- [ ] Link to PHASE_1_DNS_EXTRACTION.md in PR description
- [ ] Run full test suite: `go test ./...`
- [ ] Merge to main branch
- [ ] Tag version: `git tag -a v1.x.x-phase1-dns`
- [ ] Push: `git push origin main --tags`

---

## Success Criteria for Phase 1

### Code Quality
- [ ] `ad_client.go` reduced from 3,222 to <2,800 lines
- [ ] Number of functions in `ad_client.go` reduced from 91 to <70
- [ ] DNS package has >95% test coverage
- [ ] Cyclomatic complexity of all functions < 10

### Performance
- [ ] DNS unit tests run in <500ms
- [ ] Integration tests complete in same time as before
- [ ] No performance regression in benchmark tests

### Integration
- [ ] All existing tests pass without modification
- [ ] No changes required to application code (pure refactoring)
- [ ] External API unchanged

### Documentation
- [ ] dns package interfaces documented with godoc
- [ ] Examples provided in test files
- [ ] REFACTORING_PROGRESS.md updated

---

## Common Gotchas

### 1. Forgetting to export interfaces
```go
// WRONG: unexported (lowercase)
type resolver interface { ... }

// CORRECT: exported (uppercase) so dns package users can implement
type Resolver interface { ... }
```

### 2. Forgetting to update all callsites
```bash
# Find all places using old function:
grep -r "lookupSRVWithFallback" --include="*.go"
```

### 3. Race conditions in cache
- Always use proper locking when reading/writing shared state
- Test with `-race` flag: `go test -race ./pkg/dns/...`

### 4. DNS context not threaded through
```go
// WRONG: hardcoded context
resolver.LookupSRV(context.Background(), service)

// CORRECT: accept context from caller
func (c *ADClient) LookupServiceTLS(ctx context.Context, service string) { ... }
```

### 5. Breaking changes to public API
- Before renaming, check if function/interface is exported
- Check for users outside this package
- Deprecate old names before removing

---

## Next Steps (Post-Phase 1)

- Start Phase 2: Kerberos subsystem extraction
- Reference this checklist and templates for consistency
- Update REFACTORING_PROGRESS.md with Phase 1 results
- Plan Phase 2 kickoff with same structure
