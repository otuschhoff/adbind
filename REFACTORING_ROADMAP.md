# Refactoring Roadmap

> Historical roadmap. Superseded by [REFACTORING.md](REFACTORING.md), the single active assessment and implementation roadmap as of 2026-09-10. Do not use the old phase schedule below as the current work queue.

## Current State Analysis

### Metrics
- **Total lines in core files**: ~6,700 LOC
- **Largest files**: `ad_client.go` (3,222 lines, 91 functions), `handler.go` (2,249 lines, 59 functions)
- **Test coverage**: 9 test files, ~2,687 LOC
- **Package structure**: 5 main packages (ldapclient, handlers, protocol, server, config)

### Issues to Address
1. **Monolithic files**: `ad_client.go` mixes DNS caching, Kerberos auth, LDAP operations, and trust domain logic
2. **Limited unit test coverage**: Most tests are integration tests; unit tests lack isolation
3. **Deep function nesting**: Complex functions with multiple levels of indentation reduce readability
4. **Implicit dependencies**: No clear interfaces between major subsystems
5. **Scattered responsibilities**: Handler does protocol dispatch, domain scanning, DC lookup, cache management
6. **Hard to test**: Large surface area of global state (DNS cache, krb5 client cache) makes unit testing difficult

---

## Proposed Refactoring Strategy

### Phase 1: Extract DNS Subsystem (immediate)
**Goal**: Isolate DNS caching and resolution logic for independent testing

```
pkg/dns/
├── dns.go                    # Core DNS interfaces and types
├── resolver.go               # DNS resolution with fallback logic
├── cache.go                  # Negative and positive DNS caching
├── server_tracker.go         # OS DNS → Domain DNS → Site DNS tier management
├── dns_test.go
├── resolver_test.go
├── cache_test.go
└── server_tracker_test.go
```

**Key Changes**:
- Extract 30+ DNS functions from `ad_client.go` into focused, testable modules
- Create `dns.Resolver` interface for dependency injection
- Create `dns.Cache` interface (allows mock caching in tests)
- Eliminate global `dnsCacheEntry` map, use injected cache
- Replace global DNS server maps with `ServerTierManager`

**Benefit**: 
- DNS logic can be tested in isolation without LDAP/Kerberos setup
- Easy to mock DNS for handler tests
- Clear responsibilities and dependency flow

**Effort**: ~2-3 days

---

### Phase 2: Extract Kerberos Subsystem
**Goal**: Isolate Kerberos authentication for easier testing and maintenance

```
pkg/krb5/
├── krb5.go                   # Core Kerberos interfaces
├── client.go                 # Kerberos client management
├── config.go                 # In-memory krb5 config builder
├── cross_realm.go            # Cross-realm TGT and trust domain auth
├── cache.go                  # Krb5 client caching with realm awareness
├── krb5_test.go
├── client_test.go
├── cross_realm_test.go
└── cache_test.go
```

**Key Changes**:
- Extract ~20 krb5-related functions from `ad_client.go`
- Create `krb5.Client` interface wrapping gokrb5
- Move `getCachedKrbClient`, `makeCacheKeyWithRealms`, `EnsureKrbRealm` into dedicated module
- Implement `krb5.MockClient` for testing LDAP bind flows without actual Kerberos
- Make KDC discovery pluggable (replace `discoverKDC` function)

**Benefit**:
- LDAP bind logic testable without krb5 setup
- Clear separation: Kerberos concerns stay in krb5 package
- Easier to add new auth methods (SPNEGO, NTLM fallback)

**Effort**: ~2-3 days

---

### Phase 3: Decompose LDAP Client
**Goal**: Break `ad_client.go` into focused, single-responsibility modules

```
pkg/ldapclient/
├── ad_client.go              # Client struct and core interface (~300 lines)
├── connection.go             # LDAP connection, bind, lifecycle (~200 lines)
├── queries.go                # AD query operations (~500 lines)
├── lookup.go                 # User/group lookup and search (~400 lines)
├── trust_domains.go          # Trusted domain discovery and queries (~300 lines)
├── domain_info.go            # Domain info, DC discovery (~200 lines)
├── cldap.go                  # (already separate)
├── gssapi_ticket_client.go   # (already separate)
├── ldap_packet_capture.go    # (already separate)
├── ad_client_test.go
├── queries_test.go
├── lookup_test.go
├── trust_domains_test.go
└── domain_info_test.go
```

**Key Changes**:
- `ADClient` becomes thin facade with injected DNS and Kerberos clients
- Each module has clear input/output, minimal global state
- Implement `ADClient` interface for mocking in handler tests
- Extract helper functions into `internal/ldap_helpers.go`
- Move domain DN formatting, SPN construction into helpers

**Benefit**:
- `ad_client.go` becomes maintainable (~300 lines)
- Each module has clear test coverage
- Easy to add new query types or AD operations
- Easier to understand code flow

**Effort**: ~4-5 days

---

### Phase 4: Decompose Handler
**Goal**: Break request dispatch logic and background scanners into separate concerns

```
pkg/handlers/
├── handler.go                # Request dispatch router (~200 lines)
├── request_handlers.go       # Individual handler functions (~300 lines)
├── domain_scanner.go         # Background domain info refresh (~300 lines)
├── dc_scanner.go             # Background DC discovery (~200 lines)
├── trust_domain_scanner.go   # Background trust domain scan (~200 lines)
├── response_builder.go       # Response marshaling helpers (~150 lines)
├── handler_test.go
├── request_handlers_test.go
├── domain_scanner_test.go
├── dc_scanner_test.go
└── trust_domain_scanner_test.go
```

**Key Changes**:
- Extract 59 functions into focused modules
- Create `Scanner` interface for background tasks (domain, DC, trust domain)
- Implement `ScannerRegistry` for managing concurrent scanners
- Move response building logic into builders (reduce inline marshaling)
- Create `RequestContext` struct to pass through handlers

**Benefit**:
- Clear separation: routing vs scanning vs building responses
- Each scanner independently testable
- Easier to add new background tasks or request types
- Reduced cognitive load per file

**Effort**: ~3-4 days

---

### Phase 5: Enhanced Testing Infrastructure
**Goal**: Add comprehensive unit tests with mocks and fixtures

```
pkg/
├── testutil/
│   ├── mocks.go              # Mock implementations (DNS, LDAP, Kerberos)
│   ├── fixtures.go           # Test data and builders
│   ├── assert.go             # Custom assertions
│   └── helpers.go            # Test helpers
└── (existing packages with comprehensive test files)
```

**Key Changes**:
- Create mock implementations of DNS, Kerberos, LDAP clients
- Build fixtures for common AD objects (users, groups, domains)
- Add table-driven tests for all handler cases
- Implement benchmark tests for hot paths
- Add examples in test files for documentation

**Benefit**:
- Unit tests run without AD environment
- Fast feedback loop (tests complete in seconds, not minutes)
- Regression detection becomes immediate
- Documentation through examples

**Effort**: ~5-7 days (distributed as features are extracted)

---

## Implementation Priority

### Critical Path (enables fast development + breakage detection)
1. **Phase 1** (DNS extraction) → enables testing handler domain logic
2. **Phase 2** (Kerberos extraction) → enables testing LDAP bind without krb5
3. **Phase 5** (Testing infra) → enables rapid testing as Phase 4 is done
4. **Phase 4** (Handler decomposition) → with mocks in place, becomes straightforward
5. **Phase 3** (LDAP decomposition) → can proceed in parallel with Phase 4

### Timeline
- **Weeks 1-2**: Phase 1 + Phase 2 (core subsystem extraction)
- **Weeks 3-4**: Phase 5 + Phase 4 (handler decomposition with test coverage)
- **Weeks 5-6**: Phase 3 (LDAP client decomposition)

---

## Benefits by Objective

### Ease of Development
- **Clearer code organization**: Each file has ~300 lines max, single responsibility
- **Easier navigation**: grep finds related functions in one place
- **Reduced cognitive load**: One concept per module
- **Better IDE support**: Smaller contexts for autocomplete

### Copilot Effectiveness
- **Smaller context windows**: Easier to understand complete file flow
- **Clear interfaces**: Copilot can infer expected behavior from interfaces
- **Self-documenting**: Structure explains architecture without comments
- **Better for code generation**: Focused files make generated code more accurate

### Quick Breakage Detection
- **Fast unit tests**: DNS/Kerberos/LDAP tests run in <100ms
- **Isolated failures**: Error immediately points to responsible module
- **High coverage**: Comprehensive unit tests catch regressions fast
- **Mock support**: Tests don't depend on external services

---

## Example: DNS Subsystem Extraction

### Before: Scattered in ad_client.go
```go
// Global state (hard to test)
var dnsCacheEntry map[string]*cacheEntry
var defaultDNSServers []string
var domainDNSServers map[string][]string

// Functions mixed with 60+ other functions
func getDNSServersForName(name string) []string { ... }
func lookupSRVWithFallback(service string, ...) { ... }
func updateDomainDNSServersFromSRV(...) { ... }
```

### After: Focused dns package
```go
// pkg/dns/types.go
type Cache interface {
    Get(key string) ([]*net.SRV, bool, error)
    Set(key string, records []*net.SRV, ttl time.Duration)
}

type ServerTierManager interface {
    OSServers() []string
    DomainServers(domain string) []string
    SiteServers(domain, site string) []string
}

type Resolver interface {
    LookupSRV(ctx context.Context, service string) ([]*net.SRV, error)
}

// pkg/dns/cache.go - pure functions, easily testable
func NewCache(negativeTTL time.Duration) Cache { ... }

// pkg/dns/resolver.go - takes injected dependencies
type resolver struct {
    cache Cache
    tiers ServerTierManager
}

func NewResolver(cache Cache, tiers ServerTierManager) Resolver { ... }

// Test file
func TestCacheNegativeLookup(t *testing.T) {
    cache := dns.NewCache(1 * time.Hour)
    // No global state, no setup required
}
```

---

## Migration Path (No Breaking Changes)

Each phase can be completed while old code remains:

1. **Create** new packages with extracted logic
2. **Dual-implement**: Old code calls new implementation temporarily
3. **Migrate** tests gradually: old integration tests → new unit tests
4. **Cut over** once new code is stable
5. **Remove** old code

This ensures no disruption to development while refactoring happens.

---

## Metrics to Track

After refactoring, measure:
- Test run time: target <5 seconds for unit tests
- Code coverage: target >80% on core logic
- Cyclomatic complexity: target <10 per function
- File sizes: target <500 lines per file
- Function lengths: target <50 lines median

---

## Success Criteria

✅ **Development Ease**
- New developer can understand module in <1 hour
- Can add feature without touching 3+ files

✅ **Copilot Effectiveness**
- Copilot can generate correct code in extracted modules
- Fewer "context too large" errors

✅ **Breakage Detection**
- All unit tests pass/fail in <5 seconds
- New tests catch regressions before integration tests run
- Can iterate 10× faster with mock dependencies
