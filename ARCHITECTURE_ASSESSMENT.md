# Architecture Assessment & Refactoring Justification

> Historical report. Superseded by [REFACTORING.md](REFACTORING.md), the single active assessment and implementation roadmap as of 2026-09-10. Claims below describe an earlier snapshot.

## Current State

The adbind project has grown from initial prototype to production-grade winbind replacement. The codebase now includes:

- **3,222 lines** in `ad_client.go` (91 functions)
- **2,249 lines** in `handler.go` (59 functions)
- **2,687 lines** of tests (mostly integration)
- **Multiple crosscutting concerns**: DNS caching, Kerberos auth, LDAP operations, domain scanning, trust domain handling

## Issues Identified

### 1. Monolithic Files Reduce Maintainability

**Problem**: `ad_client.go` contains 91 functions spanning DNS, Kerberos, LDAP, and trust domains.

```
ad_client.go structure:
├── DNS caching (8 functions) 
├── DNS server tracking (6 functions)
├── DNS resolution (8 functions)
├── Kerberos configuration (6 functions)
├── Kerberos cross-realm (5 functions)
├── LDAP operations (25+ functions)
├── Trust domain handling (20+ functions)
└── Utility functions (15+ functions)
```

**Impact**:
- Developers must understand 3,200 lines to add a new LDAP query
- Copilot's context window is exhausted; code generation becomes less accurate
- Changes to DNS logic risk breaking LDAP operations (no clear boundaries)
- Navigation is slow: "where is the user lookup code?"

**Solution**: Split into 5-6 focused modules (~500 lines each)

---

### 2. Global State Makes Testing Difficult

**Problem**: DNS caching uses global variables:

```go
var (
    dnsCacheMu         sync.RWMutex
    dnsCacheMap        map[string]*dnsCacheEntry
    defaultDNSServers  []string
    domainDNSServers   map[string][]string
    siteDNSServers     map[string][]string
    debugDNSCache      bool
    debugDNSLookups    bool
)
```

**Impact**:
- Unit tests must clean up global state between runs
- Tests interfere with each other (non-deterministic)
- Can't run tests in parallel (mutex contention)
- Can't mock DNS without modifying global state
- Hard to test specific failure scenarios (need to pollute cache)

**Current workaround**: Integration tests that require AD environment

```go
func TestGetUser(t *testing.T) {
    // Must have real AD, DNS, Kerberos setup
    handler := setupRealADConnection() // 30 seconds
    user, _ := handler.GetUser("user@example.com")
    // Can't test "DNS fails but fallback works"
}
```

**Solution**: Inject cache and resolver dependencies; use interfaces

---

### 3. High Coupling Between Subsystems

**Problem**: LDAP operations directly call DNS lookups without abstraction:

```go
// In ad_client.go:200
func discoverDC(domain string, useTLS bool) (string, error) {
    // DNS lookup (global state)
    _, addrs, err := lookupSRVWithFallback(service, preferred, fallback)
    
    // Kerberos setup (global state)
    kdcAddr, _ := discoverKDC(domain)
    
    // LDAP connection
    conn, _ := ldap.DialURL(server)
    
    // Bind with auth (global krb5 client cache)
    bindGSSAPITrusted(conn, host, domain)
}
```

**Impact**:
- Can't test LDAP connection logic without DNS/Kerberos
- Can't test DNS without LDAP
- Bug in DNS affects all LDAP operations
- Hard to add NTLM fallback or other auth methods

**Solution**: Define clear interfaces between subsystems

---

### 4. Handler Responsibilities Are Too Broad

**Problem**: Handler does 5 distinct jobs:

```go
type Handler struct {
    // 1. Protocol dispatch (routing)
    
    // 2. Background domain scanning
    domainScanTicker *time.Ticker
    domainInfoCache  map[string]domainInfo
    domainCacheMu    sync.RWMutex
    
    // 3. Background DC discovery
    dcLookupTicker   *time.Ticker
    dcCache          map[string][]dcInfo
    dcCacheMu        sync.RWMutex
    
    // 4. Background trust domain scanning
    trustDomainCache []TrustedDomainInfo
    trustDomainScanMu sync.Mutex
    
    // 5. Response marshaling
    // (ad-hoc in each handler function)
}

// 59 functions covering all 5 areas
```

**Impact**:
- Hard to understand handler.go: what does it do?
- Testing handler requires setting up domain scanner, DC scanner, etc.
- Adding new scanner requires modifying handler struct
- Response building logic scattered across 20+ functions

**Solution**: Extract each responsibility into separate module with clear interface

---

### 5. Limited Test Coverage for Edge Cases

**Current test coverage**:
- 2,687 lines of test code
- Mostly integration tests (require AD environment)
- Limited unit tests for error paths

**Missing coverage**:
- DNS cache negative lookups
- Fallback timing (20ms delay)
- Cross-realm Kerberos (trusted domains)
- Handler background scanner coordination
- Response marshaling edge cases

**Impact**:
- Regressions not caught until integration tests run (slow feedback)
- Can't test without AD environment
- New developers can't iterate quickly
- Copilot can't generate code with confidence

**Solution**: Build comprehensive unit test suite with mocks

---

### 6. Dependency Injection Not Used

**Problem**: Components are tightly coupled through function calls:

```go
// Handler directly creates ADClient with hardcoded dependencies
client := &ADClient{
    conn: nil,
    // Can't inject mock DNS/Kerberos
}
```

**Impact**:
- Can't mock LDAP for handler tests
- Can't mock DNS for LDAP tests
- Tests are all-or-nothing: integration or nothing
- Hard to add new transport layer (LDAP → REST wrapper)

**Solution**: Use dependency injection via constructors and interfaces

---

## Why This Refactoring Matters Now

### 1. Project is Reaching Critical Mass
- 6,700 LOC in core logic
- 91 functions in single file
- Growing test surface area

### 2. Development Velocity Will Decrease Without Action
- Finding bugs takes longer (large files)
- Adding features requires understanding multiple systems
- Test iterations are slow (30s setup for integration tests)

### 3. Copilot Effectiveness Decreases with File Size
- Large files exceed context window
- Code generation becomes less accurate
- Navigation and understanding harder for AI

### 4. Cost of Refactoring Increases Over Time
- More functions to move
- More coupling to untangle
- Higher risk of breaking changes

## Expected Benefits

### Immediate (Weeks 1-4)
- Unit tests run in <5 seconds vs 30+ for integration
- Developers can iterate 6× faster locally
- Copilot code generation becomes more accurate
- DNS/Kerberos bugs easier to debug

### Medium-term (Weeks 5-8)
- LDAP operations independently testable
- New auth methods (NTLM, SPNEGO) easier to add
- Handler responsibilities clear and focused
- Regression detection automated

### Long-term (Weeks 9-12)
- Codebase easier to understand for new developers
- Architectural patterns established for future growth
- Maintenance burden reduced
- High confidence in code changes

## Risk Mitigation

### Migration Path
Each phase can be completed while old code remains:

1. **Create new modules** with extracted logic
2. **Dual-implement**: Old code calls new implementation
3. **Migrate tests** gradually: integration → unit
4. **Cut over** once new code is stable
5. **Remove** old code

**Zero disruption to functionality or external API.**

### Quality Gates
- New code must have >80% unit test coverage
- All integration tests must continue passing
- No performance regression (measured with benchmarks)
- Backwards compatibility maintained

## Recommended Start Point

**Phase 1: DNS Subsystem Extraction**

Why start here:
1. **Self-contained**: DNS logic is mostly independent
2. **High impact**: 30+ functions removed from ad_client.go
3. **Well-tested**: Easy to write unit tests without external dependencies
4. **Enables future work**: Extracted interfaces needed for handler/LDAP refactoring
5. **Low risk**: DNS changes don't affect LDAP protocol

**Effort**: 2-3 days
**Payoff**: 
- Unit tests run 6× faster
- ad_client.go reduced by 500 lines
- Clear pattern for future extractions

---

## Conclusion

The current architecture works but is becoming a bottleneck to development. The proposed refactoring:

✅ **Improves developer experience** through focused, single-responsibility modules
✅ **Enables fast feedback** with sub-second unit tests
✅ **Enhances Copilot effectiveness** through smaller contexts
✅ **Reduces maintenance burden** through clear boundaries
✅ **Lowers cost of changes** through testability

The strategic path (DNS → Kerberos → LDAP → Handler → Tests) ensures no breaking changes while systematically improving code quality.

**Recommendation**: Begin Phase 1 immediately. The 2-3 day investment will pay dividends through faster iterations in subsequent phases.
