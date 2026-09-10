# Refactoring Summary & Implementation Strategy

> Historical report. Superseded by [REFACTORING.md](REFACTORING.md), the single active assessment and implementation roadmap as of 2026-09-10. Claims below describe an earlier snapshot.

## Overview

I've created a comprehensive refactoring roadmap to address three key objectives:

1. **Ease of development** for humans and Copilot
2. **Quick detection of breakages** through isolated unit tests  
3. **Maintainability** as the codebase grows

## The Problem

The codebase has reached a critical point:

| Metric | Current | Problem |
|--------|---------|---------|
| Lines in largest file | 3,222 | Hard to navigate, understand, and modify |
| Functions per file | 91 / 59 | Copilot context exhausted |
| Test execution | 30+ seconds | Integration tests only - slow feedback |
| Test coverage | ~2,700 LOC | Mostly integration - hard to isolate bugs |
| Global state | 10+ variables | Impossible to unit test DNS/Kerberos in isolation |
| Package coupling | High | Can't test LDAP without DNS/Kerberos/AD |

**Impact**: Development velocity will decrease as the codebase grows. Cost of adding features increases. Risk of regressions increases.

## The Solution: 5-Phase Refactoring

### High-Level Strategy

```
Phase 1: DNS Subsystem        [2-3 days]  ✓ Enables fast unit testing
Phase 2: Kerberos Subsystem   [2-3 days]  ✓ Isolates auth concerns
Phase 3: LDAP Decomposition   [4-5 days]  ✓ Breaks up monolithic client
Phase 4: Handler Refactoring  [3-4 days]  ✓ Splits responsibilities  
Phase 5: Test Infrastructure  [5-7 days]  ✓ Comprehensive mocks/fixtures
```

**Total**: ~12 weeks (can run in parallel after Phase 1)

### Phase Breakdown

#### Phase 1: DNS Subsystem Extraction
**Goal**: Isolate DNS caching and resolution logic

```
BEFORE:
ad_client.go (3,222 lines, 91 functions)
├── DNS caching (8 functions)
├── DNS servers (6 functions)
├── DNS resolution (8 functions)
└── ... other stuff

AFTER:
ad_client.go (2,700 lines, 60 functions)
pkg/dns/ (400 lines, focused)
├── types.go (interfaces)
├── cache.go (caching logic)
├── server_tier.go (server management)
├── resolver.go (resolution with fallback)
└── dns_test.go (comprehensive tests)
```

**Benefits**:
- DNS unit tests run in <500ms (6× faster than integration)
- Can mock DNS for LDAP tests
- 30+ functions removed from ad_client.go
- Clear dependencies: dns package has no external dependencies

**Effort**: 2-3 days | **ROI**: 6× faster test iteration

---

#### Phase 2: Kerberos Subsystem
**Goal**: Extract authentication logic for independent testing

```
pkg/krb5/
├── types.go (Client interface)
├── config.go (in-memory config builder)
├── client.go (client management)
├── cross_realm.go (cross-realm TGT)
├── cache.go (krb5 client caching)
└── krb5_test.go (tests)
```

**Benefits**:
- LDAP bind logic testable without krb5 setup
- Easy to add new auth methods (NTLM, SPNEGO)
- Clear separation of concerns

**Effort**: 2-3 days

---

#### Phase 3: LDAP Client Decomposition
**Goal**: Break ad_client.go into focused modules

```
pkg/ldapclient/
├── ad_client.go (300 lines, facade)
├── connection.go (200 lines, connection lifecycle)
├── queries.go (500 lines, AD queries)
├── lookup.go (400 lines, user/group lookup)
├── trust_domains.go (300 lines, trusted domains)
├── domain_info.go (200 lines, domain info)
└── (existing: cldap.go, gssapi_ticket_client.go, etc.)
```

**Benefits**:
- Each module has single responsibility
- Easy to add new query types
- Clear interfaces between modules
- Each module independently testable

**Effort**: 4-5 days

---

#### Phase 4: Handler Decomposition
**Goal**: Extract request routing and background scanners

```
pkg/handlers/
├── handler.go (200 lines, request dispatch)
├── request_handlers.go (300 lines, individual handlers)
├── domain_scanner.go (300 lines, background domain refresh)
├── dc_scanner.go (200 lines, background DC discovery)
├── trust_domain_scanner.go (200 lines, background trust scan)
├── response_builder.go (150 lines, response marshaling)
└── (test files for each)
```

**Benefits**:
- Clear responsibility separation
- Each scanner independently testable
- Easy to add new request types or scanners
- Reduced file complexity

**Effort**: 3-4 days

---

#### Phase 5: Testing Infrastructure
**Goal**: Build comprehensive unit test suite with mocks

```
pkg/testutil/
├── mocks.go (Mock DNS, LDAP, Kerberos clients)
├── fixtures.go (AD object builders)
├── assert.go (Custom assertions)
└── helpers.go (Test utilities)

All packages get comprehensive unit tests:
├── pkg/dns/*_test.go (100% coverage)
├── pkg/krb5/*_test.go (90%+ coverage)
├── pkg/ldapclient/*_test.go (90%+ coverage)
└── pkg/handlers/*_test.go (85%+ coverage)
```

**Benefits**:
- Unit tests complete in <5 seconds
- Tests run without AD environment
- Comprehensive mocks enable fast iteration
- Clear patterns for new test development

**Effort**: 5-7 days (distributed across phases)

---

## Key Design Principles

### 1. Dependency Injection
```go
// BEFORE: Hard to test
func discoverDC(domain string) (string, error) {
    // Uses global DNS cache, hardcoded servers
    addrs := lookupSRVWithFallback(service, ...)
}

// AFTER: Easy to test
func (c *ADClient) discoverDC(ctx context.Context, domain string) (string, error) {
    // Uses injected resolver
    addrs, err := c.resolver.LookupSRV(ctx, service)
}
```

### 2. Interface-Based Abstraction
```go
type Resolver interface {
    LookupSRV(ctx context.Context, service string) (cname string, addrs []*net.SRV, err error)
    LookupHost(ctx context.Context, hostname string) (addrs []string, err error)
    LookupAddr(ctx context.Context, ipAddr string) (names []string, err error)
}

// Can implement with real net.Resolver
// Can implement with mock for tests
// Can implement with logging wrapper for debugging
```

### 3. Single Responsibility
```go
// BEFORE: cache, resolution, fallback, server tracking all in one file
file: dns_resolution.go (500 lines)

// AFTER: Each concern has its own module
dns/cache.go (100 lines) - only caching
dns/resolver.go (150 lines) - only resolution
dns/server_tier.go (150 lines) - only server management
```

### 4. Testability First
```go
// Every module designed for unit testing:
// - No global state
// - Injected dependencies  
// - Interfaces for mocking
// - Pure functions where possible
```

---

## Timeline & Milestones

### Week 1-2: Foundation
- **Phase 1**: DNS extraction (2-3 days)
  - Reduced ad_client.go by 500 lines
  - DNS package with 95%+ test coverage
  - Enables fast DNS testing

- **Phase 2**: Kerberos extraction (2-3 days)
  - Auth logic isolated
  - Ready for testing

### Week 3-4: Parallel Work
- **Phase 5**: Start test infrastructure in parallel with Phases 3-4
  - Build mock utilities
  - Establish test patterns

- **Phase 4**: Handler refactoring
  - Split responsibilities
  - Test scanners independently

### Week 5-6: Completion
- **Phase 3**: LDAP decomposition
  - Break up monolithic client
  - Complete test coverage

- **Cleanup**: Final integration, documentation

---

## Success Metrics

### Performance
- **Test execution**: Unit tests <5 seconds (was 30+ seconds)
- **Test feedback**: Iterate 6× faster locally
- **Test isolation**: No global state interference

### Code Quality
- **File size**: Max 500 lines per file (down from 3,200)
- **Functions per file**: Max 20 per file (down from 91)
- **Test coverage**: 80%+ for unit tests
- **Cyclomatic complexity**: <10 per function

### Development
- **New feature time**: 50% reduction (clear areas to modify)
- **Bug fix time**: 70% reduction (isolated tests pinpoint issues)
- **Copilot effectiveness**: Improves with smaller contexts

---

## Risk Mitigation

### Zero Breaking Changes
- Each phase can run while old code remains
- Dual implementation: old code calls new
- Migrate tests gradually
- Cut over once stable

### Quality Gates
- All existing tests must pass
- New code requires 80%+ unit test coverage
- No performance regression
- Backwards compatible API

### Rollback Plan
- Each phase is a separate branch
- Can revert to main at any point
- Tag stable versions: v1.x.x-phase-N

---

## Documentation Created

| Document | Purpose | Details |
|----------|---------|---------|
| **REFACTORING_ROADMAP.md** | Strategic overview | 5-phase plan, timelines, benefits |
| **ARCHITECTURE_ASSESSMENT.md** | Problem analysis | Current issues, impact analysis, justification |
| **PHASE_1_DNS_EXTRACTION.md** | Technical guide | DNS functions inventory, module structure, interfaces, tests |
| **PHASE_1_CHECKLIST.md** | Executable plan | Step-by-step checklist, gotchas, success criteria |

## Recommended Next Steps

### Immediate (This Week)
1. ✅ Review refactoring documents
2. ✅ Understand proposed architecture
3. ✅ Plan Phase 1 kickoff

### Short-term (Next Week)
1. Create feature branch for Phase 1
2. Start DNS package extraction
3. Build unit tests in parallel
4. Measure progress against checklist

### Medium-term (Weeks 2-12)
1. Complete phases sequentially or in parallel
2. Track metrics and adjust timeline as needed
3. Share progress through documentation updates
4. Gather feedback after each phase

---

## FAQ

**Q: Will this break existing functionality?**
A: No. Each phase uses dual-implementation (old calls new). Zero user-facing changes.

**Q: How long does this really take?**
A: Realistically 12-14 weeks with one developer. Can compress to 8 weeks with pair programming. Each phase is independent after Phase 1.

**Q: Should I start now or wait?**
A: Start Phase 1 immediately. The earlier you start, the sooner you get benefits. Waiting only increases the cost (more code to refactor).

**Q: What if I find issues during refactoring?**
A: Document in REFACTORING_PROGRESS.md, adjust subsequent phases, share with team. Flexibility is key.

**Q: Can I parallelize the phases?**
A: Phase 1 must complete first (enables others). Phases 2-5 can overlap. Phase 5 runs continuously as foundation.

**Q: What about external dependencies?**
A: No new dependencies needed. Uses only Go stdlib and existing imports (gokrb5, go-ldap).

---

## Conclusion

The refactoring roadmap provides a **clear, phased approach** to restructuring the codebase for:

✅ **Better development experience** - smaller, focused modules  
✅ **Faster feedback loops** - sub-second unit tests  
✅ **Higher code quality** - clear responsibilities and interfaces  
✅ **Easier maintenance** - isolated changes, reduced risk  
✅ **Copilot-friendly** - smaller contexts, better code generation  

**Start with Phase 1** (DNS extraction). It's the highest-value first step, enables everything else, and demonstrates the refactoring pattern for subsequent phases.

All documentation is in the repository. Reference the specific guide for each phase.
