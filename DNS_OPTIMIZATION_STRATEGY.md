# DNS Optimization Strategy

## Overview

> Historical strategy. Superseded by [REFACTORING.md](REFACTORING.md), the single active assessment and implementation roadmap as of 2026-09-10.

This document outlines the DNS server selection and routing strategy for adbind, optimizing for performance and reliability when working with Active Directory domains.

## Current State

- OS-supplied DNS servers loaded from /etc/resolv.conf
- Optional domain-specific DNS servers configured
- Optional site-specific DNS servers configured
- Fallback timing controlled by FallbackWait parameter

## Optimization Goals

1. **Immediate fallback**: If preferred servers list is empty, use fallback immediately (DONE)
2. **Domain DC discovery**: Upon domain connection, discover and cache all DCs
3. **Domain-centric DNS**: Use domain DCs as the primary DNS servers for ALL requests
4. **Replace OS servers**: Domain DCs replace OS-supplied servers as the default DNS tier
5. **Site optimization**: Once site name is known, promote site-local DCs to preferred tier
6. **Trusted domain deferral**: Use trusted domain DCs only after successful initialization

## Implementation Strategy

### Phase 1: Joined Domain Initialization (Immediate)

**When**: ADClient successfully connects to the joined domain
**What**: 
- Extract DC list from LDAP connection
- Call `ServerTierManager.SetDomainServers(joinedDomain, dcList)`
- This sets domain DCs as the preferred servers for the joined domain

**Implementation Points**:
- In `pkg/ldapclient/ad_client.go`:
  - After successful LDAP bind, discover domain DCs via LDAP query
  - Call `SetDomainServers()` with the DC list
  - Logging: "DNS servers optimized for domain X: [list of DCs]"

### Phase 2: Site Detection (After 5-10 seconds)

**When**: Site name is detected via CLDAP or LDAP rootDSE
**What**:
- Extract site-local DC list
- Call `ServerTierManager.SetSiteServers(joinedDomain, siteName, siteLocalDCList)` 
- Site-local DCs become the new preferred tier, domain DCs become fallback

**Implementation Points**:
- In `pkg/handlers/handler_background.go`:
  - After site detection, call `SetDomainSitePreference()`
  - Then call `GetServerTierManager().SetSiteServers()`

### Phase 3: Trusted Domain Deferral

**When**: Trusted domains are being queried
**What**:
- Do NOT set trusted domain DCs as preferred servers until:
  1. Trusted domain is successfully initialized
  2. Trusted domain DC list is retrieved and verified
  3. Only then, optionally set them for DNS queries within that domain

**Implementation Points**:
- In `pkg/ldapclient/ad_client.go`:
  - In `GetTrustedDomainGUID()` and similar methods
  - Only after successful connection, cache the DC list
  - Consider using trusted domain DCs for subsequent queries

### DNS Server Tier Hierarchy

```
For joined domain:
  1. Site-local DCs (once site name known)
  2. All domain DCs (from initial discovery)
  3. OS-supplied servers (fallback only)

For trusted domains:
  1. Trusted domain DCs (only after successful init)
  2. Joined domain DCs (fallback)
  3. OS-supplied servers (final fallback)

For other queries:
  1. Joined domain DCs (default)
  2. OS-supplied servers (fallback)
```

## Code Changes Required

### 1. ServerTierManager enhancements
- Already has `SetDomainServers()` - can be used ✓
- Already has `SetSiteServers()` - can be used ✓
- Need method to explicitly get/set current tier state

### 2. ADClient initialization
- After LDAP connect/bind: Discover domain DCs and call `SetDomainServers()`
- Consider querying `(objectClass=nTDSDSA)` or reading from global catalog

### 3. Handler background scanner
- After site detection: Call `SetSiteServers()` with site-local DCs
- Log the DNS server tier transitions

### 4. Trusted domain handling
- Defer setting trusted domain DNS servers until successful connection
- Cache DC list from each trusted domain when first accessed
- Only use after verification

## Benefits

1. **Performance**: Direct communication with domain DCs instead of OS DNS servers
2. **Reliability**: Domain DCs are primary DNS authority, more reliable
3. **SRV discovery**: Faster SRV lookups for DC discovery itself
4. **Site optimization**: Once site is known, load balances to local DCs first
5. **Offline capability**: Can still reach DCs even if OS DNS fails

## Rollout Plan

1. **Immediate**: Implement Phase 1 in ADClient initialization
2. **Short-term**: Implement Phase 2 in background scanner
3. **Medium-term**: Implement Phase 3 for trusted domain optimization
4. **Monitor**: Track DNS lookup success rates before/after optimization
