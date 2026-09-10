# DNS Server Management Refactoring: DCRouter Integration

> Historical backlog. Consolidated into [REFACTORING.md](../../REFACTORING.md), the single active assessment and implementation roadmap as of 2026-09-10. Conflicting historical DNS-selection proposals are resolved there.

## Objective

Refactor DNS server management to use DCRouter as the single source of truth for DNS-capable domain controllers, eliminating duplicate per-domain DNS server pools and simplifying DNS server selection logic.

## Background

Currently, pkg/dns maintains its own per-domain pools of DNS server candidates. This duplicates state that DCRouter already tracks and creates consistency issues. DCRouter now discovers and tracks DNS-capable DCs automatically, so DNS package should query DCRouter directly instead of managing separate pools.

## Tasks

### Phase 1: Discovery & Analysis

- [ ] **Audit current DNS server management in pkg/dns/**
  - Identify all places where per-domain DNS server pools are maintained
  - Document current DNS server selection logic
  - Find UpdateDomainDNSServersFromSRV and similar pool management functions
  - Understand bootstrap server handling
  - Map out preferred vs other DC logic

### Phase 2: Integration with DCRouter

- [ ] **Add DCRouter query methods to dns package**
  - Import dcrouter package into pkg/dns
  - Add method to query available domains from DCRouter
  - Add method to get all DNS-capable DCs for a domain
  - Ensure proper ordering/priority of results

- [ ] **Replace per-domain DNS pools with DCRouter queries**
  - Replace static pool lookups with DCRouter.GetAllDCsWithRole(DCRoleDNS)
  - Remove UpdateDomainDNSServersFromSRV or redirect to DCRouter
  - Update resolver to query DCRouter for DNS servers dynamically

### Phase 3: Primary Domain DNS Server Selection

- [ ] **Implement DNS-capable DC discovery for primary domain**
  - Query DCRouter for DNS-capable DCs in joined/primary domain
  - Use first DNS-capable DC as primary DNS server
  - Fall back to bootstrap DNS server only if no DNS-capable DC found
  - Remove any hardcoded DNS server preferences

### Phase 4: Trusted Domain Support

- [ ] **Implement trusted domain DNS server selection**
  - For trusted domains, collect DNS-capable DCs from:
    * Primary/joined domain (DCs that can resolve trusted domain queries)
    * The trusted domain itself (once discovered)
  - Pool all DNS-capable DCs together for trusted domain queries
  - No distinction between "primary domain DC" vs "trusted domain DC"

### Phase 5: Simplification

- [ ] **Remove preferred/other DC distinction in DNS selection**
  - Use GetAllDCsWithRole(DCRoleDNS) instead of GetPreferredDCWithRole
  - Flatten the hierarchy - treat all DNS-capable DCs equally
  - Let resolver handle failover/retry across all available DNS DCs
  - Remove any preferred site logic from DNS server selection

- [ ] **Remove obsolete DNS pool management code**
  - Delete per-domain DNS server pool data structures
  - Remove UpdateDomainDNSServersFromSRV function (or make it no-op)
  - Clean up any DNS server caching that duplicates DCRouter state
  - Remove preferred/other DC tracking specific to DNS

### Phase 6: Validation

- [ ] **Test DNS server selection from DCRouter**
  - Verify primary domain uses DNS-capable DC when available
  - Verify bootstrap server used as fallback when no DC has DNS role
  - Verify trusted domain queries work with pooled DCs
  - Test failover when DNS-capable DC becomes unavailable
  - Verify no regressions in DNS resolution

## Architecture Changes

### Before
```
pkg/dns/
  - Maintains per-domain DNS server pools
  - UpdateDomainDNSServersFromSRV() populates pools
  - Separate tracking of preferred vs other DNS servers
  - Bootstrap + domain-specific pools
```

### After
```
pkg/dns/
  - Queries DCRouter for DNS-capable DCs dynamically
  - No per-domain pools or state
  - GetAllDCsWithRole(DCRoleDNS) provides flat list
  - Bootstrap server + DCRouter DCs (no distinction)
```

## Benefits

- **Single source of truth**: DCRouter owns DC discovery and capability tracking
- **Automatic DNS detection**: DCRouter already tests for DNS capability
- **Simplified code**: Remove duplicate pool management from pkg/dns
- **Consistent behavior**: DNS selection matches DC selection elsewhere
- **Better failover**: All DNS-capable DCs available for any query
- **Real-time updates**: DNS capability changes reflected immediately via DCRouter

## Notes

- DCRouter's DNS capability testing already validates DCs can serve DNS
- DCRouter event hooks (OnDcRoleAddDNS) could trigger DNS server list updates if needed
- Bootstrap DNS server should remain as ultimate fallback
- This change makes DNS server selection consistent with LDAP/KRB DC selection
