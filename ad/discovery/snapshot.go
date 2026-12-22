package discovery

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"

	"github.com/otuschhoff/adbind/ad/internal/dnscache"
	"github.com/otuschhoff/adbind/ad/internal/dnsname"
	"github.com/otuschhoff/adbind/ad/internal/route"
	"github.com/otuschhoff/adbind/ad/observe"
)

type srvExactKey struct {
	address  string
	priority uint16
	weight   uint16
}

func (locator *Locator) records(records []*net.SRV, role Role, local bool) ([]Endpoint, error) {
	if len(records) > locator.limit {
		return nil, fmt.Errorf("%w: SRV record count exceeds %d", ErrCapacity, locator.limit)
	}
	result := make([]Endpoint, 0, len(records))
	indices := make(map[string]int, len(records))
	seen := make(map[srvExactKey]struct{}, len(records))
	unavailable := false
	for _, record := range records {
		if record == nil {
			return nil, errors.New("nil discovery SRV record")
		}
		if record.Target == "." {
			unavailable = true
			continue
		}
		endpoint, err := endpointFromSRV(record, role, local)
		if err != nil {
			return nil, err
		}
		key := endpoint.Address()
		exact := srvExactKey{address: key, priority: record.Priority, weight: record.Weight}
		if _, dup := seen[exact]; dup {
			continue
		}
		seen[exact] = struct{}{}
		index, exists := indices[key]
		if !exists {
			indices[key] = len(result)
			result = append(result, endpoint)
			continue
		}
		if combineErr := combineRecord(&result[index], endpoint); combineErr != nil {
			return nil, combineErr
		}
	}
	return validateSRVAvailability(result, unavailable)
}

func endpointFromSRV(record *net.SRV, role Role, local bool) (Endpoint, error) {
	host := normalizeName(record.Target)
	if _, ipErr := netip.ParseAddr(host); !dnsname.Valid(host) || ipErr == nil || record.Port == 0 {
		return Endpoint{}, fmt.Errorf("invalid discovery SRV target %q or port %d", record.Target, record.Port)
	}
	return Endpoint{FQDN: host, Port: record.Port, Role: role, Priority: record.Priority, Weight: record.Weight, LocalSite: local}, nil
}

func validateSRVAvailability(result []Endpoint, unavailable bool) ([]Endpoint, error) {
	if unavailable && len(result) != 0 {
		return nil, errors.New("SRV service-unavailable target mixed with controllers")
	}
	if len(result) == 0 {
		return nil, ErrNotFound
	}
	return result, nil
}

func combineRecord(previous *Endpoint, endpoint Endpoint) error {
	switch {
	case endpoint.Priority < previous.Priority:
		*previous = endpoint
	case endpoint.Priority == previous.Priority:
		weight := uint32(previous.Weight) + uint32(endpoint.Weight)
		if weight > math.MaxUint16 {
			return fmt.Errorf("%w: aggregated SRV weight exceeds uint16", ErrCapacity)
		}
		previous.Weight = uint16(weight)
	}
	return nil
}

func mergeEndpoints(domain, local []Endpoint) []Endpoint {
	result := append([]Endpoint(nil), domain...)
	indices := make(map[string]int, len(result))
	for index, endpoint := range result {
		indices[endpoint.Address()] = index
	}
	for _, endpoint := range local {
		if index, exists := indices[endpoint.Address()]; exists {
			result[index] = endpoint
		} else {
			indices[endpoint.Address()] = len(result)
			result = append(result, endpoint)
		}
	}
	return result
}

func (locator *Locator) resolve(ctx context.Context, endpoints []Endpoint) ([]Endpoint, []Issue, error) {
	hosts := make([]string, 0, len(endpoints))
	for _, endpoint := range endpoints {
		hosts = append(hosts, endpoint.FQDN)
	}
	resolved := ResolveHosts(ctx, hosts, locator.resolver.LookupHost)
	var issues []Issue
	result := make([]Endpoint, 0, len(endpoints))
	var failures []error
	for _, endpoint := range endpoints {
		answer := resolved[endpoint.FQDN]
		err := answer.Err
		if err == nil {
			err = addResolvedAddresses(&endpoint, answer.Addresses)
		}
		if err != nil {
			failures = append(failures, err)
			issues = append(issues, Issue{Stage: "host-address", Err: fmt.Errorf("%s: %w", endpoint.FQDN, err)})
			continue
		}
		result = append(result, endpoint)
	}
	if err := discoveryContextErr(ctx); err != nil {
		return nil, issues, err
	}
	for _, failure := range failures {
		if errors.Is(failure, ErrCapacity) {
			return nil, issues, failure
		}
	}
	if len(result) == 0 {
		return nil, issues, errors.Join(append([]error{ErrNotFound}, failures...)...)
	}
	return result, issues, nil
}

func addResolvedAddresses(endpoint *Endpoint, addresses []string) error {
	if len(addresses) > MaxAddresses {
		return fmt.Errorf("%w: addresses for %s exceed %d", ErrCapacity, endpoint.FQDN, MaxAddresses)
	}
	seen := make(map[netip.Addr]struct{}, len(addresses))
	endpoint.Addresses = make([]netip.Addr, 0, len(addresses))
	for _, text := range addresses {
		address, err := netip.ParseAddr(text)
		if err != nil {
			return fmt.Errorf("invalid address for %s: %w", endpoint.FQDN, err)
		}
		address = address.Unmap()
		if _, dup := seen[address]; !dup {
			seen[address] = struct{}{}
			endpoint.Addresses = append(endpoint.Addresses, address)
		}
	}
	if len(endpoint.Addresses) == 0 {
		return fmt.Errorf("%w: no addresses for %s", ErrNotFound, endpoint.FQDN)
	}
	return nil
}

func (locator *Locator) publish(ctx context.Context, role Role, endpoints []Endpoint, issues []Issue, site string) {
	var event InventoryEvent
	locator.mu.Lock()
	if locator.closed {
		locator.mu.Unlock()
		return
	}
	owned := make(map[string]Endpoint, len(endpoints))
	candidates := make([]route.Candidate, 0, len(endpoints))
	for _, endpoint := range endpoints {
		key := endpoint.Address()
		owned[key] = cloneEndpoint(endpoint)
		candidates = append(candidates, route.Candidate{Key: key, IPs: endpoint.Addresses, LocalSite: endpoint.LocalSite, Priority: endpoint.Priority, Weight: endpoint.Weight})
	}
	if locator.inventory != nil {
		for _, previous := range locator.serviceInventoryLocked(role).Candidates {
			current, present := owned[previous.Address()]
			if !present || !slices.Equal(previous.Addresses, current.Addresses) {
				event.Retired = append(event.Retired, cloneEndpoint(previous))
			}
		}
	}
	locator.routes.ReplaceCandidates(route.DCRole(role), candidates)
	locator.endpoints[role] = owned
	locator.issues[role] = append([]Issue(nil), issues...)
	locator.site = site
	locator.generation++
	locator.published[role] = locator.generation
	delete(locator.fresh, role)
	if len(issues) == 0 {
		locator.fresh[role] = dnscache.DependenciesFrom(ctx)
		locator.freshSite[role] = site
	}
	if locator.inventory != nil {
		event.Domain, event.Site = locator.domain, locator.site
		event.Published, event.Scope = true, observe.ScopeFromContext(ctx)
		event.Current = locator.serviceInventoryLocked(role)
	}
	locator.mu.Unlock()
	if locator.inventory != nil {
		locator.inventory(event)
	}
}

// Snapshot performs no I/O. It orders current candidates using role-specific
// health, site, SRV priority and weighted selection. It remains usable after
// Close for final diagnostics; returned health then reports stopped.
func (locator *Locator) Snapshot(role Role) (Result, error) {
	if locator == nil {
		return Result{}, ErrClosed
	}
	role, err := requestRole(Request{Role: role})
	if err != nil {
		return Result{}, err
	}
	locator.mu.RLock()
	defer locator.mu.RUnlock()
	dcs := locator.routes.GetAllDCsWithRole(route.DCRole(role))
	result := Result{
		Domain: locator.domain, Site: locator.site, Generation: locator.generation,
		ProtectionRevision: locator.routes.ProtectionRevision(),
		Candidates:         make([]Endpoint, 0, len(dcs)),
		Issues:             append([]Issue(nil), locator.issues[role]...),
	}
	for _, dc := range dcs {
		endpoint := cloneEndpoint(locator.endpoints[role][dc.FQDN])
		health := locator.routes.Health(endpoint.Address(), route.DCRole(role))
		endpoint.Health = EndpointHealth{Status: HealthStatus(health.Status), Reason: string(health.Reason), Generation: health.Generation, Revision: health.Revision, At: health.At, NextProbe: health.NextProbe}
		if locator.closed {
			endpoint.Health.Status = HealthStopped
		}
		result.Candidates = append(result.Candidates, endpoint)
	}
	return result, nil
}
