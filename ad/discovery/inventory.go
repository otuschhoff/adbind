package discovery

import (
	"cmp"
	"context"
	"slices"

	"github.com/otuschhoff/adbind/ad/internal/route"
	"github.com/otuschhoff/adbind/ad/observe"
)

// ServiceInventory contains current candidates only. Discovered distinguishes
// an unpublished role from a published empty result (including proven absence).
// Generation is the last publication for this role, not a discovery attempt.
type ServiceInventory struct {
	Role               Role
	Discovered         bool
	Generation         uint64
	ProtectionRevision uint64
	Candidates         []Endpoint
}

// Inventory is an owned, read-only snapshot. DNS resolver candidates are never
// DC candidates. Closed inventories remain readable, with stopped health.
type Inventory struct {
	Domain, Site   string
	Closed         bool
	LDAP, Kerberos ServiceInventory
}

// InventoryEvent reports validated advertised SRV identities or a topology
// publication, never service reachability. Advertised can include unresolved
// targets that never become routable candidates. When Published is true,
// Current replaces the role's previous inventory; Retired contains removed or
// address-replaced candidates. Consumers can retain lifetime history themselves.
// Callbacks may overlap or arrive out of generation order; compare Generation
// separately per role. All nested slices are owned by this callback invocation.
// No event is emitted merely by reading Inventory. Advertisements may precede
// failed address resolution; they do not imply successful discovery. No SDK
// lifetime history is retained.
type InventoryEvent struct {
	Domain, Site string
	Scope        observe.Scope
	Published    bool
	Advertised   []Endpoint
	Current      ServiceInventory
	Retired      []Endpoint
}

// Clone returns an independently owned deep copy of event, cloning Advertised,
// Current.Candidates, Retired, and every endpoint's Addresses slice so
// callbacks can retain history without aliasing SDK-owned buffers.
func (event InventoryEvent) Clone() InventoryEvent {
	event.Advertised = cloneEndpointSlice(event.Advertised)
	event.Current.Candidates = cloneEndpointSlice(event.Current.Candidates)
	event.Retired = cloneEndpointSlice(event.Retired)
	return event
}

func cloneEndpointSlice(endpoints []Endpoint) []Endpoint {
	if endpoints == nil {
		return nil
	}
	out := make([]Endpoint, len(endpoints))
	for i, ep := range endpoints {
		out[i] = cloneEndpoint(ep)
	}
	return out
}

func (locator *Locator) advertised(ctx context.Context, role Role, endpoints []Endpoint) {
	if locator.inventory == nil {
		return
	}
	locator.mu.RLock()
	event := InventoryEvent{
		Domain: locator.domain, Site: locator.site,
		Scope: observe.ScopeFromContext(ctx), Current: locator.serviceInventoryLocked(role),
		Advertised: make([]Endpoint, 0, len(endpoints)),
	}
	for _, endpoint := range endpoints {
		candidate := cloneEndpoint(endpoint)
		candidate.Health.Status = HealthUnknown
		event.Advertised = append(event.Advertised, candidate)
	}
	locator.mu.RUnlock()
	locator.inventory(event)
}

func (locator *Locator) serviceInventoryLocked(role Role) ServiceInventory {
	owned, discovered := locator.endpoints[role]
	result := ServiceInventory{
		Role: role, Discovered: discovered,
		Generation: locator.published[role], ProtectionRevision: locator.routes.ProtectionRevision(),
		Candidates: make([]Endpoint, 0, len(owned)),
	}
	for _, current := range owned {
		endpoint := cloneEndpoint(current)
		health := locator.routes.Health(endpoint.Address(), route.DCRole(role))
		endpoint.Health = EndpointHealth{
			Status: HealthStatus(health.Status), Reason: string(health.Reason),
			Generation: health.Generation, Revision: health.Revision, At: health.At, NextProbe: health.NextProbe,
		}
		if locator.closed {
			endpoint.Health.Status = HealthStopped
		}
		result.Candidates = append(result.Candidates, endpoint)
	}
	slices.SortFunc(result.Candidates, func(a, b Endpoint) int {
		return cmp.Or(cmp.Compare(a.FQDN, b.FQDN), cmp.Compare(a.Port, b.Port))
	})
	return result
}

// Inventory performs no I/O, admission, routing selection or lazy discovery.
// It returns a consistent snapshot of both roles, including after Close.
func (locator *Locator) Inventory() Inventory {
	if locator == nil {
		return Inventory{Closed: true}
	}
	locator.mu.RLock()
	defer locator.mu.RUnlock()
	return Inventory{
		Domain: locator.domain, Site: locator.site, Closed: locator.closed,
		LDAP: locator.serviceInventoryLocked(RoleLDAP), Kerberos: locator.serviceInventoryLocked(RoleKerberos),
	}
}
