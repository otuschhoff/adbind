// Package discovery provides instance-owned, unauthenticated AD discovery.
// Candidates are routing hints, not authenticated identity or service-health
// proof. Constructors never read host configuration, dial, or start workers.
package discovery

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/dnsclient"
	"github.com/otuschhoff/adbind/ad/internal/flight"
	"github.com/otuschhoff/adbind/ad/internal/route"
	"github.com/otuschhoff/adbind/ad/observe"
)

// Role identifies a service advertised by a domain controller.
type Role uint32

// Service roles recognized by discovery and its callers.
const (
	RoleLDAP Role = 1 << iota
	RoleKerberos
	RoleDNS
)

// Limits on controller discovery and its owned DNS lookups.
const (
	DefaultMaxControllers = 256
	MaxControllers        = 4096
	MaxAddresses          = 64
	MaxDNSServers         = 32
	LookupTimeout         = 5 * time.Second
)

// Errors classify discovery configuration, lifecycle, and endpoint failures.
var (
	ErrClosed = flight.ErrClosed
	// ErrProtection lets an upper layer attribute a protocol protection failure
	// without importing its LDAP or Kerberos implementation into discovery.
	ErrProtection      = route.ErrProtection
	ErrInvalidOptions  = errors.New("invalid discovery options")
	ErrCapacity        = errors.New("discovery capacity exceeded")
	ErrNotFound        = dnsclient.ErrNotFound
	ErrBackoff         = errors.New("endpoint in backoff")
	ErrUnknownEndpoint = errors.New("endpoint is not currently owned by this locator")
	ErrInvalidAttempt  = errors.New("attempt does not belong to this locator or was already finished")
)

// Resolver is borrowed, must support concurrent calls and honor cancellation.
// It is never closed. Refresh requires the additional Invalidate(string) method.
type Resolver interface {
	LookupSRV(context.Context, string) (string, []*net.SRV, error)
	LookupHost(context.Context, string) ([]string, error)
}

// Options is copied by New. Explicit DNS servers or a borrowed Resolver are
// required; there is no ambient DNS, logger, database or domain registry.
// Domain, Site and server hostnames use ASCII DNS labels. DialContext must
// honor cancellation. MaxControllers bounds each raw SRV response and the
// combined distinct endpoint count per role; excess data is an error.
// Cache bounds apply to owned DNS, or NewAD's owned discovery adapter. A
// generic borrowed Resolver owns its caching and rejects these limits.
type Options struct {
	Domain, Site       string
	DNSServers         []string
	FallbackDNSServers []string
	FallbackDelay      time.Duration
	DialContext        func(context.Context, string, string) (net.Conn, error)
	Resolver           Resolver
	Probe              Probe
	Hooks              observe.Hooks
	MaxControllers     int
	CacheMaxEntries    int
	CacheMaxBytes      int
	// Inventory opts into DC hostname/address publication. Borrowed callbacks
	// must be concurrent-safe, prompt, and must not close/reenter the owner.
	Inventory func(InventoryEvent)
}

// Request selects exactly one role (zero means LDAP). Refresh invalidates the
// selected role's SRV and known host records before lookup. Concurrent requests
// for that role share the outstanding operation, including its refresh policy.
type Request struct {
	Role    Role
	Refresh bool
}

// HealthStatus describes the observed availability of an endpoint.
type HealthStatus string

// Endpoint health states reported by the locator.
const (
	HealthUnknown     HealthStatus = "unknown"
	HealthHealthy     HealthStatus = "healthy"
	HealthDegraded    HealthStatus = "degraded"
	HealthUnavailable HealthStatus = "unavailable"
	HealthStopped     HealthStatus = "stopped"
)

// EndpointHealth records an endpoint's health at a specific routing revision.
type EndpointHealth struct {
	Status               HealthStatus
	Reason               string
	Generation, Revision uint64
	At, NextProbe        time.Time
}

// Endpoint keeps the concrete SRV identity separate from dial addresses. Port,
// priority and weight are those advertised by SRV, not hardcoded service ports.
type Endpoint struct {
	FQDN             string
	Port             uint16
	Addresses        []netip.Addr
	Role             Role
	Priority, Weight uint16
	LocalSite        bool
	Health           EndpointHealth
}

// Address returns the SRV host and port, not a resolved dial address.
func (endpoint Endpoint) Address() string {
	return net.JoinHostPort(endpoint.FQDN, strconv.Itoa(int(endpoint.Port)))
}

// SiteHint is unauthenticated Netlogon metadata. Empty Domain means the probe
// did not supply it; a different nonempty domain is rejected by the locator.
type SiteHint struct {
	Domain, ClientSite, ServerSite string
}

// Probe is optional and must support cancellation and concurrent calls.
// discovery/netlogon supplies the opt-in wire implementation.
type Probe func(context.Context, Endpoint) (SiteHint, error)

// Issue records a nonfatal discovery failure and the stage at which it occurred.
type Issue struct {
	Stage string
	Err   error
}

// Result and its nested slices are caller-owned snapshots. Issues explicitly
// report nonfatal site/probe/address errors; failed primary discovery returns
// an error rather than synthesizing a bare-domain candidate.
type Result struct {
	Domain     string
	Site       string
	Generation uint64
	// ProtectionRevision also records late protection evidence that cannot
	// overwrite a newer health result. It never authenticates an endpoint.
	ProtectionRevision uint64
	Candidates         []Endpoint
	Issues             []Issue
}

// Attempt is an opaque, single-use health token scoped to its locator. Stale
// generations may finish harmlessly, but cannot restore retired endpoints.
type Attempt struct {
	owner    *Locator
	token    route.Attempt
	finished *atomic.Bool
}
