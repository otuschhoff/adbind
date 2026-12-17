// Package addns composes cache-free DNS queries with AD DNS discovery and explicit
// namespace/recursive-capability qualification. Bootstrap is control-plane only.
// Every admitted data lookup uses fresh wire work through a pinned qualified AD pool.
// Constructors perform no I/O or worker startup. DNS is routing evidence, not
// authentication or DNSSEC proof. Separate domains/views require separate owners.
package addns

import (
	"net/netip"
	"time"

	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/internal/dnswire"
)

// Options configures DNS discovery and qualified queries.
// DNS specifies query work limits and borrowed concurrent-safe dial/observation
// hooks; DNS.Servers must be empty. QualificationPolicy defaults to
// QualificationOptimistic, so RecursionProbeZone is optional unless
// QualificationNamespaceAndRecursion or Diagnostics.Enabled is requested. An empty
// Bootstrap reads OS DNS servers on demand and again on topology refresh;
// these are control-plane hints, never automatically admitted data servers.
// Hooks must return promptly and must not synchronously join their owner's Close.
// Above one-slot capacity, one operation and one attempt are reserved for
// topology control; excess data admission fails explicitly rather than queuing.
type Options struct {
	Domain, Site, RecursionProbeZone string
	Bootstrap                        []netip.AddrPort
	// Nil prefers explicit servers then OS configuration; empty disables both.
	// An ordered allowlist disables omitted methods.
	BootstrapMethods                                          []BootstrapMethod
	DNS                                                       dns.Options
	MaxCandidates, MaxAddressesPerCandidate, ConcurrentProbes int
	RefreshTimeout, Cadence, MinSpacing, MaxStale             time.Duration
	QualificationPolicy                                       QualificationPolicy
	// Diagnostics enables evidence capture and explicit post-failure probes.
	// It never enables automatic probes. See Client.Diagnose.
	Diagnostics DiagnosticOptions
}

// Errors returned by the qualified DNS facade.
var (
	ErrInvalidOptions    = dns.ErrInvalidOptions
	ErrCapacity          = dns.ErrCapacity
	ErrMalformed         = dns.ErrMalformed
	ErrNotFound          = dns.ErrNotFound
	ErrNoData            = dns.ErrNoData
	ErrUnavailable       = dns.ErrUnavailable
	ErrInconsistent      = dns.ErrInconsistent
	ErrTopologyChanged   = dns.ErrTopologyChanged
	ErrClosed            = dns.ErrClosed
	ErrCleanupIncomplete = dns.ErrCleanupIncomplete
	// ErrNamespaceScope means a question or required CNAME target is outside
	// the configured namespace-only data scope. No broader lookup is retried.
	ErrNamespaceScope = dnswire.ErrNamespaceScope
)

// TopologyIssue records a failure at a discovery, qualification, or selection stage.
type TopologyIssue struct {
	Stage  string
	Host   string
	Server netip.AddrPort
	Cause  error
}

// Server describes a selected endpoint and the lifetime of its qualification.
type Server struct {
	Address                                       netip.AddrPort
	Token                                         uint64
	QualifiedAt, MembershipAt, AddressAt, Expires time.Time
}

// TopologyResult describes the current discovery and qualification view.
// Qualified counts selected eligible servers, not the entire AD domain.
// Issues explicitly distinguish partial discovery/qualification and selection.
type TopologyResult struct {
	Generation                                                           uint64
	Candidates, Qualified, Unverified, Retired, LastProbes, LastAttempts int
	MembershipComplete                                                   bool
	LastAttempt, LastSuccess, NextRefresh, NextRetry                     time.Time
	LastError                                                            error
	Servers                                                              []Server
	Issues                                                               []TopologyIssue
}

// Snapshot and nested slices are copied; no mutable query owner is exposed.
// ActiveAttempts is the single control/data budget, not summed owner maxima.
type Snapshot struct {
	Closed                           bool
	ActiveOperations, ActiveAttempts int
	Topology                         TopologyResult
	Data                             dns.Snapshot
}
