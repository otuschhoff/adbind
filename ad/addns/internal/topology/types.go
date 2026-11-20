// Package topology owns the private, on-demand AD DNS control plane. It is not
// an importer API or an AD identity/DNSSEC verifier. New performs no I/O.
package topology

import (
	"context"
	"net/netip"
	"time"

	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/internal/dnswire"
)

// Defaults for discovery and refresh bounds.
const (
	DefaultMaxCandidates  = 256
	DefaultRefresh        = 30 * time.Second
	DefaultSpacing        = time.Second
	DefaultStale          = 5 * time.Minute
	DefaultRefreshTimeout = 2 * time.Second
)

// Options is private and copied. Now and Label are deterministic test seams;
// the future facade must not expose them as ambient configuration.
type Options struct {
	Domain, Site, RecursionProbeZone              string
	Bootstrap                                     []netip.AddrPort
	BootstrapMethods                              []BootstrapMethod
	DNS                                           dns.Options
	MaxCandidates                                 int
	MaxAddressesPerCandidate                      int
	ConcurrentProbes                              int
	RefreshTimeout, Cadence, MinSpacing, MaxStale time.Duration
	Budget                                        *dnswire.Budget
	Now                                           func() time.Time
	Label                                         func() (string, error)
	SystemServers                                 func(context.Context) ([]netip.AddrPort, error)
	SkipRecursionProbe                            bool
	RequireProbeZone                              bool
}

// Issue records a failed topology stage and its cause.
type Issue struct {
	Stage  string
	Host   string
	Server netip.AddrPort
	Cause  error
}

// Server carries the qualification token and expiry of an endpoint.
type Server struct {
	Address                                       netip.AddrPort
	Token                                         uint64
	QualifiedAt, MembershipAt, AddressAt, Expires time.Time
}

// Plan is immutable to the owner and caller-owned. Validate rechecks tokens
// and time eligibility, not equality with an unrelated newer generation.
type Plan struct {
	Generation uint64
	Servers    []Server
	Issues     []Issue
}

// Snapshot describes the current owner state and selected servers.
type Snapshot struct {
	Generation                                                           uint64
	Closed                                                               bool
	ActiveOperations, ActiveAttempts                                     int
	Candidates, Qualified, Unverified, Retired, LastProbes, LastAttempts int
	MembershipComplete                                                   bool
	LastAttempt, LastSuccess, NextRefresh, NextRetry                     time.Time
	LastError                                                            error
	Servers                                                              []Server
	Issues                                                               []Issue
}

// Result contains the topology view after a refresh request.
type Result struct {
	Snapshot
}

type host struct {
	name       string
	ns, local  bool
	membership time.Time
	addressAt  time.Time
	addresses  []netip.Addr
}
