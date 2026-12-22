// Package dns provides an instance-owned, cache-free DNS query client.
//
// Servers are explicit numeric endpoints. Constructors perform no I/O; queries
// neither consult host configuration nor reuse answers or other callers' work.
// Results are caller-owned. DNS responses are routing data, not authentication
// evidence. Clients must not be copied. Close cancels and joins owned operations;
// borrowed dialers and hooks remain caller-owned and must honor cancellation.
package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/internal/dnswire"
	"github.com/otuschhoff/adbind/ad/observe"
)

// Defaults used for zero-valued optional limits in Options.
const (
	DefaultTimeout           = 5 * time.Second
	DefaultAttemptTimeout    = 2 * time.Second
	DefaultMaxOperations     = 32
	DefaultMaxAttempts       = 16
	DefaultConcurrentServers = 4
	DefaultMaxServers        = 32
	DefaultMaxAliases        = 8
	DefaultMaxRecords        = 1024
	DefaultMaxAddresses      = 512
	DefaultMaxMessageBytes   = 65535
)

// Sentinel errors classify DNS configuration, lookup, and lifecycle failures.
var (
	ErrInvalidOptions    = dnswire.ErrInvalidOptions
	ErrCapacity          = dnswire.ErrCapacity
	ErrMalformed         = dnswire.ErrMalformed
	ErrNotFound          = errors.New("DNS name not found")
	ErrNoData            = errors.New("DNS data not found")
	ErrUnavailable       = errors.New("DNS service unavailable")
	ErrInconsistent      = errors.New("inconsistent DNS answers")
	ErrTopologyChanged   = errors.New("DNS endpoint retired during lookup")
	ErrClosed            = errors.New("DNS client closed")
	ErrCleanupIncomplete = errors.New("DNS cleanup incomplete")
)

// Options is copied. Zero optional limits select defaults. DialContext and
// Observe are borrowed, concurrent-safe and must return promptly on cancellation.
// The dialer must honor the requested endpoint/transport; attempt observers must
// not synchronously join the observing owner's Close.
type Options struct {
	Servers           []netip.AddrPort
	Timeout           time.Duration
	AttemptTimeout    time.Duration
	MaxOperations     int
	MaxAttempts       int
	ConcurrentServers int
	MaxServers        int
	MaxAliases        int
	MaxRecords        int
	MaxAddresses      int
	MaxMessageBytes   int
	DialContext       func(context.Context, string, string) (net.Conn, error)
	Observe           func(Event)
	// Hooks preserves elected exchanges and optionally traces individual wire
	// attempts/stages. Observe retains its existing server-attempt semantics.
	Hooks observe.Hooks
	// Summary explicitly opts into DNS names and topology. See SummaryEvent.
	// Set either Summary or SummaryContext, not both.
	Summary func(SummaryEvent)
	// SummaryContext is the context-aware equivalent of Summary for
	// slog.*Context correlation.
	SummaryContext func(context.Context, SummaryEvent)
	// HostPolicies controls per-purpose partial host results and family order.
	HostPolicies HostPolicies
}

// Event deliberately omits query names and record/wire payloads.
type Event struct {
	Stage      string
	Kind       dnsmessage.Type
	Server     netip.AddrPort
	Generation uint64
	Duration   time.Duration
	Err        error
}

// Failure identifies the stage, question type, and endpoint associated with a cause.
type Failure struct {
	Stage  string
	Kind   dnsmessage.Type
	Server netip.AddrPort
	Cause  error
}

func (failure *Failure) Error() string {
	if failure == nil {
		return "DNS failure"
	}
	return fmt.Sprintf("DNS %s type=%d server=%s: %v", failure.Stage, failure.Kind, failure.Server, failure.Cause)
}

func (failure *Failure) Unwrap() error {
	if failure == nil {
		return nil
	}
	return failure.Cause
}

// Metadata carries the endpoint generation, accepted answers, and retained issues.
type Metadata struct {
	Generation uint64
	Answers    []Answer
	Issues     []Failure
}

// Answer attributes an accepted response to an endpoint and generation.
type Answer struct {
	Server     netip.AddrPort
	Kind       dnsmessage.Type
	Generation uint64
}

// Result contains a raw question response and its provenance.
type Result struct {
	Message *dnsmessage.Message
	Metadata
}

// HostResult contains resolved addresses and the terminal name after alias resolution.
type HostResult struct {
	Addresses []netip.Addr
	Canonical string
	// Issues retains failed-family evidence when the other family supplies addresses.
	Metadata
}

// SRVResult contains service records and the terminal name after alias resolution.
type SRVResult struct {
	Records   []*net.SRV
	Canonical string
	Metadata
}

// EndpointState describes the failure count and retry eligibility of a server.
type EndpointState struct {
	Server      netip.AddrPort
	Failures    uint32
	NextAttempt time.Time
}

// Snapshot captures the client's endpoint and activity state at one point in time.
type Snapshot struct {
	Generation       uint64
	Closed           bool
	ActiveOperations int
	ActiveAttempts   int
	Servers          []EndpointState
}
