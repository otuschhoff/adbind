package adclient

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/internal/dnsname"
)

const maxFanOutWorkers = 64

// ReplicaRole classifies a domain controller in a domain replica roster.
type ReplicaRole string

const (
	// ReplicaRoleWritable identifies a writable domain controller.
	ReplicaRoleWritable ReplicaRole = "writable"
	// ReplicaRoleRODC identifies a read-only domain controller.
	ReplicaRoleRODC ReplicaRole = "rodc"
)

// ReplicaEntry describes one expected domain controller in a domain replica roster.
type ReplicaEntry struct {
	FQDN string
	Role ReplicaRole
}

// ReconciledController combines a validated roster entry with its discovered
// endpoint port/addresses and optional directory site metadata.
type ReconciledController struct {
	FQDN          string
	Role          ReplicaRole
	Port          uint16
	Addresses     []netip.Addr
	DirectorySite string
}

// Endpoint converts a reconciled controller into an [Endpoint] suitable for
// [Client.PinEndpoint] or [FanOut].
func (rc ReconciledController) Endpoint() Endpoint {
	return Endpoint{
		Hostname:  rc.FQDN,
		Port:      rc.Port,
		Addresses: slices.Clone(rc.Addresses),
	}
}

// RosterReconciliation reports the comparison between an expected replica
// roster, discovery inventory, and optional directory domain controller list.
type RosterReconciliation struct {
	Complete           bool
	Controllers        []ReconciledController
	MissingInDiscovery []string
	ExtraInDiscovery   []string
	MissingInDirectory []string
	ExtraInDirectory   []string
	RoleMismatches     []string
}

// ParseReplicaRoster validates and canonicalizes a domain replica roster
// (lower-cased DNS FQDN without trailing dot, non-IP, no duplicates, explicit
// writable or RODC role) and returns a deterministically sorted copy.
func ParseReplicaRoster(entries []ReplicaEntry) ([]ReplicaEntry, error) {
	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: replica roster must not be empty", ErrInvalidEndpoint)
	}
	seen := make(map[string]struct{}, len(entries))
	out := make([]ReplicaEntry, 0, len(entries))
	for _, entry := range entries {
		fqdn, err := canonicalReplicaFQDN(entry.FQDN)
		if err != nil {
			return nil, err
		}
		if entry.Role != ReplicaRoleWritable && entry.Role != ReplicaRoleRODC {
			return nil, fmt.Errorf("%w: replica %q has unsupported role %q", ErrInvalidEndpoint, fqdn, entry.Role)
		}
		if _, dup := seen[fqdn]; dup {
			return nil, fmt.Errorf("%w: duplicate replica %q in roster", ErrInvalidEndpoint, fqdn)
		}
		seen[fqdn] = struct{}{}
		out = append(out, ReplicaEntry{FQDN: fqdn, Role: entry.Role})
	}
	slices.SortFunc(out, func(a, b ReplicaEntry) int {
		return cmp.Compare(a.FQDN, b.FQDN)
	})
	return out, nil
}

// RosterFromDomainControllers converts a [directory.ListDomainControllers]
// result into a validated canonical replica roster. Controllers with neither
// IsRODC nor IsWritable set are rejected with [ErrInvalidEndpoint].
func RosterFromDomainControllers(dcs []directory.DomainController) ([]ReplicaEntry, error) {
	entries := make([]ReplicaEntry, 0, len(dcs))
	for _, dc := range dcs {
		var role ReplicaRole
		switch {
		case dc.IsRODC:
			role = ReplicaRoleRODC
		case dc.IsWritable:
			role = ReplicaRoleWritable
		default:
			return nil, fmt.Errorf("%w: controller %q has unknown writable/RODC role", ErrInvalidEndpoint, dc.DNSHostName)
		}
		entries = append(entries, ReplicaEntry{
			FQDN: dc.DNSHostName,
			Role: role,
		})
	}
	return ParseReplicaRoster(entries)
}

func normalizeHostname(raw string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
}

func canonicalReplicaFQDN(raw string) (string, error) {
	fqdn := normalizeHostname(raw)
	_, ipErr := netip.ParseAddr(fqdn)
	if !dnsname.Valid(fqdn) || ipErr == nil {
		return "", fmt.Errorf("%w: invalid replica FQDN %q", ErrInvalidEndpoint, raw)
	}
	return fqdn, nil
}

type discoveredHostInfo struct {
	port      uint16
	addresses []netip.Addr
}

// ReconcileReplicaRoster validates roster and reconciles it against
// inventory.LDAP.Candidates and directoryDCs (when non-nil), returning
// Complete == true only when every expected controller is present in discovery
// with at least one address, no unexpected controllers exist, and (when
// directoryDCs is non-nil) directory membership and writable/RODC roles match.
func ReconcileReplicaRoster(
	roster []ReplicaEntry,
	inventory discovery.Inventory,
	directoryDCs []directory.DomainController,
) (RosterReconciliation, error) {
	canonical, err := ParseReplicaRoster(roster)
	if err != nil {
		return RosterReconciliation{}, err
	}

	expectedSet := make(map[string]ReplicaEntry, len(canonical))
	for _, entry := range canonical {
		expectedSet[entry.FQDN] = entry
	}

	discMap := indexDiscoveredLDAPHosts(inventory.LDAP.Candidates)
	dirMap := indexDirectoryControllers(directoryDCs)

	res := RosterReconciliation{
		Controllers: make([]ReconciledController, 0, len(canonical)),
	}
	for _, entry := range canonical {
		reconcileOneController(entry, discMap, dirMap, directoryDCs != nil, &res)
	}

	res.ExtraInDiscovery = collectExtraHosts(discMap, expectedSet)
	if directoryDCs != nil {
		res.ExtraInDirectory = collectExtraHosts(dirMap, expectedSet)
	}

	slices.Sort(res.MissingInDiscovery)
	slices.Sort(res.MissingInDirectory)
	slices.Sort(res.RoleMismatches)
	res.Complete = len(res.Controllers) > 0 &&
		len(res.MissingInDiscovery) == 0 &&
		len(res.ExtraInDiscovery) == 0 &&
		len(res.MissingInDirectory) == 0 &&
		len(res.ExtraInDirectory) == 0 &&
		len(res.RoleMismatches) == 0
	return res, nil
}

func reconcileOneController(
	entry ReplicaEntry,
	discMap map[string]discoveredHostInfo,
	dirMap map[string]directory.DomainController,
	checkDirectory bool,
	res *RosterReconciliation,
) {
	rc := ReconciledController{FQDN: entry.FQDN, Role: entry.Role}
	if info, ok := discMap[entry.FQDN]; ok && info.port != 0 && len(info.addresses) > 0 {
		rc.Port = info.port
		rc.Addresses = slices.Clone(info.addresses)
	} else {
		res.MissingInDiscovery = append(res.MissingInDiscovery, entry.FQDN)
	}
	if checkDirectory {
		reconcileDirectoryController(entry, dirMap, &rc, res)
	}
	res.Controllers = append(res.Controllers, rc)
}

func reconcileDirectoryController(
	entry ReplicaEntry,
	dirMap map[string]directory.DomainController,
	rc *ReconciledController,
	res *RosterReconciliation,
) {
	dc, ok := dirMap[entry.FQDN]
	if !ok {
		res.MissingInDirectory = append(res.MissingInDirectory, entry.FQDN)
		return
	}
	rc.DirectorySite = dc.Site
	if dcRoleMismatch(entry.Role, dc) {
		res.RoleMismatches = append(res.RoleMismatches, entry.FQDN)
	}
}

func collectExtraHosts[V any](observed map[string]V, expected map[string]ReplicaEntry) []string {
	var extra []string
	for host := range observed {
		if _, ok := expected[host]; !ok {
			extra = append(extra, host)
		}
	}
	slices.Sort(extra)
	return extra
}

func indexDiscoveredLDAPHosts(candidates []discovery.Endpoint) map[string]discoveredHostInfo {
	out := make(map[string]discoveredHostInfo, len(candidates))
	for _, cand := range candidates {
		fqdn := normalizeHostname(cand.FQDN)
		if fqdn == "" {
			continue
		}
		info := out[fqdn]
		if info.port == 0 {
			info.port = cand.Port
		}
		for _, addr := range cand.Addresses {
			if len(info.addresses) >= discovery.MaxAddresses {
				break
			}
			addr = addr.Unmap()
			if addr.IsValid() && !slices.Contains(info.addresses, addr) {
				info.addresses = append(info.addresses, addr)
			}
		}
		out[fqdn] = info
	}
	return out
}

func indexDirectoryControllers(dcs []directory.DomainController) map[string]directory.DomainController {
	out := make(map[string]directory.DomainController, len(dcs))
	for _, dc := range dcs {
		fqdn := normalizeHostname(dc.DNSHostName)
		if fqdn == "" {
			continue
		}
		out[fqdn] = dc
	}
	return out
}

func dcRoleMismatch(expected ReplicaRole, dc directory.DomainController) bool {
	if expected == ReplicaRoleRODC {
		return !dc.IsRODC
	}
	return dc.IsRODC || !dc.IsWritable
}

// ConnectPinnedOptions configures [Client.ConnectPinned].
type ConnectPinnedOptions struct {
	PinEndpointOptions
	// SkipRefresh skips calling Client.Refresh before inspecting
	// DiscoveryInventory.
	SkipRefresh bool
	// PerCandidateTimeout optionally bounds each candidate's PinEndpoint
	// verification attempt. Zero inherits the caller's ctx deadline.
	PerCandidateTimeout time.Duration
}

// ConnectPinned refreshes topology (unless opts.SkipRefresh is set), iterates
// discovered same-domain LDAP candidates, pins and verifies each candidate's
// RootDSE via [Client.PinEndpoint], and returns the first healthy verified
// pinned client and its RootDSE metadata.
func (client *Client) ConnectPinned(
	ctx context.Context,
	auth Authenticator,
	opts ConnectPinnedOptions,
) (*Client, directory.RootDSEMetadata, error) {
	if client == nil {
		return nil, directory.RootDSEMetadata{}, ErrClosed
	}
	if ctx == nil {
		return nil, directory.RootDSEMetadata{}, errNilOperationContext
	}
	if opts.PerCandidateTimeout < 0 {
		return nil, directory.RootDSEMetadata{}, errors.New("per-candidate timeout must be non-negative")
	}
	if err := ctx.Err(); err != nil {
		return nil, directory.RootDSEMetadata{}, fmt.Errorf("start connect pinned: %w", err)
	}
	if client.options.Endpoint != nil {
		return nil, directory.RootDSEMetadata{}, ErrPinnedOperation
	}

	var refreshErr error
	if !opts.SkipRefresh {
		_, refreshErr = client.Refresh(ctx)
		if errors.Is(refreshErr, ErrClosed) || errors.Is(refreshErr, ErrAuthenticationInvalidated) {
			return nil, directory.RootDSEMetadata{}, fmt.Errorf("connect pinned refresh: %w", refreshErr)
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, directory.RootDSEMetadata{}, fmt.Errorf("connect pinned refresh: %w", ctxErr)
		}
	}

	candidates := client.DiscoveryInventory().LDAP.Candidates
	if len(candidates) == 0 {
		if refreshErr != nil {
			return nil, directory.RootDSEMetadata{}, fmt.Errorf("connect pinned: no LDAP candidates after refresh: %w", refreshErr)
		}
		return nil, directory.RootDSEMetadata{}, fmt.Errorf("%w: no discovered LDAP candidates available", ErrPinnedFailed)
	}

	return client.pinFirstHealthyCandidate(ctx, candidates, auth, opts, refreshErr)
}

func (client *Client) pinFirstHealthyCandidate(
	ctx context.Context,
	candidates []discovery.Endpoint,
	auth Authenticator,
	opts ConnectPinnedOptions,
	refreshErr error,
) (*Client, directory.RootDSEMetadata, error) {
	var attemptErrs []error
	for _, cand := range candidates {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, directory.RootDSEMetadata{}, fmt.Errorf("connect pinned: %w", ctxErr)
		}
		ep := Endpoint{
			Hostname:  cand.FQDN,
			Port:      cand.Port,
			Addresses: slices.Clone(cand.Addresses),
		}
		if opts.Resolver != nil {
			ep.Addresses = nil
		}
		pinned, meta, err := client.tryPinCandidate(ctx, ep, auth, opts)
		if err == nil {
			return pinned, meta, nil
		}
		attemptErrs = append(attemptErrs, fmt.Errorf("candidate %s: %w", ep.Address(), err))
	}
	if refreshErr != nil {
		attemptErrs = append(attemptErrs, refreshErr)
	}
	return nil, directory.RootDSEMetadata{}, fmt.Errorf("%w: %w", ErrPinnedFailed, errors.Join(attemptErrs...))
}

func (client *Client) tryPinCandidate(
	ctx context.Context,
	ep Endpoint,
	auth Authenticator,
	opts ConnectPinnedOptions,
) (*Client, directory.RootDSEMetadata, error) {
	candCtx := ctx
	var cancel context.CancelFunc
	if opts.PerCandidateTimeout > 0 {
		candCtx, cancel = context.WithTimeout(ctx, opts.PerCandidateTimeout)
		defer cancel()
	}
	return client.PinEndpoint(candCtx, ep, auth, opts.PinEndpointOptions)
}

// EndpointLocker serializes operations targeting the same canonical endpoint
// across concurrent [FanOut] calls (for example, single-active-mutation-per-DC).
type EndpointLocker struct {
	mu    sync.Mutex
	locks map[string]chan struct{}
}

func (l *EndpointLocker) slot(ep Endpoint) chan struct{} {
	key := canonicalEndpointKey(ep)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.locks == nil {
		l.locks = make(map[string]chan struct{})
	}
	ch, ok := l.locks[key]
	if !ok {
		ch = make(chan struct{}, 1)
		l.locks[key] = ch
	}
	return ch
}

// Lock acquires the per-endpoint lock for ep and returns an unlock function.
func (l *EndpointLocker) Lock(ep Endpoint) func() {
	if l == nil {
		return func() {}
	}
	ch := l.slot(ep)
	ch <- struct{}{}
	return func() { <-ch }
}

// LockContext acquires the per-endpoint lock for ep, honoring ctx cancellation
// while waiting.
func (l *EndpointLocker) LockContext(ctx context.Context, ep Endpoint) (func(), error) {
	if ctx == nil {
		return nil, errNilOperationContext
	}
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve caller context cancellation.
	}
	if l == nil {
		return func() {}, nil
	}
	ch := l.slot(ep)
	select {
	case ch <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-ch
			return nil, err //nolint:wrapcheck // Preserve caller context cancellation.
		}
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, ctx.Err() //nolint:wrapcheck // Preserve caller context cancellation.
	}
}

func canonicalEndpointKey(ep Endpoint) string {
	return net.JoinHostPort(normalizeHostname(ep.Hostname), strconv.Itoa(int(ep.Port)))
}

// FanOutOptions configures bounded per-DC execution in [FanOut].
type FanOutOptions struct {
	// Workers limits concurrent endpoint executions. Values <= 0 default to 1.
	Workers int
	// PerEndpointTimeout optionally bounds each endpoint invocation.
	PerEndpointTimeout time.Duration
	// SerializePerEndpoint ensures at most one active invocation per canonical
	// endpoint within a single FanOut call (or across calls when Locker is set).
	SerializePerEndpoint bool
	// Locker optionally supplies a shared [EndpointLocker] to serialize
	// operations per DC across multiple concurrent FanOut invocations.
	Locker *EndpointLocker
}

// FanOutResult captures the per-endpoint outcome from [FanOut].
type FanOutResult[T any] struct {
	Endpoint Endpoint
	Value    T
	Err      error
}

// FanOut executes fn across a frozen copy of endpoints with bounded worker
// concurrency, optional per-endpoint timeout, and optional per-endpoint
// serialization. Results preserve the input order of endpoints.
func FanOut[T any](
	ctx context.Context,
	endpoints []Endpoint,
	opts FanOutOptions,
	fn func(context.Context, Endpoint) (T, error),
) ([]FanOutResult[T], error) {
	if ctx == nil || fn == nil {
		return nil, errors.New("fan-out requires non-nil context and callback")
	}
	if opts.PerEndpointTimeout < 0 {
		return nil, errors.New("fan-out per-endpoint timeout must be non-negative")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start fan-out: %w", err)
	}
	if len(endpoints) == 0 {
		return nil, nil
	}

	frozen := cloneEndpoints(endpoints)
	workers := min(max(opts.Workers, 1), maxFanOutWorkers, len(frozen))

	locker := opts.Locker
	if locker == nil && opts.SerializePerEndpoint {
		locker = &EndpointLocker{}
	}

	results := make([]FanOutResult[T], len(frozen))
	var nextIdx atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for idx := int(nextIdx.Add(1) - 1); idx < len(frozen); idx = int(nextIdx.Add(1) - 1) {
				ep := frozen[idx]
				val, err := runFanOutItem(ctx, ep, opts.PerEndpointTimeout, locker, fn)
				results[idx] = FanOutResult[T]{Endpoint: ep, Value: val, Err: err}
			}
		})
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return results, fmt.Errorf("fan-out: %w", err)
	}
	return results, nil
}

func cloneEndpoints(endpoints []Endpoint) []Endpoint {
	frozen := make([]Endpoint, len(endpoints))
	for i, ep := range endpoints {
		ep.Addresses = slices.Clone(ep.Addresses)
		frozen[i] = ep
	}
	return frozen
}

//nolint:ireturn,nonamedreturns // Generic fan-out helper returns caller's type parameter T and recovers panics into retErr.
func runFanOutItem[T any](
	ctx context.Context,
	ep Endpoint,
	timeout time.Duration,
	locker *EndpointLocker,
	fn func(context.Context, Endpoint) (T, error),
) (retVal T, retErr error) {
	if err := ctx.Err(); err != nil {
		return retVal, err //nolint:wrapcheck // Preserve caller context cancellation.
	}
	if locker != nil {
		unlock, err := locker.LockContext(ctx, ep)
		if err != nil {
			return retVal, err
		}
		defer unlock()
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			var zero T
			retVal = zero
			retErr = fmt.Errorf("fan-out endpoint %s panicked: %v", ep.Address(), recovered)
		}
	}()
	itemCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		itemCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	return fn(itemCtx, ep)
}
