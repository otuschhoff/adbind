package discovery

import (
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

	"github.com/otuschhoff/adbind/ad/internal/dnscache"
	"github.com/otuschhoff/adbind/ad/internal/dnsclient"
	"github.com/otuschhoff/adbind/ad/internal/dnsname"
	"github.com/otuschhoff/adbind/ad/internal/flight"
	"github.com/otuschhoff/adbind/ad/internal/route"
	"github.com/otuschhoff/adbind/ad/observe"
)

const siteProbeTimeout = time.Second

// Locator must not be copied. Close stops admission, cancels and joins owned
// work. An expired cleanup context reports incomplete drain; later Close may
// finish it. Borrowed resolvers, dialers, probes and hooks are never closed.
type Locator struct {
	mu         sync.RWMutex
	closed     bool
	domain     string
	site       string
	limit      int
	generation uint64
	resolver   Resolver
	invalidate func(string)
	cache      *dnsclient.Cache
	calls      flight.Group
	routes     *route.Router
	dnsHealth  *route.Router
	probe      Probe
	fixedSite  bool
	hooks      observe.Hooks
	endpoints  map[Role]map[string]Endpoint
	issues     map[Role][]Issue
	published  map[Role]uint64
	inventory  func(InventoryEvent)
	fresh      map[Role]*dnscache.Dependencies
	freshSite  map[Role]string
	producers  [2]sync.Mutex
}

// New creates a locator with explicit DNS servers or a borrowed resolver.
func New(options Options) (*Locator, error) {
	domain := normalizeName(options.Domain)
	site := strings.ToLower(strings.TrimSpace(options.Site))
	if !validName(domain) || (site != "" && !validLabel(site)) {
		return nil, fmt.Errorf("%w: domain or site is not a DNS name", ErrInvalidOptions)
	}
	limit := options.MaxControllers
	if limit == 0 {
		limit = DefaultMaxControllers
	}
	if limit < 1 || limit > MaxControllers {
		return nil, fmt.Errorf("%w: MaxControllers must be 1..%d", ErrInvalidOptions, MaxControllers)
	}
	locator := &Locator{
		domain: domain, site: site, fixedSite: site != "", limit: limit, probe: options.Probe, hooks: options.Hooks,
		routes: route.NewRouter(), dnsHealth: route.NewRouter(), endpoints: make(map[Role]map[string]Endpoint),
		issues: make(map[Role][]Issue), published: make(map[Role]uint64), inventory: options.Inventory,
		fresh: make(map[Role]*dnscache.Dependencies), freshSite: make(map[Role]string),
	}
	if options.Resolver != nil {
		if err := locator.configureBorrowedResolver(options); err != nil {
			return nil, err
		}
		return locator, nil
	}
	if err := locator.configureOwnedResolver(options); err != nil {
		return nil, err
	}
	return locator, nil
}

func (locator *Locator) configureBorrowedResolver(options Options) error {
	if len(options.DNSServers)+len(options.FallbackDNSServers) != 0 || options.DialContext != nil ||
		options.FallbackDelay != 0 || options.CacheMaxEntries != 0 || options.CacheMaxBytes != 0 {
		return fmt.Errorf("%w: borrowed Resolver cannot be combined with owned DNS options", ErrInvalidOptions)
	}
	locator.resolver = options.Resolver
	if invalidator, ok := options.Resolver.(interface{ Invalidate(string) }); ok {
		locator.invalidate = invalidator.Invalidate
	}
	return nil
}

func (locator *Locator) configureOwnedResolver(options Options) error {
	primary, err := dnsServers(options.DNSServers)
	if err != nil {
		return err
	}
	fallback, err := dnsServers(options.FallbackDNSServers)
	if err != nil {
		return err
	}
	if len(primary)+len(fallback) == 0 || options.FallbackDelay < 0 || options.FallbackDelay >= LookupTimeout {
		return fmt.Errorf("%w: explicit DNS servers and fallback delay in [0,5s) required", ErrInvalidOptions)
	}
	entries, bytes := options.CacheMaxEntries, options.CacheMaxBytes
	if entries == 0 {
		entries = dnsclient.DefaultCacheMaxEntries
	}
	if bytes == 0 {
		bytes = dnsclient.DefaultCacheMaxBytes
	}
	if entries < dnsclient.MinCacheEntries || entries > dnsclient.MaxCacheEntries || bytes < dnsclient.MinCacheBytes || bytes > dnsclient.MaxCacheBytes {
		return fmt.Errorf("%w: DNS cache limits outside supported bounds", ErrInvalidOptions)
	}
	locator.cache = dnsclient.NewCache(nil, dnsclient.CacheOptions{MaxEntries: entries, MaxBytes: bytes})
	locator.invalidate = locator.cache.Invalidate
	tiers := dnsclient.NewTiers(options.FallbackDelay, nil)
	tiers.SetDomainServers(locator.domain, primary)
	tiers.SetOSServers(fallback)
	tiers.SetDefaultLookupDomain(locator.domain)
	locator.resolver = &dnsclient.Resolver{
		Cache: locator.cache, Dial: options.DialContext, Fallback: options.FallbackDelay, NegativeTTL: time.Minute,
		Hooks: options.Hooks,
		Plan: func(name string) ([]string, []string) {
			preferred, _ := tiers.LookupPlan(name)
			if len(primary) == 0 {
				return preferred, nil
			}
			return preferred, append([]string(nil), fallback...)
		},
		Begin: func(_ string, server string) (func(error), bool) {
			token, admitted := locator.dnsHealth.BeginAttempt(server, route.DCRoleDNS)
			return func(err error) { locator.dnsHealth.FinishAttempt(token, err) }, admitted
		},
	}
	return nil
}

func normalizeName(value string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
}

func validLabel(value string) bool {
	return dnsname.Label(value)
}

func validName(value string) bool {
	return dnsname.Valid(value)
}

func dnsServers(input []string) ([]string, error) {
	if len(input) > MaxDNSServers {
		return nil, fmt.Errorf("%w: at most %d DNS servers per tier", ErrCapacity, MaxDNSServers)
	}
	result := make([]string, 0, len(input))
	seen := make(map[string]bool)
	for _, server := range input {
		endpoint := dnsclient.Endpoint(server, "53")
		host, port, err := net.SplitHostPort(endpoint)
		if err != nil {
			return nil, fmt.Errorf("%w: DNS server: %v", ErrInvalidOptions, err) //nolint:errorlint // Expose only the discovery options classification.
		}
		number, err := strconv.Atoi(port)
		ip, ipErr := netip.ParseAddr(host)
		if err != nil || number < 1 || number > 65535 || (ipErr != nil && !validName(normalizeName(host))) {
			return nil, fmt.Errorf("%w: malformed DNS server %q", ErrInvalidOptions, server)
		}
		if ipErr == nil {
			host = ip.String()
		} else {
			host = normalizeName(host)
		}
		endpoint = net.JoinHostPort(host, strconv.Itoa(number))
		if !seen[endpoint] {
			seen[endpoint] = true
			result = append(result, endpoint)
		}
	}
	return result, nil
}

func requestRole(request Request) (Role, error) {
	role := request.Role
	if role == 0 {
		role = RoleLDAP
	}
	if role != RoleLDAP && role != RoleKerberos {
		return 0, fmt.Errorf("%w: discovery requires one LDAP or Kerberos role", ErrInvalidOptions)
	}
	return role, nil
}

func serviceName(domain, site string, role Role) string {
	service := "_ldap"
	if role == RoleKerberos {
		service = "_kerberos"
	}
	if site != "" {
		return service + "._tcp." + site + "._sites.dc._msdcs." + domain
	}
	return service + "._tcp.dc._msdcs." + domain
}

// Locate discovers controllers for one role and returns an owned snapshot.
func (locator *Locator) Locate(ctx context.Context, request Request) (Result, error) {
	ctx, observed := locator.hooks.StartOperation(ctx, "discovery.locate")
	var err error
	defer func() { observed(err) }()
	started := time.Now()
	defer func() { locator.hooks.Completed(ctx, "discovery.locate", started, err) }()
	result, err := locator.locateRequest(ctx, request)
	return result, err
}

func discoveryContextErr(ctx context.Context) error {
	return ctx.Err() //nolint:wrapcheck // Preserve the exact cancellation and deadline sentinels.
}

func (locator *Locator) locateRequest(ctx context.Context, request Request) (Result, error) {
	role, err := requestRole(request)
	if err != nil {
		return Result{}, err
	}
	locator.mu.RLock()
	closed := locator.closed
	locator.mu.RUnlock()
	if closed {
		return Result{}, ErrClosed
	}
	if request.Refresh && locator.invalidate == nil {
		return Result{}, fmt.Errorf("%w: borrowed Resolver does not support Invalidate(string)", ErrInvalidOptions)
	}
	if ctxErr := discoveryContextErr(ctx); ctxErr != nil {
		return Result{}, ctxErr
	}
	if !request.Refresh && locator.reusable(role) {
		return locator.Snapshot(role)
	}
	key := strconv.Itoa(int(role)) + "|" + strconv.FormatBool(request.Refresh)
	_, err, _ = locator.calls.Do(ctx, key, func(work context.Context) (any, error) {
		return nil, locator.produce(work, role, request.Refresh, dnscache.Invalidated(ctx))
	})
	if err != nil {
		return Result{}, err //nolint:wrapcheck // Preserve producer errors and waiter cancellation unchanged.
	}
	return locator.Snapshot(role)
}

func (locator *Locator) produce(ctx context.Context, role Role, refresh, invalidated bool) error {
	index := 0
	if role == RoleKerberos {
		index = 1
	}
	locator.producers[index].Lock()
	defer locator.producers[index].Unlock()
	if ctxErr := discoveryContextErr(ctx); ctxErr != nil {
		return ctxErr
	}
	if !refresh && locator.reusable(role) {
		return nil
	}
	ctx, finish := locator.hooks.StartOperation(ctx, "discovery.producer")
	if invalidated {
		ctx = dnscache.WithInvalidation(ctx)
	}
	ctx = dnscache.WithDependencies(ctx, &dnscache.Dependencies{})
	err := locator.locate(ctx, role, refresh)
	finish(err)
	return err
}

func (locator *Locator) reusable(role Role) bool {
	locator.mu.RLock()
	deps, sameSite, closed := locator.fresh[role], locator.freshSite[role] == locator.site, locator.closed
	locator.mu.RUnlock()
	return !closed && sameSite && deps != nil && deps.Valid()
}

func (locator *Locator) lookupSite(ctx context.Context, role Role, refresh bool) string {
	locator.mu.RLock()
	site := locator.site
	known := make([]string, 0, len(locator.endpoints[role]))
	for _, endpoint := range locator.endpoints[role] {
		known = append(known, endpoint.FQDN)
	}
	locator.mu.RUnlock()
	if refresh {
		known = append(known, serviceName(locator.domain, "", role))
		if site != "" {
			known = append(known, serviceName(locator.domain, site, role))
		}
		if !dnscache.Invalidated(ctx) {
			for _, name := range known {
				locator.invalidate(name)
			}
		}
		if !locator.fixedSite {
			site = ""
		}
	}
	return site
}

func (locator *Locator) domainEndpoints(ctx context.Context, role Role, site string) ([]Endpoint, error) {
	name := serviceName(locator.domain, "", role)
	_, records, err := locator.resolver.LookupSRV(ctx, name)
	if ctxErr := discoveryContextErr(ctx); ctxErr != nil {
		return nil, ctxErr
	}
	if err != nil {
		if dnsclient.NegativeCacheable(err) {
			locator.publish(ctx, role, nil, nil, site)
			if !errors.Is(err, ErrNotFound) {
				err = errors.Join(ErrNotFound, err)
			}
		}
		return nil, fmt.Errorf("discover %s: %w", name, err)
	}
	endpoints, err := locator.records(records, role, false)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			locator.publish(ctx, role, nil, nil, site)
		}
		return nil, err
	}
	return endpoints, nil
}

func (locator *Locator) locate(ctx context.Context, role Role, refresh bool) error {
	site := locator.lookupSite(ctx, role, refresh)
	endpoints, err := locator.domainEndpoints(ctx, role, site)
	if err != nil {
		return err
	}
	locator.advertised(ctx, role, endpoints)
	endpoints, issues, err := locator.resolve(ctx, endpoints)
	if err != nil {
		return err
	}
	if site == "" && locator.probe != nil {
		var probeErr error
		site, probeErr = locator.probeSite(ctx, endpoints[0])
		if probeErr != nil {
			issues = append(issues, Issue{Stage: "site-probe", Err: probeErr})
		}
	}
	if site != "" {
		endpoints, issues, err = locator.addSite(ctx, role, site, refresh, endpoints, issues)
		if err != nil {
			return err
		}
	}
	if ctxErr := discoveryContextErr(ctx); ctxErr != nil {
		return ctxErr
	}
	locator.publish(ctx, role, endpoints, issues, site)
	return nil
}

func (locator *Locator) probeSite(ctx context.Context, endpoint Endpoint) (string, error) {
	probeCtx, cancel := context.WithTimeout(ctx, siteProbeTimeout)
	defer cancel()
	probeCtx, observed := locator.hooks.StartOperation(probeCtx, "discovery.site_probe")
	started := time.Now()
	hint, err := locator.probe(probeCtx, cloneEndpoint(endpoint))
	cancel()
	if err == nil && hint.Domain != "" && normalizeName(hint.Domain) != locator.domain {
		err = errors.New("netlogon hint belongs to a different domain")
	}
	var site string
	if err == nil {
		site = strings.ToLower(strings.TrimSpace(hint.ClientSite))
		if site != "" && !validLabel(site) {
			site, err = "", errors.New("netlogon hint contains an invalid DNS site label")
		}
	}
	locator.hooks.Completed(ctx, "discovery.site_probe", started, err)
	observed(err)
	return site, err
}

func (locator *Locator) siteEndpoints(ctx context.Context, role Role, site string, invalidate bool) ([]Endpoint, []Issue, error) {
	name := serviceName(locator.domain, site, role)
	if invalidate {
		locator.invalidate(name)
	}
	_, records, err := locator.resolver.LookupSRV(ctx, name)
	if err != nil {
		return nil, nil, err //nolint:wrapcheck // Site telemetry and issues retain the original DNS cause.
	}
	endpoints, err := locator.records(records, role, true)
	if err != nil {
		return nil, nil, err
	}
	locator.advertised(ctx, role, endpoints)
	return locator.resolve(ctx, endpoints)
}

func (locator *Locator) addSite(ctx context.Context, role Role, site string, refresh bool, endpoints []Endpoint, issues []Issue) ([]Endpoint, []Issue, error) {
	started := time.Now()
	siteCtx, observed := locator.hooks.StartOperation(ctx, "discovery.site_lookup")
	local, localIssues, err := locator.siteEndpoints(siteCtx, role, site, refresh && !dnscache.Invalidated(ctx))
	issues = append(issues, localIssues...)
	locator.hooks.Completed(ctx, "discovery.site_lookup", started, err)
	observed(err)
	if errors.Is(err, ErrCapacity) {
		return nil, nil, err
	}
	if err == nil {
		endpoints = mergeEndpoints(endpoints, local)
		if len(endpoints) > locator.limit {
			return nil, nil, fmt.Errorf("%w: combined site and domain controllers", ErrCapacity)
		}
	} else {
		issues = append(issues, Issue{Stage: "site-srv", Err: err})
	}
	return endpoints, issues, nil
}

func cloneEndpoint(endpoint Endpoint) Endpoint {
	endpoint.Addresses = append([]netip.Addr(nil), endpoint.Addresses...)
	return endpoint
}

// Close stops owned discovery work without closing a borrowed resolver.
func (locator *Locator) Close(ctx context.Context) error {
	locator.mu.Lock()
	locator.closed = true
	clear(locator.fresh)
	clear(locator.freshSite)
	locator.mu.Unlock()
	err := errors.Join(locator.calls.Close(ctx), locator.routes.Close(ctx), locator.dnsHealth.Close(ctx))
	if locator.cache != nil {
		err = errors.Join(err, locator.cache.Close(ctx))
	}
	return err
}

// BeginAttempt admits an attempt against a currently owned endpoint.
func (locator *Locator) BeginAttempt(endpoint Endpoint) (Attempt, error) {
	locator.mu.RLock()
	defer locator.mu.RUnlock()
	if locator.closed {
		return Attempt{}, ErrClosed
	}
	if current, owned := locator.endpoints[endpoint.Role][endpoint.Address()]; !owned || !slices.Equal(current.Addresses, endpoint.Addresses) {
		return Attempt{}, ErrUnknownEndpoint
	}
	token, admitted := locator.routes.BeginAttempt(endpoint.Address(), route.DCRole(endpoint.Role))
	if !admitted {
		return Attempt{}, ErrBackoff
	}
	return Attempt{owner: locator, token: token, finished: &atomic.Bool{}}, nil
}

// FinishAttempt records the outcome of an admitted attempt exactly once.
func (locator *Locator) FinishAttempt(attempt Attempt, err error) error {
	if attempt.owner != locator || attempt.finished == nil || !attempt.finished.CompareAndSwap(false, true) {
		return ErrInvalidAttempt
	}
	locator.mu.RLock()
	defer locator.mu.RUnlock()
	if locator.closed {
		return ErrClosed
	}
	locator.routes.FinishAttempt(attempt.token, err)
	return nil
}
