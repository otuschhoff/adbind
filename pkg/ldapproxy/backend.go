package ldapproxy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/ldap/v3"
)

const searchCredit = 16*MaxFrame + 65536

type readSession interface {
	readSessionAuthority
	Search(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error)
	Close()
}

type readSessionAuthority interface {
	DC() string
	Identity() string
	IsMachine() bool
	Current() bool
}

// authorization owns user sessions or a bounded credential token. User reads
// never invoke the machine provider.
type authorization struct {
	identity   string
	sessions   []readSession
	release    func()
	once       sync.Once
	credential *credentialAuthority
	cached     bool
	caller     string
}

func (a *authorization) close() {
	a.once.Do(func() {
		for _, session := range a.sessions {
			closeReadSessionSafe(nil, session)
		}
		if a.release != nil {
			a.release()
		}
	})
}

// Backend coordinates protected LDAP reads, caching, and authentication.
type Backend struct {
	logger *logging.Logger

	cacheState                                                                 *ldapcache.State
	machine                                                                    func() ([]readSession, error)
	disableHedge                                                               bool
	reads, attempts, hedges, ineligible, failures                              atomic.Uint64
	cache                                                                      *ldapcache.QueryCache
	cacheNow                                                                   func() time.Time
	cacheTTL                                                                   time.Duration
	cacheGeneration                                                            func() string
	cachePolicySequence                                                        atomic.Uint64
	cacheFlights                                                               netutil.Flights
	cacheHits, objectHits, cacheMisses, cacheShared, cacheBypasses, cacheFills atomic.Uint64
	resolveIdentity                                                            func(context.Context, string) (string, string, error)
	bindCandidates                                                             func(context.Context, int) ([]bindCandidate, int, error)
	authMu                                                                     sync.Mutex
	auth                                                                       *authenticator
	closed                                                                     bool
	credentialReads                                                            sync.WaitGroup
	credentialGenerationSource                                                 func() string
	credentialOutageState                                                      func() bool
}

// ReadStats summarizes LDAP read routing and cache-admission outcomes.
type ReadStats struct {
	Reads, Attempts, Hedges, HedgeIneligible, Failures uint64
}

// Snapshot returns a point-in-time copy of backend read counters.
func (b *Backend) Snapshot() ReadStats {
	if b == nil {
		return ReadStats{}
	}
	return ReadStats{b.reads.Load(), b.attempts.Load(), b.hedges.Load(), b.ineligible.Load(), b.failures.Load()}
}

// NewBackend creates a proxy backend using the current cache policy.
func NewBackend(appLogger *logging.Logger, d *domain.Domain) (*Backend, error) {
	if d == nil {
		return NewBackendWithCachePolicy(appLogger, nil, ldapcache.DefaultPolicy())
	}
	return NewBackendWithCachePolicy(appLogger, d, d.LDAPCacheState().CurrentPolicy())
}

// NewBackendWithCachePolicy creates a backend with an explicit cache policy.
func NewBackendWithCachePolicy(appLogger *logging.Logger, d *domain.Domain, policy ldapcache.Policy) (*Backend, error) {
	if d == nil || !d.ProxyReadsEnabled() {
		return nil, errors.New("LDAP proxy backend requires a domain configured with LDAPProxyReads")
	}
	backend := &Backend{logger: appLogger, cacheGeneration: d.ProxyReadCacheGeneration, disableHedge: !d.ProxyReadHedgeEnabled(), machine: func() ([]readSession, error) {
		sessions, err := d.BorrowProxyReadSessions()
		if err != nil {
			return nil, fmt.Errorf("borrow protected LDAP read sessions: %w", err)
		}
		result := make([]readSession, len(sessions))
		for i, session := range sessions {
			result[i] = session
		}
		return result, nil
	}}
	backend.resolveIdentity = d.ResolveProxyBindIdentity
	backend.cacheState = d.LDAPCacheState()
	backend.credentialGenerationSource = d.ProxyCredentialGeneration
	backend.credentialOutageState = d.ProxyCredentialOutage
	backend.bindCandidates = func(ctx context.Context, limit int) ([]bindCandidate, int, error) {
		candidates, excluded, err := d.ProxyBindCandidates(ctx, limit)
		result := make([]bindCandidate, 0, len(candidates))
		for _, candidate := range candidates {
			result = append(result, bindCandidate{dc: candidate.Host, id: candidate.ID, bind: func(ctx context.Context, identity, dn string, password []byte) (readSession, error) {
				session, bindErr := candidate.Bind(ctx, identity, dn, password)
				if bindErr != nil {
					return nil, fmt.Errorf("bind protected LDAP user session: %w", bindErr)
				}
				return session, nil
			}})
		}
		if err != nil {
			return result, excluded, fmt.Errorf("select protected LDAP bind candidates: %w", err)
		}
		return result, excluded, nil
	}
	if err := backend.configureCache(policy, nil); err != nil {
		return nil, err
	}
	return backend, nil
}

type readLease struct {
	readSession
	release func()
	once    sync.Once
}

// Close releases the borrowed read session exactly once.
func (s *readLease) Close() { s.once.Do(s.release) }

type readResult struct {
	logger *logging.Logger

	result *ldap.SearchResult
	lease  *readLease
	query  Query
}

func (r *readResult) close() {
	if r == nil || r.lease == nil {
		return
	}
	r.abandonUpstreamPage()
	r.lease.Close()
}

func (r *readResult) abandonUpstreamPage() {
	page, ok := ldap.FindControl(r.result.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
	if !ok || r.query.Page == nil {
		return
	}
	cookie := page.Cookie
	if len(cookie) == 0 || len(cookie) > maxPagingCookieSize || !r.lease.Current() {
		return
	}
	const pagingCleanupTimeout = 200 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), pagingCleanupTimeout)
	request, err := upstreamRequest(r.query)
	if err == nil {
		control := ldap.NewControlPaging(0)
		control.SetCookie(slices.Clone(cookie))
		request.Controls = []ldap.Control{control}
		_, err = r.lease.Search(ctx, request)
	}
	cancel()
	if err != nil {
		r.logger.Warnf("[LDAP-SVC] paging cleanup failed kind=%s", dcrouter.ClassifyError(err))
	}
}

func upstreamRequest(q Query) (*ldap.SearchRequest, error) {
	packet, err := ber.DecodePacketErr(q.Filter)
	if err != nil {
		return nil, denied(ldapResultProtocol, "invalid bounded filter")
	}
	filter, err := ldap.DecompileFilter(packet)
	if err != nil {
		return nil, denied(ldapResultProtocol, "unsupported bounded filter")
	}
	request := ldap.NewSearchRequest(q.BaseDN, int(q.Scope), int(q.Deref), int(q.Size), int(q.Time), q.TypesOnly, filter, slices.Clone(q.Attributes), nil)
	if q.Page != nil {
		page := ldap.NewControlPaging(q.Page.Size)
		page.SetCookie(slices.Clone(q.Page.Cookie))
		request.Controls = []ldap.Control{page}
	}
	return request, nil
}

func (b *Backend) read(ctx context.Context, q Query, user *authorization, pinned *readLease) (*readResult, error) {
	if !b.available() {
		return nil, denied(ldapResultUnavail, "LDAP backend is closed")
	}
	b.reads.Add(1)
	leases, err := b.readLeases(user, pinned)
	if err != nil {
		return nil, err
	}
	if len(leases) == 0 {
		b.failures.Add(1)
		return nil, denied(ldapResultUnavail, "no authorized LDAP session is available")
	}
	var winner *readLease
	defer func() { closeLosingLeases(leases, winner) }()
	eligible := eligibleReadDCs(leases)
	admit := b.readAdmission(leases, q, user)
	const (
		minHedgeDCs      = 2
		defaultHedgeWait = 100 * time.Millisecond
		hedgedAttemptCnt = 2
	)
	if pinned == nil && (b.disableHedge || len(eligible) < minHedgeDCs) {
		b.ineligible.Add(1)
	}
	retry := func(err error) bool {
		var refusal *refusal
		return dcrouter.Retryable(err) || errors.As(err, &refusal) && (refusal.code == ldapResultBusy || refusal.code == ldapResultUnavail)
	}
	delay := defaultHedgeWait
	if b.disableHedge {
		delay = -1
	}
	result, err := netutil.Hedge(ctx, admit, delay, retry, func(r *readResult) { r.close() })
	if result.Attempts == hedgedAttemptCnt {
		b.hedges.Add(1)
	}
	if err != nil {
		return nil, fmt.Errorf("select protected LDAP search result: %w", err)
	}
	winner = result.Value.lease
	return result.Value, nil
}

func closeLosingLeases(leases []*readLease, winner *readLease) {
	for _, lease := range leases {
		if lease != winner {
			lease.Close()
		}
	}
}

func eligibleReadDCs(leases []*readLease) map[string]bool {
	eligible := make(map[string]bool)
	for _, lease := range leases {
		if lease.Current() && lease.DC() != "" {
			eligible[lease.DC()] = true
		}
	}
	return eligible
}

func (b *Backend) readLeases(user *authorization, pinned *readLease) ([]*readLease, error) {
	switch {
	case pinned != nil:
		return []*readLease{pinned}, nil
	case user != nil:
		return userReadLeases(user)
	default:
		return b.machineReadLeases()
	}
}

func userReadLeases(user *authorization) ([]*readLease, error) {
	if user.identity == "" {
		return nil, denied(ldapResultInsuffAcc, "authenticated session identity is unavailable")
	}
	var leases []*readLease
	for _, session := range user.sessions {
		if session != nil && session.Current() && !session.IsMachine() && session.Identity() == user.identity {
			leases = append(leases, &readLease{readSession: session, release: func() {}})
		}
	}
	return leases, nil
}

func (b *Backend) machineReadLeases() ([]*readLease, error) {
	if b.machine == nil {
		return nil, denied(ldapResultUnavail, "machine read provider is unavailable")
	}
	sessions, err := b.machine()
	if err != nil {
		return nil, err
	}
	var leases []*readLease
	for _, session := range sessions {
		if session == nil {
			continue
		}
		if session.IsMachine() {
			leases = append(leases, &readLease{readSession: session, release: session.Close})
		} else {
			session.Close()
		}
	}
	return leases, nil
}

func (b *Backend) readAdmission(leases []*readLease, q Query, user *authorization) func() (func(context.Context) (*readResult, error), bool) {
	seen := make(map[string]bool)
	next := 0
	return func() (func(context.Context) (*readResult, error), bool) {
		for next < len(leases) {
			lease := leases[next]
			next++
			if !lease.Current() || lease.DC() == "" || seen[lease.DC()] {
				continue
			}
			seen[lease.DC()] = true
			return func(ctx context.Context) (*readResult, error) {
				return b.searchLease(ctx, lease, q, user)
			}, true
		}
		return nil, false
	}
}

func (b *Backend) searchLease(ctx context.Context, lease *readLease, q Query, user *authorization) (*readResult, error) {
	const leaseSearchTimeout = 2 * time.Second
	b.attempts.Add(1)
	ctx, cancel := context.WithTimeoutCause(ctx, leaseSearchTimeout, netutil.ErrReadAttemptTimeout)
	defer cancel()
	request, err := upstreamRequest(q)
	if err != nil {
		return nil, err
	}
	result, err := lease.Search(ctx, request)
	if cancelErr := ctx.Err(); cancelErr != nil {
		err = fmt.Errorf("search LDAP read lease: %w", cancelErr)
	}
	if err == nil {
		err = completeLeaseResult(ctx, lease, q, result)
	}
	if user != nil && user.credential != nil &&
		err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) && !credentialOutage(err) && ctx.Err() == nil {
		user.credential.store.observe(user.identity, nil, true)
	}
	if err == nil && result != nil {
		b.observeCredentialsDirectory(result)
	}
	if err == nil && !lease.Current() {
		err = denied(ldapResultUnavail, "search owner changed before complete result selection")
	}
	if cancelErr := ctx.Err(); cancelErr != nil {
		err = fmt.Errorf("finish LDAP read lease: %w", cancelErr)
	}
	if err != nil {
		b.failures.Add(1)
		if result == nil {
			return nil, err
		}
	}
	return &readResult{logger: b.logger, result: result, lease: lease, query: q}, err
}

func completeLeaseResult(ctx context.Context, lease *readLease, q Query, result *ldap.SearchResult) error {
	if result == nil || !lease.Current() {
		return denied(ldapResultUnavail, "search did not complete on a current authorized session")
	}
	return completeRanges(ctx, lease, q, result)
}
