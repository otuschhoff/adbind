package smb

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/gpo"
	"github.com/otuschhoff/adbind/ad/internal/flight"
	"github.com/otuschhoff/adbind/ad/kerberos"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/observe"
)

const (
	defaultSYSVOLConcurrency = 4
	maxSYSVOLConcurrency     = 16
	defaultSYSVOLTimeout     = 30 * time.Second
	defaultIdleStoreTTL      = 10 * time.Second
	maxSYSVOLFlights         = 64
	maxStoreAcquireAttempts  = 2

	topologyDomainFlightKey = "domain"
	topologyHostFlightKey   = "host"
	sharedStoreFlightKey    = "sysvol"
	flightKeySep            = "\x00"
)

// ErrSYSVOLCapacity indicates that too many distinct SYSVOL fetches are in flight.
var ErrSYSVOLCapacity = flight.ErrCapacity

// Policy pairs a GPO's Active Directory LDAP metadata with its parsed SYSVOL
// contents.
type Policy struct {
	GPO    gpo.GPO
	SYSVOL gpo.SYSVOLDetails
}

// ClientOption configures a [Client].
type ClientOption func(*Client)

// WithHost overrides the Domain Controller hostname used for SMB SYSVOL
// connections. When omitted, the client selects the pinned endpoint, the
// RootDSE dnsHostName, or a discovered Domain Controller from the adclient.
func WithHost(host string) ClientOption {
	return func(c *Client) {
		c.host = strings.TrimSpace(host)
	}
}

// WithDomain overrides the DNS domain name used to construct SYSVOL policy
// paths (for example "example.com"). When omitted, it is derived automatically
// from the directory's defaultNamingContext.
func WithDomain(domain string) ClientOption {
	return func(c *Client) {
		c.domain = strings.ToLower(strings.TrimSpace(domain))
	}
}

// WithDomainBase overrides the LDAP defaultNamingContext DN (for example
// "DC=example,DC=com"). When omitted, it is discovered automatically from
// RootDSE.
func WithDomainBase(domainBase string) ClientOption {
	return func(c *Client) {
		c.domainBase = strings.TrimSpace(domainBase)
	}
}

// WithShare overrides the SMB share name. Defaults to [DefaultShare] ("SYSVOL").
func WithShare(share string) ClientOption {
	return func(c *Client) {
		c.share = strings.TrimSpace(share)
	}
}

// WithPort overrides the SMB TCP port. Defaults to [DefaultPort] (445).
func WithPort(port int) ClientOption {
	return func(c *Client) {
		c.port = port
	}
}

// WithRequireEncryption requires at least SMB 3.0 (rejecting SMB 2.x dialect
// downgrades) and requests SMB3 message encryption on SYSVOL connections.
// Message signing is always required.
func WithRequireEncryption(enabled bool) ClientOption {
	return func(c *Client) {
		c.requireEncryption = enabled
	}
}

// WithDialContext overrides TCP dialing for SMB SYSVOL connections.
func WithDialContext(fn func(ctx context.Context, network, address string) (net.Conn, error)) ClientOption {
	return func(c *Client) {
		c.dialContext = fn
	}
}

// WithFileStore injects a custom [gpo.FileStore] (for example [gpo.FSStore] or
// a test double) instead of opening SMB2 connections for SYSVOL reads.
func WithFileStore(store gpo.FileStore) ClientOption {
	return func(c *Client) {
		c.fileStore = store
	}
}

// WithCredentials overrides the [*kerberos.Credentials] used for SMB SYSVOL
// authentication when constructing a client via [NewClientWithQuerier].
func WithCredentials(creds *kerberos.Credentials) ClientOption {
	return func(c *Client) {
		c.creds = creds
	}
}

// WithContinueOnError configures [Client.ListWithSYSVOL] to record per-GPO
// SYSVOL fetch errors in [gpo.SYSVOLDetails.Error] instead of aborting the
// entire listing (useful for domains with orphaned or ACL-restricted GPOs).
// Context cancellation and deadline errors always abort immediately.
func WithContinueOnError(enabled bool) ClientOption {
	return func(c *Client) {
		c.continueOnError = enabled
	}
}

// WithConcurrency configures the client-wide maximum number of concurrently
// fetched GPO SYSVOL trees and sessions opened by fetch and list operations.
// Values <= 0 use the default (4); values above 16 are clamped to 16.
func WithConcurrency(n int) ClientOption {
	return func(c *Client) {
		c.concurrency = n
	}
}

type pooledStore struct {
	store     *Store
	idleTimer *time.Timer
	refs      int
	evicted   bool
}

// Client is a high-level GPO client that combines LDAP GPO discovery with
// Kerberos-authenticated SMB2/3 SYSVOL access using minimal configuration.
type Client struct {
	ad                *adclient.Client
	querier           directory.Querier
	creds             *kerberos.Credentials
	fileStore         gpo.FileStore
	dialContext       func(ctx context.Context, network, address string) (net.Conn, error)
	host              string
	domain            string
	domainBase        string
	share             string
	port              int
	concurrency       int
	requireEncryption bool
	continueOnError   bool

	mu                 sync.Mutex
	resolvedDomainBase string
	resolvedDomain     string
	resolvedHost       string
	pooled             *pooledStore
	closed             bool

	topologyFlight flight.Group
	storeFlight    flight.Group
	sysvolFlight   *flight.Group
	sysvolWork     chan struct{}
}

// NewClient constructs a high-level GPO client backed by an existing
// [*adclient.Client]. Domain, defaultNamingContext, and target DC are
// discovered automatically on first use unless overridden via [ClientOption].
func NewClient(ad *adclient.Client, opts ...ClientOption) *Client {
	var q directory.Querier
	var creds *kerberos.Credentials
	if ad != nil {
		q = ad
		creds = ad.Credentials()
	}
	return newClient(ad, q, creds, opts...)
}

// NewClientWithQuerier constructs a high-level GPO client from any
// [directory.Querier] paired with options such as [WithFileStore] or
// [WithCredentials] + [WithHost].
func NewClientWithQuerier(q directory.Querier, opts ...ClientOption) *Client {
	return newClient(nil, q, nil, opts...)
}

func newClient(ad *adclient.Client, q directory.Querier, creds *kerberos.Credentials, opts ...ClientOption) *Client {
	c := &Client{
		ad:           ad,
		querier:      q,
		creds:        creds,
		sysvolFlight: flight.NewWithTimeoutAndLimit(observe.Hooks{}, defaultSYSVOLTimeout, maxSYSVOLFlights),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

// Close releases any pooled SYSVOL SMB session and stops admitting new shared
// flights on the client. It is safe to call Close multiple times.
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	var toClose *Store
	c.mu.Lock()
	c.closed = true
	if ps := c.pooled; ps != nil {
		ps.evicted = true
		c.pooled = nil
		if ps.idleTimer != nil {
			ps.idleTimer.Stop()
		}
		// Unconditionally capture ps.store so Close never returns nil while an
		// unflighted ListWithSYSVOL caller still holds an open SMB session;
		// Store.Close is idempotent and drains active Store operations boundedly.
		toClose = ps.store
	}
	c.mu.Unlock()

	closeCtx, cancel := context.WithTimeout(context.Background(), defaultCloseTimeout)
	defer cancel()

	var errs []error
	if err := c.sysvolFlightGroup().Close(closeCtx); err != nil {
		errs = append(errs, fmt.Errorf("smb: drain SYSVOL flights: %w", err))
	}
	if err := c.storeFlight.Close(closeCtx); err != nil {
		errs = append(errs, fmt.Errorf("smb: drain store flight: %w", err))
	}
	if err := c.topologyFlight.Close(closeCtx); err != nil {
		errs = append(errs, fmt.Errorf("smb: drain topology flight: %w", err))
	}
	if toClose != nil {
		if err := toClose.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// DomainBase returns the configured or RootDSE-discovered defaultNamingContext.
func (c *Client) DomainBase(ctx context.Context) (string, error) {
	domainBase, _, err := c.resolveDomain(ctx)
	if err != nil {
		return "", err
	}
	if domainBase == "" {
		return "", errors.New("smb: defaultNamingContext unavailable: configure an LDAP querier or WithDomainBase")
	}
	return domainBase, nil
}

// Domain returns the configured or auto-derived DNS domain name (for example
// "example.com").
func (c *Client) Domain(ctx context.Context) (string, error) {
	_, domain, err := c.resolveDomain(ctx)
	if err != nil {
		return "", err
	}
	if domain == "" {
		return "", errors.New("smb: DNS domain unavailable: configure an LDAP querier, WithDomainBase, or WithDomain")
	}
	return domain, nil
}

// List returns all GPOs in the domain sorted by display name.
func (c *Client) List(ctx context.Context) ([]gpo.GPO, error) {
	if c == nil || c.querier == nil {
		return nil, errors.New("smb: directory querier is required")
	}
	if ctx == nil {
		return nil, errors.New("smb: context is required")
	}
	domainBase, _, err := c.resolveDomain(ctx)
	if err != nil {
		return nil, err
	}
	gpos, err := gpo.List(ctx, c.querier, domainBase)
	if err != nil {
		return nil, fmt.Errorf("smb: list GPOs: %w", err)
	}
	return gpos, nil
}

// Get fetches one GPO by GUID (with or without braces) or exact displayName.
func (c *Client) Get(ctx context.Context, guidOrName string) (gpo.GPO, error) {
	if c == nil || c.querier == nil {
		return gpo.GPO{}, errors.New("smb: directory querier is required")
	}
	if ctx == nil {
		return gpo.GPO{}, errors.New("smb: context is required")
	}
	target := strings.TrimSpace(guidOrName)
	if target == "" {
		return gpo.GPO{}, fmt.Errorf("%w: GPO GUID or displayName required", gpo.ErrMalformed)
	}
	domainBase, _, err := c.resolveDomain(ctx)
	if err != nil {
		return gpo.GPO{}, err
	}
	if _, normErr := gpo.NormalizeGUID(target); normErr == nil {
		item, getErr := gpo.GetByGUID(ctx, c.querier, domainBase, target)
		if getErr != nil {
			return gpo.GPO{}, fmt.Errorf("smb: get GPO %s: %w", target, getErr)
		}
		return item, nil
	}
	item, getErr := gpo.GetByName(ctx, c.querier, domainBase, target)
	if getErr != nil {
		return gpo.GPO{}, fmt.Errorf("smb: get GPO %q: %w", target, getErr)
	}
	return item, nil
}

// OpenSYSVOL opens a Kerberos-authenticated SMB2/3 [*Store] against a
// currently resolved Domain Controller's SYSVOL share, automatically failing
// over across unpinned discovered DCs or refreshing a stale cached RootDSE
// host when a DC is unreachable. Callers must call [Store.Close] when finished.
func (c *Client) OpenSYSVOL(ctx context.Context) (*Store, error) {
	if c == nil {
		return nil, errors.New("smb: client is nil")
	}
	if ctx == nil {
		return nil, errors.New("smb: context is required")
	}
	_, domain, err := c.resolveDomain(ctx)
	if err != nil {
		return nil, err
	}
	hosts, pinned, err := c.resolveTargetHosts(ctx, domain)
	if err != nil {
		return nil, err
	}
	return c.dialSYSVOLCandidates(ctx, domain, hosts, pinned)
}

func (c *Client) dialSYSVOLCandidates(ctx context.Context, domain string, hosts []string, pinned bool) (*Store, error) {
	var errs []error
	refreshedRootDSE := false
	for i := 0; i < len(hosts); i++ {
		if i > 0 {
			if err := ctx.Err(); err != nil {
				return nil, fmt.Errorf("smb: dial SYSVOL canceled: %w", err)
			}
		}
		host := hosts[i]
		store, err := Dial(ctx, Options{
			Host:              host,
			Port:              c.port,
			Share:             c.share,
			Credentials:       c.creds,
			DialContext:       c.dialContext,
			RequireEncryption: c.requireEncryption,
		})
		if err == nil {
			return store, nil
		}
		errs = append(errs, err)
		if pinned || ctx.Err() != nil {
			break
		}
		if c.invalidateCachedHost(host) && !refreshedRootDSE && c.ad == nil && c.querier != nil {
			refreshedRootDSE = true
			if freshHost, refreshErr := c.queryRootDSEHost(ctx); refreshErr == nil && freshHost != "" && !slices.Contains(hosts, freshHost) {
				hosts = append(hosts, freshHost)
			}
		}
	}
	if len(errs) == 1 {
		return nil, errs[0]
	}
	return nil, fmt.Errorf("smb: dial SYSVOL for %s across %d DCs: %w", domain, len(errs), errors.Join(errs...))
}

func (c *Client) invalidateCachedHost(failedHost string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.resolvedHost != "" && strings.EqualFold(c.resolvedHost, failedHost) {
		c.resolvedHost = ""
		return true
	}
	return false
}

// FetchSYSVOL downloads and parses the SYSVOL policy files for gpoGUID.
// Concurrent calls for the same (domain, GUID) coalesce into a single in-flight
// SYSVOL read (bounded to 30s per in-flight fetch) while honoring each caller's
// context cancellation. A maximum of 64 distinct fetches may be active or
// queued; excess distinct requests return [ErrSYSVOLCapacity].
// When [WithFileStore] was configured, that store is used directly; otherwise
// a pooled short-lived SMB2/3 SYSVOL session is shared across concurrent and
// back-to-back fetches and closed automatically after an idle period or [Client.Close].
func (c *Client) FetchSYSVOL(ctx context.Context, gpoGUID string) (gpo.SYSVOLDetails, error) {
	domain, err := c.Domain(ctx)
	if err != nil {
		return gpo.SYSVOLDetails{}, err
	}
	normalizedGUID, err := gpo.NormalizeGUID(gpoGUID)
	if err != nil {
		return gpo.SYSVOLDetails{}, fmt.Errorf("smb: fetch SYSVOL for %s: %w", gpoGUID, err)
	}
	group := c.sysvolFlightGroup()
	key := buildSYSVOLFlightKey(domain, normalizedGUID)
	// Return *gpo.SYSVOLDetails on the heap across flight.Group.Do so the 376-byte
	// struct is neither copied when boxed into `any` nor copied by value into
	// cloneSYSVOLDetails when shared across waiters.
	raw, err, shared := group.Do(ctx, key, func(workCtx context.Context) (any, error) {
		work := c.workSlots()
		if admitErr := acquireSYSVOLSlot(workCtx, work); admitErr != nil {
			return nil, admitErr
		}
		defer func() { <-work }()
		store, lease, openErr := c.acquireFileStore(workCtx)
		if openErr != nil {
			return nil, openErr
		}
		details, fetchErr := gpo.FetchSYSVOL(workCtx, store, domain, normalizedGUID)
		c.releasePooledStore(lease, isTransportFailure(fetchErr))
		if fetchErr != nil {
			return nil, fmt.Errorf("fetch SYSVOL: %w", fetchErr)
		}
		return &details, nil
	})
	if err != nil {
		return gpo.SYSVOLDetails{}, fmt.Errorf("smb: fetch SYSVOL for %s: %w", gpoGUID, err)
	}
	details, ok := raw.(*gpo.SYSVOLDetails)
	if !ok || details == nil {
		return gpo.SYSVOLDetails{}, errors.New("smb: unexpected SYSVOL flight result type")
	}
	if shared {
		return cloneSYSVOLDetails(details), nil
	}
	return *details, nil
}

func buildSYSVOLFlightKey(domain, normalizedGUID string) string {
	hasUpper := false
	for i := range len(domain) {
		if domain[i] >= 'A' && domain[i] <= 'Z' {
			hasUpper = true
			break
		}
	}
	if !hasUpper {
		return domain + flightKeySep + normalizedGUID
	}
	var b strings.Builder
	b.Grow(len(domain) + len(flightKeySep) + len(normalizedGUID))
	for i := range len(domain) {
		ch := domain[i]
		if ch >= 'A' && ch <= 'Z' {
			ch += 'a' - 'A'
		}
		b.WriteByte(ch)
	}
	b.WriteString(flightKeySep)
	b.WriteString(normalizedGUID)
	return b.String()
}

func (c *Client) effectiveConcurrency() int {
	limit := c.concurrency
	if limit <= 0 {
		limit = defaultSYSVOLConcurrency
	}
	return min(limit, maxSYSVOLConcurrency)
}

func (c *Client) sysvolFlightGroup() *flight.Group {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sysvolFlight == nil {
		c.sysvolFlight = flight.NewWithTimeoutAndLimit(observe.Hooks{}, defaultSYSVOLTimeout, maxSYSVOLFlights)
	}
	return c.sysvolFlight
}

func (c *Client) workSlots() chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sysvolWork == nil {
		c.sysvolWork = make(chan struct{}, c.effectiveConcurrency())
	}
	return c.sysvolWork
}

func acquireSYSVOLSlot(ctx context.Context, slots chan struct{}) error {
	select {
	case slots <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-slots
			return fmt.Errorf("smb: admit SYSVOL work: %w", err)
		}
		return nil
	case <-ctx.Done():
		return fmt.Errorf("smb: admit SYSVOL work: %w", ctx.Err())
	}
}

// GetWithSYSVOL fetches both the LDAP metadata and parsed SYSVOL contents for
// a single GPO identified by GUID or exact displayName.
func (c *Client) GetWithSYSVOL(ctx context.Context, guidOrName string) (Policy, error) {
	item, err := c.Get(ctx, guidOrName)
	if err != nil {
		return Policy{}, err
	}
	details, err := c.FetchSYSVOL(ctx, item.GUID)
	if err != nil {
		return Policy{}, err
	}
	return Policy{GPO: item, SYSVOL: details}, nil
}

// ListWithSYSVOL lists all GPOs in the domain and fetches their parsed SYSVOL
// contents concurrently over a single reused SMB2/3 session (or injected
// [gpo.FileStore]), preserving deterministic GPO order.
// When [WithContinueOnError] is enabled, per-GPO SYSVOL errors are recorded in
// [gpo.SYSVOLDetails.Error] instead of aborting the listing, while context
// cancellation or deadline expiration always aborts immediately.
func (c *Client) ListWithSYSVOL(ctx context.Context) ([]Policy, error) {
	gpos, err := c.List(ctx)
	if err != nil {
		return nil, err
	}
	if len(gpos) == 0 {
		return nil, nil
	}
	domain, err := c.Domain(ctx)
	if err != nil {
		return nil, err
	}
	store, lease, err := c.acquireFileStore(ctx)
	if err != nil {
		return nil, err
	}
	policies, fetchErr := c.fetchPoliciesConcurrently(ctx, store, domain, gpos)
	c.releasePooledStore(lease, isTransportFailure(fetchErr))
	return policies, fetchErr
}

func (c *Client) fetchPoliciesConcurrently(
	ctx context.Context,
	store gpo.FileStore,
	domain string,
	gpos []gpo.GPO,
) ([]Policy, error) {
	workers := min(c.effectiveConcurrency(), len(gpos))

	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	policies := make([]Policy, len(gpos))
	var (
		nextIdx  atomic.Int64
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	recordErr := func(err error) {
		errOnce.Do(func() {
			firstErr = err
			cancel()
		})
	}

	for range workers {
		wg.Go(func() {
			c.runSYSVOLWorker(workCtx, store, domain, gpos, policies, &nextIdx, recordErr)
		})
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	return policies, nil
}

func (c *Client) runSYSVOLWorker(
	ctx context.Context,
	store gpo.FileStore,
	domain string,
	gpos []gpo.GPO,
	policies []Policy,
	nextIdx *atomic.Int64,
	recordErr func(error),
) {
	defer func() {
		if recovered := recover(); recovered != nil {
			recordErr(fmt.Errorf("smb: SYSVOL worker panicked: %v", recovered))
		}
	}()
	for {
		idx := int(nextIdx.Add(1) - 1)
		if idx >= len(gpos) {
			return
		}
		if fetchErr := c.populatePolicy(ctx, store, domain, &gpos[idx], &policies[idx]); fetchErr != nil {
			recordErr(fetchErr)
			return
		}
	}
}

func (c *Client) populatePolicy(
	ctx context.Context,
	store gpo.FileStore,
	domain string,
	item *gpo.GPO,
	dst *Policy,
) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("smb: fetch SYSVOL for %s (%s): %w", item.DisplayName, item.GUID, err)
	}
	work := c.workSlots()
	if err := acquireSYSVOLSlot(ctx, work); err != nil {
		return err
	}
	defer func() { <-work }()
	details, err := gpo.FetchSYSVOL(ctx, store, domain, item.GUID)
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || !c.continueOnError {
			return fmt.Errorf("smb: fetch SYSVOL for %s (%s): %w", item.DisplayName, item.GUID, err)
		}
		details.GPOGUID = item.GUID
		details.Domain = domain
		details.Error = err.Error()
	}
	dst.GPO = *item
	dst.SYSVOL = details
	return nil
}

func isTransportFailure(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, fs.ErrNotExist) ||
		errors.Is(err, fs.ErrPermission) ||
		errors.Is(err, gpo.ErrInvalidGUID) ||
		errors.Is(err, gpo.ErrInvalidPath) ||
		errors.Is(err, gpo.ErrMalformed) {
		return false
	}
	return true
}

//nolint:ireturn // Returns caller-injected FileStore (nil lease) or pooled *Store with its *pooledStore lease.
func (c *Client) acquireFileStore(ctx context.Context) (gpo.FileStore, *pooledStore, error) {
	if c.fileStore != nil {
		c.mu.Lock()
		closed := c.closed
		c.mu.Unlock()
		if closed {
			return nil, nil, errors.New("smb: client is closed")
		}
		return c.fileStore, nil, nil
	}
	return c.acquirePooledStore(ctx)
}

func (c *Client) acquirePooledStore(ctx context.Context) (*Store, *pooledStore, error) {
	for range maxStoreAcquireAttempts {
		if store, lease, err := c.tryLeasePooledStore(); err != nil || store != nil {
			return store, lease, err
		}
		// Coalesce cold SYSVOL dials so concurrent FetchSYSVOL / ListWithSYSVOL
		// callers share a single Kerberos + SMB2 handshake and tree mount.
		_, err, _ := c.storeFlight.Do(ctx, sharedStoreFlightKey, func(workCtx context.Context) (any, error) {
			return nil, c.ensurePooledStore(workCtx)
		})
		if err != nil {
			return nil, nil, fmt.Errorf("smb: open pooled SYSVOL store: %w", err)
		}
	}
	if store, lease, err := c.tryLeasePooledStore(); err != nil || store != nil {
		return store, lease, err
	}
	return nil, nil, errors.New("smb: pooled SYSVOL session evicted concurrently")
}

func (c *Client) ensurePooledStore(ctx context.Context) error {
	c.mu.Lock()
	ready := c.pooled != nil && !c.pooled.evicted && !c.pooled.store.isClosed()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return errors.New("smb: client is closed")
	}
	if ready {
		return nil
	}
	opened, err := c.OpenSYSVOL(ctx)
	if err != nil {
		return err
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = opened.Close()
		return errors.New("smb: client is closed")
	}
	if c.pooled != nil && !c.pooled.evicted && !c.pooled.store.isClosed() {
		c.mu.Unlock()
		_ = opened.Close()
		return nil
	}
	c.pooled = &pooledStore{store: opened}
	c.mu.Unlock()
	return nil
}

func (c *Client) tryLeasePooledStore() (*Store, *pooledStore, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, nil, errors.New("smb: client is closed")
	}
	ps := c.pooled
	if ps == nil || ps.evicted || ps.store.isClosed() {
		return nil, nil, nil
	}
	if ps.idleTimer != nil {
		ps.idleTimer.Stop()
	}
	ps.refs++
	return ps.store, ps, nil
}

func (c *Client) releasePooledStore(ps *pooledStore, broken bool) {
	if ps == nil {
		return
	}
	var toClose *Store
	c.mu.Lock()
	if broken && c.pooled == ps {
		ps.evicted = true
		c.pooled = nil
		if ps.idleTimer != nil {
			ps.idleTimer.Stop()
		}
	}
	ps.refs--
	if ps.refs == 0 {
		switch {
		case ps.evicted || c.closed:
			toClose = ps.store
		case ps.idleTimer != nil:
			ps.idleTimer.Reset(defaultIdleStoreTTL)
		default:
			ps.idleTimer = time.AfterFunc(defaultIdleStoreTTL, func() {
				c.expirePooledStore(ps)
			})
		}
	}
	c.mu.Unlock()

	if toClose != nil {
		_ = toClose.Close()
	}
}

func (c *Client) expirePooledStore(ps *pooledStore) {
	defer func() {
		_ = recover()
	}()
	var toClose *Store
	c.mu.Lock()
	if ps.refs == 0 && c.pooled == ps {
		ps.evicted = true
		c.pooled = nil
		toClose = ps.store
	}
	c.mu.Unlock()

	if toClose != nil {
		_ = toClose.Close()
	}
}

type domainTopology struct {
	domainBase string
	domain     string
	host       string
}

// resolveDomain returns the domain's defaultNamingContext and DNS domain name.
// Concurrent cold calls coalesce through topologyFlight without holding c.mu
// across network I/O so each caller honors its own context cancellation.
func (c *Client) resolveDomain(ctx context.Context) (string, string, error) {
	if c == nil {
		return "", "", errors.New("smb: client is nil")
	}
	if ctx == nil {
		return "", "", errors.New("smb: context is required")
	}
	if err := ctx.Err(); err != nil {
		return "", "", fmt.Errorf("smb: context canceled: %w", err)
	}

	c.mu.Lock()
	closed := c.closed
	domainBase := cmp.Or(c.domainBase, c.resolvedDomainBase)
	domain := cmp.Or(c.domain, c.resolvedDomain)
	c.mu.Unlock()
	if closed {
		return "", "", errors.New("smb: client is closed")
	}

	if domainBase != "" && domain != "" {
		return domainBase, domain, nil
	}

	raw, err, _ := c.topologyFlight.Do(ctx, topologyDomainFlightKey, func(workCtx context.Context) (any, error) {
		return c.queryDomainTopology(workCtx, domainBase, domain)
	})
	if err != nil {
		return "", "", fmt.Errorf("smb: resolve domain topology: %w", err)
	}
	topo, ok := raw.(domainTopology)
	if !ok {
		return "", "", errors.New("smb: unexpected domain topology result type")
	}
	c.mu.Lock()
	c.resolvedDomainBase = cmp.Or(c.resolvedDomainBase, topo.domainBase)
	c.resolvedDomain = cmp.Or(c.resolvedDomain, topo.domain)
	c.resolvedHost = cmp.Or(c.resolvedHost, topo.host)
	c.mu.Unlock()
	return topo.domainBase, topo.domain, nil
}

func (c *Client) queryDomainTopology(ctx context.Context, base, dom string) (domainTopology, error) {
	var host string
	if base == "" && c.querier != nil {
		meta, err := directory.ReadRootDSEQuery(ctx, c.querier)
		if err != nil {
			return domainTopology{}, fmt.Errorf("smb: read RootDSE for GPO topology: %w", err)
		}
		base = strings.TrimSpace(meta.DefaultNamingContext)
		host = strings.TrimSpace(meta.DNSHostName)
	}
	if dom == "" && base != "" {
		derived, err := domainDNToDNS(base)
		if err != nil {
			return domainTopology{}, fmt.Errorf("smb: derive DNS domain from %q: %w", base, err)
		}
		dom = derived
	}
	if base == "" && dom == "" {
		return domainTopology{}, errors.New("smb: domain topology unavailable: configure an LDAP querier, WithDomainBase, or WithDomain")
	}
	return domainTopology{domainBase: base, domain: dom, host: host}, nil
}

func (c *Client) resolveTargetHosts(ctx context.Context, domain string) ([]string, bool, error) {
	if c.host != "" {
		return []string{c.host}, true, nil
	}
	if c.ad != nil {
		if pinned, ok := c.ad.PinnedEndpoint(); ok {
			if h := strings.TrimSpace(pinned.Hostname); h != "" {
				return []string{h}, true, nil
			}
		}
	}
	c.mu.Lock()
	cachedHost := c.resolvedHost
	c.mu.Unlock()

	if candidates := c.candidateHostsFromADClient(cachedHost); len(candidates) > 0 {
		return candidates, false, nil
	}
	if cachedHost != "" {
		return []string{cachedHost}, false, nil
	}
	if c.querier != nil {
		host, err := c.queryRootDSEHost(ctx)
		if err != nil {
			return nil, false, err
		}
		if host != "" {
			return []string{host}, false, nil
		}
	}
	if domain != "" {
		return []string{domain}, false, nil
	}
	return nil, false, errors.New("smb: unable to determine target Domain Controller host")
}

func (c *Client) queryRootDSEHost(ctx context.Context) (string, error) {
	raw, err, _ := c.topologyFlight.Do(ctx, topologyHostFlightKey, func(workCtx context.Context) (any, error) {
		meta, rootErr := directory.ReadRootDSEQuery(workCtx, c.querier)
		if rootErr != nil {
			return "", fmt.Errorf("smb: read RootDSE for target DC host: %w", rootErr)
		}
		return strings.TrimSpace(meta.DNSHostName), nil
	})
	if err != nil {
		return "", fmt.Errorf("smb: resolve target DC host: %w", err)
	}
	host, ok := raw.(string)
	if !ok || host == "" {
		return "", nil
	}
	c.mu.Lock()
	c.resolvedHost = cmp.Or(c.resolvedHost, host)
	c.mu.Unlock()
	return host, nil
}

func cloneSYSVOLDetails(src *gpo.SYSVOLDetails) gpo.SYSVOLDetails {
	d := *src
	if d.CoreEngine != nil {
		ce := *d.CoreEngine
		d.CoreEngine = &ce
	}
	d.DriveMaps = slices.Clone(d.DriveMaps)
	d.Printers = slices.Clone(d.Printers)
	d.Shortcuts = slices.Clone(d.Shortcuts)
	d.RegistrySettings = slices.Clone(d.RegistrySettings)
	d.EnvironmentVars = slices.Clone(d.EnvironmentVars)
	d.ScheduledTasks = slices.Clone(d.ScheduledTasks)
	d.LocalUsersGroups = slices.Clone(d.LocalUsersGroups)
	d.SecuritySettings = slices.Clone(d.SecuritySettings)
	d.Scripts = slices.Clone(d.Scripts)
	d.FolderRedirections = slices.Clone(d.FolderRedirections)
	d.GenericItems = slices.Clone(d.GenericItems)
	d.Warnings = slices.Clone(d.Warnings)
	if len(d.Files) > 0 {
		files := make([]gpo.PolicyFile, len(d.Files))
		for i := range d.Files {
			f := d.Files[i]
			f.DriveMaps = slices.Clone(f.DriveMaps)
			files[i] = f
		}
		d.Files = files
	}
	return d
}

func (c *Client) candidateHostsFromADClient(preferred string) []string {
	if c.ad == nil {
		return nil
	}
	inv := c.ad.DiscoveryInventory()
	if len(inv.LDAP.Candidates) == 0 {
		return nil
	}
	hosts := make([]string, 0, len(inv.LDAP.Candidates)+1)
	if preferred != "" {
		hosts = append(hosts, preferred)
	}
	for i := range inv.LDAP.Candidates {
		h := strings.TrimSpace(inv.LDAP.Candidates[i].FQDN)
		if h == "" || slices.ContainsFunc(hosts, func(existing string) bool { return strings.EqualFold(existing, h) }) {
			continue
		}
		hosts = append(hosts, h)
	}
	return hosts
}

func domainDNToDNS(dn string) (string, error) {
	parsed, err := adldap.ParseDN(strings.TrimSpace(dn))
	if err != nil {
		return "", fmt.Errorf("parse domain DN: %w", err)
	}
	rdns := parsed.RDNs()
	labels := make([]string, 0, len(rdns))
	for _, rdn := range rdns {
		for _, attr := range rdn.Attributes {
			if strings.EqualFold(attr.Type, "DC") && strings.TrimSpace(attr.Value) != "" {
				labels = append(labels, strings.ToLower(strings.TrimSpace(attr.Value)))
			}
		}
	}
	if len(labels) == 0 {
		return "", fmt.Errorf("domain DN %q has no DC components", dn)
	}
	return strings.Join(labels, "."), nil
}
