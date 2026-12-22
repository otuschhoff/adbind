package smb

import (
	"cmp"
	"context"
	"errors"
	"fmt"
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
	maxSYSVOLFlights         = 64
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
		c.domain = strings.TrimSpace(domain)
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

// WithRequireEncryption enables SMB3 message encryption on SYSVOL connections.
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

	topologyFlight flight.Group
	sysvolFlight   *flight.Group
	sysvolSessions chan struct{}
	sysvolWork     chan struct{}
}

// NewClient constructs a high-level GPO client backed by an existing
// [*adclient.Client]. Domain, defaultNamingContext, and target DC are
// discovered automatically on first use unless overridden via [ClientOption].
func NewClient(ad *adclient.Client, opts ...ClientOption) *Client {
	c := &Client{
		ad:           ad,
		sysvolFlight: flight.NewWithTimeoutAndLimit(observe.Hooks{}, defaultSYSVOLTimeout, maxSYSVOLFlights),
	}
	if ad != nil {
		c.querier = ad
		c.creds = ad.Credentials()
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

// NewClientWithQuerier constructs a high-level GPO client from any
// [directory.Querier] paired with options such as [WithFileStore] or
// [WithCredentials] + [WithHost].
func NewClientWithQuerier(q directory.Querier, opts ...ClientOption) *Client {
	c := &Client{
		querier:      q,
		sysvolFlight: flight.NewWithTimeoutAndLimit(observe.Hooks{}, defaultSYSVOLTimeout, maxSYSVOLFlights),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

// DomainBase returns the configured or RootDSE-discovered defaultNamingContext.
func (c *Client) DomainBase(ctx context.Context) (string, error) {
	domainBase, _, err := c.resolveDomain(ctx)
	if err != nil {
		return "", err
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
// currently resolved Domain Controller's SYSVOL share. Callers must call
// [Store.Close] when finished.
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
	host, err := c.resolveTargetHost(ctx, domain)
	if err != nil {
		return nil, err
	}
	return Dial(ctx, Options{
		Host:              host,
		Port:              c.port,
		Share:             c.share,
		Credentials:       c.creds,
		DialContext:       c.dialContext,
		RequireEncryption: c.requireEncryption,
	})
}

// FetchSYSVOL downloads and parses the SYSVOL policy files for gpoGUID.
// Concurrent calls for the same (domain, GUID) coalesce into a single in-flight
// SYSVOL read (bounded to 30s per in-flight fetch) while honoring each caller's
// context cancellation. A maximum of 64 distinct fetches may be active or
// queued; excess distinct requests return [ErrSYSVOLCapacity].
// When [WithFileStore] was configured, that store is used directly; otherwise
// a short-lived SMB2/3 SYSVOL session is opened and closed automatically.
func (c *Client) FetchSYSVOL(ctx context.Context, gpoGUID string) (gpo.SYSVOLDetails, error) {
	if c == nil {
		return gpo.SYSVOLDetails{}, errors.New("smb: client is nil")
	}
	if ctx == nil {
		return gpo.SYSVOLDetails{}, errors.New("smb: context is required")
	}
	_, domain, err := c.resolveDomain(ctx)
	if err != nil {
		return gpo.SYSVOLDetails{}, err
	}
	normalizedGUID, err := gpo.NormalizeGUID(gpoGUID)
	if err != nil {
		return gpo.SYSVOLDetails{}, fmt.Errorf("smb: fetch SYSVOL for %s: %w", gpoGUID, err)
	}
	group := c.sysvolFlightGroup()
	key := strings.ToLower(domain) + "\x00" + normalizedGUID
	raw, err, shared := group.Do(ctx, key, func(workCtx context.Context) (any, error) {
		sessions, work := c.sysvolLimits()
		if admitErr := acquireSYSVOLSlot(workCtx, sessions); admitErr != nil {
			return gpo.SYSVOLDetails{}, admitErr
		}
		defer func() { <-sessions }()
		store, closeStore, openErr := c.acquireFileStore(workCtx)
		if openErr != nil {
			return gpo.SYSVOLDetails{}, openErr
		}
		defer func() { _ = closeStore() }()
		if admitErr := acquireSYSVOLSlot(workCtx, work); admitErr != nil {
			return gpo.SYSVOLDetails{}, admitErr
		}
		defer func() { <-work }()
		return gpo.FetchSYSVOL(workCtx, store, domain, normalizedGUID)
	})
	if err != nil {
		return gpo.SYSVOLDetails{}, fmt.Errorf("smb: fetch SYSVOL for %s: %w", gpoGUID, err)
	}
	details, ok := raw.(gpo.SYSVOLDetails)
	if !ok {
		return gpo.SYSVOLDetails{}, errors.New("smb: unexpected SYSVOL flight result type")
	}
	if shared {
		return cloneSYSVOLDetails(details), nil
	}
	return details, nil
}

func (c *Client) sysvolFlightGroup() *flight.Group {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sysvolFlight == nil {
		c.sysvolFlight = flight.NewWithTimeoutAndLimit(observe.Hooks{}, defaultSYSVOLTimeout, maxSYSVOLFlights)
	}
	return c.sysvolFlight
}

func (c *Client) sysvolLimits() (chan struct{}, chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sysvolWork == nil {
		limit := c.concurrency
		if limit <= 0 {
			limit = defaultSYSVOLConcurrency
		}
		limit = min(limit, maxSYSVOLConcurrency)
		c.sysvolSessions = make(chan struct{}, limit)
		c.sysvolWork = make(chan struct{}, limit)
	}
	return c.sysvolSessions, c.sysvolWork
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
	_, domain, err := c.resolveDomain(ctx)
	if err != nil {
		return nil, err
	}
	sessions, _ := c.sysvolLimits()
	if admitErr := acquireSYSVOLSlot(ctx, sessions); admitErr != nil {
		return nil, admitErr
	}
	defer func() { <-sessions }()
	store, closeStore, err := c.acquireFileStore(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeStore() }()

	return c.fetchPoliciesConcurrently(ctx, store, domain, gpos)
}

func (c *Client) fetchPoliciesConcurrently(
	ctx context.Context,
	store gpo.FileStore,
	domain string,
	gpos []gpo.GPO,
) ([]Policy, error) {
	workers := c.concurrency
	if workers <= 0 {
		workers = defaultSYSVOLConcurrency
	}
	workers = min(workers, maxSYSVOLConcurrency, len(gpos))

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
		policy, fetchErr := c.fetchOnePolicy(ctx, store, domain, gpos[idx])
		if fetchErr != nil {
			recordErr(fetchErr)
			return
		}
		policies[idx] = policy
	}
}

func (c *Client) fetchOnePolicy(
	ctx context.Context,
	store gpo.FileStore,
	domain string,
	item gpo.GPO,
) (Policy, error) {
	if err := ctx.Err(); err != nil {
		return Policy{}, fmt.Errorf("smb: fetch SYSVOL for %s (%s): %w", item.DisplayName, item.GUID, err)
	}
	_, work := c.sysvolLimits()
	if err := acquireSYSVOLSlot(ctx, work); err != nil {
		return Policy{}, err
	}
	defer func() { <-work }()
	details, err := gpo.FetchSYSVOL(ctx, store, domain, item.GUID)
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || !c.continueOnError {
			return Policy{}, fmt.Errorf("smb: fetch SYSVOL for %s (%s): %w", item.DisplayName, item.GUID, err)
		}
		details.GPOGUID = item.GUID
		details.Domain = domain
		details.Error = err.Error()
	}
	return Policy{GPO: item, SYSVOL: details}, nil
}

//nolint:ireturn // Returns caller-injected FileStore or newly opened *Store.
func (c *Client) acquireFileStore(ctx context.Context) (gpo.FileStore, func() error, error) {
	if c.fileStore != nil {
		return c.fileStore, func() error { return nil }, nil
	}
	store, err := c.OpenSYSVOL(ctx)
	if err != nil {
		return nil, nil, err
	}
	return store, store.Close, nil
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

	c.mu.Lock()
	domainBase := cmp.Or(c.domainBase, c.resolvedDomainBase)
	domain := cmp.Or(c.domain, c.resolvedDomain)
	c.mu.Unlock()

	if domainBase != "" && domain != "" {
		return domainBase, domain, nil
	}

	raw, err, _ := c.topologyFlight.Do(ctx, "domain", func(workCtx context.Context) (any, error) {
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
	return domainTopology{domainBase: base, domain: dom, host: host}, nil
}

func (c *Client) resolveTargetHost(ctx context.Context, domain string) (string, error) {
	if host := cmp.Or(c.host, c.hostFromADClient()); host != "" {
		return host, nil
	}
	c.mu.Lock()
	cachedHost := c.resolvedHost
	c.mu.Unlock()
	if cachedHost != "" {
		return cachedHost, nil
	}
	if c.querier != nil {
		raw, err, _ := c.topologyFlight.Do(ctx, "host", func(workCtx context.Context) (any, error) {
			meta, rootErr := directory.ReadRootDSEQuery(workCtx, c.querier)
			if rootErr != nil {
				return "", fmt.Errorf("smb: read RootDSE for target DC host: %w", rootErr)
			}
			return strings.TrimSpace(meta.DNSHostName), nil
		})
		if err != nil {
			return "", fmt.Errorf("smb: resolve target DC host: %w", err)
		}
		if host, ok := raw.(string); ok && host != "" {
			c.mu.Lock()
			c.resolvedHost = cmp.Or(c.resolvedHost, host)
			c.mu.Unlock()
			return host, nil
		}
	}
	if domain != "" {
		return domain, nil
	}
	return "", errors.New("smb: unable to determine target Domain Controller host")
}

func cloneSYSVOLDetails(d gpo.SYSVOLDetails) gpo.SYSVOLDetails {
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
		for i, f := range d.Files {
			f.DriveMaps = slices.Clone(f.DriveMaps)
			files[i] = f
		}
		d.Files = files
	}
	return d
}

func (c *Client) hostFromADClient() string {
	if c.ad == nil {
		return ""
	}
	if pinned, ok := c.ad.PinnedEndpoint(); ok && strings.TrimSpace(pinned.Hostname) != "" {
		return strings.TrimSpace(pinned.Hostname)
	}
	inv := c.ad.DiscoveryInventory()
	for _, ep := range inv.LDAP.Candidates {
		if h := strings.TrimSpace(ep.FQDN); h != "" {
			return h
		}
	}
	return ""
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
