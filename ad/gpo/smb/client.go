package smb

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/gpo"
	"github.com/otuschhoff/adbind/ad/kerberos"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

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
func WithContinueOnError(enabled bool) ClientOption {
	return func(c *Client) {
		c.continueOnError = enabled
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
	requireEncryption bool
	continueOnError   bool

	mu                 sync.Mutex
	resolvedDomainBase string
	resolvedDomain     string
}

// NewClient constructs a high-level GPO client backed by an existing
// [*adclient.Client]. Domain, defaultNamingContext, and target DC are
// discovered automatically on first use unless overridden via [ClientOption].
func NewClient(ad *adclient.Client, opts ...ClientOption) *Client {
	c := &Client{ad: ad}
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
	c := &Client{querier: q}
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
	store, closeStore, err := c.acquireFileStore(ctx)
	if err != nil {
		return gpo.SYSVOLDetails{}, err
	}
	defer func() { _ = closeStore() }()

	details, err := gpo.FetchSYSVOL(ctx, store, domain, gpoGUID)
	if err != nil {
		return gpo.SYSVOLDetails{}, fmt.Errorf("smb: fetch SYSVOL for %s: %w", gpoGUID, err)
	}
	return details, nil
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
// contents over a single reused SMB2/3 session (or injected [gpo.FileStore]).
// When [WithContinueOnError] is enabled, per-GPO SYSVOL errors are recorded in
// [gpo.SYSVOLDetails.Error] instead of aborting the listing.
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
	store, closeStore, err := c.acquireFileStore(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = closeStore() }()

	policies := make([]Policy, 0, len(gpos))
	for _, item := range gpos {
		details, fetchErr := gpo.FetchSYSVOL(ctx, store, domain, item.GUID)
		if fetchErr != nil {
			if !c.continueOnError {
				return nil, fmt.Errorf("smb: fetch SYSVOL for %s (%s): %w", item.DisplayName, item.GUID, fetchErr)
			}
			details.GPOGUID = item.GUID
			details.Domain = domain
			details.Error = fetchErr.Error()
		}
		policies = append(policies, Policy{GPO: item, SYSVOL: details})
	}
	return policies, nil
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

// resolveDomain returns the domain's defaultNamingContext and DNS domain name,
// caching them under c.mu so concurrent cold calls issue at most one RootDSE
// query. Target DC hosts are intentionally not cached here so failover works.
func (c *Client) resolveDomain(ctx context.Context) (string, string, error) {
	if c == nil {
		return "", "", errors.New("smb: client is nil")
	}
	if ctx == nil {
		return "", "", errors.New("smb: context is required")
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	domainBase := cmp.Or(c.domainBase, c.resolvedDomainBase)
	domain := cmp.Or(c.domain, c.resolvedDomain)

	if domainBase == "" && c.querier != nil {
		meta, err := directory.ReadRootDSEQuery(ctx, c.querier)
		if err != nil {
			return "", "", fmt.Errorf("smb: read RootDSE for GPO topology: %w", err)
		}
		domainBase = strings.TrimSpace(meta.DefaultNamingContext)
	}
	if domain == "" && domainBase != "" {
		derived, err := domainDNToDNS(domainBase)
		if err != nil {
			return "", "", fmt.Errorf("smb: derive DNS domain from %q: %w", domainBase, err)
		}
		domain = derived
	}

	c.resolvedDomainBase = cmp.Or(c.resolvedDomainBase, domainBase)
	c.resolvedDomain = cmp.Or(c.resolvedDomain, domain)
	return domainBase, domain, nil
}

func (c *Client) resolveTargetHost(ctx context.Context, domain string) (string, error) {
	if host := cmp.Or(c.host, c.hostFromADClient()); host != "" {
		return host, nil
	}
	if c.querier != nil {
		meta, err := directory.ReadRootDSEQuery(ctx, c.querier)
		if err != nil {
			return "", fmt.Errorf("smb: read RootDSE for target DC host: %w", err)
		}
		if host := strings.TrimSpace(meta.DNSHostName); host != "" {
			return host, nil
		}
	}
	if domain != "" {
		return domain, nil
	}
	return "", errors.New("smb: unable to determine target Domain Controller host")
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
