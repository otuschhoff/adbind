package adclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/discovery"
	dnsdiscovery "github.com/otuschhoff/adbind/ad/discovery/addns"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/internal/dnscache"
	"github.com/otuschhoff/adbind/ad/kerberos"
	kdcdiscovery "github.com/otuschhoff/adbind/ad/kerberos/discovery"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/observe"
)

// ADOptions creates one owner of AD-aware DNS, service discovery, shared
// credentials and protected LDAP sessions, with no construction I/O.
// DNS supplies the domain and default site. Discovery may customize site,
// probing, controller/cache bounds and hooks, but cannot install another DNS
// path. Its bounded in-memory discovery cache shares fresh DC host questions
// across roles; direct DNS() application queries remain cache-free.
// An omitted credential realm defaults to the AD DNS domain. Source identity
// must match it. Credentials cannot replace composed KDC routing.
// Leaf DNS/Credentials hooks and limits remain independently configurable.
// Hooks.Logger is propagated to owned leaves with subsystem component tags
// ("dns", "discovery", "kerberos", "gssapi", "ldap", "adclient") when a leaf
// does not configure its own logger, avoiding duplicate exchange logs.
// Hooks.Exchange, Hooks.Trace and Hooks.SecurityContext also receive
// observations from owned leaves.
type ADOptions struct {
	DNS               addns.Options
	Discovery         DiscoveryOptions
	Credentials       kerberos.Options
	BaseDN            string
	Trust             *Trust
	Protection        string
	ClientCertificate *tls.Certificate
	ExternalBind      bool
	DialContext       func(context.Context, string, string) (net.Conn, error)
	Hooks             observe.Hooks
	// DNSSummary opts into names/topology for all owned DNS questions and
	// probes. Set at most one of DNSSummary, DNSSummaryContext,
	// DNS.DNS.Summary, or DNS.DNS.SummaryContext. Hooks are borrowed.
	DNSSummary func(dns.SummaryEvent)
	// DNSSummaryContext is the context-aware equivalent of DNSSummary for
	// slog.*Context correlation.
	DNSSummaryContext func(context.Context, dns.SummaryEvent)
	ReadProfile       ReadProfile
}

func normalizeADOptions(options *ADOptions) error {
	profile, err := adldap.ValidateReadProfile(options.ReadProfile)
	if err != nil {
		return err //nolint:wrapcheck // Preserve the read-profile validation error unchanged.
	}
	options.ReadProfile = profile
	const maxDefaultDNSTimeout = 30 * time.Second
	if options.DNS.DNS.Timeout == 0 {
		options.DNS.DNS.Timeout = min(profile.OperationTimeout, maxDefaultDNSTimeout)
	}
	summaryCount := 0
	for _, set := range []bool{
		options.DNSSummary != nil,
		options.DNSSummaryContext != nil,
		options.DNS.DNS.Summary != nil,
		options.DNS.DNS.SummaryContext != nil,
	} {
		if set {
			summaryCount++
		}
	}
	if summaryCount > 1 {
		return errors.New("set at most one of DNSSummary, DNSSummaryContext, DNS.DNS.Summary, or DNS.DNS.SummaryContext")
	}
	if options.DNSSummary != nil {
		options.DNS.DNS.Summary = options.DNSSummary
	}
	if options.DNSSummaryContext != nil {
		options.DNS.DNS.SummaryContext = options.DNSSummaryContext
	}
	service := options.Discovery
	if service.Domain != "" && !strings.EqualFold(strings.TrimSuffix(service.Domain, "."), strings.TrimSuffix(options.DNS.Domain, ".")) {
		return errors.New("service discovery and AD DNS domains differ")
	}
	if service.Resolver != nil || len(service.DNSServers) != 0 || len(service.FallbackDNSServers) != 0 ||
		service.DialContext != nil || service.FallbackDelay != 0 {
		return errors.New("AD composition requires one AD DNS path")
	}
	if options.Credentials.KDCProvider != nil || options.Credentials.DialContext != nil {
		return errors.New("composed numeric KDC routing required")
	}
	if options.Credentials.Realm == "" {
		options.Credentials.Realm = strings.ToUpper(strings.TrimSuffix(options.DNS.Domain, "."))
	}
	options.DNS.DNS.Hooks = options.DNS.DNS.Hooks.InheritLogger(options.Hooks, "dns").WithDiagnostics(options.Hooks)
	return nil
}

// NewAD constructs an owner of AD-aware DNS, discovery and credentials without I/O.
func NewAD(options ADOptions) (*Client, error) {
	if err := normalizeADOptions(&options); err != nil {
		return nil, err
	}
	service := options.Discovery
	dns, err := addns.New(options.DNS)
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the AD DNS constructor error unchanged.
	}
	resolver, err := dnsdiscovery.NewCached(dns, dnsdiscovery.CacheOptions{
		MaxEntries: service.CacheMaxEntries, MaxBytes: service.CacheMaxBytes,
	})
	if err != nil {
		return nil, errors.Join(err, dns.Close(context.Background()))
	}
	service.CacheMaxEntries, service.CacheMaxBytes = 0, 0
	service.Domain, service.Resolver = options.DNS.Domain, resolver
	service.Hooks = service.Hooks.InheritLogger(options.Hooks, "discovery").WithDiagnostics(options.Hooks)
	if service.Site == "" {
		service.Site = options.DNS.Site
	}
	locator, err := discovery.New(service)
	if err != nil {
		return nil, errors.Join(err, resolver.Close(context.Background()), dns.Close(context.Background()))
	}
	var credentials *kerberos.Credentials
	if !options.ExternalBind {
		credentialOptions := options.Credentials
		credentialOptions.Hooks = credentialOptions.Hooks.InheritLogger(options.Hooks, "kerberos").WithDiagnostics(options.Hooks)
		provider, providerErr := kdcdiscovery.New(locator, options.Credentials.Realm, credentialOptions.Hooks)
		if providerErr != nil {
			return nil, errors.Join(providerErr, locator.Close(context.Background()), resolver.Close(context.Background()), dns.Close(context.Background()))
		}
		credentialOptions.KDCProvider = provider
		var credErr error
		credentials, credErr = kerberos.New(credentialOptions)
		if credErr != nil {
			return nil, errors.Join(credErr, locator.Close(context.Background()), resolver.Close(context.Background()), dns.Close(context.Background()))
		}
	}
	owner, err := New(Options{
		Locator: locator, Credentials: credentials, Realm: options.Credentials.Realm,
		BaseDN: options.BaseDN, Trust: options.Trust, Protection: options.Protection,
		ClientCertificate: options.ClientCertificate, ExternalBind: options.ExternalBind,
		DialContext: options.DialContext, Hooks: options.Hooks, ReadProfile: options.ReadProfile,
	})
	if err != nil {
		if credentials != nil {
			err = errors.Join(err, credentials.Close(context.Background()))
		}
		return nil, errors.Join(err, locator.Close(context.Background()), resolver.Close(context.Background()), dns.Close(context.Background()))
	}
	owner.owned, owner.dns, owner.discoveryDNS = true, dns, resolver
	return owner, nil
}

// DNS returns a borrowed reference owned by NewAD. Do not close it separately.
// Legacy constructors retain their existing DNS policy and return an error.
func (client *Client) DNS() (*addns.Client, error) {
	if client == nil || client.dns == nil {
		return nil, errors.New("AD-aware DNS requires NewAD")
	}
	return client.dns, nil
}

// LookupHost resolves host through the AD-aware DNS client owned by NewAD and
// returns a caller-owned slice of resolved IP addresses.
func (client *Client) LookupHost(ctx context.Context, host string) ([]netip.Addr, error) {
	dnsClient, err := client.DNS()
	if err != nil {
		return nil, err
	}
	res, err := dnsClient.LookupHost(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("lookup host %q: %w", host, err)
	}
	return res.Addresses, nil
}

// DiagnoseDNS runs AD DNS failure diagnostics when err unwraps to
// [*addns.ResolutionError]. Non-DNS errors return nil without accessing DNS.
func (client *Client) DiagnoseDNS(ctx context.Context, err error) error {
	var receipt *addns.ResolutionError
	if !errors.As(err, &receipt) {
		return nil
	}
	if ctx == nil {
		return errors.New("DNS failure diagnostics require a non-nil context")
	}
	dnsClient, dnsErr := client.DNS()
	if dnsErr != nil {
		return dnsErr
	}
	dnsClient.Diagnose(ctx, err)
	return nil
}

// LookupCanonicalMailbox resolves the canonical mailbox (or mail-less computer
// account flag) for principal in realm using SearchOptions{SingleNamingContext: true}.
// When raceCandidates == 0, it runs an ordinary lookup via WithSearchOptions.
// When raceCandidates > 0, it runs via WithSingleUseRace with MaxCandidates =
// raceCandidates and MaxConcurrentOperations = 1, zeroing the returned value on
// any lookup or race-close error.
func (client *Client) LookupCanonicalMailbox(
	ctx context.Context,
	principal, realm string,
	raceCandidates int,
) (directory.CanonicalMailbox, error) {
	if client == nil {
		return directory.CanonicalMailbox{}, ErrClosed
	}
	if raceCandidates < 0 {
		return directory.CanonicalMailbox{}, fmt.Errorf("invalid raceCandidates %d: must be non-negative", raceCandidates)
	}
	searchOpts := SearchOptions{SingleNamingContext: true}
	if raceCandidates == 0 {
		mailbox, err := directory.LookupCanonicalMailbox(ctx, client.WithSearchOptions(searchOpts), principal, realm)
		if err != nil {
			return directory.CanonicalMailbox{}, fmt.Errorf("lookup canonical mailbox: %w", err)
		}
		return mailbox, nil
	}
	var mailbox directory.CanonicalMailbox
	err := client.WithSingleUseRace(ctx, RaceOptions{
		Mode:                    RaceSingleUse,
		MaxCandidates:           raceCandidates,
		MaxConcurrentOperations: 1,
	}, func(work context.Context, racer *RaceClient) error {
		found, lookupErr := directory.LookupCanonicalMailbox(work, racer.WithSearchOptions(searchOpts), principal, realm)
		if lookupErr != nil {
			return fmt.Errorf("raced mailbox lookup: %w", lookupErr)
		}
		mailbox = found
		return nil
	})
	if err != nil {
		return directory.CanonicalMailbox{}, fmt.Errorf("lookup canonical mailbox: %w", err)
	}
	return mailbox, nil
}

// Credentials returns a borrowed reference shared with the LDAP binder.
// Release every acquired lease and delete every security context; do not close
// this owner separately. Client.Close retires it only for owned constructors.
// Broker-backed New clients return nil; use their application-owned broker,
// not a synthesized or fallback SDK credential owner.
func (client *Client) Credentials() *kerberos.Credentials {
	if client == nil {
		return nil
	}
	return client.options.Credentials
}

// DiscoveryInventory returns current LDAP/Kerberos candidates and existing
// health evidence without discovery, refresh, connection or admission. Nested
// slices are caller-owned. It remains available after Close. Lifetime history
// can be collected through DiscoveryOptions.Inventory before constructing the
// locator; borrowing a client does not install or replace its owner's callback.
// Inventory.Closed reflects the locator, which may outlive a borrowing client.
// Pinned clients never publish their target as discovered; without a borrowed
// locator this returns an undiscovered empty inventory, including after Close.
func (client *Client) DiscoveryInventory() discovery.Inventory {
	if client == nil || client.options.Locator == nil {
		return discovery.Inventory{}
	}
	return client.options.Locator.Inventory()
}

// RefreshResult contains the DNS and service topology results from Refresh.
type RefreshResult struct {
	DNS            addns.TopologyResult
	LDAP, Kerberos discovery.Result
}

// Refresh explicitly requalifies DNS and rereads both service topologies.
// Partial DNS qualification may retain a useful pool, but its error is returned
// alongside all completed results. No credential or failed LDAP read is replayed.
func (client *Client) Refresh(ctx context.Context) (result RefreshResult, resultErr error) { //nolint:nonamedreturns // Preserve the public result names.
	if client == nil {
		return result, ErrClosed
	}
	if ctx == nil {
		return result, errNilOperationContext
	}
	var finish func(error) error
	defer func() {
		if finish != nil {
			resultErr = finish(resultErr)
			if errors.Is(resultErr, ErrAuthenticationInvalidated) || errors.Is(resultErr, context.Canceled) || errors.Is(resultErr, context.DeadlineExceeded) {
				result = RefreshResult{}
			}
		}
	}()
	ctx, observed := client.options.Hooks.StartOperation(ctx, "ad_refresh")
	defer func() { observed(resultErr) }()
	var err error
	ctx, finish, err = client.begin(ctx)
	if err != nil {
		return result, err
	}
	if client.options.Endpoint != nil {
		return result, ErrPinnedOperation
	}
	started := time.Now()
	defer func() { client.options.Hooks.Completed(ctx, "ad_refresh", started, resultErr) }()
	if client.dns != nil {
		client.discoveryDNS.Invalidate("")
		ctx = dnscache.WithInvalidation(ctx)
		result.DNS, resultErr = client.dns.Refresh(ctx)
	}
	result.LDAP, err = client.options.Locator.Locate(ctx, discovery.Request{Role: discovery.RoleLDAP, Refresh: true})
	resultErr = errors.Join(resultErr, err)
	result.Kerberos, err = client.options.Locator.Locate(ctx, discovery.Request{Role: discovery.RoleKerberos, Refresh: true})
	return result, errors.Join(resultErr, err)
}

// Users returns a user directory backed by this client.
func (client *Client) Users() *directory.Users { return directory.NewUsers(client) }

// Groups returns a group directory backed by this client.
func (client *Client) Groups() *directory.Groups { return directory.NewGroups(client) }
