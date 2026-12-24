// Package ldapclient provides LDAP client functionality for Active Directory queries.
// It handles user/group lookups, authentication, and POSIX attribute mapping.
package ldapclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/internal/serviceport"
	"github.com/otuschhoff/adbind/pkg/credentialbackend"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/domaininfo"
	"github.com/otuschhoff/adbind/pkg/domainsid"
	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapquery"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/sidlookup"
	"github.com/otuschhoff/adbind/pkg/sidmapper"
	"github.com/otuschhoff/adbind/pkg/site"
	"github.com/otuschhoff/adbind/pkg/stats"
	"github.com/otuschhoff/adbind/pkg/trustdomain"
	"github.com/otuschhoff/ldap/v3"
)

// SetDomainSitePreference records the client site name and primes site-scoped DNS servers.
func (c *ADClient) SetDomainSitePreference(domain string, site string, resolver dcrouter.DiscoveryResolver) {
	if c == nil {
		return
	}
	c.routing.SetDomainSitePreference(domain, site, resolver)
}

// SetDomainSitePreferenceWithMatchedIP records the client site name and matched local IP.
func (c *ADClient) SetDomainSitePreferenceWithMatchedIP(domain string, site string, matchedIP string, resolver dcrouter.DiscoveryResolver) {
	if c == nil {
		return
	}
	c.routing.SetDomainSitePreferenceWithMatchedIP(domain, site, matchedIP, resolver)
}

const (
	defaultLDAPPageSize  = 1000
	ldapIOTimeout        = 2 * time.Second
	topologyQuerySeconds = 10
)

// FormatKrbExpiry displays a Kerberos expiry in UTC RFC 3339 format, or
// "unknown" for a zero timestamp.
func FormatKrbExpiry(expiry time.Time) string {
	if expiry.IsZero() {
		return "unknown"
	}
	return expiry.UTC().Format(time.RFC3339)
}

func toKrb5Config(config Config) krb5.Config {
	return krb5.Config{
		Metrics:                  config.Metrics,
		Resolver:                 config.Resolver,
		Keytab:                   config.KerberosKeytab,
		Principal:                config.KerberosPrincipal,
		ServiceSPN:               config.KerberosServiceSPN,
		DNSDomain:                config.DNSDomain,
		Domain:                   config.Domain,
		DebugKrb5:                config.DebugKrb5,
		DebugKrb5Cache:           config.DebugKrb5Cache,
		DebugGSSAPI:              config.DebugGSSAPI,
		DebugGSSAPISPNCandidates: config.DebugGSSAPISPNCandidates,
	}
}

// ADClient represents a connected LDAP client for Active Directory operations.
type ADClient struct {
	logger *logging.Logger

	routing         *dcrouter.Owner
	metrics         *stats.Collector
	cacheWriter     ldapcache.Writer
	resolver        *dns.CachingResolver
	conn            *ldap.Conn
	baseDN          string
	domain          string
	dnsDomain       string
	serverHost      string // Track server hostname for Kerberos SPN
	serverURL       string
	dialer          ContextDialer
	loopGuard       *netutil.LoopGuard
	pageSize        int
	useTLS          bool
	tlsConfig       *tls.Config
	trust           *ldaptransport.Trust
	ctx             context.Context
	homeDirBasePath string

	kerberosKeytab            string
	kerberosPrincipal         string
	joinIdentity              *keytabutil.JoinIdentity
	kerberosServiceSPN        string
	kerberosKDCOverride       string
	kerberosKrbtgtKDCOverride string
	debugKrb5                 bool
	debugKrb5Cache            bool
	debugGSSAPI               bool
	debugGSSAPISPNCandidates  bool
	debugLDAP                 bool
	records                   *logging.RecordRegistry
	proxySearch               bool
	machineService            *krb5.Service
	warmupService             *krb5.Service
	ownsWarmupService         bool

	// Query executor for search operations
	queryExecutor *ldapquery.QueryExecutor

	// SID mapper for SID ↔ UID/GID conversions
	sidMapper *sidmapper.Mapper

	// SID lookup for name resolution
	sidLookup *sidlookup.Lookup

	// Domain info for metadata queries
	domainInfo *domaininfo.DomainInfo

	// Site query for site detection
	siteQuery *site.Query

	// Domain SID queries for domain and computer SID retrieval
	domainSID *domainsid.DomainSID

	// Trust domain operations handler
	trustDomain *trustdomain.TrustDomain
}

// LDAPCacheState returns the policy and revision used by this client's cache writer.
func (c *ADClient) LDAPCacheState() *ldapcache.State {
	if c == nil {
		return nil
	}
	return c.cacheWriter.State
}

// LDAPConn returns the underlying LDAP connection.
// It is intended for higher-level orchestration components (e.g. pkg/domain).
func (c *ADClient) LDAPConn() *ldap.Conn {
	if c == nil {
		return nil
	}
	return c.conn
}

// ServerHost returns the host of the selected LDAP endpoint without its port.
// It returns an empty string on a nil client.
func (c *ADClient) ServerHost() string {
	if c == nil {
		return ""
	}
	return c.serverHost
}

// Config holds LDAP connection configuration including server details and credentials.
type Config struct {
	LoopGuard *netutil.LoopGuard
	// Routing shares discovery and endpoint health with the application runtime.
	// A standalone client owns its routing state when this is nil.
	Routing     *dcrouter.Owner
	Metrics     *stats.Collector
	CacheWriter ldapcache.Writer
	Resolver    *dns.CachingResolver

	// MachineService is borrowed from the application generation. Standalone
	// legacy callers may omit it and retain operation-owned authentication.
	MachineService    *krb5.Service
	JoinIdentity      *keytabutil.JoinIdentity
	CredentialBackend credentialbackend.Kind
	ProxySearch       bool
	Dialer            ContextDialer
	Server            string
	BindDN            string
	BindPassword      string
	BaseDN            string
	UseTLS            bool
	TLSCAFile         string
	Protection        string
	TLSRevocation     string
	Trust             *ldaptransport.Trust
	Isolated          bool
	// KerberosOwner supplies topology and, for non-isolated clients without a
	// MachineService, a borrowed warmup service. A standalone client owns its own.
	KerberosOwner *krb5.Owner
	Domain        string
	DNSDomain     string
	PageSize      int
	// Kerberos/GSSAPI authentication (optional, takes precedence over BindDN/BindPassword)
	KerberosKeytab     string
	KerberosPrincipal  string
	KerberosServiceSPN string
	// Optional KDC overrides
	KerberosKDCOverride       string
	KerberosKrbtgtKDCOverride string
	// Debug flags
	DebugKrb5                bool // Enable detailed Kerberos dialog and packet logging
	DebugKrb5Cache           bool // Enable Kerberos cache hit/miss logging
	DebugGSSAPI              bool // Enable detailed GSSAPI auth logging (LDAP server/SPN/ticket)
	DebugGSSAPISPNCandidates bool // Log GSSAPI SPN candidates
	DebugLDAP                bool // Enable LDAP diagnostics.
	// Records enables metadata-only recording when DebugLDAP is true.
	// Share it across clients in the same runtime; nil disables file recording.
	Records                *logging.RecordRegistry
	DebugDNSCache          bool // Enable DNS cache operations logging
	DebugDNSLookups        bool // Enable DNS lookup debug logging
	AllowAnonymousRootBind bool // Allow anonymous bind override (root context only)
	NegativeDNSCacheTTL    time.Duration
	DNSFallbackWait        time.Duration
	HomeDirBasePath        string
}

// UserInfo contains Active Directory user information including POSIX attributes.
// UserInfo is exported for backward compatibility; the canonical definition is in ldapattr.
type UserInfo = ldapattr.UserInfo

// GroupInfo is exported for backward compatibility; the canonical definition is in ldapattr.
type GroupInfo = ldapattr.GroupInfo

// TrustedDomainInfo describes a trusted domain entry for LIST_TRUSTDOM.
type TrustedDomainInfo struct {
	Domain    string
	DNSDomain string
	SID       string
	TrustType string
	Inbound   bool
	Outbound  bool
	Forest    bool
	Online    bool
}

// SiteSubnet is exported for backward compatibility; the canonical definition is in pkg/site.
type SiteSubnet = site.Subnet

// NewADClientContext establishes a protected LDAP session, selects the server
// from the configured domain when omitted, and initializes directory queries.
// The context bounds setup; use WithContext to scope subsequent queries.
func NewADClientContext(ctx context.Context, appLogger *logging.Logger, config Config) (*ADClient, error) {
	if ctx == nil {
		return nil, errors.New("LDAP client setup requires context")
	}
	if config.Routing == nil {
		config.Routing = dcrouter.NewOwner(appLogger)
	}
	if config.CacheWriter.State == nil {
		config.CacheWriter.State = ldapcache.NewState(appLogger, nil)
	}
	if err := validateADClientConfig(config); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, ldaputil.OperationTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start LDAP client setup: %w", err)
	}
	if config.DNSDomain != "" {
		config.Routing.SetPrimaryDomain(config.DNSDomain)
	}

	target, err := resolveADTarget(appLogger, config)
	if err != nil {
		return nil, err
	}
	conn, raw, err := target.dial(ctx, config)
	if err != nil {
		return nil, err
	}
	return target.finishSetup(ctx, config, conn, raw)
}

func validateADClientConfig(config Config) error {
	if config.JoinIdentity != nil {
		if config.AllowAnonymousRootBind || config.KerberosKeytab == "" {
			return errors.New("joined identity verification requires machine-key authentication, not an anonymous root session")
		}
		if err := config.JoinIdentity.Validate(); err != nil {
			return fmt.Errorf("validate joined LDAP identity: %w", err)
		}
		if !strings.EqualFold(config.KerberosPrincipal, config.JoinIdentity.Principal) ||
			!strings.EqualFold(config.DNSDomain, config.JoinIdentity.Domain) {
			return errors.New("LDAP machine configuration conflicts with joined identity")
		}
	}
	if err := credentialbackend.RequireAvailable(config.CredentialBackend); err != nil {
		return fmt.Errorf("select LDAP credential backend: %w", err)
	}
	if config.MachineService != nil {
		if config.AllowAnonymousRootBind {
			return errors.New("anonymous LDAP cannot borrow a machine credential owner")
		}
		if err := config.MachineService.ValidateMachineConfig(toKrb5Config(config), config.KerberosKDCOverride); err != nil {
			return fmt.Errorf("validate LDAP machine credential configuration: %w", err)
		}
	}
	return nil
}

func selectADServer(appLogger *logging.Logger, config Config) (string, error) {
	if config.Server != "" {
		return config.Server, nil
	}
	if config.DNSDomain == "" {
		return "", errors.New("either server or dns_domain must be specified")
	}
	router := config.Routing.GetDomainRouter(config.DNSDomain)
	if dc, ok := router.GetDCWithRole(dcrouter.DCRoleLDAP); ok {
		server := "ldap://" + net.JoinHostPort(dc.FQDN, strconv.Itoa(serviceport.LDAP))
		if appLogger != nil {
			appLogger.Infof("Auto-discovered domain controller: %s", server)
		}
		return server, nil
	}
	server := "ldap://" + net.JoinHostPort(config.DNSDomain, strconv.Itoa(serviceport.LDAP))
	if appLogger != nil {
		appLogger.Debugf("No LDAP DC in router for %s, using domain fallback: %s", config.DNSDomain, server)
	}
	return server, nil
}

type adTarget struct {
	logger *logging.Logger

	server, host string
	sealed       bool
	tls          *tls.Config
	trust        *ldaptransport.Trust
}

func resolveADTarget(appLogger *logging.Logger, config Config) (adTarget, error) {
	server, err := selectADServer(appLogger, config)
	if err != nil {
		return adTarget{logger: appLogger}, err
	}
	server = ldaputil.NormalizeLDAPURL(server, false, true)
	endpoint, err := ldaptransport.Endpoint(server)
	if err != nil {
		return adTarget{logger: appLogger}, fmt.Errorf("resolve LDAP endpoint: %w", err)
	}
	serverHost := strings.TrimSuffix(endpoint.Hostname(), ".")
	sealed := config.Protection == "gss_seal"
	if sealed && config.AllowAnonymousRootBind {
		return adTarget{logger: appLogger}, errors.New("gss_seal requires machine GSSAPI authentication; anonymous root bind is incompatible")
	}
	policy := ldaptransport.Policy{Protection: config.Protection, CAFile: config.TLSCAFile, Revocation: config.TLSRevocation}
	if policyErr := ldaptransport.ValidatePolicy(policy); policyErr != nil {
		return adTarget{logger: appLogger}, fmt.Errorf("validate LDAP transport policy: %w", policyErr)
	}
	security := config.Trust
	if security != nil && !security.Matches(policy) {
		return adTarget{logger: appLogger}, errors.New("LDAP trust snapshot does not match connection security policy")
	}
	if security == nil {
		security, err = ldaptransport.NewTrust(appLogger, policy)
		if err != nil {
			return adTarget{logger: appLogger}, fmt.Errorf("prepare LDAP transport trust: %w", err)
		}
	}
	trust, err := security.TLSConfig(serverHost)
	if err != nil {
		return adTarget{logger: appLogger}, fmt.Errorf("configure LDAP TLS: %w", err)
	}
	if !config.AllowAnonymousRootBind {
		if _, spnErr := validatedLDAPSPN(config, serverHost); spnErr != nil {
			return adTarget{logger: appLogger}, spnErr
		}
	}
	return adTarget{logger: appLogger, server: server, host: serverHost, sealed: sealed, tls: trust, trust: security}, nil
}

func (target adTarget) dial(ctx context.Context, config Config) (*ldap.Conn, net.Conn, error) {
	var conn *ldap.Conn
	var err error
	tcpStart := time.Now()
	var wrap func(net.Conn) net.Conn
	if config.DebugLDAP && config.Records != nil {
		wrap = func(conn net.Conn) net.Conn { return newLoggingConn(target.logger, conn, captureDir(), config.Records) }
	}
	var raw net.Conn
	if target.sealed {
		conn, raw, err = dialSealedAD(ctx, target.server, target.tls, config, target.host, wrap)
	} else {
		transport := ldaptransport.Transport{LoopGuard: config.LoopGuard}
		dial := transport.Dial
		if config.ProxySearch {
			dial = transport.DialProxy
		}
		conn, raw, err = dial(ctx, target.server, target.tls, config.Dialer, wrap)
		config.Metrics.ObserveDCTCPHandshake(target.host, "ldap_dial", time.Since(tcpStart), err)
	}

	if err != nil {
		return nil, nil, fmt.Errorf("failed to connect to protected LDAP: %w", err)
	}
	if raw == nil {
		missingSocket := errors.New("protected LDAP transport returned no socket")
		if conn != nil {
			return nil, nil, closeFailedLDAPSetup(conn, missingSocket)
		}
		return nil, nil, missingSocket
	}
	return conn, raw, nil
}

func (target adTarget) finishSetup(ctx context.Context, config Config, conn *ldap.Conn, raw net.Conn) (*ADClient, error) {
	stop := netutil.CloseOnCancel(ctx, raw)
	defer stop()
	conn.SetTimeout(ldapIOTimeout)
	if config.DebugLDAP {
		target.logger.Infof("[LDAP] Metadata-only capture enabled for %s; payloads omitted", target.server)
	}

	if deadline, ok := ctx.Deadline(); ok {
		if deadlineErr := raw.SetDeadline(deadline); deadlineErr != nil {
			return nil, closeFailedLDAPSetup(conn, fmt.Errorf("set LDAP setup deadline: %w", deadlineErr))
		}
	}

	if err := target.bind(ctx, conn, config); err != nil {
		return nil, closeFailedLDAPSetup(conn, err)
	}
	if !stop() || ctx.Err() != nil {
		return nil, closeFailedLDAPSetup(conn, ctx.Err())
	}
	if err := raw.SetDeadline(time.Time{}); err != nil {
		return nil, closeFailedLDAPSetup(conn, err)
	}

	target.logger.Infof("Connected to AD LDAP server: %s", target.server)

	client := target.newClient(conn, config)
	if config.JoinIdentity != nil {
		if err := verifyJoinedIdentity(ctx, conn, *config.JoinIdentity); err != nil {
			return nil, closeFailedLDAPSetup(conn, err)
		}
	}
	client.prepareWarmupService(config)

	// Initialize the DC router for this domain (ensures immediate setup for DC tracking)
	if config.DNSDomain != "" {
		_ = config.Routing.GetDomainRouter(config.DNSDomain)
	}
	return client, nil
}

func (target adTarget) newClient(conn *ldap.Conn, config Config) *ADClient {
	pageSize := config.PageSize
	if pageSize <= 0 {
		pageSize = defaultLDAPPageSize
	}
	return &ADClient{
		logger:                    target.logger,
		routing:                   config.Routing,
		metrics:                   config.Metrics,
		cacheWriter:               config.CacheWriter,
		resolver:                  config.Resolver,
		conn:                      conn,
		baseDN:                    config.BaseDN,
		domain:                    config.Domain,
		dnsDomain:                 config.DNSDomain,
		serverHost:                target.host,
		serverURL:                 target.server,
		dialer:                    config.Dialer,
		loopGuard:                 config.LoopGuard,
		pageSize:                  pageSize,
		useTLS:                    true,
		tlsConfig:                 target.tls,
		trust:                     target.trust,
		homeDirBasePath:           config.HomeDirBasePath,
		kerberosKeytab:            config.KerberosKeytab,
		kerberosPrincipal:         config.KerberosPrincipal,
		joinIdentity:              config.JoinIdentity,
		kerberosServiceSPN:        config.KerberosServiceSPN,
		kerberosKDCOverride:       config.KerberosKDCOverride,
		kerberosKrbtgtKDCOverride: config.KerberosKrbtgtKDCOverride,
		debugKrb5:                 config.DebugKrb5,
		debugKrb5Cache:            config.DebugKrb5Cache,
		debugGSSAPI:               config.DebugGSSAPI,
		debugGSSAPISPNCandidates:  config.DebugGSSAPISPNCandidates,
		debugLDAP:                 config.DebugLDAP,
		records:                   config.Records,
		proxySearch:               config.ProxySearch && !config.AllowAnonymousRootBind,
		machineService:            config.MachineService,
		queryExecutor:             ldapquery.NewQueryExecutorWithHomeDirBase(target.logger, newPersistentSearcher(target.logger, conn, target.host, config.DebugLDAP, config.Metrics, config.CacheWriter), config.BaseDN, pageSize, config.HomeDirBasePath),
		sidMapper:                 sidmapper.NewMapper(conn, config.BaseDN),
		sidLookup:                 sidlookup.NewLookup(target.logger, conn, config.BaseDN, config.HomeDirBasePath),
		domainInfo:                domaininfo.NewDomainInfo(conn, config.BaseDN),
		siteQuery:                 site.NewQuery(conn, config.BaseDN),
		domainSID:                 domainsid.NewDomainSID(conn, config.BaseDN),
		trustDomain:               trustdomain.NewTrustDomain(conn, nil, config.BaseDN, config.DNSDomain, config.KerberosKeytab, config.KerberosPrincipal, true),
	}
}

// Ordinary TLS sessions still need an LDAP bind; sealed sessions bound during dial.
func (target adTarget) bind(ctx context.Context, conn *ldap.Conn, config Config) error {
	switch {
	case config.AllowAnonymousRootBind:
		if err := conn.UnauthenticatedBind(""); err != nil {
			return fmt.Errorf("failed anonymous LDAP bind: %w", err)
		}
		target.logger.Infof("Authenticated to AD LDAP with anonymous bind override")
	case !target.sealed:
		if config.KerberosKeytab == "" || config.KerberosPrincipal == "" {
			return errors.New("kerberos keytab/principal required for GSSAPI bind (or enable anonymous root bind override)")
		}
		start := time.Now()
		err := bindGSSAPIContext(ctx, target.logger, conn, config, target.host)
		config.Metrics.ObserveDCKRBAS(target.host, config.KerberosKDCOverride, time.Since(start), err)
		if err != nil {
			return fmt.Errorf("failed to bind with GSSAPI: %w", err)
		}
		target.logger.Infof("Authenticated to AD LDAP with GSSAPI (principal: %s)", config.KerberosPrincipal)
	default:
		target.logger.Infof("Authenticated to AD LDAP with mutual GSSAPI confidentiality (principal: %s)", config.KerberosPrincipal)
	}
	return nil
}

func closeFailedLDAPSetup(conn *ldap.Conn, setupErr error) error {
	if closeErr := conn.Close(); closeErr != nil {
		return errors.Join(setupErr, fmt.Errorf("close failed LDAP setup connection: %w", closeErr))
	}
	return setupErr
}

// ContextDialer provides the underlying socket for an LDAP connection.
// The LDAP transport negotiates protection after dialing.
type ContextDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

func bindGSSAPIContext(ctx context.Context, appLogger *logging.Logger, conn *ldap.Conn, config Config, host string) (resultErr error) {
	service, cleanup, err := machineServiceForBind(ctx, appLogger, config)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, cleanup()) }()
	spn, err := validatedLDAPSPN(config, host)
	if err != nil {
		return err
	}
	probe, err := service.GetGSSAPIClientContext(ctx, spn)
	if err != nil {
		return fmt.Errorf("prepare LDAP GSSAPI client: %w", err)
	}
	if err := probe.DeleteSecContext(); err != nil {
		return fmt.Errorf("release LDAP GSSAPI probe context: %w", err)
	}
	return bindGSSAPIWithSPNCandidatesContext(ctx, appLogger, conn, service, []string{spn}, config.DebugKrb5, config.DebugKrb5Cache, config.DebugGSSAPI, "Authenticated with scoped GSSAPI session")
}

// Close closes the LDAP connection and releases associated resources.
func (c *ADClient) Close() {
	if c == nil {
		return
	}
	if c.conn != nil {
		if err := c.conn.Close(); err != nil {
			c.logger.Warnf("Failed to close LDAP connection")
		}
	}
	if c.ownsWarmupService {
		ctx, cancel := context.WithTimeout(context.Background(), ldaputil.OperationTimeout)
		defer cancel()
		if err := c.warmupService.Shutdown(ctx); err != nil {
			c.logger.Warnf("Failed to drain LDAP Kerberos warmup service: %v", err)
		}
	}
}

// WithContext returns a query-scoped copy of the client. It shares the
// existing LDAP connection; it does not open or own a separate session.
func (c *ADClient) WithContext(ctx context.Context) *ADClient {
	scoped := *c
	scoped.ctx = ctx
	if c.queryExecutor != nil {
		scoped.queryExecutor = c.queryExecutor.WithContext(ctx)
	}
	searcher := newPersistentSearcher(c.logger, c.conn, c.serverHost, c.debugLDAP, c.metrics, c.cacheWriter)
	searcher.ctx = ctx
	scoped.sidMapper = sidmapper.NewMapper(searcher, c.baseDN)
	scoped.sidLookup = sidlookup.NewLookup(c.logger, searcher, c.baseDN, c.homeDirBasePath)
	scoped.domainInfo = domaininfo.NewDomainInfo(searcher, c.baseDN)
	scoped.siteQuery = site.NewQuery(searcher, c.baseDN)
	scoped.domainSID = domainsid.NewDomainSID(searcher, c.baseDN)
	scoped.trustDomain = trustdomain.NewTrustDomain(searcher, nil, c.baseDN, c.dnsDomain, c.kerberosKeytab, c.kerberosPrincipal, c.useTLS)
	return &scoped
}

// Search runs a live query on the existing LDAP connection. Except for
// no-attribute requests, it requests objectClass and objectGUID and can update
// persistent object hints from successful results without referrals.
func (c *ADClient) Search(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	searcher := newPersistentSearcher(c.logger, c.conn, c.serverHost, c.debugLDAP, c.metrics, c.cacheWriter)
	searcher.ctx = c.ctx
	return searcher.Search(request)
}
