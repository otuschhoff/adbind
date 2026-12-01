// Package ldapclient provides LDAP client functionality for Active Directory queries.
// It handles user/group lookups, authentication, and POSIX attribute mapping.
package ldapclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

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
	"github.com/otuschhoff/adbind/pkg/sitedetect"
	"github.com/otuschhoff/adbind/pkg/sitequery"
	"github.com/otuschhoff/adbind/pkg/stats"
	"github.com/otuschhoff/adbind/pkg/trustdomain"
)

// SetDomainSitePreference records the client site name and primes site-scoped DNS servers.
func (c *ADClient) SetDomainSitePreference(domain string, site string, resolver dcrouter.DiscoveryResolver) {
	c.routing.SetDomainSitePreference(domain, site, resolver)
}

// SetDomainSitePreferenceWithMatchedIP records the client site name and matched local IP.
func (c *ADClient) SetDomainSitePreferenceWithMatchedIP(domain string, site string, matchedIP string, resolver dcrouter.DiscoveryResolver) {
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
	siteQuery *sitequery.SiteQuery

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

// SiteSubnet is exported for backward compatibility; the canonical definition is in sitedetect.
type SiteSubnet = sitedetect.SiteSubnet

// NewADClient creates and connects a new Active Directory LDAP client.
// It requires verified TLS or explicitly selected GSSAPI sealing before any
// search. UseTLS is retained for source compatibility only; zero-valued library
// configurations use verified TLS, never plaintext.
// Anonymous bind can be explicitly enabled for root-context-only scenarios.
func NewADClient(appLogger *logging.Logger, config Config) (*ADClient, error) {
	return NewADClientContext(context.Background(), appLogger, config)
}

// NewADClientContext establishes a protected LDAP session, selects the server
// from the configured domain when omitted, and initializes directory queries.
// The context bounds setup; use WithContext to scope subsequent queries.
func NewADClientContext(ctx context.Context, appLogger *logging.Logger, config Config) (*ADClient, error) {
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
			return fmt.Errorf("joined identity verification requires machine-key authentication, not an anonymous root session")
		}
		if err := config.JoinIdentity.Validate(); err != nil {
			return fmt.Errorf("validate joined LDAP identity: %w", err)
		}
		if !strings.EqualFold(config.KerberosPrincipal, config.JoinIdentity.Principal) ||
			!strings.EqualFold(config.DNSDomain, config.JoinIdentity.Domain) {
			return fmt.Errorf("LDAP machine configuration conflicts with joined identity")
		}
	}
	if err := credentialbackend.RequireAvailable(config.CredentialBackend); err != nil {
		return fmt.Errorf("select LDAP credential backend: %w", err)
	}
	if config.MachineService != nil {
		if config.AllowAnonymousRootBind {
			return fmt.Errorf("anonymous LDAP cannot borrow a machine credential owner")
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
		return "", fmt.Errorf("either server or dns_domain must be specified")
	}
	router := config.Routing.GetDomainRouter(config.DNSDomain)
	if dc, ok := router.GetDCWithRole(dcrouter.DCRoleLDAP); ok {
		server := fmt.Sprintf("ldap://%s:389", dc.FQDN)
		appLogger.Infof("Auto-discovered domain controller: %s", server)
		return server, nil
	}
	server := fmt.Sprintf("ldap://%s:389", config.DNSDomain)
	appLogger.Debugf("No LDAP DC in router for %s, using domain fallback: %s", config.DNSDomain, server)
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
		return adTarget{logger: appLogger}, fmt.Errorf("gss_seal requires machine GSSAPI authentication; anonymous root bind is incompatible")
	}
	policy := ldaptransport.Policy{Protection: config.Protection, CAFile: config.TLSCAFile, Revocation: config.TLSRevocation}
	if policyErr := ldaptransport.ValidatePolicy(policy); policyErr != nil {
		return adTarget{logger: appLogger}, fmt.Errorf("validate LDAP transport policy: %w", policyErr)
	}
	security := config.Trust
	if security != nil && !security.Matches(policy) {
		return adTarget{logger: appLogger}, fmt.Errorf("LDAP trust snapshot does not match connection security policy")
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
		siteQuery:                 sitequery.NewSiteQuery(conn, config.BaseDN),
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

// OptimizeDNSServersForDomain discovers domain DCs and sets them as DNS servers.
// This should be called after successful LDAP connection to optimize DNS lookups
// by using domain DCs instead of OS-supplied DNS servers.
func (c *ADClient) OptimizeDNSServersForDomain() error {
	if c.dnsDomain == "" {
		return fmt.Errorf("domain DNS name is required for DNS optimization")
	}

	// Query the Sites/Configuration container for server objects.
	// This is the correct way to discover domain controllers from the AD topology.
	sitesPath := fmt.Sprintf("CN=Sites,CN=Configuration,%s", c.baseDN)

	searchRequest := &ldap.SearchRequest{
		BaseDN:       sitesPath,
		Scope:        ldap.ScopeWholeSubtree,
		DerefAliases: ldap.NeverDerefAliases,
		SizeLimit:    0,
		TimeLimit:    topologyQuerySeconds,
		TypesOnly:    false,
		Filter:       "(objectClass=server)",
		Attributes:   []string{"dNSHostName"},
	}

	logLDAPSearchRequest(c.logger, c.debugLDAP, c.serverHost, searchRequest)
	sr, err := c.Search(searchRequest)
	if err != nil {
		c.logger.Warnf("Failed to discover domain controllers for DNS optimization: %v", err)
		return err
	}
	c.cacheWriter.SaveEntries(c.serverHost, sr.Entries)

	if len(sr.Entries) == 0 {
		c.logger.Warnf("No domain controllers found for DNS optimization")
		return fmt.Errorf("no domain controllers found")
	}

	// Extract DNS names and resolve them to IPs
	availableServers := make(map[string]bool)
	for _, entry := range sr.Entries {
		dnsHostName := entry.GetAttributeValue("dNSHostName")
		if dnsHostName != "" {
			availableServers[dnsHostName] = true
		}
	}

	if len(availableServers) == 0 {
		c.logger.Warnf("No DNS hostnames found in domain controllers")
		return fmt.Errorf("no DNS hostnames found")
	}

	resolvedIPs := resolveDNSHostnames(c.logger, availableServers)
	if len(resolvedIPs) == 0 {
		c.logger.Warnf("Could not resolve any domain controller hostnames")
		return fmt.Errorf("could not resolve domain controller hostnames")
	}

	// Set discovered DCs as the preferred DNS servers for the domain
	if c.resolver == nil {
		return nil
	}
	tiers := c.resolver.GetServerTierManager()
	tiers.SetDomainServers(c.dnsDomain, resolvedIPs)
	// Since OptimizeDNSServersForDomain() is only called for the primary domain ADClient,
	// always set it as the default lookup domain when DCs are discovered and configured
	tiers.SetDefaultLookupDomain(c.dnsDomain)
	c.logger.Infof("DNS optimization: Discovered %d domain controllers for %s via Sites/Configuration topology (%d IP addresses)",
		len(sr.Entries), c.dnsDomain, len(resolvedIPs))

	return nil
}

func resolveDNSHostnames(appLogger *logging.Logger, hostnames map[string]bool) []string {
	resolvedIPs := make([]string, 0)
	seen := make(map[string]bool)
	for hostname := range hostnames {
		addrs, err := net.LookupHost(hostname)
		if err != nil {
			appLogger.Debugf("Failed to resolve %s: %v", hostname, err)
			continue
		}
		for _, addr := range addrs {
			if !seen[addr] {
				resolvedIPs = append(resolvedIPs, addr)
				seen[addr] = true
			}
		}
	}
	return resolvedIPs
}

// OptimizeDNSServersForSite discovers site-local domain DCs and sets them as preferred DNS servers.
// This should be called after site detection to optimize DNS lookups by using local DCs first.
func (c *ADClient) OptimizeDNSServersForSite(siteName string) error {
	parent := c.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, dns.LookupTimeout)
	defer cancel()
	return c.OptimizeDNSServersForSiteContext(ctx, siteName)
}

// OptimizeDNSServersForSiteContext uses the caller's budget for the LDAP
// search, address lookups, and admission to DNS tier publication.
func (c *ADClient) OptimizeDNSServersForSiteContext(ctx context.Context, siteName string) error {
	var tiers *dns.ServerTierManager
	if c.resolver != nil {
		tiers = c.resolver.GetServerTierManager()
	}
	return c.optimizeSiteDNS(ctx, siteName, net.DefaultResolver.LookupHost, tiers)
}

func (c *ADClient) optimizeSiteDNS(
	ctx context.Context,
	siteName string,
	lookup func(context.Context, string) ([]string, error),
	tiers *dns.ServerTierManager,
) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("start site dns optimization: %w", err)
	}
	if c.dnsDomain == "" {
		return fmt.Errorf("domain DNS name is required for DNS optimization")
	}

	if siteName == "" {
		return fmt.Errorf("site name is required for site-specific DNS optimization")
	}

	// Query for servers in the specific site
	// DN pattern: CN=Servers,CN=<SiteName>,CN=Sites,CN=Configuration,<BaseDN>
	sitePath := fmt.Sprintf("CN=Servers,CN=%s,CN=Sites,CN=Configuration,%s", ldap.EscapeDN(siteName), c.baseDN)

	searchRequest := &ldap.SearchRequest{
		BaseDN:       sitePath,
		Scope:        ldap.ScopeSingleLevel,
		DerefAliases: ldap.NeverDerefAliases,
		SizeLimit:    0,
		TimeLimit:    topologyQuerySeconds,
		TypesOnly:    false,
		Filter:       "(objectClass=server)",
		Attributes:   []string{"serverReferenceBL"},
	}

	searcher := newPersistentSearcher(c.logger, c.conn, c.serverHost, c.debugLDAP, c.metrics, c.cacheWriter)
	searcher.noCacheWrites = true
	sr, err := searcher.SearchContext(ctx, searchRequest)
	if err != nil {
		return fmt.Errorf("query site %q for dns optimization: %w", siteName, err)
	}

	if len(sr.Entries) == 0 {
		c.logger.Warnf("No servers found in site %s for DNS optimization", siteName)
		return fmt.Errorf("no servers found in site %s", siteName)
	}

	availableServers := siteServerNames(sr.Entries)
	if len(availableServers) == 0 {
		c.logger.Warnf("Could not extract server names from site %s", siteName)
		return fmt.Errorf("no server names found in site %s", siteName)
	}

	resolvedIPs, err := resolveSiteDNS(ctx, c.logger, c.dnsDomain, availableServers, lookup)
	if err != nil {
		return err
	}
	if tiers == nil {
		return fmt.Errorf("dns resolver is not initialized")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("publish site dns tiers: %w", err)
	}
	tiers.SetSiteServers(c.dnsDomain, siteName, resolvedIPs)
	if err := tiers.SetSitePreference(c.dnsDomain, siteName); err != nil {
		return fmt.Errorf("set site dns preference: %w", err)
	}
	c.cacheWriter.SaveEntries(c.serverHost, sr.Entries)
	c.logger.Infof("DNS optimization: Discovered %d site-local domain controllers for %s in site %s",
		len(resolvedIPs), c.dnsDomain, siteName)
	return nil
}

func siteServerNames(entries []*ldap.Entry) map[string]struct{} {
	servers := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if entry == nil {
			continue
		}
		first, _, _ := strings.Cut(entry.DN, ",")
		if name, ok := strings.CutPrefix(first, "CN="); ok && name != "" {
			servers[name] = struct{}{}
		}
	}
	return servers
}

func resolveSiteDNS(ctx context.Context, appLogger *logging.Logger, domain string, servers map[string]struct{}, lookup func(context.Context, string) ([]string, error)) ([]string, error) {
	resolvedIPs := make([]string, 0)
	seen := make(map[string]bool)
	for serverName := range servers {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("resolve site server: %w", err)
		}
		hostname := serverName + "." + domain
		addrs, err := lookup(ctx, hostname)
		if cancelErr := ctx.Err(); cancelErr != nil {
			return nil, fmt.Errorf("resolve site server: %w", cancelErr)
		}
		if err != nil {
			appLogger.Debugf("Failed to resolve site server %s: %v", hostname, err)
			continue
		}

		for _, addr := range addrs {
			if !seen[addr] {
				resolvedIPs = append(resolvedIPs, addr)
				seen[addr] = true
			}
		}
	}

	if len(resolvedIPs) == 0 {
		return nil, fmt.Errorf("could not resolve site-local server hostnames")
	}
	return resolvedIPs, nil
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

// GetUserByName retrieves user information from Active Directory by username.
// It searches for the user and returns POSIX attributes, generating defaults if needed.
func (c *ADClient) GetUserByName(username string) (*UserInfo, error) {
	user, err := c.queryExecutor.GetUserByName(username)
	if err != nil {
		return user, fmt.Errorf("look up user by name: %w", err)
	}
	return user, nil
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
	scoped.siteQuery = sitequery.NewSiteQuery(searcher, c.baseDN)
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

// GetUserByUID retrieves user information from Active Directory by POSIX UID.
// Returns user details including username, home directory, and group memberships.
func (c *ADClient) GetUserByUID(uid uint32) (*UserInfo, error) {
	user, err := c.queryExecutor.GetUserByUID(uid)
	if err != nil {
		return user, fmt.Errorf("look up user by UID: %w", err)
	}
	return user, nil
}

// GetGroupByName retrieves group information from Active Directory by group name.
// Returns group details including GID, SID, and member list.
func (c *ADClient) GetGroupByName(groupname string) (*GroupInfo, error) {
	group, err := c.queryExecutor.GetGroupByName(groupname)
	if err != nil {
		return group, fmt.Errorf("look up group by name: %w", err)
	}
	return group, nil
}

// GetGroupByGID retrieves group information from Active Directory by POSIX GID.
// Returns group details including name, SID, and member DNs.
func (c *ADClient) GetGroupByGID(gid uint32) (*GroupInfo, error) {
	group, err := c.queryExecutor.GetGroupByGID(gid)
	if err != nil {
		return group, fmt.Errorf("look up group by GID: %w", err)
	}
	return group, nil
}

// AuthenticateUser performs PAM-style authentication against Active Directory.
// It binds to LDAP using the user's credentials to verify the password.
func (c *ADClient) AuthenticateUser(username, password string) error {
	ctx := c.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	return c.AuthenticateUserContext(ctx, username, password)
}

// AuthenticateUserContext verifies a password over a separate, verified TLS connection.
// Cancellation errors match both the context status and any caller-supplied cause.
// An independent setup failure is not replaced by concurrent cancellation.
func (c *ADClient) AuthenticateUserContext(ctx context.Context, username, password string) error {
	ctx, cancel := context.WithTimeout(ctx, ldaputil.OperationTimeout)
	defer cancel()
	if strings.TrimSpace(password) == "" {
		return fmt.Errorf("authentication failed: empty password")
	}
	// First get user DN
	dn, err := c.WithContext(ctx).queryExecutor.UserDNByName(username)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
			return withCancellationCause(ctx, err)
		}
		return fmt.Errorf("look up authentication account: %w", err)
	}
	conn, err := c.openAuthBindConnContext(ctx)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
			err = withCancellationCause(ctx, err)
		}
		return fmt.Errorf("authentication failed: %w", err)
	}
	stop := netutil.CloseOnCancel(ctx, conn)
	defer func() {
		// If cancellation started cleanup, stop waits for it to finish.
		if !stop() {
			return
		}
		if closeErr := conn.Conn.Close(); closeErr != nil {
			// A teardown error must not change the bind verdict or DC health feedback.
			c.logger.Warnf("Failed to close dedicated LDAP password bind connection")
		}
	}()

	// Try to bind with user credentials
	err = conn.Bind(dn, password)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return withCancellationCause(ctx, ctxErr)
	}
	if err != nil {
		return fmt.Errorf("authentication failed: %w", err)
	}

	return nil
}

func withCancellationCause(ctx context.Context, err error) error {
	cause := context.Cause(ctx)
	if errors.Is(err, cause) {
		return err
	}
	return errors.Join(err, cause)
}

type authBindConn struct {
	*ldap.Conn
	raw net.Conn
}

func (conn *authBindConn) Close() error {
	return errors.Join(conn.raw.Close(), conn.Conn.Close())
}

func (c *ADClient) openAuthBindConn() (*authBindConn, error) {
	return c.openAuthBindConnContext(context.Background())
}

func (c *ADClient) openAuthBindConnContext(ctx context.Context) (*authBindConn, error) {
	if c == nil || strings.TrimSpace(c.serverHost) == "" {
		return nil, fmt.Errorf("missing LDAP server host")
	}
	if !c.useTLS {
		return nil, fmt.Errorf("password authentication requires verified TLS; enable ldap.use_tls and trust the domain CA")
	}
	host := strings.TrimSpace(c.serverHost)
	trust := c.tlsConfig
	if trust == nil {
		var err error
		trust, err = loadLDAPTLSConfig(c.logger, host, "")
		if err != nil {
			return nil, err
		}
	}
	server := c.serverURL
	if server == "" {
		server = "ldap://" + net.JoinHostPort(host, serviceport.LDAPText())
	}
	return dialAuthBindConnContext(ctx, server, trust, c.dialer, c.loopGuard)
}

func ldapTLSConfig(host string) *tls.Config {
	return &tls.Config{ServerName: strings.TrimSuffix(host, "."), MinVersion: tls.VersionTLS12}
}

func loadLDAPTLSConfig(appLogger *logging.Logger, host, path string) (*tls.Config, error) {
	trust, err := ldaptransport.NewTrust(appLogger, ldaptransport.Policy{CAFile: path})
	if err != nil {
		return nil, fmt.Errorf("prepare LDAP authentication trust: %w", err)
	}
	config, err := trust.TLSConfig(host)
	if err != nil {
		return config, fmt.Errorf("configure LDAP authentication TLS: %w", err)
	}
	return config, nil
}

func dialAuthBindConn(server string, config *tls.Config) (*authBindConn, error) {
	return dialAuthBindConnContext(context.Background(), server, config, nil, nil)
}

func dialAuthBindConnContext(ctx context.Context, server string, config *tls.Config, dialer ContextDialer, guard *netutil.LoopGuard) (*authBindConn, error) {
	if config == nil || config.InsecureSkipVerify || config.ServerName == "" {
		return nil, fmt.Errorf("password authentication requires TLS certificate and hostname verification")
	}
	config = config.Clone()
	if config.MinVersion < tls.VersionTLS12 {
		config.MinVersion = tls.VersionTLS12
	}
	conn, raw, err := (ldaptransport.Transport{LoopGuard: guard}).Dial(ctx, server, config, dialer, nil)
	if err != nil {
		return nil, fmt.Errorf("open LDAP password bind connection: %w", err)
	}
	deadline := time.Now().Add(ldapIOTimeout)
	if total, ok := ctx.Deadline(); ok && total.Before(deadline) {
		deadline = total
	}
	if err := raw.SetDeadline(deadline); err != nil {
		return nil, closeFailedLDAPSetup(conn, fmt.Errorf("set LDAP password bind deadline: %w", err))
	}
	if err := ctx.Err(); err != nil {
		return nil, closeFailedLDAPSetup(conn, err)
	}
	return &authBindConn{Conn: conn, raw: raw}, nil
}

// ListUsers retrieves all user accounts from Active Directory.
// Returns a slice of UserInfo for all person objects with user class.
func (c *ADClient) ListUsers() ([]*UserInfo, error) {
	users, err := c.queryExecutor.ListUsers()
	if err != nil {
		return users, fmt.Errorf("list directory users: %w", err)
	}
	return users, nil
}

// ListGroups retrieves all group objects from Active Directory.
// Returns a slice of GroupInfo with name, GID, and member information.
func (c *ADClient) ListGroups() ([]*GroupInfo, error) {
	groups, err := c.queryExecutor.ListGroups()
	if err != nil {
		return groups, fmt.Errorf("list directory groups: %w", err)
	}
	return groups, nil
}

// CompletePOSIXUsers enumerates POSIX users under the supplied record and byte
// bounds without updating persistent object hints during the census.
func (c *ADClient) CompletePOSIXUsers(maxRecords, maxBytes int) ([]*UserInfo, error) {
	users, err := c.completeInventoryExecutor(maxRecords, maxBytes).ListUsers()
	if err != nil {
		return users, fmt.Errorf("enumerate bounded POSIX user inventory: %w", err)
	}
	return users, nil
}

// CompletePOSIXGroups enumerates POSIX groups under the supplied record and
// byte bounds without updating persistent object hints during the census.
func (c *ADClient) CompletePOSIXGroups(maxRecords, maxBytes int) ([]*GroupInfo, error) {
	groups, err := c.completeInventoryExecutor(maxRecords, maxBytes).ListGroups()
	if err != nil {
		return groups, fmt.Errorf("enumerate bounded POSIX group inventory: %w", err)
	}
	return groups, nil
}

func (c *ADClient) completeInventoryExecutor(maxRecords, maxBytes int) *ldapquery.QueryExecutor {
	searcher := newPersistentSearcher(c.logger, c.conn, c.serverHost, c.debugLDAP, c.metrics, c.cacheWriter)
	// A census must not invalidate its own source checkpoint on every page.
	// Point reads still populate and validate the existing identity cache.
	searcher.noCacheWrites = true
	return c.queryExecutor.WithSearcher(searcher).WithContext(c.ctx).WithInventoryBounds(maxRecords, maxBytes)
}

func (c *ADClient) searchWithPaging(searchRequest *ldap.SearchRequest) ([]*ldap.Entry, error) {
	entries, err := c.queryExecutor.SearchWithPaging(searchRequest)
	if err != nil {
		return entries, fmt.Errorf("page through directory search results: %w", err)
	}
	return entries, nil
}

// SearchWithPaging collects LDAP entries using the configured page size
// under one operation timeout for the entire search.
func (c *ADClient) SearchWithPaging(searchRequest *ldap.SearchRequest) ([]*ldap.Entry, error) {
	return c.searchWithPaging(searchRequest)
}

func (c *ADClient) entryToUserInfo(entry *ldap.Entry) (*UserInfo, error) {
	user, err := ldapattr.EntryToUserInfo(entry)
	if err != nil {
		return user, fmt.Errorf("decode directory user entry: %w", err)
	}
	return user, nil
}

func (c *ADClient) entryToGroupInfo(entry *ldap.Entry) (*GroupInfo, error) {
	group, err := ldapattr.EntryToGroupInfo(entry)
	if err != nil {
		return group, fmt.Errorf("decode directory group entry: %w", err)
	}
	return group, nil
}

// GetNetbiosName retrieves the NetBIOS domain name from AD configuration.
func (c *ADClient) GetNetbiosName() (string, error) {
	name, err := c.domainInfo.GetNetBIOSName()
	if err != nil {
		return name, fmt.Errorf("read ldap netbios domain name: %w", err)
	}
	return name, nil
}

// GetDomainGUID retrieves the domain object GUID for the provided DNS domain.
// If dnsDomain is empty, it defaults to the client's base DN domain.
func (c *ADClient) GetDomainGUID(dnsDomain string) (string, error) {
	baseDN := c.baseDN
	if dnsDomain != "" {
		baseDN = domaininfo.DomainToBaseDN(dnsDomain)
	}
	guid, err := c.domainInfo.GetDomainGUID(baseDN)
	if err != nil {
		return guid, fmt.Errorf("read ldap domain guid: %w", err)
	}
	return guid, nil
}

// GetForestName retrieves the forest root DNS name via rootDSE.
func (c *ADClient) GetForestName() (string, error) {
	name, err := c.domainInfo.GetForestName()
	if err != nil {
		return name, fmt.Errorf("read ldap forest name: %w", err)
	}
	return name, nil
}

// ListSites returns the Active Directory site names from the configuration partition.
func (c *ADClient) ListSites() ([]string, error) {
	sites, err := c.siteQuery.ListSites()
	if err != nil {
		return sites, fmt.Errorf("list ldap site names: %w", err)
	}
	return sites, nil
}

// ListSiteSubnets returns all AD site subnet mappings.
func (c *ADClient) ListSiteSubnets() ([]SiteSubnet, error) {
	subnets, err := c.siteQuery.ListSiteSubnets()
	if err != nil {
		return subnets, fmt.Errorf("list ldap site subnets: %w", err)
	}
	return subnets, nil
}

// DetectClientSiteBySubnet determines the client site by matching the IP to known subnets.
func (c *ADClient) DetectClientSiteBySubnet(ip net.IP) (string, error) {
	site, err := c.siteQuery.DetectClientSiteBySubnet(ip)
	if err != nil {
		return site, fmt.Errorf("match client subnet to ldap site: %w", err)
	}
	return site, nil
}

// GetClientSiteName retrieves the client's site name via rootDSE.
func (c *ADClient) GetClientSiteName() (string, error) {
	site, err := c.siteQuery.GetClientSiteName()
	if err != nil {
		return site, fmt.Errorf("read client site from ldap rootdse: %w", err)
	}
	return site, nil
}

// GetClientSiteWithFallback attempts to detect the client's site using multiple methods:
// 1. CLDAP ping to the connected DC (UDP-based, fastest, least invasive)
// 2. LDAP rootDSE query (TCP-based, more reliable but slower)
//
// The CLDAP method sends a NETLOGON ping which tells the DC to identify the client's
// site based on the client's source IP address. This is how Windows clients typically
// detect their site.
//
// The LDAP fallback queries the msDS-SiteName attribute which represents where this
// AD client connection endpoint is located (not necessarily the client's actual site).
// clientAddr optionally binds a local source IP; caller cancellation is terminal,
// while a CLDAP-only timeout may still fall back to LDAP.
func (c *ADClient) GetClientSiteWithFallback(clientAddr string) (string, string, error) {
	ping := func(ctx context.Context, dcAddr, clientAddr string) (*NetlogonResponse, error) {
		return CLDAPPingWithResolver(ctx, c.logger, dcAddr, clientAddr, c.resolver)
	}
	return c.getClientSiteWithFallback(clientAddr, ping)
}

func (c *ADClient) getClientSiteWithFallback(clientAddr string, ping func(context.Context, string, string) (*NetlogonResponse, error)) (string, string, error) {
	if c == nil {
		return "", "", fmt.Errorf("site detection requires an AD client")
	}
	ctx := c.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", "", fmt.Errorf("start client site detection: %w", err)
	}
	var cldapErr error
	// Try CLDAP via the parent ADClient's connection to the server
	if c.serverHost != "" {
		response, err := ping(ctx, c.serverHost, clientAddr)
		if canceled := ctx.Err(); canceled != nil {
			return "", "", fmt.Errorf("detect client site through CLDAP: %w", canceled)
		}
		site := ""
		if err == nil {
			site, err = cldapClientSite(response)
		}
		if err == nil && site != "" {
			return "CLDAP", site, nil
		}
		cldapErr = err
		// Log CLDAP attempt but continue to LDAP fallback
		c.logger.Infof("CLDAP site detection failed: %v, falling back to LDAP", err)
	}

	// Fallback to LDAP via sitequery package
	if c.siteQuery == nil {
		return "", "", errors.Join(cldapErr, fmt.Errorf("LDAP site query unavailable"))
	}
	method, site, err := c.siteQuery.GetClientSiteWithFallback(c.serverHost, clientAddr)
	if canceled := ctx.Err(); canceled != nil {
		return "", "", fmt.Errorf("detect client site through LDAP: %w", canceled)
	}
	if err != nil {
		return "", "", errors.Join(cldapErr, err)
	}
	return method, site, nil
}

// GetDomainSID retrieves the domain SID from the base DN entry.
func (c *ADClient) GetDomainSID() (string, error) {
	sid, err := c.domainSID.GetDomainSID()
	if err != nil {
		return sid, fmt.Errorf("read ldap domain sid: %w", err)
	}
	return sid, nil
}

// GetComputerSID retrieves the SID for the joined computer account.
func (c *ADClient) GetComputerSID(hostname string) (string, error) {
	sid, err := c.domainSID.GetComputerSID(hostname)
	if err != nil {
		return sid, fmt.Errorf("read ldap computer account sid: %w", err)
	}
	return sid, nil
}

// extractSID converts binary SID to string representation
func (c *ADClient) extractSID(sidBytes string) string {
	return ldapattr.ExtractSID(sidBytes)
}

// GetUserGroups returns all groups that a user is a member of.
// It queries the memberOf attribute and returns GIDs for POSIX-enabled groups only.
func (c *ADClient) GetUserGroups(username string) ([]uint32, error) {
	groups, err := c.sidLookup.GetUserGroups(username)
	if err != nil {
		return groups, fmt.Errorf("look up user group memberships: %w", err)
	}
	return groups, nil
}

// GetUserBySID looks up user information by Windows SID.
func (c *ADClient) GetUserBySID(sid string) (*UserInfo, error) {
	userInfo, err := c.sidLookup.GetUserBySID(sid)
	if err != nil {
		return nil, fmt.Errorf("lookup directory user by sid: %w", err)
	}
	return userInfo, nil
}

// GetUserSIDsBySID returns full SID membership for a user SID (user SID + token group SIDs).
func (c *ADClient) GetUserSIDsBySID(sid string) ([]string, error) {
	sids, err := c.sidLookup.GetUserSIDsBySID(sid)
	if err != nil {
		return sids, fmt.Errorf("look up user SID memberships: %w", err)
	}
	return sids, nil
}

// GetUserAliasSIDsBySID returns only alias SID memberships for a user SID.
func (c *ADClient) GetUserAliasSIDsBySID(sid string) ([]string, error) {
	sids, err := c.sidLookup.GetUserAliasSIDsBySID(sid)
	if err != nil {
		return sids, fmt.Errorf("look up user alias SID memberships: %w", err)
	}
	return sids, nil
}

// LookupSID converts a Windows SID string to a name.
// Returns the account name and type (1=user, 2=group).
func (c *ADClient) LookupSID(sid string) (string, int, error) {
	name, accountType, err := c.sidLookup.LookupSID(sid)
	if err != nil {
		return name, accountType, fmt.Errorf("look up account by SID: %w", err)
	}
	return name, accountType, nil
}

// LookupName converts an account name to a Windows SID string.
// Searches for both users and groups.
func (c *ADClient) LookupName(name string) (string, int, error) {
	sid, accountType, err := c.sidLookup.LookupName(name)
	if err != nil {
		return sid, accountType, fmt.Errorf("resolve account name to SID: %w", err)
	}
	return sid, accountType, nil
}

// SIDToUID converts a Windows SID to a Unix UID.
// Requires an explicit, unique uidNumber attribute.
func (c *ADClient) SIDToUID(sid string) (uint32, error) {
	uid, err := c.sidMapper.SIDToUID(sid)
	if err != nil {
		return uid, fmt.Errorf("map SID to UID: %w", err)
	}
	return uid, nil
}

// SIDToGID converts a Windows SID to a Unix GID.
// Requires an explicit, unique gidNumber attribute.
func (c *ADClient) SIDToGID(sid string) (uint32, error) {
	gid, err := c.sidMapper.SIDToGID(sid)
	if err != nil {
		return gid, fmt.Errorf("map SID to GID: %w", err)
	}
	return gid, nil
}

// UIDToSID converts a Unix UID to a Windows SID.
// This looks up the user by uidNumber and returns their objectSid.
func (c *ADClient) UIDToSID(uid uint32) (string, error) {
	sid, err := c.sidMapper.UIDToSID(uid)
	if err != nil {
		return sid, fmt.Errorf("map UID to SID: %w", err)
	}
	return sid, nil
}

// GIDToSID converts a Unix GID to a Windows SID.
// This looks up the group by gidNumber and returns their objectSid.
func (c *ADClient) GIDToSID(gid uint32) (string, error) {
	sid, err := c.sidMapper.GIDToSID(gid)
	if err != nil {
		return sid, fmt.Errorf("map GID to SID: %w", err)
	}
	return sid, nil
}

// ListTrustedDomains returns trusted domain details from Active Directory.
func (c *ADClient) ListTrustedDomains() ([]TrustedDomainInfo, error) {
	trustedDomains, err := c.trustDomain.ListTrustedDomains()
	if err != nil {
		return nil, fmt.Errorf("read directory trusts for domain inventory: %w", err)
	}
	// Convert trustdomain.TrustedDomainInfo to ldapclient.TrustedDomainInfo
	result := make([]TrustedDomainInfo, len(trustedDomains))
	for i, td := range trustedDomains {
		result[i] = TrustedDomainInfo{
			Domain:    td.Domain,
			DNSDomain: td.DNSDomain,
			SID:       td.SID,
			TrustType: td.TrustType,
			Inbound:   td.Inbound,
			Outbound:  td.Outbound,
			Forest:    td.Forest,
			Online:    td.Online,
		}
	}
	return result, nil
}
