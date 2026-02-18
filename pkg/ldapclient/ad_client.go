// Package ldapclient provides LDAP client functionality for Active Directory queries.
// It handles user/group lookups, authentication, and POSIX attribute mapping.
package ldapclient

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"reflect"
	"strings"
	"time"
	"unsafe"

	"github.com/go-ldap/ldap/v3"
	"github.com/jcmturner/gokrb5/v8/client"
	krbconfig "github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/iana/flags"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/domaininfo"
	"github.com/otuschhoff/adbind/pkg/domainsid"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapquery"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/sidlookup"
	"github.com/otuschhoff/adbind/pkg/sidmapper"
	"github.com/otuschhoff/adbind/pkg/sitedetect"
	"github.com/otuschhoff/adbind/pkg/sitequery"
	"github.com/otuschhoff/adbind/pkg/trustdomain"
)

// SetDomainSitePreference records the client site name and primes site-scoped DNS servers.
func SetDomainSitePreference(domain string, site string) {
	dcrouter.SetDomainSitePreference(domain, site)
}

// GetKrbSessionsJSON retrieves the cached Kerberos sessions as JSON.
func GetKrbSessionsJSON(cl *client.Client) (string, error) {
	if cl == nil {
		return "", fmt.Errorf("kerberos client is nil")
	}
	clientVal := reflect.ValueOf(cl)
	if clientVal.Kind() != reflect.Pointer || clientVal.IsNil() {
		return "", fmt.Errorf("kerberos client is invalid")
	}
	clientVal = clientVal.Elem()
	sessionsVal := clientVal.FieldByName("sessions")
	if !sessionsVal.IsValid() || sessionsVal.IsNil() {
		return "", fmt.Errorf("kerberos sessions not available")
	}
	if !sessionsVal.CanAddr() {
		return "", fmt.Errorf("kerberos sessions address unavailable")
	}
	sessionsVal = reflect.NewAt(sessionsVal.Type(), unsafe.Pointer(sessionsVal.UnsafeAddr())).Elem()
	method := sessionsVal.MethodByName("JSON")
	if !method.IsValid() {
		return "", fmt.Errorf("kerberos sessions JSON method not found")
	}
	results := method.Call(nil)
	if len(results) != 2 {
		return "", fmt.Errorf("kerberos sessions JSON returned unexpected results")
	}
	if !results[1].IsNil() {
		if err, ok := results[1].Interface().(error); ok {
			return "", err
		}
		return "", fmt.Errorf("kerberos sessions JSON returned error")
	}
	jsonStr, ok := results[0].Interface().(string)
	if !ok {
		return "", fmt.Errorf("kerberos sessions JSON returned non-string")
	}
	return jsonStr, nil
}

func GetKrbCacheJSON(cl *client.Client) (string, error) {
	if cl == nil {
		return "", fmt.Errorf("kerberos client is nil")
	}
	clientVal := reflect.ValueOf(cl)
	if clientVal.Kind() != reflect.Pointer || clientVal.IsNil() {
		return "", fmt.Errorf("kerberos client is invalid")
	}
	clientVal = clientVal.Elem()
	cacheVal := clientVal.FieldByName("cache")
	if !cacheVal.IsValid() || cacheVal.IsNil() {
		return "", fmt.Errorf("kerberos cache not available")
	}
	if !cacheVal.CanAddr() {
		return "", fmt.Errorf("kerberos cache address unavailable")
	}
	cacheVal = reflect.NewAt(cacheVal.Type(), unsafe.Pointer(cacheVal.UnsafeAddr())).Elem()
	method := cacheVal.MethodByName("JSON")
	if !method.IsValid() {
		return "", fmt.Errorf("kerberos cache JSON method not found")
	}
	results := method.Call(nil)
	if len(results) != 2 {
		return "", fmt.Errorf("kerberos cache JSON returned unexpected results")
	}
	if !results[1].IsNil() {
		if err, ok := results[1].Interface().(error); ok {
			return "", err
		}
		return "", fmt.Errorf("kerberos cache JSON returned error")
	}
	jsonStr, ok := results[0].Interface().(string)
	if !ok {
		return "", fmt.Errorf("kerberos cache JSON returned non-string")
	}
	return jsonStr, nil
}

func GetKrbTGTExpiry(cl *client.Client, realm string) (time.Time, bool) {
	jsonStr, err := GetKrbSessionsJSON(cl)
	if err != nil || jsonStr == "" {
		return time.Time{}, false
	}
	var sessions []struct {
		Realm   string    `json:"Realm"`
		EndTime time.Time `json:"EndTime"`
	}
	if err := json.Unmarshal([]byte(jsonStr), &sessions); err != nil {
		return time.Time{}, false
	}
	for _, sess := range sessions {
		if strings.EqualFold(sess.Realm, realm) {
			return sess.EndTime, true
		}
	}
	return time.Time{}, false
}

func GetKrbTicketExpiry(cl *client.Client, spn string) (time.Time, bool) {
	jsonStr, err := GetKrbCacheJSON(cl)
	if err != nil || jsonStr == "" {
		return time.Time{}, false
	}
	var entries []struct {
		SPN     string    `json:"SPN"`
		EndTime time.Time `json:"EndTime"`
	}
	if err := json.Unmarshal([]byte(jsonStr), &entries); err != nil {
		return time.Time{}, false
	}
	for _, entry := range entries {
		if strings.EqualFold(entry.SPN, spn) {
			return entry.EndTime, true
		}
	}
	return time.Time{}, false
}

func FormatKrbExpiry(expiry time.Time) string {
	if expiry.IsZero() {
		return "unknown"
	}
	return expiry.UTC().Format(time.RFC3339)
}

func EnsureKrbRealm(cfg *krbconfig.Config, realm, kdc string) {
	if cfg == nil || realm == "" || kdc == "" {
		return
	}
	upperRealm := strings.ToUpper(realm)
	for i := range cfg.Realms {
		if strings.EqualFold(cfg.Realms[i].Realm, upperRealm) {
			for _, existing := range cfg.Realms[i].KDC {
				if existing == kdc {
					return
				}
			}
			cfg.Realms[i].KDC = append(cfg.Realms[i].KDC, kdc)
			return
		}
	}
	cfg.Realms = append(cfg.Realms, krbconfig.Realm{
		Realm: upperRealm,
		KDC:   []string{kdc},
	})
}

func EnsureKrbTGSOptions(cfg *krbconfig.Config) {
	if cfg == nil {
		return
	}
	cfg.LibDefaults.Canonicalize = true
	if cfg.LibDefaults.RenewLifetime == 0 {
		if cfg.LibDefaults.TicketLifetime > 0 {
			cfg.LibDefaults.RenewLifetime = cfg.LibDefaults.TicketLifetime
		} else {
			cfg.LibDefaults.RenewLifetime = 24 * time.Hour
		}
	}
}

func stripSPNRealm(spn string) string {
	if idx := strings.LastIndex(spn, "@"); idx != -1 {
		return spn[:idx]
	}
	return spn
}

// ADClient represents a connected LDAP client for Active Directory operations.
type ADClient struct {
	conn       *ldap.Conn
	baseDN     string
	domain     string
	dnsDomain  string
	serverHost string // Track server hostname for Kerberos SPN
	pageSize   int
	useTLS     bool

	kerberosKeytab            string
	kerberosPrincipal         string
	kerberosServiceSPN        string
	kerberosKDCOverride       string
	kerberosKrbtgtKDCOverride string
	debugKrb5                 bool
	debugKrb5Cache            bool
	debugGSSAPI               bool
	debugGSSAPISPNCandidates  bool
	debugLDAP                 bool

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

// Config holds LDAP connection configuration including server details and credentials.
type Config struct {
	Server       string
	BindDN       string
	BindPassword string
	BaseDN       string
	UseTLS       bool
	Domain       string
	DNSDomain    string
	PageSize     int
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
	DebugLDAP                bool // Enable LDAP request/response packet logging
	DebugDNSCache            bool // Enable DNS cache operations logging
	DebugDNSLookups          bool // Enable DNS lookup debug logging
	AllowAnonymousRootBind   bool // Allow anonymous bind override (root context only)
	NegativeDNSCacheTTL      time.Duration
	DNSFallbackWait          time.Duration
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
// It always uses LDAP over ldap:// transport and performs GSSAPI bind by default.
// If UseTLS is enabled, StartTLS is attempted on the LDAP connection.
// Anonymous bind can be explicitly enabled for root-context-only scenarios.
func NewADClient(config Config) (*ADClient, error) {
	// Get singleton DNS resolver (must be initialized in main)
	dnsResolver := dns.GetResolver()

	// Initialize Kerberos authenticator from refactored pkg/krb5
	kerberosAuth := initializeKerberosAuthenticator(config)

	server := config.Server
	pageSize := config.PageSize
	if pageSize <= 0 {
		pageSize = 1000
	}

	// Auto-discover DC via DNS SRV if server not specified
	if server == "" {
		if config.DNSDomain == "" {
			return nil, fmt.Errorf("either server or dns_domain must be specified")
		}
		// Get router for the domain and retrieve a DC with LDAP capability
		router := dcrouter.GetDomainRouter(config.DNSDomain)
		dc, ok := router.GetDCWithRole(dcrouter.DCRoleLDAP)
		if !ok {
			// No LDAP DC available in router, fall back to domain name
			server = fmt.Sprintf("ldap://%s:389", config.DNSDomain)
			logging.Debugf("No LDAP DC in router for %s, using domain fallback: %s", config.DNSDomain, server)
		} else {
			server = fmt.Sprintf("ldap://%s:389", dc.FQDN)
			logging.Infof("Auto-discovered domain controller: %s", server)
		}
	}

	// Always use ldap:// transport (StartTLS may still be attempted below).
	if strings.HasPrefix(server, "ldaps://") {
		server = "ldap://" + strings.TrimPrefix(server, "ldaps://")
	}
	server = ldaputil.NormalizeLDAPURL(server, false, true)

	// Extract hostname for Kerberos SPN
	serverHost := ldaputil.ExtractHostFromURL(server)

	var conn *ldap.Conn
	var err error

	if config.DebugLDAP {
		conn, err = dialLDAPWithCapture(server, false)
	} else {
		conn, err = ldap.DialURL(server)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to connect to LDAP: %v", err)
	}
	if config.DebugLDAP {
		logging.Infof("[LDAP] Packet capture enabled for %s", server)
	}

	if config.UseTLS {
		if err := conn.StartTLS(&tls.Config{}); err != nil {
			conn.Close()
			return nil, fmt.Errorf("failed to establish STARTTLS on LDAP connection: %v", err)
		}
		logging.Infof("Upgraded LDAP connection with STARTTLS: %s", server)
	}

	// Authenticate: always use GSSAPI unless explicit anonymous root-context override is enabled.
	if config.AllowAnonymousRootBind {
		if err := conn.UnauthenticatedBind(""); err != nil {
			conn.Close()
			return nil, fmt.Errorf("failed anonymous LDAP bind: %v", err)
		}
		logging.Infof("Authenticated to AD LDAP with anonymous bind override")
	} else {
		if config.KerberosKeytab == "" || config.KerberosPrincipal == "" {
			conn.Close()
			return nil, fmt.Errorf("kerberos keytab/principal required for GSSAPI bind (or enable anonymous root bind override)")
		}

		if kerberosAuth != nil {
			err = bindGSSAPIWithAuthenticator(conn, config, serverHost, kerberosAuth, dnsResolver)
		} else {
			err = bindGSSAPI(conn, config, serverHost)
		}
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("failed to bind with GSSAPI: %v", err)
		}
		logging.Infof("Authenticated to AD LDAP with GSSAPI (principal: %s)", config.KerberosPrincipal)
	}

	logging.Infof("Connected to AD LDAP server: %s", server)

	client := &ADClient{
		conn:                      conn,
		baseDN:                    config.BaseDN,
		domain:                    config.Domain,
		dnsDomain:                 config.DNSDomain,
		serverHost:                serverHost,
		pageSize:                  pageSize,
		useTLS:                    config.UseTLS,
		kerberosKeytab:            config.KerberosKeytab,
		kerberosPrincipal:         config.KerberosPrincipal,
		kerberosServiceSPN:        config.KerberosServiceSPN,
		kerberosKDCOverride:       config.KerberosKDCOverride,
		kerberosKrbtgtKDCOverride: config.KerberosKrbtgtKDCOverride,
		debugKrb5:                 config.DebugKrb5,
		debugKrb5Cache:            config.DebugKrb5Cache,
		debugGSSAPI:               config.DebugGSSAPI,
		debugGSSAPISPNCandidates:  config.DebugGSSAPISPNCandidates,
		debugLDAP:                 config.DebugLDAP,
		queryExecutor:             ldapquery.NewQueryExecutor(conn, config.BaseDN, int(pageSize)),
		sidMapper:                 sidmapper.NewMapper(conn, config.BaseDN),
		sidLookup:                 sidlookup.NewLookup(conn, config.BaseDN),
		domainInfo:                domaininfo.NewDomainInfo(conn, config.BaseDN),
		siteQuery:                 sitequery.NewSiteQuery(conn, config.BaseDN),
		domainSID:                 domainsid.NewDomainSID(conn, config.BaseDN),
		trustDomain:               trustdomain.NewTrustDomain(conn, nil, config.BaseDN, config.DNSDomain, config.KerberosKeytab, config.KerberosPrincipal, config.UseTLS),
	}

	// Initialize the DC router for this domain (ensures immediate setup for DC tracking)
	if config.DNSDomain != "" {
		// GetDomainRouter creates a new router if needed, ensuring DC tracking is ready
		_ = dcrouter.GetDomainRouter(config.DNSDomain)
	}

	return client, nil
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
		TimeLimit:    10,
		TypesOnly:    false,
		Filter:       "(objectClass=server)",
		Attributes:   []string{"dNSHostName"},
	}

	sr, err := c.conn.Search(searchRequest)
	if err != nil {
		logging.Warnf("Failed to discover domain controllers for DNS optimization: %v", err)
		return err
	}

	if len(sr.Entries) == 0 {
		logging.Warnf("No domain controllers found for DNS optimization")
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
		logging.Warnf("No DNS hostnames found in domain controllers")
		return fmt.Errorf("no DNS hostnames found")
	}

	// Resolve hostnames to IPs
	resolvedIPs := make([]string, 0)
	seen := make(map[string]bool)
	for hostname := range availableServers {
		// Try to resolve the hostname
		addrs, err := net.LookupHost(hostname)
		if err != nil {
			logging.Debugf("Failed to resolve %s: %v", hostname, err)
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
		logging.Warnf("Could not resolve any domain controller hostnames")
		return fmt.Errorf("could not resolve domain controller hostnames")
	}

	// Set discovered DCs as the preferred DNS servers for the domain
	tiers := dns.GetResolver().GetServerTierManager()
	tiers.SetDomainServers(c.dnsDomain, resolvedIPs)
	// Since OptimizeDNSServersForDomain() is only called for the primary domain ADClient,
	// always set it as the default lookup domain when DCs are discovered and configured
	tiers.SetDefaultLookupDomain(c.dnsDomain)
	logging.Infof("DNS optimization: Discovered %d domain controllers for %s via Sites/Configuration topology",
		len(resolvedIPs), c.dnsDomain)

	return nil
}

// OptimizeDNSServersForSite discovers site-local domain DCs and sets them as preferred DNS servers.
// This should be called after site detection to optimize DNS lookups by using local DCs first.
func (c *ADClient) OptimizeDNSServersForSite(siteName string) error {
	if c.dnsDomain == "" {
		return fmt.Errorf("domain DNS name is required for DNS optimization")
	}

	if siteName == "" {
		return fmt.Errorf("site name is required for site-specific DNS optimization")
	}

	// Query for servers in the specific site
	// DN pattern: CN=Servers,CN=<SiteName>,CN=Sites,CN=Configuration,<BaseDN>
	sitePath := fmt.Sprintf("CN=Servers,CN=%s,CN=Sites,CN=Configuration,%s", siteName, c.baseDN)

	searchRequest := &ldap.SearchRequest{
		BaseDN:       sitePath,
		Scope:        ldap.ScopeSingleLevel,
		DerefAliases: ldap.NeverDerefAliases,
		SizeLimit:    0,
		TimeLimit:    10,
		TypesOnly:    false,
		Filter:       "(objectClass=server)",
		Attributes:   []string{"serverReferenceBL"},
	}

	sr, err := c.conn.Search(searchRequest)
	if err != nil {
		logging.Warnf("Failed to query site %s for DNS optimization: %v", siteName, err)
		return err
	}

	if len(sr.Entries) == 0 {
		logging.Warnf("No servers found in site %s for DNS optimization", siteName)
		return fmt.Errorf("no servers found in site %s", siteName)
	}

	// Extract DNS names from serverReferenceBL attributes
	// and resolve them to IPs
	availableServers := make(map[string]bool)
	for _, entry := range sr.Entries {
		// Get the server DN and extract the hostname
		dn := entry.DN
		if dn != "" {
			// Parse CN=server-name from DN
			parts := strings.Split(dn, ",")
			if len(parts) > 0 {
				cnPart := parts[0]
				if strings.HasPrefix(cnPart, "CN=") {
					serverName := strings.TrimPrefix(cnPart, "CN=")
					availableServers[serverName] = true
				}
			}
		}
	}

	if len(availableServers) == 0 {
		logging.Warnf("Could not extract server names from site %s", siteName)
		return fmt.Errorf("no server names found in site %s", siteName)
	}

	// Resolve hostnames to IPs
	// For AD sites, we need to append the domain to the server name
	resolvedIPs := make([]string, 0)
	seen := make(map[string]bool)
	for serverName := range availableServers {
		hostname := serverName + "." + c.dnsDomain
		addrs, err := net.LookupHost(hostname)
		if err != nil {
			logging.Debugf("Failed to resolve site server %s: %v", hostname, err)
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
		logging.Warnf("Could not resolve any site-local server hostnames")
		return fmt.Errorf("could not resolve site-local server hostnames")
	}

	// Set discovered site-local DCs as the preferred DNS servers for the domain
	tiers := dns.GetResolver().GetServerTierManager()
	tiers.SetSiteServers(c.dnsDomain, siteName, resolvedIPs)
	tiers.SetSitePreference(c.dnsDomain, siteName)
	logging.Infof("DNS optimization: Discovered %d site-local domain controllers for %s in site %s",
		len(resolvedIPs), c.dnsDomain, siteName)

	return nil
}

// Close closes the LDAP connection and releases associated resources.
func (c *ADClient) Close() {
	if c.conn != nil {
		c.conn.Close()
	}
}

// GetUserByName retrieves user information from Active Directory by username.
// It searches for the user and returns POSIX attributes, generating defaults if needed.
func (c *ADClient) GetUserByName(username string) (*UserInfo, error) {
	return c.queryExecutor.GetUserByName(username)
}

// GetUserByUID retrieves user information from Active Directory by POSIX UID.
// Returns user details including username, home directory, and group memberships.
func (c *ADClient) GetUserByUID(uid uint32) (*UserInfo, error) {
	return c.queryExecutor.GetUserByUID(uid)
}

// GetGroupByName retrieves group information from Active Directory by group name.
// Returns group details including GID, SID, and member list.
func (c *ADClient) GetGroupByName(groupname string) (*GroupInfo, error) {
	return c.queryExecutor.GetGroupByName(groupname)
}

// GetGroupByGID retrieves group information from Active Directory by POSIX GID.
// Returns group details including name, SID, and member DNs.
func (c *ADClient) GetGroupByGID(gid uint32) (*GroupInfo, error) {
	return c.queryExecutor.GetGroupByGID(gid)
}

// AuthenticateUser performs PAM-style authentication against Active Directory.
// It binds to LDAP using the user's credentials to verify the password.
func (c *ADClient) AuthenticateUser(username, password string) error {
	// First get user DN
	userInfo, err := c.GetUserByName(username)
	if err != nil {
		return err
	}

	// Try to bind with user credentials
	err = c.conn.Bind(userInfo.DN, password)
	if err != nil {
		return fmt.Errorf("authentication failed: %v", err)
	}

	// Rebind with service account
	// Note: In production, you'd want a connection pool
	return nil
}

// ListUsers retrieves all user accounts from Active Directory.
// Returns a slice of UserInfo for all person objects with user class.
func (c *ADClient) ListUsers() ([]*UserInfo, error) {
	return c.queryExecutor.ListUsers()
}

// ListGroups retrieves all group objects from Active Directory.
// Returns a slice of GroupInfo with name, GID, and member information.
func (c *ADClient) ListGroups() ([]*GroupInfo, error) {
	return c.queryExecutor.ListGroups()
}

func (c *ADClient) searchWithPaging(searchRequest *ldap.SearchRequest) ([]*ldap.Entry, error) {
	return c.queryExecutor.SearchWithPaging(searchRequest)
}

// Helper functions

func (c *ADClient) entryToUserInfo(entry *ldap.Entry) *UserInfo {
	return ldapattr.EntryToUserInfo(entry)
}

func (c *ADClient) entryToGroupInfo(entry *ldap.Entry) *GroupInfo {
	return ldapattr.EntryToGroupInfo(entry)
}

// GetNetbiosName retrieves the NetBIOS domain name from AD configuration.
func (c *ADClient) GetNetbiosName() (string, error) {
	return c.domainInfo.GetNetBIOSName()
}

// GetDomainGUID retrieves the domain object GUID for the provided DNS domain.
// If dnsDomain is empty, it defaults to the client's base DN domain.
func (c *ADClient) GetDomainGUID(dnsDomain string) (string, error) {
	baseDN := c.baseDN
	if dnsDomain != "" {
		baseDN = domaininfo.DomainToBaseDN(dnsDomain)
	}
	return c.domainInfo.GetDomainGUID(baseDN)
}

// GetTrustedDomainGUID connects to a trusted domain via DNS SRV discovery and fetches its domain GUID.
func (c *ADClient) GetTrustedDomainGUID(dnsDomain string) (string, error) {
	if dnsDomain == "" {
		return "", fmt.Errorf("trusted domain DNS name is empty")
	}
	if c.kerberosKeytab == "" || c.kerberosPrincipal == "" {
		return "", fmt.Errorf("kerberos credentials are required for trusted domain lookup")
	}
	if c.dnsDomain == "" {
		return "", fmt.Errorf("joined domain DNS name is empty")
	}

	router := dcrouter.GetDomainRouter(dnsDomain)
	dc, ok := router.GetDCWithRole(dcrouter.DCRoleLDAP)
	var server string
	if !ok {
		// No LDAP DC available in router, fall back to domain name
		server = fmt.Sprintf("ldap://%s:389", dnsDomain)
		logging.Debugf("No LDAP DC in router for %s, using domain fallback: %s", dnsDomain, server)
	} else {
		server = fmt.Sprintf("ldap://%s:389", dc.FQDN)
	}
	serverHost := ldaputil.ExtractHostFromURL(server)

	var conn *ldap.Conn
	var err error
	if c.debugLDAP {
		conn, err = dialLDAPWithCapture(server, c.useTLS)
	} else if c.useTLS {
		conn, err = ldap.DialURL("ldaps://" + strings.TrimPrefix(server, "ldap://"))
	} else {
		conn, err = ldap.DialURL(server)
	}
	if err != nil {
		return "", fmt.Errorf("failed to connect to trusted LDAP %s: %v", server, err)
	}
	defer conn.Close()

	if err := c.bindGSSAPITrusted(conn, serverHost, dnsDomain); err != nil {
		return "", fmt.Errorf("failed to bind to trusted LDAP %s: %v", server, err)
	}

	baseDN := domaininfo.DomainToBaseDN(dnsDomain)
	domainInfo := domaininfo.NewDomainInfo(conn, baseDN)
	return domainInfo.GetDomainGUID(baseDN)
}

// GetTrustedDomainSites lists the AD sites available in a trusted domain.
// Sites are domain-scoped, so this queries the trusted domain's own configuration partition.
func (c *ADClient) GetTrustedDomainSites(dnsDomain string) ([]string, error) {
	if dnsDomain == "" {
		return nil, fmt.Errorf("domain DNS name is required")
	}
	if c.kerberosKeytab == "" || c.kerberosPrincipal == "" {
		return nil, fmt.Errorf("kerberos credentials are required for trusted domain lookup")
	}
	if c.dnsDomain == "" {
		return nil, fmt.Errorf("joined domain DNS name is empty")
	}

	router := dcrouter.GetDomainRouter(dnsDomain)
	dc, ok := router.GetDCWithRole(dcrouter.DCRoleLDAP)
	var server string
	if !ok {
		// No LDAP DC available in router, fall back to domain name
		server = fmt.Sprintf("ldap://%s:389", dnsDomain)
		logging.Debugf("No LDAP DC in router for %s, using domain fallback: %s", dnsDomain, server)
	} else {
		server = fmt.Sprintf("ldap://%s:389", dc.FQDN)
	}
	serverHost := ldaputil.ExtractHostFromURL(server)

	var conn *ldap.Conn
	var err error
	if c.debugLDAP {
		conn, err = dialLDAPWithCapture(server, c.useTLS)
	} else if c.useTLS {
		conn, err = ldap.DialURL("ldaps://" + strings.TrimPrefix(server, "ldap://"))
	} else {
		conn, err = ldap.DialURL(server)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to connect to trusted LDAP %s: %v", server, err)
	}
	defer conn.Close()

	if err := c.bindGSSAPITrusted(conn, serverHost, dnsDomain); err != nil {
		return nil, fmt.Errorf("failed to bind to trusted LDAP %s: %v", server, err)
	}

	baseDN := domaininfo.DomainToBaseDN(dnsDomain)
	query := sitequery.NewSiteQuery(conn, baseDN)
	return query.ListSites()
}

// GetForestName retrieves the forest root DNS name via rootDSE.
func (c *ADClient) GetForestName() (string, error) {
	return c.domainInfo.GetForestName()
}

// ListSites returns the Active Directory site names from the configuration partition.
func (c *ADClient) ListSites() ([]string, error) {
	return c.siteQuery.ListSites()
}

// ListSiteSubnets returns all AD site subnet mappings.
func (c *ADClient) ListSiteSubnets() ([]SiteSubnet, error) {
	return c.siteQuery.ListSiteSubnets()
}

// DetectClientSiteBySubnet determines the client site by matching the IP to known subnets.
func (c *ADClient) DetectClientSiteBySubnet(ip net.IP) (string, error) {
	return c.siteQuery.DetectClientSiteBySubnet(ip)
}

// GetClientSiteName retrieves the client's site name via rootDSE.
func (c *ADClient) GetClientSiteName() (string, error) {
	return c.siteQuery.GetClientSiteName()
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
func (c *ADClient) GetClientSiteWithFallback(clientAddr string) (string, string, error) {
	// Try CLDAP via the parent ADClient's connection to the server
	if c.serverHost != "" {
		site, err := c.GetClientSiteViaCLDAP(c.serverHost, clientAddr)
		if err == nil && site != "" {
			return "CLDAP", site, nil
		}
		// Log CLDAP attempt but continue to LDAP fallback
		logging.Infof("CLDAP site detection failed: %v, falling back to LDAP", err)
	}

	// Fallback to LDAP via sitequery package
	method, site, err := c.siteQuery.GetClientSiteWithFallback(c.serverHost, clientAddr)
	return method, site, err
}

// GetDomainSID retrieves the domain SID from the base DN entry.
func (c *ADClient) GetDomainSID() (string, error) {
	return c.domainSID.GetDomainSID()
}

// GetComputerSID retrieves the SID for the joined computer account.
func (c *ADClient) GetComputerSID(hostname string) (string, error) {
	return c.domainSID.GetComputerSID(hostname)
}

// extractSID converts binary SID to string representation
func (c *ADClient) extractSID(sidBytes string) string {
	return ldapattr.ExtractSID(sidBytes)
}

// ridToUID converts RID to UID (simple algorithm)
func (c *ADClient) ridToUID(sidBytes string) uint32 {
	return ldapattr.RIDToUID(sidBytes)
}

// ridToGID converts RID to GID
func (c *ADClient) ridToGID(sidBytes string) uint32 {
	return ldapattr.RIDToGID(sidBytes)
}

// GetUserGroups returns all groups that a user is a member of.
// It queries the memberOf attribute and returns GIDs for POSIX-enabled groups only.
func (c *ADClient) GetUserGroups(username string) ([]uint32, error) {
	return c.sidLookup.GetUserGroups(username)
}

// GetUserBySID looks up user information by Windows SID.
func (c *ADClient) GetUserBySID(sid string) (*UserInfo, error) {
	// Convert ldapattr.UserInfo pointer to ADClient's UserInfo type alias
	userInfo, err := c.sidLookup.GetUserBySID(sid)
	if err != nil {
		return nil, err
	}
	return (*UserInfo)(userInfo), nil
}

// LookupSID converts a Windows SID string to a name.
// Returns the account name and type (1=user, 2=group).
func (c *ADClient) LookupSID(sid string) (name string, accountType int, err error) {
	return c.sidLookup.LookupSID(sid)
}

// LookupName converts an account name to a Windows SID string.
// Searches for both users and groups.
func (c *ADClient) LookupName(name string) (sid string, accountType int, err error) {
	return c.sidLookup.LookupName(name)
}

// SIDToUID converts a Windows SID to a Unix UID.
// This looks up the user's uidNumber attribute or derives it from the SID RID.
func (c *ADClient) SIDToUID(sid string) (uint32, error) {
	return c.sidMapper.SIDToUID(sid)
}

// SIDToGID converts a Windows SID to a Unix GID.
// This looks up the group's gidNumber attribute or derives it from the SID RID.
func (c *ADClient) SIDToGID(sid string) (uint32, error) {
	return c.sidMapper.SIDToGID(sid)
}

// UIDToSID converts a Unix UID to a Windows SID.
// This looks up the user by uidNumber and returns their objectSid.
func (c *ADClient) UIDToSID(uid uint32) (string, error) {
	return c.sidMapper.UIDToSID(uid)
}

// GIDToSID converts a Unix GID to a Windows SID.
// This looks up the group by gidNumber and returns their objectSid.
func (c *ADClient) GIDToSID(gid uint32) (string, error) {
	return c.sidMapper.GIDToSID(gid)
}

// ListTrustedDomains returns trusted domain details from Active Directory.
func (c *ADClient) ListTrustedDomains() ([]TrustedDomainInfo, error) {
	trustedDomains, err := c.trustDomain.ListTrustedDomains()
	if err != nil {
		return nil, err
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

const (
	trustAttrForestTransitive = 0x00000008
	trustAttrWithinForest     = 0x00000020
)

func parseLDAPInt(value string) int {
	return ldapattr.ParseLDAPInt(value)
}

func formatTrustType(trustType int, forest bool, localDomain string) string {
	if forest {
		if localDomain != "" {
			return fmt.Sprintf("Routed (via %s)", localDomain)
		}
		return "Routed"
	}
	if trustType == 1 {
		return "External"
	}
	if trustType == 2 {
		return "Forest"
	}
	return "Trusted"
}

// bindGSSAPI performs GSSAPI/Kerberos authentication to LDAP.
// It loads the keytab, discovers KDCs, and uses SASL GSSAPI mechanism.
func bindGSSAPI(conn *ldap.Conn, cfg Config, serverHost string) error {
	logging.Infof("[BIND-GSSAPI] Starting GSSAPI authentication for realm: %s", cfg.DNSDomain)
	// Discover KDC via DNS SRV, but prefer the LDAP server host when explicit
	dnsResolver := dns.GetResolver()
	kdcAddr, err := dcrouter.DiscoverKDCWithResolver(cfg.DNSDomain, dnsResolver)
	if err != nil {
		return fmt.Errorf("failed to discover KDC: %v", err)
	}
	logging.Infof("Auto-discovered KDC: %s", kdcAddr)
	if cfg.KerberosKDCOverride != "" {
		kdcAddr = cfg.KerberosKDCOverride
		logging.Infof("Using Kerberos KDC override: %s", kdcAddr)
	} else if cfg.Server != "" && serverHost != "" {
		kdcAddr = fmt.Sprintf("%s:88", serverHost)
		logging.Infof("Using LDAP server as KDC: %s", kdcAddr)
	}

	// Parse principal name (e.g., "user@REALM" -> "user", "REALM")
	realm := strings.ToUpper(cfg.DNSDomain)
	principalRealm := ""
	if idx := strings.Index(cfg.KerberosPrincipal, "@"); idx != -1 {
		principalRealm = cfg.KerberosPrincipal[idx+1:]
	}
	if principalRealm == "" {
		principalRealm = realm
	}

	krb5Cfg := krb5.Config{
		Keytab:                   cfg.KerberosKeytab,
		Principal:                cfg.KerberosPrincipal,
		ServiceSPN:               cfg.KerberosServiceSPN,
		DNSDomain:                cfg.DNSDomain,
		Domain:                   cfg.Domain,
		DebugKrb5:                cfg.DebugKrb5,
		DebugKrb5Cache:           cfg.DebugKrb5Cache,
		DebugGSSAPI:              cfg.DebugGSSAPI,
		DebugGSSAPISPNCandidates: cfg.DebugGSSAPISPNCandidates,
	}

	krb5Service := krb5.DefaultService()
	krb5Service.Configure(krb5.ServiceOptions{
		DebugKrb5:                cfg.DebugKrb5,
		DebugKrb5Cache:           cfg.DebugKrb5Cache,
		DebugGSSAPI:              cfg.DebugGSSAPI,
		DebugGSSAPISPNCandidates: cfg.DebugGSSAPISPNCandidates,
	})

	replaceKDC := cfg.KerberosKDCOverride != "" || (cfg.Server != "" && serverHost != "")
	krbClient, fromCache, err := krb5Service.GetOrCreateClient(krb5Cfg, kdcAddr, replaceKDC)
	if err != nil {
		return fmt.Errorf("failed to initialize kerberos client: %v", err)
	}

	cacheKey := krb5Service.CacheKey(cfg.KerberosPrincipal, cfg.KerberosKeytab)
	krbClient, err = krb5Service.EnsureLogin(krbClient, cacheKey, cfg.KerberosPrincipal, principalRealm, kdcAddr, fromCache)
	if err != nil {
		return err
	}

	// Build LDAP service principal name (allow override when using aliases)
	spnCandidates := []string{}
	if cfg.KerberosServiceSPN != "" {
		spn := cfg.KerberosServiceSPN
		spnCandidates = append(spnCandidates, spn)
		if !strings.Contains(spn, "@") {
			spnCandidates = append(spnCandidates, fmt.Sprintf("%s@%s", spn, realm))
		}
	} else {
		shortHost := strings.Split(serverHost, ".")[0]
		spnCandidates = append(spnCandidates,
			fmt.Sprintf("ldap/%s", serverHost),
			fmt.Sprintf("ldap/%s", shortHost),
			fmt.Sprintf("host/%s", serverHost),
			fmt.Sprintf("host/%s", shortHost),
		)
		if cfg.Domain != "" {
			spnCandidates = append(spnCandidates,
				fmt.Sprintf("ldap/%s/%s", serverHost, cfg.Domain),
				fmt.Sprintf("ldap/%s/%s", shortHost, cfg.Domain),
				fmt.Sprintf("host/%s/%s", serverHost, cfg.Domain),
				fmt.Sprintf("host/%s/%s", shortHost, cfg.Domain),
			)
		}
		baseCandidates := append([]string(nil), spnCandidates...)
		for _, candidate := range baseCandidates {
			if !strings.Contains(candidate, "@") {
				spnCandidates = append(spnCandidates, fmt.Sprintf("%s@%s", candidate, realm))
			}
		}
	}

	logging.Infof("Performing GSSAPI bind with principal %s", cfg.KerberosPrincipal)
	if cfg.DebugGSSAPI {
		logging.Infof("[GSSAPI] Target LDAP server: %s", serverHost)
	}
	if cfg.DebugGSSAPISPNCandidates {
		logging.Infof("[GSSAPI] SPN candidates: %s", strings.Join(spnCandidates, ", "))
	}

	// Enable LDAP debug logging if requested
	if cfg.DebugLDAP {
		conn.Debug = true
		logging.Info("[LDAP] Packet logging enabled")
	}

	// Perform GSSAPI SASL bind using go-ldap's built-in support
	// This handles the full RFC 4752 SASL GSSAPI mechanism:
	// - AP-REQ/AP-REP exchange
	// - GSS-API token wrapping
	// - SASL security layer negotiation
	var lastErr error
	for _, spn := range spnCandidates {
		logging.Infof("[GSSAPI] Attempting bind to %s", spn)
		ticketSPN := stripSPNRealm(spn)
		if cfg.DebugKrb5 {
			logging.Infof("[KRB5] TGS-REQ spn=%s kdc=%s", ticketSPN, kdcAddr)
		}
		ticket, ekey, fromTicketCache, err := krb5Service.GetServiceTicket(krbClient, ticketSPN, "")
		if err != nil {
			lastErr = err
			if !strings.Contains(err.Error(), "KDC_ERR_S_PRINCIPAL_UNKNOWN") {
				break
			}
			logging.Infof("[GSSAPI] SPN not found in KDC database: %s", ticketSPN)
			continue
		}
		if cfg.DebugKrb5 {
			expiry, _ := GetKrbTicketExpiry(krbClient, ticketSPN)
			logging.Infof("[KRB5] TGS-REP spn=%s realm=%s etype=%d kvno=%d (expires: %s)", ticketSPN, ticket.Realm, ticket.EncPart.EType, ticket.EncPart.KVNO, FormatKrbExpiry(expiry))
		}
		if fromTicketCache && (cfg.DebugKrb5 || cfg.DebugKrb5Cache) {
			logging.Infof("[KRB5] Using cached service ticket for %s", ticketSPN)
		}

		gssapiClient := krb5.NewGSSAPIClient(krbClient, ticket, ekey, cfg.DebugGSSAPI)
		if cfg.DebugGSSAPI && !cfg.DebugKrb5 {
			logging.Infof("[KRB5] Ticket details: realm=%s sname=%s etype=%d kvno=%d", ticket.Realm, ticket.SName.PrincipalNameString(), ticket.EncPart.EType, ticket.EncPart.KVNO)
		}
		lastErr = conn.GSSAPIBindRequestWithAPOptions(gssapiClient, &ldap.GSSAPIBindRequest{
			ServicePrincipalName: spn,
			AuthZID:              "",
		}, []int{flags.APOptionMutualRequired})
		if lastErr == nil {
			logging.Infof("Successfully authenticated to AD LDAP with GSSAPI (%s)", spn)
			return nil
		}
		break
	}
	if lastErr != nil {
		return fmt.Errorf("GSSAPI bind failed: %v", lastErr)
	}

	return fmt.Errorf("GSSAPI bind failed: unknown error")
}

// initializeKerberosAuthenticator creates a new Kerberos authenticator using the refactored pkg/krb5 package.
// This replaces the legacy bindGSSAPI function with a proper interface-based authenticator.
func initializeKerberosAuthenticator(config Config) krb5.Authenticator {
	service := krb5.DefaultService()
	service.Configure(krb5.ServiceOptions{
		DebugKrb5:                config.DebugKrb5,
		DebugKrb5Cache:           config.DebugKrb5Cache,
		DebugGSSAPI:              config.DebugGSSAPI,
		DebugGSSAPISPNCandidates: config.DebugGSSAPISPNCandidates,
	})

	return service.NewAuthenticator()
}

// bindGSSAPIWithAuthenticator performs GSSAPI bind using the refactored Kerberos authenticator.
// This is a bridge function that adapts the new interface to the legacy LDAP connection.
func bindGSSAPIWithAuthenticator(conn *ldap.Conn, config Config, serverHost string, authenticator krb5.Authenticator, resolver dns.Resolver) error {
	_ = authenticator

	logging.Infof("[BIND-GSSAPI] Starting GSSAPI authentication for realm: %s", config.DNSDomain)
	if config.KerberosKeytab == "" || config.KerberosPrincipal == "" {
		return fmt.Errorf("kerberos keytab/principal required for GSSAPI bind")
	}

	// Discover KDC if needed
	var kdcAddr string
	if config.DNSDomain != "" {
		kdc, err := dcrouter.DiscoverKDCWithResolver(config.DNSDomain, resolver)
		if err == nil {
			kdcAddr = kdc
			logging.Infof("Auto-discovered KDC: %s", kdcAddr)
		} else {
			logging.Infof("[KRB5] KDC discovery failed: %v, will use default", err)
		}
	}
	if config.KerberosKDCOverride != "" {
		kdcAddr = config.KerberosKDCOverride
		logging.Infof("Using Kerberos KDC override: %s", kdcAddr)
	}

	realm := strings.ToUpper(config.DNSDomain)
	principalRealm := ""
	if idx := strings.Index(config.KerberosPrincipal, "@"); idx != -1 {
		principalRealm = config.KerberosPrincipal[idx+1:]
	}
	if principalRealm == "" {
		principalRealm = realm
	}

	krb5Cfg := krb5.Config{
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

	krb5Service := krb5.DefaultService()
	krb5Service.Configure(krb5.ServiceOptions{
		DebugKrb5:                config.DebugKrb5,
		DebugKrb5Cache:           config.DebugKrb5Cache,
		DebugGSSAPI:              config.DebugGSSAPI,
		DebugGSSAPISPNCandidates: config.DebugGSSAPISPNCandidates,
	})

	replaceKDC := config.KerberosKDCOverride != ""
	krbClient, fromCache, err := krb5Service.GetOrCreateClient(krb5Cfg, kdcAddr, replaceKDC)
	if err != nil {
		return fmt.Errorf("failed to initialize kerberos client: %v", err)
	}

	cacheKey := krb5Service.CacheKey(config.KerberosPrincipal, config.KerberosKeytab)
	krbClient, err = krb5Service.EnsureLogin(krbClient, cacheKey, config.KerberosPrincipal, principalRealm, kdcAddr, fromCache)
	if err != nil {
		return err
	}

	desiredSPN := config.KerberosServiceSPN
	if desiredSPN == "" {
		desiredSPN = fmt.Sprintf("ldap/%s@%s", serverHost, realm)
	} else if !strings.Contains(desiredSPN, "@") {
		desiredSPN = fmt.Sprintf("%s@%s", desiredSPN, realm)
	}

	if config.DebugKrb5 {
		logging.Infof("[KRB5] TGS-REQ spn=%s kdc=%s", desiredSPN, kdcAddr)
	}

	ticket, ekey, fromTicketCache, err := krb5Service.GetServiceTicket(krbClient, desiredSPN, "")
	if err != nil {
		return fmt.Errorf("failed to get service ticket for %s: %v", desiredSPN, err)
	}

	if config.DebugKrb5 {
		expiry, _ := GetKrbTicketExpiry(krbClient, desiredSPN)
		logging.Infof("[KRB5] TGS-REP spn=%s realm=%s etype=%d kvno=%d (expires: %s)", desiredSPN, ticket.Realm, ticket.EncPart.EType, ticket.EncPart.KVNO, FormatKrbExpiry(expiry))
	}
	if fromTicketCache && (config.DebugKrb5 || config.DebugKrb5Cache) {
		logging.Infof("[KRB5] Using cached service ticket for %s", desiredSPN)
	}

	gssapiClient := krb5.NewGSSAPIClient(krbClient, ticket, ekey, config.DebugGSSAPI)
	err = conn.GSSAPIBindRequestWithAPOptions(gssapiClient, &ldap.GSSAPIBindRequest{
		ServicePrincipalName: desiredSPN,
		AuthZID:              "",
	}, []int{flags.APOptionMutualRequired})
	if err != nil {
		return fmt.Errorf("GSSAPI bind failed for %s: %v", desiredSPN, err)
	}

	logging.Infof("Successfully authenticated to AD LDAP with GSSAPI (%s)", desiredSPN)
	return nil
}
