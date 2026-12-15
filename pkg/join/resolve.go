package join

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/internal/domainname"
	"github.com/otuschhoff/adbind/internal/serviceport"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/domaininfo"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/ldap/v3"
)

type resolvedOptions struct {
	routing           *dcrouter.Owner
	Domain            string
	Realm             string
	AdminPassword     string
	LDAPServer        string
	TLSCAPath         string
	BindUser          string
	ComputerOU        string
	ComputerShort     string
	ComputerAccount   string
	ComputerPrincipal string
	ComputerPassword  string
	KeytabPath        string
	Krb5ConfPath      string
	FQDN              string
	HostSPNs          []string
	KeytabPrincipals  []string
	Verbose           bool
	ownedObject       *ldap.Entry
	resolver          *dns.CachingResolver
}

func stageCurrentMachineKeytab(path string) (string, error) {
	keytab, err := loadExistingKeytab(path)
	if err != nil {
		return "", err
	}
	body, err := keytab.Marshal()
	if err != nil {
		return "", fmt.Errorf("encode current machine keytab: %w", err)
	}
	defer clear(body)
	return stageCandidateKeytab(path, body)
}

func checkExistingComputerProof(existing, identity *ldap.Entry, proofErr error) error {
	if proofErr != nil {
		return fmt.Errorf("refuse reset of existing %s without current machine-key ownership proof: %w", existing.DN, proofErr)
	}
	return sameComputerIdentity(existing, identity)
}

func resolveComputerName(hostname, requested string) (string, error) {
	if requested == "" {
		return HostComputerName(hostname)
	}
	return ValidateComputerName(requested)
}

func resolveComputerPassword(password string) (string, error) {
	if password != "" {
		return password, nil
	}
	return generateMachinePassword(rand.Reader, generatedMachinePasswordLength)
}

func resolveJoinHostIdentity(opts Options, readHostname func() (string, error)) (string, string, error) {
	hostname, err := readHostname()
	if err != nil {
		return "", "", fmt.Errorf("read hostname: %w", err)
	}
	hostname = strings.TrimSuffix(hostname, ".")
	if hostname == "" {
		return "", "", errors.New("system hostname is empty")
	}
	if hostnameErr := validateHostname(hostname); hostnameErr != nil {
		return "", "", hostnameErr
	}
	computerShort, err := resolveComputerName(hostname, opts.ComputerName)
	if err != nil {
		return "", "", err
	}
	return hostname, computerShort, nil
}

func resolveOptionsContext(ctx context.Context, appLogger *logging.Logger, opts Options, readHostname func() (string, error)) (*resolvedOptions, error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("resolve join options: %w", ctxErr)
	}
	domain := domainname.Normalize(opts.Domain)
	hostname, computerShort, err := resolveJoinHostIdentity(opts, readHostname)
	if err != nil {
		return nil, err
	}

	routing := opts.Routing
	if routing == nil {
		routing = dcrouter.NewOwner(appLogger)
	}
	domain, resolver, err := resolveJoinDomain(ctx, appLogger, routing, hostname, domain)
	if err != nil {
		return nil, err
	}
	if opts.LDAPServer != "" {
		if _, _, urlErr := normalizeLDAPURL(opts.LDAPServer); urlErr != nil {
			return nil, urlErr
		}
	}

	fqdn := computeFQDN(hostname, domain)
	if fqdnErr := validateHostname(fqdn); fqdnErr != nil {
		return nil, fmt.Errorf("host FQDN: %w", fqdnErr)
	}
	realm := strings.ToUpper(domain)
	computerAccount := strings.ToUpper(computerShort) + "$"
	computerPrincipal := computerAccount + "@" + realm
	password, err := resolveComputerPassword(opts.ComputerPassword)
	if err != nil {
		return nil, err
	}

	adminUser := strings.TrimSpace(opts.AdminUser)
	if adminUser == "" {
		return nil, errors.New("admin user is required")
	}
	if opts.AdminPassword == "" {
		return nil, errors.New("admin password is required")
	}

	computerOU := cmp.Or(strings.TrimSpace(opts.ComputerOU), defaultComputerContainer)
	if _, err := validatedComputerDN(computerShort, computerOU, domaininfo.DomainToBaseDN(domain)); err != nil {
		return nil, err
	}
	return buildResolvedOptions(opts, domain, realm, fqdn, computerShort, computerAccount, computerPrincipal, password, adminUser, computerOU, routing, resolver), nil
}

func buildResolvedOptions(
	opts Options,
	domain, realm, fqdn, computerShort, computerAccount, computerPrincipal, password, adminUser, computerOU string,
	routing *dcrouter.Owner,
	resolver *dns.CachingResolver,
) *resolvedOptions {
	return &resolvedOptions{
		Domain:            domain,
		Realm:             realm,
		AdminPassword:     opts.AdminPassword,
		LDAPServer:        strings.TrimSpace(opts.LDAPServer),
		TLSCAPath:         strings.TrimSpace(opts.TLSCAPath),
		BindUser:          normalizeAdminBindUser(adminUser, domain),
		ComputerOU:        computerOU,
		ComputerShort:     computerShort,
		ComputerAccount:   computerAccount,
		ComputerPrincipal: computerPrincipal,
		ComputerPassword:  password,
		KeytabPath:        cmp.Or(strings.TrimSpace(opts.KeytabPath), defaultKeytabPath),
		Krb5ConfPath:      cmp.Or(strings.TrimSpace(opts.Krb5ConfPath), defaultKrb5ConfPath),
		FQDN:              fqdn,
		HostSPNs:          buildComputerSPNs(computerShort, fqdn),
		KeytabPrincipals:  buildKeytabPrincipals(computerShort, fqdn),
		Verbose:           opts.Verbose,
		resolver:          resolver,
		routing:           routing,
	}
}

func resolveJoinDomain(ctx context.Context, appLogger *logging.Logger, routing *dcrouter.Owner, hostname, domain string) (string, *dns.CachingResolver, error) {
	var resolver *dns.CachingResolver
	if domain == "" {
		domain = detectDomainFromHostname(hostname)
	}
	if domain == "" {
		resolver = newJoinResolver(appLogger, routing, "")
		domain = detectDomainFromReverseDNSContext(ctx, resolver)
	}
	if err := ctx.Err(); err != nil {
		return "", nil, fmt.Errorf("discover join domain: %w", err)
	}
	if domain == "" {
		return "", nil, errors.New("could not determine Active Directory domain from host name or reverse DNS")
	}
	if err := validateHostname(domain); err != nil {
		return "", nil, fmt.Errorf("AD DNS domain: %w", err)
	}
	return domain, resolver, nil
}

func chooseLDAPServer(routing *dcrouter.Owner, domain, configured string) (string, string, error) {
	if strings.TrimSpace(configured) != "" {
		return normalizeLDAPURL(configured)
	}
	router := routing.GetDomainRouter(domain)
	dc, ok := router.GetDCWithRole(dcrouter.DCRoleLDAP)
	if !ok || strings.TrimSpace(dc.FQDN) == "" {
		return "", "", fmt.Errorf("no LDAP domain controller discovered for %s", domain)
	}
	return normalizeLDAPURL(dc.FQDN)
}

func normalizeLDAPURL(raw string) (string, string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", errors.New("ldap server is empty")
	}
	if !strings.Contains(raw, "://") {
		raw = "ldap://" + raw
	}
	parsed, err := ldaptransport.Endpoint(raw)
	if err != nil {
		return "", "", errors.New("LDAP server must be an ldap/ldaps host and optional valid port, without credentials, path, query or fragment")
	}
	host := parsed.Hostname()
	if host == "" {
		return "", "", fmt.Errorf("ldap server %q does not include a host", raw)
	}
	if parsed.Port() == "" {
		if strings.EqualFold(parsed.Scheme, "ldaps") {
			parsed.Host = net.JoinHostPort(host, serviceport.LDAPSText())
		} else {
			parsed.Host = net.JoinHostPort(host, serviceport.LDAPText())
		}
	}
	if parsed.Scheme == "" {
		parsed.Scheme = "ldap"
	}
	return parsed.String(), host, nil
}

func connectAdminLDAP(appLogger *logging.Logger, ldapURL string, serverHost string, bindUser string, password string, tlsCAPath string) (*ldap.Conn, error) {
	return connectAdminLDAPContext(context.Background(), appLogger, ldapURL, serverHost, bindUser, password, tlsCAPath)
}

func connectAdminLDAPContext(ctx context.Context, appLogger *logging.Logger, ldapURL string, serverHost string, bindUser string, password string, tlsCAPath string) (*ldap.Conn, error) {
	return connectAdminLDAPWithResolver(ctx, appLogger, ldapURL, serverHost, bindUser, password, tlsCAPath, nil)
}

func connectAdminLDAPWithResolver(ctx context.Context, appLogger *logging.Logger, ldapURL string, serverHost string, bindUser string, password string, tlsCAPath string, resolver *dns.CachingResolver) (_ *ldap.Conn, resultErr error) {
	tlsConfig, err := buildLDAPTLSConfig(appLogger, serverHost, tlsCAPath)
	if err != nil {
		return nil, err
	}
	transport := ldaptransport.Transport{LoopGuard: resolver.LoopGuard()}
	conn, _, err := transport.DialAdministrative(ctx, ldapURL, tlsConfig, joinDirectoryDialer{logger: appLogger, resolver: resolver})
	if err != nil {
		return nil, fmt.Errorf("connect protected LDAP %s: %w", ldapURL, err)
	}
	conn.SetTimeout(joinSearchTimeoutSec * time.Second)
	stopCancel := closeOnCancel(ctx, conn)
	defer func() {
		if closeErr := stopCancel(); closeErr != nil {
			resultErr = errors.Join(resultErr, closeErr)
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	if err := conn.Bind(bindUser, password); err != nil {
		return nil, errors.Join(ctx.Err(), &administrativeBindFailure{cause: err}, conn.Close())
	}
	return conn, nil
}

func buildLDAPTLSConfig(appLogger *logging.Logger, serverHost string, tlsCAPath string) (*tls.Config, error) {
	trust, err := ldaptransport.NewTrust(appLogger, ldaptransport.Policy{CAFile: strings.TrimSpace(tlsCAPath)})
	if err != nil {
		return nil, fmt.Errorf("initialize join LDAP trust: %w", err)
	}
	config, err := trust.TLSConfig(serverHost)
	if err != nil {
		return config, fmt.Errorf("configure join LDAP server identity: %w", err)
	}
	return config, nil
}

func discoverDomainMetadata(conn interface {
	Search(*ldap.SearchRequest) (*ldap.SearchResult, error)
}, fallbackDomain string,
) (string, string, error) {
	info := domaininfo.NewDomainInfo(exactMetadataSearcher{Searcher: conn}, "")
	rootDSE, err := info.GetRootDSE([]string{
		schema.RootDSEDefaultNamingContext, schema.RootDSEConfigurationNamingContext, "dsServiceName",
	})
	if err != nil {
		return "", "", fmt.Errorf("query rootDSE: %w", err)
	}
	baseDN := strings.TrimSpace(rootDSE.GetAttributeValue(schema.RootDSEDefaultNamingContext))
	base, parseErr := ldap.ParseDN(baseDN)
	expected, expectedErr := ldap.ParseDN(domaininfo.DomainToBaseDN(fallbackDomain))
	if parseErr != nil || expectedErr != nil || !base.EqualFold(expected) {
		return "", "", errors.New("verified LDAP naming context does not match the requested domain")
	}
	ntdsDN := rootDSE.GetAttributeValue("dsServiceName")
	if _, dnErr := ldap.ParseDN(ntdsDN); dnErr != nil || ntdsDN == "" {
		return "", "", errors.New("verified LDAP rootDSE lacks a valid controller identity")
	}
	controller, err := conn.Search(ldap.NewSearchRequest(ntdsDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		joinUniqueSearchLimit, joinSearchTimeoutSec, false, "(objectClass=nTDSDSA)", []string{"msDS-isRODC", schema.AttrObjectGUID}, nil))
	if err != nil {
		return "", "", fmt.Errorf("verify writable join controller: %w", err)
	}
	if controller == nil || len(controller.Entries) != 1 || controller.Entries[0] == nil || len(controller.Referrals) != 0 ||
		len(controller.Entries[0].GetAttributeValues(schema.AttrObjectGUID)) != 1 ||
		len(controller.Entries[0].GetRawAttributeValue(schema.AttrObjectGUID)) != 16 ||
		len(controller.Entries[0].GetAttributeValues("msDS-isRODC")) != 1 ||
		!strings.EqualFold(controller.Entries[0].GetAttributeValue("msDS-isRODC"), "FALSE") {
		return "", "", errors.New("join controller is read-only or its writable identity is unproven")
	}
	netbiosName, err := info.GetNetBIOSName()
	if err != nil {
		return "", "", fmt.Errorf("discover NetBIOS domain: %w", err)
	}
	if baseDN == "" {
		return "", "", fmt.Errorf("could not determine base DN for %s", fallbackDomain)
	}
	return baseDN, netbiosName, nil
}

func detectDomainFromHostname(hostname string) string {
	hostname = strings.TrimSpace(strings.ToLower(hostname))
	parts := strings.Split(hostname, ".")
	if len(parts) < 2 {
		return ""
	}
	return domainname.Normalize(strings.Join(parts[1:], "."))
}

func detectDomainFromReverseDNSContext(ctx context.Context, resolver *dns.CachingResolver) string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.To4() == nil {
			continue
		}
		names, err := resolver.LookupAddr(ctx, ipNet.IP.String())
		if err != nil || len(names) == 0 {
			continue
		}
		name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(names[0])), ".")
		if domain := detectDomainFromHostname(name); domain != "" {
			return domain
		}
	}
	return ""
}

func normalizeAdminBindUser(user string, domain string) string {
	user = strings.TrimSpace(user)
	if user == "" {
		return ""
	}
	if strings.ContainsAny(user, `@\\=`) {
		return user
	}
	return user + "@" + domain
}

func computeFQDN(hostname string, domain string) string {
	hostname = strings.TrimSuffix(strings.ToLower(hostname), ".")
	if strings.Contains(hostname, ".") {
		return hostname
	}
	return hostname + "." + domain
}

func newJoinResolver(appLogger *logging.Logger, routing *dcrouter.Owner, primaryDomain string) *dns.CachingResolver {
	return dns.NewResolverWithOptions(appLogger, dns.ResolverOptions{
		NegativeTTL:   joinVerifyTimeoutSec * time.Minute,
		FallbackWait:  joinVerifyPollSec * time.Millisecond,
		PrimaryDomain: primaryDomain,
		Topology:      routing.DNSProvider(primaryDomain),
	})
}
