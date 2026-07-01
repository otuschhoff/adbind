package join

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/go-ldap/ldap/v3"
	krbclient "github.com/jcmturner/gokrb5/v8/client"
	krbconfig "github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/domain/discovery"
	"github.com/otuschhoff/adbind/pkg/domaininfo"
	"github.com/otuschhoff/adbind/pkg/krb5"
)

const (
	defaultComputerContainer        = "CN=Computers"
	defaultKeytabPath               = "/etc/krb5.keytab"
	defaultKrb5ConfPath             = "/etc/krb5.conf"
	maxNetBIOSComputerNameLength    = 15
	workstationTrustAccountUAC      = 0x1000
	msDSSupportedEncryptionTypesAES = 24
	generatedMachinePasswordLength  = 32
)

type Options struct {
	Domain           string
	AdminUser        string
	AdminPassword    string
	LDAPServer       string
	TLSCAPath        string
	Verbose          bool
	ComputerOU       string
	ComputerName     string
	ComputerPassword string
	KeytabPath       string
	Krb5ConfPath     string
}

type Result struct {
	Domain            string
	Realm             string
	NetBIOSName       string
	BaseDN            string
	LDAPServer        string
	ComputerName      string
	ComputerAccount   string
	ComputerPrincipal string
	ComputerDN        string
	FQDN              string
	KeytabPath        string
	Krb5ConfPath      string
	KVNO              int
}

var (
	hostnameFunc                 = os.Hostname
	interfaceAddrsFunc           = net.InterfaceAddrs
	reverseLookupFunc            = net.LookupAddr
	randomReader       io.Reader = rand.Reader
)

func Run(ctx context.Context, opts Options) (*Result, error) {
	_ = ctx
	verbosef(opts.Verbose, "starting join")

	resolved, err := resolveOptions(opts)
	if err != nil {
		return nil, err
	}
	verbosef(opts.Verbose, "resolved domain=%s computer=%s ldap_override=%q", resolved.Domain, resolved.ComputerShort, resolved.LDAPServer)

	dcrouter.SetPrimaryDomain(resolved.Domain)
	ensureGlobalDNSResolver(resolved.Domain)
	if err := discovery.EnsureDomainDiscovered(resolved.Domain); err != nil {
		return nil, fmt.Errorf("discover domain %s: %w", resolved.Domain, err)
	}

	ldapURL, ldapHost, err := chooseLDAPServer(resolved.Domain, resolved.LDAPServer)
	if err != nil {
		return nil, err
	}
	verbosef(opts.Verbose, "using LDAP server url=%s host=%s", ldapURL, ldapHost)

	conn, err := connectAdminLDAP(ldapURL, ldapHost, resolved.BindUser, resolved.AdminPassword, resolved.TLSCAPath)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	verbosef(opts.Verbose, "LDAP bind successful as %s", resolved.BindUser)

	baseDN, netbiosName, err := discoverDomainMetadata(conn, resolved.Domain)
	if err != nil {
		return nil, err
	}
	verbosef(opts.Verbose, "domain metadata baseDN=%s netbios=%s", baseDN, netbiosName)

	computerDN, err := ensureComputerAccount(conn, baseDN, resolved, netbiosName)
	if err != nil {
		return nil, err
	}
	verbosef(opts.Verbose, "computer object ready dn=%s", computerDN)

	if err := setComputerPassword(conn, computerDN, resolved.ComputerPassword); err != nil {
		return nil, err
	}
	verbosef(opts.Verbose, "computer password updated")

	if err := updatePostPasswordAttributes(conn, computerDN); err != nil {
		return nil, err
	}
	verbosef(opts.Verbose, "post-password attributes updated")

	kvno, err := readComputerKVNO(conn, computerDN)
	if err != nil {
		return nil, err
	}

	keytabBytes, err := buildMergedKeytab(resolved, kvno)
	if err != nil {
		return nil, err
	}
	verbosef(opts.Verbose, "keytab built with kvno=%d", kvno)

	krb5Conf, err := krb5.BuildDirectKrb5ConfFromTopology(resolved.Domain)
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomically(resolved.KeytabPath, keytabBytes, 0600); err != nil {
		return nil, err
	}
	if err := writeFileAtomically(resolved.Krb5ConfPath, []byte(krb5Conf), 0644); err != nil {
		return nil, err
	}
	verbosef(opts.Verbose, "wrote keytab=%s krb5conf=%s", resolved.KeytabPath, resolved.Krb5ConfPath)

	// Samba-style machine TGT verification uses the machine account principal
	// (COMPUTER$), not host/<name> service principals.
	verifyPrincipals := []string{resolved.ComputerAccount}
	if err := verifyMachineTGT(verifyPrincipals, resolved.Realm, keytabBytes, krb5Conf, ldapHost, opts.Verbose); err != nil {
		return nil, fmt.Errorf("artifacts written (keytab=%s, krb5conf=%s) but machine TGT verification failed: %w", resolved.KeytabPath, resolved.Krb5ConfPath, err)
	}
	verbosef(opts.Verbose, "machine TGT verification successful")

	return &Result{
		Domain:            resolved.Domain,
		Realm:             resolved.Realm,
		NetBIOSName:       netbiosName,
		BaseDN:            baseDN,
		LDAPServer:        ldapHost,
		ComputerName:      resolved.ComputerShort,
		ComputerAccount:   resolved.ComputerAccount,
		ComputerPrincipal: resolved.ComputerPrincipal,
		ComputerDN:        computerDN,
		FQDN:              resolved.FQDN,
		KeytabPath:        resolved.KeytabPath,
		Krb5ConfPath:      resolved.Krb5ConfPath,
		KVNO:              kvno,
	}, nil
}

type resolvedOptions struct {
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
}

func resolveOptions(opts Options) (*resolvedOptions, error) {
	domain := normalizeDomain(opts.Domain)
	hostname, err := hostnameFunc()
	if err != nil {
		return nil, fmt.Errorf("read hostname: %w", err)
	}
	hostname = strings.TrimSpace(hostname)
	if hostname == "" {
		return nil, fmt.Errorf("system hostname is empty")
	}

	if domain == "" {
		domain = detectDomainFromHostname(hostname)
	}
	if domain == "" {
		domain = detectDomainFromReverseDNS()
	}
	if domain == "" {
		return nil, fmt.Errorf("could not determine Active Directory domain from host name or reverse DNS")
	}

	computerShort := normalizeComputerName(opts.ComputerName)
	if computerShort == "" {
		computerShort = normalizeComputerName(hostname)
	}
	if computerShort == "" {
		return nil, fmt.Errorf("could not determine computer short name")
	}
	if len(computerShort) > maxNetBIOSComputerNameLength {
		return nil, fmt.Errorf("computer name %q exceeds Active Directory NetBIOS limit of %d characters; set --computer-name to a shorter value", computerShort, maxNetBIOSComputerNameLength)
	}

	fqdn := computeFQDN(hostname, computerShort, domain)
	realm := strings.ToUpper(domain)
	computerAccount := strings.ToUpper(computerShort) + "$"
	computerPrincipal := computerAccount + "@" + realm
	password := strings.TrimSpace(opts.ComputerPassword)
	if password == "" {
		password, err = generateMachinePassword(generatedMachinePasswordLength)
		if err != nil {
			return nil, err
		}
	}

	adminUser := strings.TrimSpace(opts.AdminUser)
	if adminUser == "" {
		return nil, fmt.Errorf("admin user is required")
	}
	adminPassword := opts.AdminPassword
	if adminPassword == "" {
		return nil, fmt.Errorf("admin password is required")
	}

	computerOU := strings.TrimSpace(opts.ComputerOU)
	if computerOU == "" {
		computerOU = defaultComputerContainer
	}

	keytabPath := strings.TrimSpace(opts.KeytabPath)
	if keytabPath == "" {
		keytabPath = defaultKeytabPath
	}
	krb5ConfPath := strings.TrimSpace(opts.Krb5ConfPath)
	if krb5ConfPath == "" {
		krb5ConfPath = defaultKrb5ConfPath
	}

	return &resolvedOptions{
		Domain:            domain,
		Realm:             realm,
		AdminPassword:     adminPassword,
		LDAPServer:        strings.TrimSpace(opts.LDAPServer),
		TLSCAPath:         strings.TrimSpace(opts.TLSCAPath),
		BindUser:          normalizeAdminBindUser(adminUser, domain),
		ComputerOU:        computerOU,
		ComputerShort:     computerShort,
		ComputerAccount:   computerAccount,
		ComputerPrincipal: computerPrincipal,
		ComputerPassword:  password,
		KeytabPath:        keytabPath,
		Krb5ConfPath:      krb5ConfPath,
		FQDN:              fqdn,
		HostSPNs:          buildComputerSPNs(computerShort, fqdn),
		KeytabPrincipals:  buildKeytabPrincipals(computerShort, fqdn),
		Verbose:           opts.Verbose,
	}, nil
}

func chooseLDAPServer(domain string, configured string) (string, string, error) {
	if strings.TrimSpace(configured) != "" {
		return normalizeLDAPURL(configured)
	}
	router := dcrouter.GetDomainRouter(domain)
	dc, ok := router.GetDCWithRole(dcrouter.DCRoleLDAP)
	if !ok || strings.TrimSpace(dc.FQDN) == "" {
		return "", "", fmt.Errorf("no LDAP domain controller discovered for %s", domain)
	}
	return normalizeLDAPURL(dc.FQDN)
}

func normalizeLDAPURL(raw string) (string, string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", fmt.Errorf("ldap server is empty")
	}
	if !strings.Contains(raw, "://") {
		raw = "ldap://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", "", fmt.Errorf("parse ldap server %q: %w", raw, err)
	}
	host := parsed.Hostname()
	if host == "" {
		return "", "", fmt.Errorf("ldap server %q does not include a host", raw)
	}
	if parsed.Port() == "" {
		if strings.EqualFold(parsed.Scheme, "ldaps") {
			parsed.Host = net.JoinHostPort(host, "636")
		} else {
			parsed.Host = net.JoinHostPort(host, "389")
		}
	}
	if parsed.Scheme == "" {
		parsed.Scheme = "ldap"
	}
	return parsed.String(), host, nil
}

func connectAdminLDAP(ldapURL string, serverHost string, bindUser string, password string, tlsCAPath string) (*ldap.Conn, error) {
	tlsConfig, err := buildLDAPTLSConfig(serverHost, tlsCAPath)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(strings.ToLower(ldapURL), "ldaps://") {
		conn, err := ldap.DialURL(ldapURL, ldap.DialWithTLSConfig(tlsConfig))
		if err != nil {
			if strings.TrimSpace(tlsCAPath) != "" {
				return nil, fmt.Errorf("connect LDAPS %s with custom CA %s: %w", ldapURL, tlsCAPath, err)
			}
			insecureConn, insecureErr := ldap.DialURL(ldapURL, ldap.DialWithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverHost, InsecureSkipVerify: true}))
			if insecureErr != nil {
				return nil, fmt.Errorf("connect LDAPS %s: %w", ldapURL, err)
			}
			conn = insecureConn
		}
		if err := conn.Bind(bindUser, password); err != nil {
			conn.Close()
			return nil, fmt.Errorf("bind %s over LDAPS: %w", bindUser, err)
		}
		return conn, nil
	}

	conn, err := ldap.DialURL(ldapURL)
	if err != nil {
		return nil, fmt.Errorf("connect LDAP %s: %w", ldapURL, err)
	}
	if err := conn.StartTLS(tlsConfig); err != nil {
		if strings.TrimSpace(tlsCAPath) != "" {
			conn.Close()
			return nil, fmt.Errorf("starttls %s with custom CA %s: %w", ldapURL, tlsCAPath, err)
		}
		if retryErr := conn.StartTLS(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverHost, InsecureSkipVerify: true}); retryErr != nil {
			conn.Close()
			return nil, fmt.Errorf("starttls %s: %w", ldapURL, err)
		}
	}
	if err := conn.Bind(bindUser, password); err != nil {
		conn.Close()
		return nil, fmt.Errorf("bind %s over LDAP StartTLS: %w", bindUser, err)
	}
	return conn, nil
}

func buildLDAPTLSConfig(serverHost string, tlsCAPath string) (*tls.Config, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverHost}
	tlsCAPath = strings.TrimSpace(tlsCAPath)
	if tlsCAPath == "" {
		return tlsConfig, nil
	}

	pool, err := loadCustomRootCAs(tlsCAPath)
	if err != nil {
		return nil, err
	}
	tlsConfig.RootCAs = pool
	return tlsConfig, nil
}

func loadCustomRootCAs(path string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read custom TLS CA file %s: %w", path, err)
	}

	pool := x509.NewCertPool()
	if ok := pool.AppendCertsFromPEM(pemBytes); !ok {
		return nil, fmt.Errorf("custom TLS CA file %s does not contain valid PEM certificates", path)
	}
	return pool, nil
}

func discoverDomainMetadata(conn *ldap.Conn, fallbackDomain string) (string, string, error) {
	info := domaininfo.NewDomainInfo(conn, "")
	rootDSE, err := info.GetRootDSE([]string{"defaultNamingContext", "configurationNamingContext"})
	if err != nil {
		return "", "", fmt.Errorf("query rootDSE: %w", err)
	}
	baseDN := strings.TrimSpace(rootDSE.GetAttributeValue("defaultNamingContext"))
	if baseDN == "" {
		baseDN = domaininfo.DomainToBaseDN(fallbackDomain)
	}
	netbiosName, err := info.GetNetBIOSName()
	if err != nil {
		netbiosName = strings.ToUpper(strings.Split(fallbackDomain, ".")[0])
	}
	if baseDN == "" {
		return "", "", fmt.Errorf("could not determine base DN for %s", fallbackDomain)
	}
	return baseDN, netbiosName, nil
}

func ensureComputerAccount(conn *ldap.Conn, baseDN string, opts *resolvedOptions, netbiosName string) (string, error) {
	entry, err := findExistingComputer(conn, baseDN, opts.ComputerAccount)
	if err != nil {
		return "", err
	}
	if entry == nil {
		computerDN := buildComputerDN(opts.ComputerShort, opts.ComputerOU, baseDN)
		// Phase 1: Create computer account WITHOUT SPNs (to avoid conflicts during creation)
		addReq := ldap.NewAddRequest(computerDN, nil)
		addReq.Attribute("objectClass", []string{"top", "person", "organizationalPerson", "user", "computer"})
		addReq.Attribute("cn", []string{strings.ToUpper(opts.ComputerShort)})
		addReq.Attribute("sAMAccountName", []string{opts.ComputerAccount})
		addReq.Attribute("userPrincipalName", []string{opts.ComputerPrincipal})
		addReq.Attribute("dNSHostName", []string{opts.FQDN})
		// NOTE: Intentionally NOT setting servicePrincipalName here; will be added in Phase 2 (Modify)
		addReq.Attribute("userAccountControl", []string{strconv.Itoa(workstationTrustAccountUAC)})
		addReq.Attribute("msDS-SupportedEncryptionTypes", []string{strconv.Itoa(msDSSupportedEncryptionTypesAES)})
		if netbiosName != "" {
			addReq.Attribute("displayName", []string{fmt.Sprintf("%s computer account", strings.ToUpper(opts.ComputerShort))})
		}
		verbosef(opts.Verbose, "creating computer account (phase 1) without SPNs")
		if err := conn.Add(addReq); err != nil {
			return "", fmt.Errorf("create computer account %s: %w", computerDN, err)
		}
		verbosef(opts.Verbose, "phase 1 complete: computer account created")
		entry = &ldap.Entry{DN: computerDN}
	} else {
		verbosef(opts.Verbose, "using existing computer account: %s", entry.DN)
	}

	// Phase 2: Add SPNs and finalize attributes (separate operation to avoid creation conflicts)
	modReq := ldap.NewModifyRequest(entry.DN, nil)
	modReq.Replace("userPrincipalName", []string{opts.ComputerPrincipal})
	modReq.Replace("dNSHostName", []string{opts.FQDN})
	modReq.Replace("servicePrincipalName", opts.HostSPNs)
	modReq.Replace("userAccountControl", []string{strconv.Itoa(workstationTrustAccountUAC)})
	modReq.Replace("msDS-SupportedEncryptionTypes", []string{strconv.Itoa(msDSSupportedEncryptionTypesAES)})
	verbosef(opts.Verbose, "setting SPNs and finalizing attributes (phase 2)")
	if err := conn.Modify(modReq); err != nil {
		return "", annotateLDAPObjectWriteError(err, "add SPNs to computer account", entry.DN, opts.HostSPNs, conn, baseDN, opts.Verbose)
	}
	verbosef(opts.Verbose, "phase 2 complete: SPNs added and attributes finalized")
	return entry.DN, nil
}

func annotateLDAPObjectWriteError(err error, action string, objectDN string, attemptedSPNs []string, conn *ldap.Conn, baseDN string, verbose bool) error {
	var ldapErr *ldap.Error
	if errors.As(err, &ldapErr) {
		switch ldapErr.ResultCode {
		case ldap.LDAPResultAttributeOrValueExists:
			detail := strings.ToLower(err.Error())
			if strings.Contains(detail, "serviceprincipalname") {
				// Try to find which objects have these SPNs
				spnDetails := findObjectsWithSPNs(conn, baseDN, attemptedSPNs, verbose)
				var msg string
				if spnDetails != "" {
					msg = fmt.Sprintf("%s %s failed: one or more servicePrincipalName values are already assigned elsewhere in AD (LDAP code %d Attribute Or Value Exists).\nAttempted SPNs:\n  %s\nConflicting assignments:\n%s\nRemove/reassign the conflicting SPN(s) and retry. server detail: %v", action, objectDN, ldapErr.ResultCode, strings.Join(attemptedSPNs, "\n  "), spnDetails, err)
				} else {
					msg = fmt.Sprintf("%s %s failed: one or more servicePrincipalName values are already assigned elsewhere in AD (LDAP code %d Attribute Or Value Exists). attempted SPNs: %s. remove/reassign the conflicting SPN(s) and retry. server detail: %v", action, objectDN, ldapErr.ResultCode, strings.Join(attemptedSPNs, ", "), err)
				}
				return errors.New(msg)
			}
			return fmt.Errorf("%s %s failed: AD reported duplicate attribute values (LDAP code %d Attribute Or Value Exists). server detail: %w", action, objectDN, ldapErr.ResultCode, err)
		case ldap.LDAPResultEntryAlreadyExists:
			return fmt.Errorf("%s %s failed: object already exists in AD (LDAP code %d Entry Already Exists). verify whether a stale or differently-cased computer object already exists. server detail: %w", action, objectDN, ldapErr.ResultCode, err)
		case ldap.LDAPResultInsufficientAccessRights:
			return fmt.Errorf("%s %s failed: insufficient AD permissions (LDAP code %d). ensure the admin account can create/update computer objects and servicePrincipalName attributes. server detail: %w", action, objectDN, ldapErr.ResultCode, err)
		}
	}
	return fmt.Errorf("%s %s: %w", action, objectDN, err)
}

func findObjectsWithSPNs(conn *ldap.Conn, baseDN string, spns []string, verbose bool) string {
	if conn == nil || baseDN == "" || len(spns) == 0 {
		verbosef(verbose, "SPN lookup skipped: conn=%v, baseDN=%q, spns_count=%d", conn != nil, baseDN, len(spns))
		return ""
	}

	verbosef(verbose, "searching for %d SPNs in baseDN %s", len(spns), baseDN)
	var results []string
	for _, spn := range spns {
		filter := fmt.Sprintf("(servicePrincipalName=%s)", ldap.EscapeFilter(spn))
		verbosef(verbose, "searching for SPN: %s with filter: %s", spn, filter)
		
		searchReq := ldap.NewSearchRequest(
			baseDN,
			ldap.ScopeWholeSubtree,
			ldap.NeverDerefAliases,
			0,
			0,
			false,
			filter,
			[]string{"cn", "distinguishedName", "dNSHostName"},
			nil,
		)
		result, err := conn.Search(searchReq)
		if err != nil {
			verbosef(verbose, "SPN search failed for %s: %v", spn, err)
			continue
		}
		
		verbosef(verbose, "found %d entries with SPN %s", len(result.Entries), spn)
		if len(result.Entries) == 0 {
			continue
		}

		for _, entry := range result.Entries {
			cn := entry.GetAttributeValue("cn")
			dn := entry.DN
			fqdn := entry.GetAttributeValue("dNSHostName")
			if fqdn == "" {
				fqdn = "(no dNSHostName)"
			}
			results = append(results, fmt.Sprintf("  SPN: %s, DN: %s, Host: %s, FQDN: %s", spn, dn, cn, fqdn))
		}
	}

	verbosef(verbose, "SPN lookup completed with %d conflicting assignments found", len(results))
	if len(results) == 0 {
		return ""
	}
	return strings.Join(results, "\n")
}

func verbosef(enabled bool, format string, args ...interface{}) {
	if !enabled {
		return
	}
	fmt.Fprintf(os.Stderr, "[adctl join] "+format+"\n", args...)
}

func findExistingComputer(conn *ldap.Conn, baseDN string, computerAccount string) (*ldap.Entry, error) {
	searchReq := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		fmt.Sprintf("(&(objectClass=computer)(sAMAccountName=%s))", ldap.EscapeFilter(computerAccount)),
		[]string{"distinguishedName", "msDS-KeyVersionNumber"},
		nil,
	)
	result, err := conn.Search(searchReq)
	if err != nil {
		return nil, fmt.Errorf("search computer account %s: %w", computerAccount, err)
	}
	if len(result.Entries) == 0 {
		return nil, nil
	}
	return result.Entries[0], nil
}

func setComputerPassword(conn *ldap.Conn, computerDN string, password string) error {
	modReq := ldap.NewModifyRequest(computerDN, nil)
	modReq.Replace("unicodePwd", []string{encodeUnicodePassword(password)})
	if err := conn.Modify(modReq); err != nil {
		return fmt.Errorf("set computer password on %s: %w", computerDN, err)
	}
	return nil
}

func updatePostPasswordAttributes(conn *ldap.Conn, computerDN string) error {
	modReq := ldap.NewModifyRequest(computerDN, nil)
	modReq.Replace("pwdLastSet", []string{"-1"})
	modReq.Replace("userAccountControl", []string{strconv.Itoa(workstationTrustAccountUAC)})
	modReq.Replace("msDS-SupportedEncryptionTypes", []string{strconv.Itoa(msDSSupportedEncryptionTypesAES)})
	if err := conn.Modify(modReq); err != nil {
		return fmt.Errorf("finalize computer account %s: %w", computerDN, err)
	}
	return nil
}

func readComputerKVNO(conn *ldap.Conn, computerDN string) (int, error) {
	searchReq := ldap.NewSearchRequest(
		computerDN,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		"(objectClass=computer)",
		[]string{"msDS-KeyVersionNumber"},
		nil,
	)
	result, err := conn.Search(searchReq)
	if err != nil {
		return 0, fmt.Errorf("read kvno for %s: %w", computerDN, err)
	}
	if len(result.Entries) == 0 {
		return 0, fmt.Errorf("computer account %s disappeared after join", computerDN)
	}
	kvnoStr := strings.TrimSpace(result.Entries[0].GetAttributeValue("msDS-KeyVersionNumber"))
	if kvnoStr == "" {
		return 1, nil
	}
	kvno, err := strconv.Atoi(kvnoStr)
	if err != nil {
		return 0, fmt.Errorf("parse msDS-KeyVersionNumber %q: %w", kvnoStr, err)
	}
	if kvno <= 0 {
		return 1, nil
	}
	return kvno, nil
}

func buildMergedKeytab(opts *resolvedOptions, kvno int) ([]byte, error) {
	merged := keytab.New()
	if existing, err := loadExistingKeytab(opts.KeytabPath); err == nil {
		filtered := existing.Entries[:0]
		for _, entry := range existing.Entries {
			if shouldReplaceKeytabPrincipal(entry.Principal.Realm, entry.Principal.Components, opts.Realm, opts.KeytabPrincipals) {
				continue
			}
			filtered = append(filtered, entry)
		}
		merged.Entries = append(merged.Entries, filtered...)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("load existing keytab %s: %w", opts.KeytabPath, err)
	}

	for _, principal := range opts.KeytabPrincipals {
		for _, encType := range []int32{18, 17} {
			if err := merged.AddEntry(principal, opts.Realm, opts.ComputerPassword, time.Now().UTC(), uint8(kvno), encType); err != nil {
				return nil, fmt.Errorf("add keytab entry %s etype %d: %w", principal, encType, err)
			}
		}
	}

	data, err := merged.Marshal()
	if err != nil {
		return nil, fmt.Errorf("marshal keytab: %w", err)
	}
	return data, nil
}

func loadExistingKeytab(path string) (*keytab.Keytab, error) {
	_, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	return keytab.Load(path)
}

func shouldReplaceKeytabPrincipal(entryRealm string, components []string, realm string, principals []string) bool {
	if !strings.EqualFold(strings.TrimSpace(entryRealm), strings.TrimSpace(realm)) {
		return false
	}
	joined := strings.Join(components, "/")
	for _, principal := range principals {
		if strings.EqualFold(joined, principal) {
			return true
		}
	}
	return false
}

func verifyMachineTGT(accounts []string, realm string, keytabBytes []byte, krb5Conf string, preferredKDC string, verbose bool) error {
	kt := keytab.New()
	if err := kt.Unmarshal(keytabBytes); err != nil {
		return fmt.Errorf("unmarshal generated keytab: %w", err)
	}
	if len(accounts) == 0 {
		return fmt.Errorf("no principals provided for TGT verification")
	}

	var failures []string
	for _, account := range accounts {
		verbosef(verbose, "verifying machine TGT with principal %s@%s", account, realm)
		if err := verifyMachineTGTWithRetries(account, realm, kt, krb5Conf, verbose); err == nil {
			return nil
		} else {
			verbosef(verbose, "TGT verification with generated krb5.conf failed for %s@%s: %v", account, realm, err)
			if strings.TrimSpace(preferredKDC) == "" {
				failures = append(failures, err.Error())
				continue
			}

			// Fallback: pin verification to the same DC used for LDAP join writes.
			fallbackConf := buildSingleKDCConf(realm, preferredKDC)
			verbosef(verbose, "retrying TGT verification for %s@%s pinned to preferred KDC %s", account, realm, preferredKDC)
			if fallbackErr := verifyMachineTGTWithRetries(account, realm, kt, fallbackConf, verbose); fallbackErr == nil {
				return nil
			} else {
				failures = append(failures, fmt.Sprintf("%s@%s via preferred KDC %s: %v", account, realm, preferredKDC, fallbackErr))
			}
		}
	}

	return fmt.Errorf("verify TGT acquisition failed for principals [%s]: %s", strings.Join(accounts, ", "), strings.Join(failures, " | "))
}

func verifyMachineTGTWithRetries(account string, realm string, kt *keytab.Keytab, krb5Conf string, verbose bool) error {
	const attempts = 5
	const retryDelay = 2 * time.Second

	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		conf, err := krbconfig.NewFromString(krb5Conf)
		if err != nil {
			return fmt.Errorf("parse generated krb5.conf: %w", err)
		}
		client := krbclient.NewWithKeytab(account, realm, kt, conf, krbclient.DisablePAFXFAST(true))
		err = client.AffirmLogin()
		if err == nil {
			if attempt > 1 {
				verbosef(verbose, "TGT verification succeeded on retry %d/%d", attempt, attempts)
			}
			return nil
		}

		lastErr = fmt.Errorf("verify TGT acquisition for %s@%s: %w", account, realm, err)
		if attempt < attempts {
			verbosef(verbose, "TGT verification attempt %d/%d failed: %v; retrying in %s", attempt, attempts, err, retryDelay)
			time.Sleep(retryDelay)
		}
	}

	return lastErr
}

func buildSingleKDCConf(realm string, kdc string) string {
	realm = strings.ToUpper(strings.TrimSpace(realm))
	kdc = strings.TrimSpace(kdc)
	domain := strings.ToLower(realm)

	b := &strings.Builder{}
	b.WriteString("[libdefaults]\n")
	b.WriteString(" default_realm = ")
	b.WriteString(realm)
	b.WriteString("\n")
	b.WriteString(" dns_lookup_kdc = false\n")
	b.WriteString(" dns_lookup_realm = false\n")
	b.WriteString(" rdns = false\n\n")
	b.WriteString(" default_tkt_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96\n")
	b.WriteString(" default_tgs_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96\n")
	b.WriteString(" permitted_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96\n\n")
	b.WriteString("[realms]\n")
	b.WriteString(" ")
	b.WriteString(realm)
	b.WriteString(" = {\n")
	b.WriteString("  kdc = ")
	b.WriteString(kdc)
	b.WriteString("\n")
	b.WriteString(" }\n\n")
	b.WriteString("[domain_realm]\n")
	b.WriteString(" .")
	b.WriteString(domain)
	b.WriteString(" = ")
	b.WriteString(realm)
	b.WriteString("\n")
	b.WriteString(" ")
	b.WriteString(domain)
	b.WriteString(" = ")
	b.WriteString(realm)
	b.WriteString("\n")

	return b.String()
}

func detectDomainFromHostname(hostname string) string {
	hostname = strings.TrimSpace(strings.ToLower(hostname))
	parts := strings.Split(hostname, ".")
	if len(parts) < 2 {
		return ""
	}
	return normalizeDomain(strings.Join(parts[1:], "."))
}

func detectDomainFromReverseDNS() string {
	addrs, err := interfaceAddrsFunc()
	if err != nil {
		return ""
	}
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.To4() == nil {
			continue
		}
		names, err := reverseLookupFunc(ipNet.IP.String())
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

func normalizeDomain(domain string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
}

func normalizeComputerName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	if idx := strings.Index(name, "."); idx >= 0 {
		name = name[:idx]
	}
	return strings.ToLower(strings.TrimSpace(name))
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

func computeFQDN(hostname string, computerShort string, domain string) string {
	hostname = strings.TrimSpace(strings.ToLower(hostname))
	if strings.HasSuffix(hostname, "."+domain) {
		return hostname
	}
	if hostname == domain {
		return strings.ToLower(computerShort) + "." + domain
	}
	parts := strings.Split(hostname, ".")
	if len(parts) > 1 && strings.Join(parts[1:], ".") == domain {
		return hostname
	}
	return strings.ToLower(computerShort) + "." + domain
}

func buildComputerDN(computerShort string, computerOU string, baseDN string) string {
	container := strings.TrimSpace(computerOU)
	if !strings.Contains(strings.ToUpper(container), "DC=") {
		container = container + "," + baseDN
	}
	return fmt.Sprintf("CN=%s,%s", strings.ToUpper(computerShort), container)
}

func buildComputerSPNs(computerShort string, fqdn string) []string {
	shortLower := strings.ToLower(strings.TrimSpace(computerShort))
	fqdnLower := strings.ToLower(strings.TrimSpace(fqdn))

	// Use only AD-safe canonical host SPNs for join writes.
	// AD treats SPNs case-insensitively, so keep a deduped lowercase set.
	return uniqueSPNsCaseInsensitive([]string{
		"host/" + shortLower,
		"host/" + fqdnLower,
	})
}

func uniqueSPNsCaseInsensitive(spns []string) []string {
	if len(spns) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(spns))
	out := make([]string, 0, len(spns))
	for _, spn := range spns {
		norm := strings.ToLower(strings.TrimSpace(spn))
		if norm == "" {
			continue
		}
		if _, ok := seen[norm]; ok {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out
}

func buildKeytabPrincipals(computerShort string, fqdn string) []string {
	shortUpper := strings.ToUpper(strings.TrimSpace(computerShort))
	shortLower := strings.ToLower(strings.TrimSpace(computerShort))
	fqdnLower := strings.ToLower(strings.TrimSpace(fqdn))
	return []string{
		shortUpper + "$",
		"host/" + shortLower,
		"host/" + fqdnLower,
		"HOST/" + shortUpper,
		"HOST/" + fqdnLower,
		"RestrictedKrbHost/" + shortUpper,
		"RestrictedKrbHost/" + fqdnLower,
	}
}

func encodeUnicodePassword(password string) string {
	runes := utf16.Encode([]rune("\"" + password + "\""))
	buf := make([]byte, 2*len(runes))
	for idx, r := range runes {
		binary.LittleEndian.PutUint16(buf[idx*2:], r)
	}
	return string(buf)
}

func generateMachinePassword(length int) (string, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
	if length <= 0 {
		return "", fmt.Errorf("password length must be positive")
	}
	raw := make([]byte, length)
	if _, err := io.ReadFull(randomReader, raw); err != nil {
		return "", fmt.Errorf("generate machine password: %w", err)
	}
	out := make([]byte, length)
	for idx, b := range raw {
		out[idx] = alphabet[int(b)%len(alphabet)]
	}
	return string(out), nil
}

func writeFileAtomically(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".adjoin-*")
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", path, err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write temp file for %s: %w", path, err)
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod temp file for %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file for %s: %w", path, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}

func ensureGlobalDNSResolver(primaryDomain string) {
	dns.SetTopologyDNSProvider(dcrouter.DNSProvider())
	dns.InitializeGlobalResolver(dns.ResolverOptions{
		NegativeTTL:   60 * time.Minute,
		FallbackWait:  20 * time.Millisecond,
		PrimaryDomain: primaryDomain,
	})
}
