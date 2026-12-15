// Package join implements Active Directory host join and machine credential ownership operations.
package join

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/internal/domainname"
	"github.com/otuschhoff/adbind/internal/serviceport"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/domaininfo"
	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/ldap/v3"
)

const (
	defaultComputerContainer        = "CN=Computers"
	defaultKeytabPath               = "/etc/krb5.keytab"
	defaultKrb5ConfPath             = "/etc/krb5.conf"
	workstationTrustAccountUAC      = 0x1000
	msDSSupportedEncryptionTypesAES = 24
	generatedMachinePasswordLength  = 32

	maxJoinArtifactBytes  = 4 << 20
	maxJoinHistoryEntries = 128
	modePrivateDir        = 0o700
	modePrivateFile       = 0o600
	modePublicFile        = 0o644
	joinUniqueSearchLimit = 2
	joinSearchTimeoutSec  = 5
	joinVerifyTimeoutSec  = 60
	joinVerifyPollSec     = 20
)

// Options contains administrator and target-file inputs for a host join.
type Options struct {
	// Routing is optional; a standalone join owns its discovery state.
	Routing          *dcrouter.Owner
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

// Result reports the directory identities and local artifacts created by a join.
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
	ObjectSID         string
	ObjectGUID        string
	IdentityPath      string
}

type joinOperationDependencies struct {
	discover    func(context.Context, string) error
	conf        func(string) (string, error)
	tgt         func(context.Context, *resolvedOptions, string, string) error
	identity    func(context.Context, *resolvedOptions, string, string, string, string) (*ldap.Entry, error)
	transaction func(context.Context, string, string, string, string) (*joinTransaction, error)
}

// Run joins a host using the supplied administrative credentials and publishes owned machine artifacts.
func Run(ctx context.Context, appLogger *logging.Logger, opts Options) (*Result, error) {
	if opts.Routing == nil {
		opts.Routing = dcrouter.NewOwner(appLogger)
	}
	opts.Routing.SetDCRouterDebug(opts.Verbose)
	kerberos := krb5.NewOwner(appLogger, krb5.RoutingTopology{Routing: opts.Routing})
	return runJoinOperation(ctx, appLogger, opts, joinOperationDependencies{
		nil, kerberos.BuildDirectKrb5ConfFromTopology,
		func(ctx context.Context, opts *resolvedOptions, candidate, kdc string) error {
			return verifyCandidateTGT(ctx, appLogger, opts, candidate, kdc)
		},
		func(ctx context.Context, opts *resolvedOptions, url, host, keytab, baseDN string) (*ldap.Entry, error) {
			return verifyProtectedComputerIdentity(ctx, appLogger, opts, url, host, keytab, baseDN)
		},
		beginJoinTransaction,
	})
}

func runJoinOperation(ctx context.Context, appLogger *logging.Logger, opts Options, dependencies joinOperationDependencies) (_ *Result, resultErr error) {
	ctx, cancel := context.WithTimeout(ctx, joinOperationBudget)
	defer cancel()
	resolved, identityPath, err := prepareJoinOptions(ctx, appLogger, opts)
	if err != nil {
		return nil, err
	}
	tx, err := dependencies.transaction(ctx, "join", resolved.ComputerPrincipal, resolved.KeytabPath, resolved.Krb5ConfPath)
	if err != nil {
		return nil, err
	}
	defer func() {
		resultErr = tx.failure(errors.Join(resultErr, tx.finish()))
	}()
	binding, err := keytabutil.ReadJoinIdentity(resolved.KeytabPath)
	if err != nil {
		return nil, fmt.Errorf("read existing join identity: %w", err)
	}
	verbosef(opts.Verbose, "resolved domain=%s computer=%s ldap_override=%q", resolved.Domain, resolved.ComputerShort, resolved.LDAPServer)

	ldapURL, ldapHost, err := discoverJoinServer(ctx, appLogger, resolved, dependencies)
	if err != nil {
		return nil, err
	}
	verbosef(opts.Verbose, "using LDAP server url=%s host=%s", ldapURL, ldapHost)
	tx.record.LDAPServer = ldapURL

	conn, err := connectAdminLDAPWithResolver(ctx, appLogger, ldapURL, ldapHost, resolved.BindUser, resolved.AdminPassword, resolved.TLSCAPath, resolved.resolver)
	if err != nil {
		return nil, err
	}
	defer closeDirectoryOnExit(ctx, conn, &resultErr)()
	directory := operationDirectory{ctx: ctx, conn: conn, tx: tx}
	verbosef(opts.Verbose, "LDAP bind successful as %s", resolved.BindUser)

	baseDN, netbiosName, existing, err := lookupJoinAccount(directory, resolved, binding, opts.Verbose)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		if proofErr := verifyExistingJoinAccount(ctx, tx, resolved, dependencies, ldapURL, ldapHost, baseDN, existing, &resultErr); proofErr != nil {
			return nil, proofErr
		}
	}
	if stageErr := stageProvisionalJoinArtifacts(tx, resolved, dependencies); stageErr != nil {
		return nil, stageErr
	}
	computerDN, kvno, err := provisionJoinAccount(directory, resolved, baseDN, netbiosName, opts.Verbose)
	if err != nil {
		return nil, err
	}
	target := joinTarget{ldapURL: ldapURL, ldapHost: ldapHost, baseDN: baseDN, netbiosName: netbiosName, computerDN: computerDN}
	return verifyAndPublishJoin(directory, resolved, dependencies, target, kvno, identityPath, opts.Verbose)
}

func verifyExistingJoinAccount(
	ctx context.Context,
	tx *joinTransaction,
	resolved *resolvedOptions,
	dependencies joinOperationDependencies,
	ldapURL, ldapHost, baseDN string,
	existing *ldap.Entry,
	resultErr *error,
) error {
	currentCandidate, stageErr := stageCurrentMachineKeytab(resolved.KeytabPath)
	if stageErr != nil {
		return stageErr
	}
	defer removeCandidate(currentCandidate, resultErr)
	identity, proofErr := dependencies.identity(ctx, resolved, ldapURL, ldapHost, currentCandidate, baseDN)
	return recordJoinAccountProof(tx, resolved, existing, identity, proofErr)
}

type joinTarget struct {
	ldapURL, ldapHost, baseDN, netbiosName, computerDN string
}

func verifyAndPublishJoin(
	directory operationDirectory,
	resolved *resolvedOptions,
	dependencies joinOperationDependencies,
	target joinTarget,
	kvno uint32,
	identityPath string,
	verbose bool,
) (*Result, error) {
	keytabBytes, err := buildMergedKeytab(resolved, int(kvno))
	if err != nil {
		return nil, err
	}
	defer clear(keytabBytes)
	if stageErr := stageConfirmedJoinKeytab(directory.tx, keytabBytes, kvno, verbose); stageErr != nil {
		return nil, stageErr
	}
	joinedBinding, err := verifyJoinCandidate(directory, resolved, dependencies, target, kvno, verbose)
	if err != nil {
		return nil, err
	}
	if err := publishJoinArtifacts(directory.ctx, directory.tx, resolved, identityPath); err != nil {
		return nil, err
	}
	return &Result{
		Domain:            resolved.Domain,
		Realm:             resolved.Realm,
		NetBIOSName:       target.netbiosName,
		BaseDN:            target.baseDN,
		LDAPServer:        target.ldapHost,
		ComputerName:      resolved.ComputerShort,
		ComputerAccount:   resolved.ComputerAccount,
		ComputerPrincipal: resolved.ComputerPrincipal,
		ComputerDN:        target.computerDN,
		FQDN:              resolved.FQDN,
		KeytabPath:        resolved.KeytabPath,
		Krb5ConfPath:      resolved.Krb5ConfPath,
		KVNO:              int(kvno),
		ObjectSID:         joinedBinding.ObjectSID,
		ObjectGUID:        joinedBinding.ObjectGUID,
		IdentityPath:      identityPath,
	}, nil
}

func prepareJoinOptions(ctx context.Context, appLogger *logging.Logger, opts Options) (*resolvedOptions, string, error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, "", fmt.Errorf("start domain join: %w", ctxErr)
	}
	verbosef(opts.Verbose, "starting join")

	resolved, err := resolveOptionsContext(ctx, appLogger, opts, os.Hostname)
	if err != nil {
		return nil, "", err
	}
	if os.Geteuid() != 0 {
		return nil, "", errors.New("host join requires root to publish controlled selected-account ownership metadata")
	}
	identityPath, err := filepath.Abs(keytabutil.JoinIdentityPath(resolved.KeytabPath))
	if err != nil {
		return nil, "", fmt.Errorf("resolve join identity path: %w", err)
	}
	if parentErr := netutil.ValidateRootControlledParents(identityPath); parentErr != nil {
		return nil, "", fmt.Errorf("join ownership path: %w", parentErr)
	}
	for _, path := range []string{resolved.KeytabPath, resolved.Krb5ConfPath} {
		absolute, absErr := filepath.Abs(path)
		if absErr != nil {
			return nil, "", fmt.Errorf("resolve join artifact path: %w", absErr)
		}
		if parentErr := netutil.ValidateRootControlledParents(absolute); parentErr != nil {
			return nil, "", fmt.Errorf("check join artifact parents: %w", parentErr)
		}
	}
	return resolved, identityPath, nil
}

func discoverJoinServer(ctx context.Context, appLogger *logging.Logger, resolved *resolvedOptions, dependencies joinOperationDependencies) (string, string, error) {
	resolved.routing.SetPrimaryDomain(resolved.Domain)
	if resolved.resolver == nil {
		resolved.resolver = newJoinResolver(appLogger, resolved.routing, resolved.Domain)
	}
	discover := dependencies.discover
	if discover == nil {
		discover = func(ctx context.Context, domain string) error {
			return resolved.routing.DiscoverDomainContext(ctx, domain, resolved.resolver)
		}
	}
	if discoverErr := discover(ctx, resolved.Domain); discoverErr != nil {
		return "", "", fmt.Errorf("discover domain %s: %w", resolved.Domain, discoverErr)
	}
	return chooseLDAPServer(resolved.routing, resolved.Domain, resolved.LDAPServer)
}

func lookupJoinAccount(directory operationDirectory, resolved *resolvedOptions, binding *keytabutil.JoinIdentity, verbose bool) (string, string, *ldap.Entry, error) {
	baseDN, netbiosName, err := discoverDomainMetadata(directory, resolved.Domain)
	if err != nil {
		return "", "", nil, err
	}
	verbosef(verbose, "domain metadata baseDN=%s netbios=%s", baseDN, netbiosName)

	existing, _, err := findExistingComputer(directory, baseDN, resolved.ComputerAccount)
	if err != nil {
		return "", "", nil, err
	}
	if existing != nil && binding != nil && strings.EqualFold(binding.Principal, resolved.ComputerPrincipal) {
		sid, guid, identityErr := computerIdentityValues(existing)
		if identityErr != nil || sid != binding.ObjectSID || !strings.EqualFold(guid, binding.ObjectGUID) {
			return "", "", nil, errors.New("existing account differs from durable join ownership; refuse reset")
		}
	}
	return baseDN, netbiosName, existing, nil
}

func recordJoinAccountProof(tx *joinTransaction, resolved *resolvedOptions, existing, identity *ldap.Entry, proofErr error) error {
	if err := checkExistingComputerProof(existing, identity, proofErr); err != nil {
		return err
	}
	resolved.ownedObject = identity
	tx.record.ObjectDN = identity.DN
	var err error
	tx.record.ObjectSID, tx.record.ObjectGUID, err = computerIdentityValues(identity)
	if err != nil {
		return err
	}
	resolved.HostSPNs = mergeOwnedSPNs(existing.GetAttributeValues("servicePrincipalName"), resolved.HostSPNs)
	resolved.KeytabPrincipals = uniqueKeytabPrincipals(append(resolved.KeytabPrincipals, existing.GetAttributeValues("servicePrincipalName")...))
	return nil
}

func stageProvisionalJoinArtifacts(tx *joinTransaction, resolved *resolvedOptions, dependencies joinOperationDependencies) error {
	// The keys are recoverable before reset; KVNO 1 is an explicitly provisional
	// staging value, never authoritative readback or an active publication.
	provisional, err := buildMergedKeytab(resolved, 1)
	if err != nil {
		return err
	}
	err = tx.stage("candidate.keytab", provisional)
	clear(provisional)
	if err != nil {
		return err
	}
	krb5Conf, err := dependencies.conf(resolved.Domain)
	if err != nil {
		return err
	}
	return tx.stage("candidate.krb5.conf", []byte(krb5Conf))
}

func provisionJoinAccount(directory operationDirectory, resolved *resolvedOptions, baseDN, netbiosName string, verbose bool) (string, uint32, error) {
	tx := directory.tx
	computerDN, err := ensureComputerAccount(directory, baseDN, resolved, netbiosName)
	if err != nil {
		return "", 0, err
	}
	verbosef(verbose, "computer object ready dn=%s", computerDN)

	objectSID, objectGUID, err := computerIdentityValues(resolved.ownedObject)
	if err != nil {
		return "", 0, err
	}
	tx.record.ObjectDN, tx.record.ObjectSID, tx.record.ObjectGUID = computerDN, objectSID, objectGUID
	if saveErr := tx.save("account_confirmed"); saveErr != nil {
		return "", 0, saveErr
	}
	target := "<GUID=" + objectGUID + ">"
	if setComputerPasswordErr := setComputerPassword(directory, target, resolved.ComputerPassword); setComputerPasswordErr != nil {
		return "", 0, setComputerPasswordErr
	}
	verbosef(verbose, "computer password updated")

	if updatePostPasswordAttributesErr := updatePostPasswordAttributes(directory, target); updatePostPasswordAttributesErr != nil {
		return "", 0, updatePostPasswordAttributesErr
	}
	verbosef(verbose, "post-password attributes updated")

	kvno, err := readComputerKVNO(directory, target)
	if err != nil {
		return "", 0, err
	}
	return computerDN, kvno, nil
}

func stageConfirmedJoinKeytab(tx *joinTransaction, keytabBytes []byte, kvno uint32, verbose bool) error {
	if stageKeytabErr := tx.stage("candidate.keytab", keytabBytes); stageKeytabErr != nil {
		return stageKeytabErr
	}
	tx.record.KVNO, tx.record.KVNOConfirmed = kvno, true
	if saveKVNOErr := tx.save("kvno_confirmed"); saveKVNOErr != nil {
		return saveKVNOErr
	}
	verbosef(verbose, "keytab built with kvno=%d", kvno)
	return nil
}

func verifyJoinCandidate(directory operationDirectory, resolved *resolvedOptions, dependencies joinOperationDependencies, target joinTarget, kvno uint32, verbose bool) (keytabutil.JoinIdentity, error) {
	ctx, tx := directory.ctx, directory.tx
	if saveTGTVerificationErr := tx.save("verifying_tgt"); saveTGTVerificationErr != nil {
		return keytabutil.JoinIdentity{}, saveTGTVerificationErr
	}
	candidate := filepath.Join(tx.dir, "candidate.keytab")
	if tgtErr := dependencies.tgt(ctx, resolved, candidate, target.ldapHost); tgtErr != nil {
		return keytabutil.JoinIdentity{}, tgtErr
	}
	verbosef(verbose, "machine TGT verification successful")

	if saveIdentityVerificationErr := tx.save("verifying_identity"); saveIdentityVerificationErr != nil {
		return keytabutil.JoinIdentity{}, saveIdentityVerificationErr
	}
	identity, err := dependencies.identity(ctx, resolved, target.ldapURL, target.ldapHost, candidate, target.baseDN)
	if err != nil {
		return keytabutil.JoinIdentity{}, fmt.Errorf("AD password updated, active artifacts not published; protected candidate identity verification failed: %w", err)
	}
	adminIdentity, found, err := findExistingComputer(directory, target.baseDN, resolved.ComputerAccount)
	if err != nil {
		return keytabutil.JoinIdentity{}, err
	}
	if !found || adminIdentity == nil || !sameDistinguishedName(adminIdentity.DN, target.computerDN) {
		return keytabutil.JoinIdentity{}, errors.New("computer object changed during join; refuse publication")
	}
	if sameComputerIdentityErr := sameComputerIdentity(adminIdentity, identity); sameComputerIdentityErr != nil {
		return keytabutil.JoinIdentity{}, sameComputerIdentityErr
	}
	sid, guid, err := computerIdentityValues(identity)
	if err != nil {
		return keytabutil.JoinIdentity{}, err
	}
	joinedBinding := keytabutil.JoinIdentity{
		Version: 1, Domain: resolved.Domain, Principal: resolved.ComputerPrincipal,
		ObjectDN: identity.DN, ObjectSID: sid, ObjectGUID: guid, FQDN: resolved.FQDN, KVNO: kvno,
	}
	if validateErr := joinedBinding.Validate(); validateErr != nil {
		return keytabutil.JoinIdentity{}, fmt.Errorf("validate joined identity: %w", validateErr)
	}
	identityBody, err := json.MarshalIndent(joinedBinding, "", "  ")
	if err != nil {
		return keytabutil.JoinIdentity{}, fmt.Errorf("encode joined identity: %w", err)
	}
	if err := tx.stage("candidate.identity.json", identityBody); err != nil {
		return keytabutil.JoinIdentity{}, err
	}
	if err := tx.save("candidate_verified"); err != nil {
		return keytabutil.JoinIdentity{}, err
	}
	return joinedBinding, nil
}

func publishJoinArtifacts(ctx context.Context, tx *joinTransaction, resolved *resolvedOptions, identityPath string) error {
	for _, artifact := range []struct {
		path, candidate, stage string
		mode                   os.FileMode
	}{
		{resolved.KeytabPath, "candidate.keytab", "keytab", 0o600},
		{resolved.Krb5ConfPath, "candidate.krb5.conf", "krb5_conf", 0o644},
		{identityPath, "candidate.identity.json", "identity", 0o644},
	} {
		if err := tx.publish(ctx, artifact.path, artifact.candidate, artifact.stage, artifact.mode); err != nil {
			return err
		}
	}
	return tx.commit(ctx)
}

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

func ensureComputerAccount(conn computerDirectory, baseDN string, opts *resolvedOptions, netbiosName string) (string, error) {
	entry, _, err := findExistingComputer(conn, baseDN, opts.ComputerAccount)
	if err != nil {
		return "", err
	}
	computerDN, err := validatedComputerDN(opts.ComputerShort, opts.ComputerOU, baseDN)
	if err != nil {
		return "", err
	}
	if entry != nil {
		if opts.ownedObject == nil {
			return "", errors.New("existing account requires verified machine-key ownership before any modification")
		}
		if identityErr := sameComputerIdentity(entry, opts.ownedObject); identityErr != nil {
			return "", identityErr
		}
	}
	if spnErr := refuseForeignSPNs(conn, baseDN, entry, opts.HostSPNs); spnErr != nil {
		return "", spnErr
	}
	if entry == nil {
		entry, err = createComputerAccount(conn, opts, baseDN, netbiosName, computerDN)
		if err != nil {
			return "", err
		}
	} else {
		verbosef(opts.Verbose, "using existing computer account: %s", entry.DN)
	}
	if err := finalizeComputerAccount(conn, opts, baseDN, entry); err != nil {
		return "", err
	}
	opts.ownedObject = entry
	verbosef(opts.Verbose, "phase 2 complete: SPNs added and attributes finalized")
	return entry.DN, nil
}

// Phase 2 adds SPNs and finalizes attributes in a separate operation to avoid creation conflicts.
func finalizeComputerAccount(conn computerDirectory, opts *resolvedOptions, baseDN string, entry *ldap.Entry) error {
	_, guid, err := computerIdentityValues(entry)
	if err != nil {
		return err
	}
	modReq := ldap.NewModifyRequest("<GUID="+guid+">", nil)
	modReq.Replace("userPrincipalName", []string{opts.ComputerPrincipal})
	modReq.Replace("dNSHostName", []string{opts.FQDN})
	mergedSPNs := mergeOwnedSPNs(entry.GetAttributeValues("servicePrincipalName"), opts.HostSPNs)
	var missingSPNs []string
	for _, spn := range mergedSPNs {
		present := false
		for _, existing := range entry.GetAttributeValues("servicePrincipalName") {
			present = present || strings.EqualFold(existing, spn)
		}
		if !present {
			missingSPNs = append(missingSPNs, spn)
		}
	}
	if len(missingSPNs) != 0 {
		modReq.Add("servicePrincipalName", missingSPNs)
	}
	uac := workstationTrustAccountUAC
	if value := entry.GetAttributeValue(schema.AttrUserAccountControl); value != "" {
		current, err := strconv.Atoi(value)
		if err != nil || current&workstationTrustAccountUAC == 0 {
			return errors.New("existing object is not a valid workstation trust account")
		}
		uac |= current
	}
	modReq.Replace(schema.AttrUserAccountControl, []string{strconv.Itoa(uac)})
	modReq.Replace("msDS-SupportedEncryptionTypes", []string{strconv.Itoa(msDSSupportedEncryptionTypesAES)})
	verbosef(opts.Verbose, "setting SPNs and finalizing attributes (phase 2)")
	if err := conn.Modify(modReq); err != nil {
		return annotateLDAPObjectWriteError(err, "add SPNs to computer account", entry.DN, opts.HostSPNs, conn, baseDN, opts.Verbose)
	}
	return nil
}

func createComputerAccount(conn computerDirectory, opts *resolvedOptions, baseDN, netbiosName, computerDN string) (*ldap.Entry, error) {
	var token [16]byte
	if _, err := io.ReadFull(rand.Reader, token[:]); err != nil {
		return nil, fmt.Errorf("generate new-object ownership marker: %w", err)
	}
	marker := fmt.Sprintf("adbind-join:%x", token)
	// Phase 1 creates the account without SPNs; phase 2 adds them.
	addReq := ldap.NewAddRequest(computerDN, nil)
	addReq.Attribute("objectClass", []string{"top", "person", "organizationalPerson", "user", "computer"})
	addReq.Attribute("cn", []string{strings.ToUpper(opts.ComputerShort)})
	addReq.Attribute(schema.AttrSAMAccountName, []string{opts.ComputerAccount})
	addReq.Attribute("userPrincipalName", []string{opts.ComputerPrincipal})
	addReq.Attribute("dNSHostName", []string{opts.FQDN})
	addReq.Attribute("description", []string{marker})
	addReq.Attribute(schema.AttrUserAccountControl, []string{strconv.Itoa(workstationTrustAccountUAC)})
	addReq.Attribute("msDS-SupportedEncryptionTypes", []string{strconv.Itoa(msDSSupportedEncryptionTypesAES)})
	if netbiosName != "" {
		addReq.Attribute("displayName", []string{strings.ToUpper(opts.ComputerShort) + " computer account"})
	}
	verbosef(opts.Verbose, "creating computer account (phase 1) without SPNs")
	if err := conn.Add(addReq); err != nil {
		return nil, fmt.Errorf("create computer account %s: %w", computerDN, err)
	}
	verbosef(opts.Verbose, "phase 1 complete: computer account created")
	entry, _, err := findExistingComputer(conn, baseDN, opts.ComputerAccount)
	if err != nil {
		return nil, err
	}
	if entry == nil || !sameDistinguishedName(entry.DN, computerDN) {
		return nil, errors.New("new computer readback did not uniquely identify the created object")
	}
	if len(entry.GetAttributeValues("description")) != 1 || entry.GetAttributeValue("description") != marker {
		return nil, errors.New("new computer readback did not confirm this join's ownership marker")
	}
	if _, _, err := computerIdentityValues(entry); err != nil {
		return nil, err
	}
	return entry, nil
}

func annotateLDAPObjectWriteError(err error, action string, objectDN string, attemptedSPNs []string, conn computerDirectory, baseDN string, verbose bool) error {
	ldapErr, ok := errors.AsType[*ldap.Error](err)
	if !ok {
		return fmt.Errorf("%s %s: %w", action, objectDN, err)
	}
	switch ldapErr.ResultCode {
	case ldap.LDAPResultAttributeOrValueExists:
		if !strings.Contains(strings.ToLower(err.Error()), "serviceprincipalname") {
			return fmt.Errorf("%s %s failed: AD reported duplicate attribute values (LDAP code %d Attribute Or Value Exists). server detail: %w", action, objectDN, ldapErr.ResultCode, err)
		}
		spnDetails := findObjectsWithSPNs(conn, baseDN, attemptedSPNs, verbose)
		if spnDetails != "" {
			msg := fmt.Sprintf("%s %s failed: one or more servicePrincipalName values are already assigned elsewhere in AD (LDAP code %d Attribute Or Value Exists).\nAttempted SPNs:\n  %s\nConflicting assignments:\n%s\nRemove/reassign the conflicting SPN(s) and retry. server detail: %v", action, objectDN, ldapErr.ResultCode, strings.Join(attemptedSPNs, "\n  "), spnDetails, err)
			return errors.New(msg)
		}
		msg := fmt.Sprintf("%s %s failed: one or more servicePrincipalName values are already assigned elsewhere in AD (LDAP code %d Attribute Or Value Exists). attempted SPNs: %s. remove/reassign the conflicting SPN(s) and retry. server detail: %v", action, objectDN, ldapErr.ResultCode, strings.Join(attemptedSPNs, ", "), err)
		return errors.New(msg)
	case ldap.LDAPResultEntryAlreadyExists:
		return fmt.Errorf("%s %s failed: object already exists in AD (LDAP code %d Entry Already Exists). verify whether a stale or differently-cased computer object already exists. server detail: %w", action, objectDN, ldapErr.ResultCode, err)
	case ldap.LDAPResultInsufficientAccessRights:
		return fmt.Errorf("%s %s failed: insufficient AD permissions (LDAP code %d). ensure the admin account can create/update computer objects and servicePrincipalName attributes. server detail: %w", action, objectDN, ldapErr.ResultCode, err)
	default:
		return fmt.Errorf("%s %s: %w", action, objectDN, err)
	}
}

func findObjectsWithSPNs(conn computerDirectory, baseDN string, spns []string, verbose bool) string {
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

func verbosef(enabled bool, format string, args ...any) {
	if !enabled {
		return
	}
	fmt.Fprintf(os.Stderr, "[adctl join] "+format+"\n", args...)
}

func findExistingComputer(conn computerDirectory, baseDN string, computerAccount string) (*ldap.Entry, bool, error) {
	searchReq := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		joinUniqueSearchLimit,
		joinSearchTimeoutSec,
		false,
		fmt.Sprintf("(sAMAccountName=%s)", ldap.EscapeFilter(computerAccount)),
		computerIdentityAttributes(),
		domainOnlyControls(),
	)
	result, err := conn.Search(searchReq)
	if err != nil {
		return nil, false, fmt.Errorf("search computer account %s: %w", computerAccount, err)
	}
	if result == nil {
		return nil, false, errors.New("computer lookup returned no complete LDAP result")
	}
	if len(result.Entries) != 1 || len(result.Referrals) != 0 {
		if len(result.Entries) == 0 && len(result.Referrals) == 0 {
			return nil, false, nil
		}
		return nil, false, errors.New("computer account lookup is ambiguous or referred; refuse modification")
	}
	if err := validateComputerObject(result.Entries[0], computerAccount); err != nil {
		return nil, false, err
	}
	return result.Entries[0], true, nil
}

func setComputerPassword(conn computerDirectory, computerDN string, password string) error {
	modReq := ldap.NewModifyRequest(computerDN, nil)
	modReq.Replace("unicodePwd", []string{encodeUnicodePassword(password)})
	if err := conn.Modify(modReq); err != nil {
		return fmt.Errorf("set computer password on %s: %w", computerDN, err)
	}
	return nil
}

func updatePostPasswordAttributes(conn computerDirectory, computerDN string) error {
	modReq := ldap.NewModifyRequest(computerDN, nil)
	modReq.Replace("pwdLastSet", []string{"-1"})
	modReq.Replace("msDS-SupportedEncryptionTypes", []string{strconv.Itoa(msDSSupportedEncryptionTypesAES)})
	if err := conn.Modify(modReq); err != nil {
		return fmt.Errorf("finalize computer account %s: %w", computerDN, err)
	}
	return nil
}

func readComputerKVNO(conn computerDirectory, computerDN string) (uint32, error) {
	searchReq := ldap.NewSearchRequest(
		computerDN,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		joinUniqueSearchLimit,
		joinSearchTimeoutSec,
		false,
		"(objectClass=computer)",
		[]string{"msDS-KeyVersionNumber"},
		nil,
	)
	result, err := conn.Search(searchReq)
	if err != nil {
		return 0, fmt.Errorf("read kvno for %s: %w", computerDN, err)
	}
	if result == nil || len(result.Entries) != 1 || len(result.Referrals) != 0 || result.Entries[0] == nil {
		return 0, fmt.Errorf("computer account %s disappeared after join", computerDN)
	}
	if len(result.Entries[0].GetAttributeValues("msDS-KeyVersionNumber")) != 1 {
		return 0, errors.New("msDS-KeyVersionNumber requires one authoritative value")
	}
	kvnoStr := strings.TrimSpace(result.Entries[0].GetAttributeValue("msDS-KeyVersionNumber"))
	if kvnoStr == "" {
		return 0, errors.New("msDS-KeyVersionNumber is missing; refuse assumed KVNO")
	}
	kvno, err := strconv.Atoi(kvnoStr)
	if err != nil {
		return 0, fmt.Errorf("parse msDS-KeyVersionNumber %q: %w", kvnoStr, err)
	}
	if kvno <= 0 || uint64(kvno) > uint64(^uint32(0)) {
		return 0, errors.New("msDS-KeyVersionNumber must be a positive 32-bit value")
	}
	return uint32(kvno), nil
}

func buildMergedKeytab(opts *resolvedOptions, kvno int) ([]byte, error) {
	if kvno <= 0 || uint64(kvno) > uint64(^uint32(0)) || validateHostname(opts.FQDN) != nil || opts.FQDN == "" {
		return nil, errors.New("key derivation requires the actual host FQDN and positive 32-bit KVNO")
	}
	merged := keytab.New()
	if existing, err := loadExistingKeytab(opts.KeytabPath); err == nil {
		copyUnreplacedKeytabEntries(merged, existing, opts.Realm, opts.KeytabPrincipals)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("load existing keytab %s: %w", opts.KeytabPath, err)
	}

	for _, principal := range opts.KeytabPrincipals {
		for _, encType := range []int32{18, 17} {
			salt := strings.ToUpper(opts.Realm) + "host" + strings.ToLower(opts.FQDN)
			if err := merged.AddEntryWithSalt(principal, opts.Realm, opts.ComputerPassword, salt, "", time.Now().UTC(), uint32(kvno), encType); err != nil {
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

func copyUnreplacedKeytabEntries(merged, existing *keytab.Keytab, realm string, principals []string) {
	for _, entry := range existing.Entries {
		if !shouldReplaceKeytabPrincipal(entry.Principal.Realm, entry.Principal.Components, realm, principals) {
			merged.Entries = append(merged.Entries, entry)
		}
	}
}

func loadExistingKeytab(path string) (*keytab.Keytab, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve existing keytab path: %w", err)
	}
	read := netutil.ReadPrivateFile
	if os.Geteuid() == 0 {
		if _, lstatErr := os.Lstat(path); lstatErr != nil {
			return nil, fmt.Errorf("inspect existing keytab: %w", lstatErr)
		}
		read = netutil.ReadRootPrivateFile
	}
	body, err := read(path, maxJoinArtifactBytes)
	if err != nil {
		return nil, err
	}
	defer clear(body)
	kt := keytab.New()
	if err := kt.Unmarshal(body); err != nil {
		return nil, fmt.Errorf("decode existing keytab: %w", err)
	}
	return kt, nil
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

func buildComputerSPNs(_ string, fqdn string) []string {
	fqdnLower := strings.ToLower(strings.TrimSpace(fqdn))
	shortLower, _, _ := strings.Cut(fqdnLower, ".")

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
	accountUpper := strings.ToUpper(strings.TrimSpace(computerShort))
	fqdnLower := strings.ToLower(strings.TrimSpace(fqdn))
	shortLower, _, _ := strings.Cut(fqdnLower, ".")
	shortUpper := strings.ToUpper(shortLower)
	return []string{
		accountUpper + "$",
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

func generateMachinePassword(random io.Reader, length int) (string, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
	if length <= 0 {
		return "", errors.New("password length must be positive")
	}
	raw := make([]byte, length)
	defer clear(raw)
	for index := range raw {
		for {
			var sample [1]byte
			if _, err := io.ReadFull(random, sample[:]); err != nil {
				return "", fmt.Errorf("generate machine password: %w", err)
			}
			if int(sample[0]) < 256-256%len(alphabet) {
				raw[index] = alphabet[int(sample[0])%len(alphabet)]
				break
			}
		}
	}
	return string(raw), nil
}

func writeFileAtomically(path string, data []byte, mode os.FileMode) (retErr error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".adjoin-*")
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", path, err)
	}
	tmpPath := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			removeErr := os.Remove(tmpPath)
			retErr = errors.Join(retErr, removeErr)
		}
	}()
	if err := preserveArtifactOwner(tmp, path); err != nil {
		return errors.Join(fmt.Errorf("preserve artifact owner for %s: %w", path, err), tmp.Close())
	}
	if _, err := tmp.Write(data); err != nil {
		return errors.Join(fmt.Errorf("write temp file for %s: %w", path, err), tmp.Close())
	}
	if err := tmp.Chmod(mode); err != nil {
		return errors.Join(fmt.Errorf("chmod temp file for %s: %w", path, err), tmp.Close())
	}
	if err := tmp.Sync(); err != nil {
		return errors.Join(fmt.Errorf("sync candidate for %s: %w", path, err), tmp.Close())
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file for %s: %w", path, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	renamed = true
	return syncJoinDirectory(dir)
}

func newJoinResolver(appLogger *logging.Logger, routing *dcrouter.Owner, primaryDomain string) *dns.CachingResolver {
	return dns.NewResolverWithOptions(appLogger, dns.ResolverOptions{
		NegativeTTL:   joinVerifyTimeoutSec * time.Minute,
		FallbackWait:  joinVerifyPollSec * time.Millisecond,
		PrimaryDomain: primaryDomain,
		Topology:      routing.DNSProvider(primaryDomain),
	})
}
