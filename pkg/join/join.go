// Package join implements Active Directory host join and machine credential ownership operations.
package join

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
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
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, joinOperationBudget)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start host join: %w", err)
	}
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
