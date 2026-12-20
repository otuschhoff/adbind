package join

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/otuschhoff/adbind/internal/domainname"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/ldap/v3"
)

const defaultConfigPath = "config.yaml"

// AddSPNOptions configures publication of an additional service principal name.
type AddSPNOptions struct {
	SPN           string
	ConfigPath    string
	AdminUser     string
	AdminPassword string
	LDAPServer    string
	KeytabPath    string
}

// AddSPNResult reports the directory and keytab effects of an added service principal.
type AddSPNResult struct {
	SPN               string
	ComputerAccount   string
	ComputerPrincipal string
	ComputerDN        string
	Domain            string
	Realm             string
	LDAPServer        string
	KeytabPath        string
	AddedToAD         bool
	AddedToKeytab     bool
}

// ListSPNOptions selects the joined-host configuration, keytab, LDAP server,
// and which SPN sources to inspect. When both CheckAD and CheckKeytab are
// false, ListSPNs checks both the AD computer object and the local keytab.
type ListSPNOptions struct {
	ConfigPath  string
	KeytabPath  string
	LDAPServer  string
	CheckAD     bool
	CheckKeytab bool
}

// ListSPNResult contains the machine SPNs found in the local keytab and/or
// the Active Directory computer object.
type ListSPNResult struct {
	CheckedAD         bool
	CheckedKeytab     bool
	KeytabPath        string
	SPNs              []string
	ComputerPrincipal string
	ComputerDN        string
	LDAPServer        string
	ADSPNs            []string
}

// DeleteSPNOptions configures removal of a service principal from AD and the local keytab.
type DeleteSPNOptions struct {
	SPN           string
	ConfigPath    string
	AdminUser     string
	AdminPassword string
	LDAPServer    string
	KeytabPath    string
}

// DeleteSPNResult reports the directory and keytab effects of a removed service principal.
type DeleteSPNResult struct {
	SPN               string
	ComputerAccount   string
	ComputerPrincipal string
	ComputerDN        string
	Domain            string
	Realm             string
	LDAPServer        string
	KeytabPath        string
	RemovedFromAD     bool
	RemovedFromKeytab bool
}

// ListSPNs returns machine service principals from the joined host's AD
// computer object and/or local keytab.
func ListSPNs(ctx context.Context, appLogger *logging.Logger, opts ListSPNOptions) (*ListSPNResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("list machine SPNs: %w", err)
	}

	checkAD, checkKeytab := resolveListSPNSources(opts)
	resolved, err := resolveJoinedHostConfig(appLogger, opts.ConfigPath, opts.KeytabPath)
	if err != nil {
		return nil, err
	}

	result := &ListSPNResult{
		CheckedAD:         checkAD,
		CheckedKeytab:     checkKeytab,
		ComputerPrincipal: resolved.ComputerAccount + "@" + resolved.Realm,
	}

	if checkKeytab {
		kt, loadErr := loadExistingKeytab(resolved.KeytabPath)
		if loadErr != nil {
			return nil, fmt.Errorf("load keytab %s: %w", resolved.KeytabPath, loadErr)
		}
		spns := collectMachineSPNPrincipals(kt, resolved.Realm, resolved.ComputerAccount)
		if pendingErr := errors.Join(ctx.Err(), keytabutil.CheckJoinPending(resolved.KeytabPath)); pendingErr != nil {
			return nil, pendingErr
		}
		result.KeytabPath = resolved.KeytabPath
		result.SPNs = spns
	}

	if checkAD {
		adInfo, adErr := listComputerSPNsInAD(ctx, appLogger, resolved, opts.LDAPServer)
		if adErr != nil {
			return nil, adErr
		}
		result.ComputerDN = adInfo.computerDN
		result.LDAPServer = adInfo.ldapHost
		result.ADSPNs = adInfo.spns
	}

	return result, nil
}

type spnUpdateOutcome struct {
	spn           string
	resolved      *joinedHostConfig
	computerDN    string
	ldapHost      string
	changedInAD   bool
	changedKeytab bool
}

func runSPNUpdate(
	ctx context.Context,
	appLogger *logging.Logger,
	operation string,
	add bool,
	configPath, keytabPath, adminUser, adminPassword, ldapServer, rawSPN string,
) (_ spnUpdateOutcome, resultErr error) {
	ctx, cancel := context.WithTimeout(ctx, joinOperationBudget)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return spnUpdateOutcome{}, fmt.Errorf("start machine SPN %s: %w", operation, err)
	}
	spnValue := strings.TrimSpace(rawSPN)
	if spnValue == "" {
		return spnUpdateOutcome{}, errors.New("spn is required")
	}
	resolved, err := resolveJoinedHostConfig(appLogger, configPath, keytabPath)
	if err != nil {
		return spnUpdateOutcome{}, err
	}
	tx, err := beginSPNTransaction(ctx, operation, resolved)
	if err != nil {
		return spnUpdateOutcome{}, err
	}
	defer func() { resultErr = tx.failure(errors.Join(resultErr, tx.finish())) }()

	conn, ldapHost, err := connectSPNDirectory(ctx, appLogger, tx, resolved, adminUser, adminPassword, ldapServer)
	if err != nil {
		return spnUpdateOutcome{}, err
	}
	defer closeDirectoryOnExit(ctx, conn, &resultErr)()
	directory := operationDirectory{ctx: ctx, conn: conn, tx: tx}

	target, err := resolveSPNTarget(appLogger, directory, resolved, ldapHost, spnValue)
	if err != nil {
		return spnUpdateOutcome{}, err
	}
	changedInAD, changedKeytab, err := applySPNTransaction(ctx, directory, tx, resolved, target, add, &resultErr)
	if err != nil {
		return spnUpdateOutcome{}, err
	}
	return spnUpdateOutcome{
		spn:           target.spn,
		resolved:      resolved,
		computerDN:    target.entry.DN,
		ldapHost:      ldapHost,
		changedInAD:   changedInAD,
		changedKeytab: changedKeytab,
	}, nil
}

func applySPNTransaction(
	ctx context.Context,
	directory operationDirectory,
	tx *joinTransaction,
	resolved *joinedHostConfig,
	target spnTarget,
	add bool,
	resultErr *error,
) (bool, bool, error) {
	candidate, changedKeytab, err := prepareSPNKeytab(resolved, target.spn, add)
	if candidate != "" {
		defer removeCandidate(candidate, resultErr)
	}
	if err != nil {
		return false, false, err
	}
	encoded, err := netutil.ReadPrivateFile(candidate, maxJoinArtifactBytes)
	if err != nil {
		return false, false, fmt.Errorf("read candidate keytab for SPN update: %w", err)
	}
	defer clear(encoded)
	tx.record.ObjectDN, tx.record.ObjectSID, tx.record.ObjectGUID, tx.record.SPN = target.entry.DN, target.sid, target.guid, target.spn
	if stageErr := tx.stage("candidate.keytab", encoded); stageErr != nil {
		return false, false, stageErr
	}
	changedInAD := true
	if add {
		if addErr := addSPNToComputer(directory, "<GUID="+target.guid+">", target.spn); addErr != nil {
			return false, false, addErr
		}
	} else {
		changedInAD, err = deleteSPNFromComputer(directory, "<GUID="+target.guid+">", target.spn)
		if err != nil {
			return false, false, err
		}
	}
	if verifyErr := verifySPNDirectoryState(directory, target.baseDN, resolved.ComputerAccount, target.entry, target.spn, add); verifyErr != nil {
		return false, false, verifyErr
	}
	if saveErr := tx.save("spn_confirmed"); saveErr != nil {
		return false, false, saveErr
	}
	if pubErr := tx.publish(ctx, resolved.KeytabPath, "candidate.keytab", "keytab", modePrivateFile); pubErr != nil {
		return false, false, pubErr
	}
	if commitErr := tx.commit(ctx); commitErr != nil {
		return false, false, commitErr
	}
	return changedInAD, changedKeytab, nil
}

// DeleteSPN removes a service principal from the machine account and local keytab transactionally.
func DeleteSPN(ctx context.Context, appLogger *logging.Logger, opts DeleteSPNOptions) (*DeleteSPNResult, error) {
	out, err := runSPNUpdate(ctx, appLogger, "spn_delete", false, opts.ConfigPath, opts.KeytabPath, opts.AdminUser, opts.AdminPassword, opts.LDAPServer, opts.SPN)
	if err != nil {
		return nil, err
	}
	return &DeleteSPNResult{
		SPN:               out.spn,
		ComputerAccount:   out.resolved.ComputerAccount,
		ComputerPrincipal: out.resolved.ComputerAccount + "@" + out.resolved.Realm,
		ComputerDN:        out.computerDN,
		Domain:            out.resolved.Domain,
		Realm:             out.resolved.Realm,
		LDAPServer:        out.ldapHost,
		KeytabPath:        out.resolved.KeytabPath,
		RemovedFromAD:     out.changedInAD,
		RemovedFromKeytab: out.changedKeytab,
	}, nil
}

// AddSPN publishes a service principal to the machine account and local keytab transactionally.
func AddSPN(ctx context.Context, appLogger *logging.Logger, opts AddSPNOptions) (*AddSPNResult, error) {
	out, err := runSPNUpdate(ctx, appLogger, "spn_add", true, opts.ConfigPath, opts.KeytabPath, opts.AdminUser, opts.AdminPassword, opts.LDAPServer, opts.SPN)
	if err != nil {
		return nil, err
	}
	return &AddSPNResult{
		SPN:               out.spn,
		ComputerAccount:   out.resolved.ComputerAccount,
		ComputerPrincipal: out.resolved.ComputerAccount + "@" + out.resolved.Realm,
		ComputerDN:        out.computerDN,
		Domain:            out.resolved.Domain,
		Realm:             out.resolved.Realm,
		LDAPServer:        out.ldapHost,
		KeytabPath:        out.resolved.KeytabPath,
		AddedToAD:         true,
		AddedToKeytab:     out.changedKeytab,
	}, nil
}

func connectSPNDirectory(ctx context.Context, appLogger *logging.Logger, tx *joinTransaction, resolved *joinedHostConfig, adminUser, adminPassword, server string) (*ldap.Conn, string, error) {
	adminUser = strings.TrimSpace(adminUser)
	if adminUser == "" {
		return nil, "", errors.New("admin user is required")
	}
	if adminPassword == "" {
		return nil, "", errors.New("admin password is required")
	}
	bindUser := normalizeAdminBindUser(adminUser, resolved.Domain)

	routing := dcrouter.NewOwner(appLogger)
	routing.SetPrimaryDomain(resolved.Domain)
	resolver := newJoinResolver(appLogger, routing, resolved.Domain)
	if err := routing.DiscoverDomainContext(ctx, resolved.Domain, resolver); err != nil {
		return nil, "", fmt.Errorf("discover domain %s: %w", resolved.Domain, err)
	}

	ldapCandidate := strings.TrimSpace(server)
	if ldapCandidate == "" {
		ldapCandidate = strings.TrimSpace(resolved.ConfigLDAPServer)
	}
	ldapURL, ldapHost, err := chooseLDAPServer(routing, resolved.Domain, ldapCandidate)
	if err != nil {
		return nil, "", err
	}
	tx.record.LDAPServer = ldapURL
	conn, err := connectAdminLDAPWithResolver(ctx, appLogger, ldapURL, ldapHost, bindUser, adminPassword, resolved.TLSCAPath, resolver)
	return conn, ldapHost, err
}

type spnTarget struct {
	entry                  *ldap.Entry
	baseDN, spn, sid, guid string
}

func resolveSPNTarget(appLogger *logging.Logger, directory operationDirectory, resolved *joinedHostConfig, ldapHost, spn string) (spnTarget, error) {
	baseDN, _, err := discoverDomainMetadata(directory, resolved.Domain)
	if err != nil {
		return spnTarget{}, err
	}
	entry, _, err := findExistingComputer(directory, baseDN, resolved.ComputerAccount)
	if err != nil {
		return spnTarget{}, err
	}
	if entry == nil {
		return spnTarget{}, fmt.Errorf("host is not joined: computer account %s not found in AD", resolved.ComputerAccount)
	}
	if proofErr := verifySPNAccountOwnership(directory.ctx, appLogger, resolved, directory.tx.record.LDAPServer, ldapHost, baseDN, entry); proofErr != nil {
		return spnTarget{}, proofErr
	}
	spn, err = validatedSPN(spn, resolved.Realm)
	if err != nil {
		return spnTarget{}, err
	}
	if ownershipErr := refuseForeignSPNs(directory, baseDN, entry, []string{spn}); ownershipErr != nil {
		return spnTarget{}, ownershipErr
	}
	sid, guid, err := computerIdentityValues(entry)
	if err != nil {
		return spnTarget{}, err
	}
	return spnTarget{entry: entry, baseDN: baseDN, spn: spn, sid: sid, guid: guid}, nil
}

type joinedHostConfig struct {
	Domain           string
	Realm            string
	ComputerAccount  string
	KeytabPath       string
	ConfigLDAPServer string
	LDAPProtection   string
	TLSCAPath        string
	JoinIdentity     *keytabutil.JoinIdentity
}

func resolveJoinedHostConfig(appLogger *logging.Logger, configPathInput string, keytabPathOverride string) (*joinedHostConfig, error) {
	configPath := strings.TrimSpace(configPathInput)
	if configPath == "" {
		configPath = defaultConfigPath
	}

	cfg, err := config.LoadConfig(appLogger, configPath)
	if err != nil {
		return nil, fmt.Errorf("load config %s: %w", configPath, err)
	}
	if cfg.Kerberos == nil {
		return nil, fmt.Errorf("host is not joined: kerberos section missing in %s", configPath)
	}

	machinePrincipal := strings.TrimSpace(cfg.Kerberos.Principal)
	if machinePrincipal == "" {
		return nil, fmt.Errorf("host is not joined: kerberos.principal missing in %s", configPath)
	}
	principalUser, realm, err := splitPrincipal(machinePrincipal)
	if err != nil {
		return nil, fmt.Errorf("invalid kerberos principal %q: %w", machinePrincipal, err)
	}
	if !strings.HasSuffix(principalUser, "$") {
		return nil, fmt.Errorf("host is not joined: kerberos principal %q is not a machine principal", machinePrincipal)
	}
	computerAccount := strings.ToUpper(principalUser)

	keytabPath := joinedHostKeytabPath(keytabPathOverride, cfg.Kerberos.Keytab)
	identity, err := keytabutil.ReadJoinIdentityFile(keytabPath, cfg.Kerberos.JoinIdentityFile)
	if err != nil {
		return nil, fmt.Errorf("read joined host identity: %w", err)
	}
	if identity != nil && (!strings.EqualFold(identity.Principal, machinePrincipal) ||
		!strings.EqualFold(identity.Domain, cfg.Domain.DNSDomain)) {
		return nil, errors.New("SPN keytab override conflicts with selected join identity")
	}
	kt, err := loadExistingKeytab(keytabPath)
	if err != nil {
		return nil, fmt.Errorf("host is not joined: keytab %s not accessible: %w", keytabPath, err)
	}
	if _, err := keytabutil.SelectPrincipal(keytabutil.Metadata(kt), machinePrincipal, "", realm); err != nil {
		return nil, fmt.Errorf("selected SPN machine identity: %w", err)
	}

	domain := domainname.Normalize(cfg.Domain.DNSDomain)
	if domain == "" {
		domain = domainname.Normalize(strings.ToLower(realm))
	}
	if domain == "" {
		return nil, errors.New("host is not joined: could not determine AD domain from config or principal")
	}

	return &joinedHostConfig{
		Domain:           domain,
		Realm:            realm,
		ComputerAccount:  computerAccount,
		KeytabPath:       keytabPath,
		LDAPProtection:   strings.TrimSpace(cfg.LDAP.Protection),
		ConfigLDAPServer: strings.TrimSpace(cfg.LDAP.Server),
		TLSCAPath:        cfg.LDAP.TLSCAFile,
		JoinIdentity:     identity,
	}, nil
}

func joinedHostKeytabPath(override, configured string) string {
	if path := strings.TrimSpace(override); path != "" {
		return path
	}
	if path := strings.TrimSpace(configured); path != "" {
		return path
	}
	return defaultKeytabPath
}

func addSPNToComputer(conn computerDirectory, computerDN string, spn string) error {
	modReq := ldap.NewModifyRequest(computerDN, nil)
	modReq.Add("servicePrincipalName", []string{spn})
	err := conn.Modify(modReq)
	if err == nil {
		return nil
	}
	if ldap.IsErrorWithCode(err, ldap.LDAPResultAttributeOrValueExists) {
		present, readErr := confirmDuplicateSPN(conn, computerDN, spn, err)
		if readErr != nil {
			return readErr
		}
		if present {
			return nil
		}
	}
	return fmt.Errorf("add SPN %s to %s: %w", spn, computerDN, err)
}

func confirmDuplicateSPN(conn computerDirectory, computerDN, spn string, modifyErr error) (bool, error) {
	result, err := conn.Search(ldap.NewSearchRequest(computerDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		2, 5, false, "(objectClass=computer)", []string{"servicePrincipalName"}, nil))
	if err != nil {
		return false, errors.Join(modifyErr, err)
	}
	if len(result.Entries) != 1 || len(result.Referrals) != 0 {
		return false, nil
	}
	for _, value := range result.Entries[0].GetAttributeValues("servicePrincipalName") {
		if strings.EqualFold(value, spn) {
			return true, nil
		}
	}
	return false, nil
}

func deleteSPNFromComputer(conn computerDirectory, computerDN string, spn string) (bool, error) {
	modReq := ldap.NewModifyRequest(computerDN, nil)
	modReq.Delete("servicePrincipalName", []string{spn})
	if err := conn.Modify(modReq); err != nil {
		// Modify can join a known LDAP reply with cancellation. Do not mask it.
		interrupted := errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
		ldapErr, ok := errors.AsType[*ldap.Error](err)
		if !interrupted && ok && ldapErr.ResultCode == ldap.LDAPResultNoSuchAttribute {
			return false, nil
		}
		return false, fmt.Errorf("delete SPN %s from %s: %w", spn, computerDN, err)
	}
	return true, nil
}

func addSPNToKeytab(path string, realm string, computerAccount string, spn string) (bool, error) {
	kt, err := loadExistingKeytab(path)
	if err != nil {
		return false, fmt.Errorf("load keytab %s: %w", path, err)
	}

	targetPrincipal, targetRealm := parseSPNKeytabPrincipal(spn, realm)
	targetComponents := strings.Split(targetPrincipal, "/")

	sourceIndexes := selectMachineEntryIndexes(kt, realm, computerAccount)
	if len(sourceIndexes) == 0 {
		return false, fmt.Errorf("could not find machine account entries for %s@%s in keytab", computerAccount, realm)
	}
	if ownershipErr := verifySPNKeytabEntries(kt, targetRealm, targetComponents, sourceIndexes); ownershipErr != nil {
		return false, ownershipErr
	}

	added := false
	for _, idx := range sourceIndexes {
		source := kt.Entries[idx]
		exists := false
		for _, entry := range kt.Entries {
			exists = exists || keytabutil.Matches(entry.Principal.Realm, entry.Principal.Components, targetRealm, targetComponents) &&
				entry.KVNO == source.KVNO && entry.Key.KeyType == source.Key.KeyType
		}
		if exists {
			continue
		}
		clone := source
		clone.Principal.Realm = targetRealm
		clone.Principal.Components = append([]string(nil), targetComponents...)
		kt.Entries = append(kt.Entries, clone)
		added = true
	}
	if !added {
		return false, nil
	}

	encoded, err := kt.Marshal()
	if err != nil {
		return false, fmt.Errorf("marshal updated keytab: %w", err)
	}
	if err := writeFileAtomically(path, encoded, 0o600); err != nil {
		return false, err
	}
	return true, nil
}

func verifySPNKeytabEntries(kt *keytab.Keytab, realm string, components []string, sourceIndexes []int) error {
	if !keytabContainsPrincipal(kt, realm, components) {
		return nil
	}
	for _, entry := range kt.Entries {
		if !keytabutil.Matches(entry.Principal.Realm, entry.Principal.Components, realm, components) {
			continue
		}
		matching := false
		for _, index := range sourceIndexes {
			source := kt.Entries[index]
			matching = matching || entry.KVNO == source.KVNO && entry.Key.KeyType == source.Key.KeyType &&
				bytes.Equal(entry.Key.KeyValue, source.Key.KeyValue)
		}
		if !matching {
			return errors.New("existing service keytab principal belongs to unrelated keys; refuse replacement")
		}
	}
	return nil
}

func removeSPNFromKeytab(path string, fallbackRealm string, spn string) (bool, error) {
	kt, err := loadExistingKeytab(path)
	if err != nil {
		return false, fmt.Errorf("load keytab %s: %w", path, err)
	}

	targetPrincipal, targetRealm := parseSPNKeytabPrincipal(spn, fallbackRealm)
	targetComponents := strings.Split(targetPrincipal, "/")

	filtered := kt.Entries[:0]
	removed := false
	for _, entry := range kt.Entries {
		if matchesPrincipal(entry.Principal.Realm, entry.Principal.Components, targetRealm, targetComponents) {
			removed = true
			continue
		}
		filtered = append(filtered, entry)
	}
	if !removed {
		return false, nil
	}
	kt.Entries = filtered

	encoded, err := kt.Marshal()
	if err != nil {
		return false, fmt.Errorf("marshal updated keytab: %w", err)
	}
	if err := writeFileAtomically(path, encoded, 0o600); err != nil {
		return false, err
	}
	return true, nil
}

func collectSPNPrincipals(kt *keytab.Keytab) []string {
	seen := make(map[string]struct{})
	result := make([]string, 0)
	for _, entry := range kt.Entries {
		if len(entry.Principal.Components) == 0 {
			continue
		}
		principal := strings.Join(entry.Principal.Components, "/")
		if !strings.Contains(principal, "/") {
			continue
		}
		realm := strings.TrimSpace(entry.Principal.Realm)
		if realm != "" {
			principal = principal + "@" + strings.ToUpper(realm)
		}
		key := strings.ToLower(principal)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, principal)
	}
	sort.Strings(result)
	return result
}

func selectMachineEntryIndexes(kt *keytab.Keytab, realm string, computerAccount string) []int {
	return keytabutil.MachineEntryIndexes(kt, realm, computerAccount)
}

func keytabContainsPrincipal(kt *keytab.Keytab, realm string, components []string) bool {
	for _, entry := range kt.Entries {
		if matchesPrincipal(entry.Principal.Realm, entry.Principal.Components, realm, components) {
			return true
		}
	}
	return false
}

func matchesPrincipal(entryRealm string, entryComponents []string, realm string, components []string) bool {
	return keytabutil.Matches(entryRealm, entryComponents, realm, components)
}

func parseSPNKeytabPrincipal(spn string, fallbackRealm string) (string, string) {
	principal := strings.TrimSpace(spn)
	realm := strings.ToUpper(strings.TrimSpace(fallbackRealm))
	if at := strings.LastIndex(principal, "@"); at > 0 {
		realmCandidate := strings.TrimSpace(principal[at+1:])
		if realmCandidate != "" {
			realm = strings.ToUpper(realmCandidate)
		}
		principal = principal[:at]
	}
	return principal, realm
}

func splitPrincipal(principal string) (string, string, error) {
	idx := strings.LastIndex(principal, "@")
	if idx <= 0 || idx == len(principal)-1 {
		return "", "", errors.New("expected USER@REALM format")
	}
	user := strings.TrimSpace(principal[:idx])
	realm := strings.ToUpper(strings.TrimSpace(principal[idx+1:]))
	if user == "" || realm == "" {
		return "", "", errors.New("expected USER@REALM format")
	}
	return user, realm, nil
}
