package join

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/gokrb5/v8/keytab"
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

// ListSPNOptions selects the joined-host configuration and keytab to inspect.
type ListSPNOptions struct {
	ConfigPath string
	KeytabPath string
}

// ListSPNResult contains the machine SPNs found in a selected keytab.
type ListSPNResult struct {
	KeytabPath string
	SPNs       []string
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

// ListSPNs returns machine service principals from the joined host's keytab.
func ListSPNs(ctx context.Context, opts ListSPNOptions) (*ListSPNResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("list machine SPNs: %w", err)
	}

	resolved, err := resolveJoinedHostConfig(opts.ConfigPath, opts.KeytabPath)
	if err != nil {
		return nil, err
	}

	kt, err := loadExistingKeytab(resolved.KeytabPath)
	if err != nil {
		return nil, fmt.Errorf("load keytab %s: %w", resolved.KeytabPath, err)
	}

	spns := collectMachineSPNPrincipals(kt, resolved.Realm, resolved.ComputerAccount)
	if err := errors.Join(ctx.Err(), keytabutil.CheckJoinPending(resolved.KeytabPath)); err != nil {
		return nil, err
	}
	return &ListSPNResult{KeytabPath: resolved.KeytabPath, SPNs: spns}, nil
}

// DeleteSPN removes a service principal from the machine account and local keytab transactionally.
func DeleteSPN(ctx context.Context, opts DeleteSPNOptions) (_ *DeleteSPNResult, resultErr error) {
	ctx, cancel := context.WithTimeout(ctx, joinOperationBudget)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start machine SPN removal: %w", err)
	}

	spnValue := strings.TrimSpace(opts.SPN)
	if spnValue == "" {
		return nil, fmt.Errorf("spn is required")
	}

	resolved, err := resolveJoinedHostConfig(opts.ConfigPath, opts.KeytabPath)
	if err != nil {
		return nil, err
	}
	tx, err := beginSPNTransaction(ctx, "spn_delete", resolved)
	if err != nil {
		return nil, err
	}
	defer func() { resultErr = tx.failure(errors.Join(resultErr, tx.finish())) }()

	adminUser := strings.TrimSpace(opts.AdminUser)
	if adminUser == "" {
		return nil, fmt.Errorf("admin user is required")
	}
	adminPassword := opts.AdminPassword
	if adminPassword == "" {
		return nil, fmt.Errorf("admin password is required")
	}
	bindUser := normalizeAdminBindUser(adminUser, resolved.Domain)

	dcrouter.SetPrimaryDomain(resolved.Domain)
	ensureGlobalDNSResolver(resolved.Domain)
	if discoverErr := dcrouter.DiscoverDomainContext(ctx, resolved.Domain); discoverErr != nil {
		return nil, fmt.Errorf("discover domain %s: %w", resolved.Domain, discoverErr)
	}

	ldapCandidate := strings.TrimSpace(opts.LDAPServer)
	if ldapCandidate == "" {
		ldapCandidate = strings.TrimSpace(resolved.ConfigLDAPServer)
	}
	ldapURL, ldapHost, err := chooseLDAPServer(resolved.Domain, ldapCandidate)
	if err != nil {
		return nil, err
	}
	tx.record.LDAPServer = ldapURL

	conn, err := connectAdminLDAPContext(ctx, ldapURL, ldapHost, bindUser, adminPassword, resolved.TLSCAPath)
	if err != nil {
		return nil, err
	}
	defer closeDirectoryOnExit(ctx, conn, &resultErr)()
	directory := operationDirectory{ctx: ctx, conn: conn, tx: tx}

	baseDN, _, err := discoverDomainMetadata(directory, resolved.Domain)
	if err != nil {
		return nil, err
	}

	computerEntry, err := findExistingComputer(directory, baseDN, resolved.ComputerAccount)
	if err != nil {
		return nil, err
	}
	if computerEntry == nil {
		return nil, fmt.Errorf("host is not joined: computer account %s not found in AD", resolved.ComputerAccount)
	}
	if ownershipErr := verifySPNAccountOwnership(ctx, resolved, ldapURL, ldapHost, baseDN, computerEntry); ownershipErr != nil {
		return nil, ownershipErr
	}
	spnValue, err = validatedSPN(spnValue, resolved.Realm)
	if err != nil {
		return nil, err
	}
	if spnErr := refuseForeignSPNs(directory, baseDN, computerEntry, []string{spnValue}); spnErr != nil {
		return nil, spnErr
	}
	sid, guid, err := computerIdentityValues(computerEntry)
	if err != nil {
		return nil, err
	}

	candidate, removedFromKeytab, err := prepareSPNKeytab(resolved, spnValue, false)
	if candidate != "" {
		defer removeCandidate(candidate, &resultErr)
	}
	if err != nil {
		return nil, err
	}
	encoded, err := netutil.ReadPrivateFile(candidate, 4<<20)
	if err != nil {
		return nil, fmt.Errorf("read candidate keytab for SPN deletion: %w", err)
	}
	defer clear(encoded)
	tx.record.ObjectDN, tx.record.ObjectSID, tx.record.ObjectGUID, tx.record.SPN = computerEntry.DN, sid, guid, spnValue
	if stageErr := tx.stage("candidate.keytab", encoded); stageErr != nil {
		return nil, stageErr
	}
	removedFromAD, err := deleteSPNFromComputer(directory, "<GUID="+guid+">", spnValue)
	if err != nil {
		return nil, err
	}
	if err := verifySPNDirectoryState(directory, baseDN, resolved.ComputerAccount, computerEntry, spnValue, false); err != nil {
		return nil, err
	}
	if err := tx.save("spn_confirmed"); err != nil {
		return nil, err
	}
	if err := tx.publish(ctx, resolved.KeytabPath, "candidate.keytab", "keytab", 0o600); err != nil {
		return nil, err
	}
	if err := tx.commit(ctx); err != nil {
		return nil, err
	}

	return &DeleteSPNResult{
		SPN:               spnValue,
		ComputerAccount:   resolved.ComputerAccount,
		ComputerPrincipal: resolved.ComputerAccount + "@" + resolved.Realm,
		ComputerDN:        computerEntry.DN,
		Domain:            resolved.Domain,
		Realm:             resolved.Realm,
		LDAPServer:        ldapHost,
		KeytabPath:        resolved.KeytabPath,
		RemovedFromAD:     removedFromAD,
		RemovedFromKeytab: removedFromKeytab,
	}, nil
}

// AddSPN publishes a service principal to the machine account and local keytab transactionally.
func AddSPN(ctx context.Context, opts AddSPNOptions) (_ *AddSPNResult, resultErr error) {
	ctx, cancel := context.WithTimeout(ctx, joinOperationBudget)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start machine SPN addition: %w", err)
	}

	spnValue := strings.TrimSpace(opts.SPN)
	if spnValue == "" {
		return nil, fmt.Errorf("spn is required")
	}

	resolved, err := resolveJoinedHostConfig(opts.ConfigPath, opts.KeytabPath)
	if err != nil {
		return nil, err
	}
	tx, err := beginSPNTransaction(ctx, "spn_add", resolved)
	if err != nil {
		return nil, err
	}
	defer func() { resultErr = tx.failure(errors.Join(resultErr, tx.finish())) }()

	adminUser := strings.TrimSpace(opts.AdminUser)
	if adminUser == "" {
		return nil, fmt.Errorf("admin user is required")
	}
	adminPassword := opts.AdminPassword
	if adminPassword == "" {
		return nil, fmt.Errorf("admin password is required")
	}
	bindUser := normalizeAdminBindUser(adminUser, resolved.Domain)

	dcrouter.SetPrimaryDomain(resolved.Domain)
	ensureGlobalDNSResolver(resolved.Domain)
	if discoverErr := dcrouter.DiscoverDomainContext(ctx, resolved.Domain); discoverErr != nil {
		return nil, fmt.Errorf("discover domain %s: %w", resolved.Domain, discoverErr)
	}

	ldapCandidate := strings.TrimSpace(opts.LDAPServer)
	if ldapCandidate == "" {
		ldapCandidate = strings.TrimSpace(resolved.ConfigLDAPServer)
	}
	ldapURL, ldapHost, err := chooseLDAPServer(resolved.Domain, ldapCandidate)
	if err != nil {
		return nil, err
	}
	tx.record.LDAPServer = ldapURL

	conn, err := connectAdminLDAPContext(ctx, ldapURL, ldapHost, bindUser, adminPassword, resolved.TLSCAPath)
	if err != nil {
		return nil, err
	}
	defer closeDirectoryOnExit(ctx, conn, &resultErr)()
	directory := operationDirectory{ctx: ctx, conn: conn, tx: tx}

	baseDN, _, err := discoverDomainMetadata(directory, resolved.Domain)
	if err != nil {
		return nil, err
	}

	computerEntry, err := findExistingComputer(directory, baseDN, resolved.ComputerAccount)
	if err != nil {
		return nil, err
	}
	if computerEntry == nil {
		return nil, fmt.Errorf("host is not joined: computer account %s not found in AD", resolved.ComputerAccount)
	}
	if ownershipErr := verifySPNAccountOwnership(ctx, resolved, ldapURL, ldapHost, baseDN, computerEntry); ownershipErr != nil {
		return nil, ownershipErr
	}
	spnValue, err = validatedSPN(spnValue, resolved.Realm)
	if err != nil {
		return nil, err
	}
	if spnErr := refuseForeignSPNs(directory, baseDN, computerEntry, []string{spnValue}); spnErr != nil {
		return nil, spnErr
	}
	sid, guid, err := computerIdentityValues(computerEntry)
	if err != nil {
		return nil, err
	}

	candidate, addedToKeytab, err := prepareSPNKeytab(resolved, spnValue, true)
	if candidate != "" {
		defer removeCandidate(candidate, &resultErr)
	}
	if err != nil {
		return nil, err
	}
	encoded, err := netutil.ReadPrivateFile(candidate, 4<<20)
	if err != nil {
		return nil, fmt.Errorf("read candidate keytab for SPN addition: %w", err)
	}
	defer clear(encoded)
	tx.record.ObjectDN, tx.record.ObjectSID, tx.record.ObjectGUID, tx.record.SPN = computerEntry.DN, sid, guid, spnValue
	if err := tx.stage("candidate.keytab", encoded); err != nil {
		return nil, err
	}
	if err := addSPNToComputer(directory, "<GUID="+guid+">", spnValue); err != nil {
		return nil, err
	}
	if err := verifySPNDirectoryState(directory, baseDN, resolved.ComputerAccount, computerEntry, spnValue, true); err != nil {
		return nil, err
	}
	if err := tx.save("spn_confirmed"); err != nil {
		return nil, err
	}
	if err := tx.publish(ctx, resolved.KeytabPath, "candidate.keytab", "keytab", 0o600); err != nil {
		return nil, err
	}
	if err := tx.commit(ctx); err != nil {
		return nil, err
	}

	return &AddSPNResult{
		SPN:               spnValue,
		ComputerAccount:   resolved.ComputerAccount,
		ComputerPrincipal: resolved.ComputerAccount + "@" + resolved.Realm,
		ComputerDN:        computerEntry.DN,
		Domain:            resolved.Domain,
		Realm:             resolved.Realm,
		LDAPServer:        ldapHost,
		KeytabPath:        resolved.KeytabPath,
		AddedToAD:         true,
		AddedToKeytab:     addedToKeytab,
	}, nil
}

type joinedHostConfig struct {
	Domain           string
	Realm            string
	ComputerAccount  string
	KeytabPath       string
	ConfigLDAPServer string
	TLSCAPath        string
	JoinIdentity     *keytabutil.JoinIdentity
}

func resolveJoinedHostConfig(configPathInput string, keytabPathOverride string) (*joinedHostConfig, error) {
	configPath := strings.TrimSpace(configPathInput)
	if configPath == "" {
		configPath = defaultConfigPath
	}

	cfg, err := config.LoadConfig(configPath)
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

	domain := normalizeDomain(cfg.Domain.DNSDomain)
	if domain == "" {
		domain = normalizeDomain(strings.ToLower(realm))
	}
	if domain == "" {
		return nil, fmt.Errorf("host is not joined: could not determine AD domain from config or principal")
	}

	return &joinedHostConfig{
		Domain:           domain,
		Realm:            realm,
		ComputerAccount:  computerAccount,
		KeytabPath:       keytabPath,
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
	if keytabContainsPrincipal(kt, targetRealm, targetComponents) {
		for _, entry := range kt.Entries {
			if !keytabutil.Matches(entry.Principal.Realm, entry.Principal.Components, targetRealm, targetComponents) {
				continue
			}
			matching := false
			for _, index := range sourceIndexes {
				source := kt.Entries[index]
				matching = matching || entry.KVNO == source.KVNO && entry.Key.KeyType == source.Key.KeyType &&
					bytes.Equal(entry.Key.KeyValue, source.Key.KeyValue)
			}
			if !matching {
				return false, errors.New("existing service keytab principal belongs to unrelated keys; refuse replacement")
			}
		}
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
		return "", "", fmt.Errorf("expected USER@REALM format")
	}
	user := strings.TrimSpace(principal[:idx])
	realm := strings.ToUpper(strings.TrimSpace(principal[idx+1:]))
	if user == "" || realm == "" {
		return "", "", fmt.Errorf("expected USER@REALM format")
	}
	return user, realm, nil
}
