package join

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/domain/discovery"
)

const defaultConfigPath = "config.yaml"

type AddSPNOptions struct {
	SPN           string
	ConfigPath    string
	AdminUser     string
	AdminPassword string
	LDAPServer    string
	KeytabPath    string
}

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

type ListSPNOptions struct {
	ConfigPath string
	KeytabPath string
}

type ListSPNResult struct {
	KeytabPath string
	SPNs       []string
}

type DeleteSPNOptions struct {
	SPN           string
	ConfigPath    string
	AdminUser     string
	AdminPassword string
	LDAPServer    string
	KeytabPath    string
}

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

func ListSPNs(ctx context.Context, opts ListSPNOptions) (*ListSPNResult, error) {
	_ = ctx

	resolved, err := resolveJoinedHostConfig(opts.ConfigPath, opts.KeytabPath)
	if err != nil {
		return nil, err
	}

	kt, err := keytab.Load(resolved.KeytabPath)
	if err != nil {
		return nil, fmt.Errorf("load keytab %s: %w", resolved.KeytabPath, err)
	}

	spns := collectSPNPrincipals(kt)
	return &ListSPNResult{KeytabPath: resolved.KeytabPath, SPNs: spns}, nil
}

func DeleteSPN(ctx context.Context, opts DeleteSPNOptions) (*DeleteSPNResult, error) {
	_ = ctx

	spnValue := strings.TrimSpace(opts.SPN)
	if spnValue == "" {
		return nil, fmt.Errorf("spn is required")
	}

	resolved, err := resolveJoinedHostConfig(opts.ConfigPath, opts.KeytabPath)
	if err != nil {
		return nil, err
	}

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
	if err := discovery.EnsureDomainDiscovered(resolved.Domain); err != nil {
		return nil, fmt.Errorf("discover domain %s: %w", resolved.Domain, err)
	}

	ldapCandidate := strings.TrimSpace(opts.LDAPServer)
	if ldapCandidate == "" {
		ldapCandidate = strings.TrimSpace(resolved.ConfigLDAPServer)
	}
	ldapURL, ldapHost, err := chooseLDAPServer(resolved.Domain, ldapCandidate)
	if err != nil {
		return nil, err
	}

	conn, err := connectAdminLDAP(ldapURL, ldapHost, bindUser, adminPassword, "")
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	baseDN, _, err := discoverDomainMetadata(conn, resolved.Domain)
	if err != nil {
		return nil, err
	}

	computerEntry, err := findExistingComputer(conn, baseDN, resolved.ComputerAccount)
	if err != nil {
		return nil, err
	}
	if computerEntry == nil {
		return nil, fmt.Errorf("host is not joined: computer account %s not found in AD", resolved.ComputerAccount)
	}

	removedFromAD, err := deleteSPNFromComputer(conn, computerEntry.DN, spnValue)
	if err != nil {
		return nil, err
	}

	removedFromKeytab, err := removeSPNFromKeytab(resolved.KeytabPath, resolved.Realm, spnValue)
	if err != nil {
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

func AddSPN(ctx context.Context, opts AddSPNOptions) (*AddSPNResult, error) {
	_ = ctx

	spnValue := strings.TrimSpace(opts.SPN)
	if spnValue == "" {
		return nil, fmt.Errorf("spn is required")
	}

	resolved, err := resolveJoinedHostConfig(opts.ConfigPath, opts.KeytabPath)
	if err != nil {
		return nil, err
	}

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
	if err := discovery.EnsureDomainDiscovered(resolved.Domain); err != nil {
		return nil, fmt.Errorf("discover domain %s: %w", resolved.Domain, err)
	}

	ldapCandidate := strings.TrimSpace(opts.LDAPServer)
	if ldapCandidate == "" {
		ldapCandidate = strings.TrimSpace(resolved.ConfigLDAPServer)
	}
	ldapURL, ldapHost, err := chooseLDAPServer(resolved.Domain, ldapCandidate)
	if err != nil {
		return nil, err
	}

	conn, err := connectAdminLDAP(ldapURL, ldapHost, bindUser, adminPassword, "")
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	baseDN, _, err := discoverDomainMetadata(conn, resolved.Domain)
	if err != nil {
		return nil, err
	}

	computerEntry, err := findExistingComputer(conn, baseDN, resolved.ComputerAccount)
	if err != nil {
		return nil, err
	}
	if computerEntry == nil {
		return nil, fmt.Errorf("host is not joined: computer account %s not found in AD", resolved.ComputerAccount)
	}

	if err := addSPNToComputer(conn, computerEntry.DN, spnValue); err != nil {
		return nil, err
	}

	addedToKeytab, err := addSPNToKeytab(resolved.KeytabPath, resolved.Realm, resolved.ComputerAccount, spnValue)
	if err != nil {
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

	keytabPath := strings.TrimSpace(keytabPathOverride)
	if keytabPath == "" {
		keytabPath = strings.TrimSpace(cfg.Kerberos.Keytab)
	}
	if keytabPath == "" {
		keytabPath = defaultKeytabPath
	}
	if _, err := os.Stat(keytabPath); err != nil {
		return nil, fmt.Errorf("host is not joined: keytab %s not accessible: %w", keytabPath, err)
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
	}, nil
}

func addSPNToComputer(conn *ldap.Conn, computerDN string, spn string) error {
	modReq := ldap.NewModifyRequest(computerDN, nil)
	modReq.Add("servicePrincipalName", []string{spn})
	if err := conn.Modify(modReq); err != nil {
		if ldapErr, ok := err.(*ldap.Error); ok && ldapErr.ResultCode == ldap.LDAPResultAttributeOrValueExists {
			return nil
		}
		if strings.Contains(strings.ToLower(err.Error()), "type or value exists") {
			return nil
		}
		return fmt.Errorf("add SPN %s to %s: %w", spn, computerDN, err)
	}
	return nil
}

func deleteSPNFromComputer(conn *ldap.Conn, computerDN string, spn string) (bool, error) {
	modReq := ldap.NewModifyRequest(computerDN, nil)
	modReq.Delete("servicePrincipalName", []string{spn})
	if err := conn.Modify(modReq); err != nil {
		if ldapErr, ok := err.(*ldap.Error); ok && ldapErr.ResultCode == ldap.LDAPResultNoSuchAttribute {
			return false, nil
		}
		errMsg := strings.ToLower(err.Error())
		if strings.Contains(errMsg, "no such attribute") || strings.Contains(errMsg, "no such value") {
			return false, nil
		}
		return false, fmt.Errorf("delete SPN %s from %s: %w", spn, computerDN, err)
	}
	return true, nil
}

func addSPNToKeytab(path string, realm string, computerAccount string, spn string) (bool, error) {
	kt, err := keytab.Load(path)
	if err != nil {
		return false, fmt.Errorf("load keytab %s: %w", path, err)
	}

	targetPrincipal, targetRealm := parseSPNKeytabPrincipal(spn, realm)
	targetComponents := strings.Split(targetPrincipal, "/")

	if keytabContainsPrincipal(kt, targetRealm, targetComponents) {
		return false, nil
	}

	sourceIndexes := selectMachineEntryIndexes(kt, realm, computerAccount)
	if len(sourceIndexes) == 0 {
		return false, fmt.Errorf("could not find machine account entries for %s@%s in keytab", computerAccount, realm)
	}

	for _, idx := range sourceIndexes {
		source := kt.Entries[idx]
		clone := source
		clone.Principal.Realm = targetRealm
		clone.Principal.Components = append([]string(nil), targetComponents...)
		clone.Principal.NumComponents = int16(len(targetComponents))
		kt.Entries = append(kt.Entries, clone)
	}

	encoded, err := kt.Marshal()
	if err != nil {
		return false, fmt.Errorf("marshal updated keytab: %w", err)
	}
	if err := writeFileAtomically(path, encoded, 0600); err != nil {
		return false, err
	}
	return true, nil
}

func removeSPNFromKeytab(path string, fallbackRealm string, spn string) (bool, error) {
	kt, err := keytab.Load(path)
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
	if err := writeFileAtomically(path, encoded, 0600); err != nil {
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
	indexes := make([]int, 0)
	seen := make(map[string]struct{})
	for idx, entry := range kt.Entries {
		if !strings.EqualFold(entry.Principal.Realm, realm) {
			continue
		}
		if len(entry.Principal.Components) != 1 || !strings.EqualFold(entry.Principal.Components[0], computerAccount) {
			continue
		}
		key := fmt.Sprintf("%d:%d", entry.KVNO, entry.Key.KeyType)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		indexes = append(indexes, idx)
	}
	return indexes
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
	if !strings.EqualFold(entryRealm, realm) {
		return false
	}
	if len(entryComponents) != len(components) {
		return false
	}
	for idx := range components {
		if !strings.EqualFold(entryComponents[idx], components[idx]) {
			return false
		}
	}
	return true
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
