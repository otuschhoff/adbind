package join

import (
	"context"
	"fmt"
	"os"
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

func AddSPN(ctx context.Context, opts AddSPNOptions) (*AddSPNResult, error) {
	_ = ctx

	spnValue := strings.TrimSpace(opts.SPN)
	if spnValue == "" {
		return nil, fmt.Errorf("spn is required")
	}

	configPath := strings.TrimSpace(opts.ConfigPath)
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

	keytabPath := strings.TrimSpace(opts.KeytabPath)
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

	adminUser := strings.TrimSpace(opts.AdminUser)
	if adminUser == "" {
		return nil, fmt.Errorf("admin user is required")
	}
	adminPassword := opts.AdminPassword
	if adminPassword == "" {
		return nil, fmt.Errorf("admin password is required")
	}
	bindUser := normalizeAdminBindUser(adminUser, domain)

	dcrouter.SetPrimaryDomain(domain)
	if err := discovery.EnsureDomainDiscovered(domain); err != nil {
		return nil, fmt.Errorf("discover domain %s: %w", domain, err)
	}

	ldapCandidate := strings.TrimSpace(opts.LDAPServer)
	if ldapCandidate == "" {
		ldapCandidate = strings.TrimSpace(cfg.LDAP.Server)
	}
	ldapURL, ldapHost, err := chooseLDAPServer(domain, ldapCandidate)
	if err != nil {
		return nil, err
	}

	conn, err := connectAdminLDAP(ldapURL, ldapHost, bindUser, adminPassword)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	baseDN, _, err := discoverDomainMetadata(conn, domain)
	if err != nil {
		return nil, err
	}

	computerEntry, err := findExistingComputer(conn, baseDN, computerAccount)
	if err != nil {
		return nil, err
	}
	if computerEntry == nil {
		return nil, fmt.Errorf("host is not joined: computer account %s not found in AD", computerAccount)
	}

	if err := addSPNToComputer(conn, computerEntry.DN, spnValue); err != nil {
		return nil, err
	}

	addedToKeytab, err := addSPNToKeytab(keytabPath, realm, computerAccount, spnValue)
	if err != nil {
		return nil, err
	}

	return &AddSPNResult{
		SPN:               spnValue,
		ComputerAccount:   computerAccount,
		ComputerPrincipal: computerAccount + "@" + realm,
		ComputerDN:        computerEntry.DN,
		Domain:            domain,
		Realm:             realm,
		LDAPServer:        ldapHost,
		KeytabPath:        keytabPath,
		AddedToAD:         true,
		AddedToKeytab:     addedToKeytab,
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
		if !strings.EqualFold(entry.Principal.Realm, realm) {
			continue
		}
		if len(entry.Principal.Components) != len(components) {
			continue
		}
		match := true
		for idx := range components {
			if !strings.EqualFold(entry.Principal.Components[idx], components[idx]) {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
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