package krb5

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/otuschhoff/adbind/pkg/logging"
)

const defaultLocalKrb5ConfPath = "/etc/krb5.conf"

var (
	proxyConfigMu       sync.Mutex
	proxyServiceRunning bool
	localKrb5ConfPath   = defaultLocalKrb5ConfPath
)

func setProxyServiceRunning(running bool) {
	proxyConfigMu.Lock()
	proxyServiceRunning = running
	proxyConfigMu.Unlock()
}

// SyncLocalKrb5ConfForProxy writes /etc/krb5.conf to route known realms through the local proxy.
// It only writes when the proxy service is running and the primary domain has at least one KRB-enabled DC.
func SyncLocalKrb5ConfForProxy(primaryDomain string) error {
	primary := normalizeDomainForConf(primaryDomain)
	if primary == "" {
		return fmt.Errorf("primary domain is required")
	}

	proxyConfigMu.Lock()
	defer proxyConfigMu.Unlock()

	if !proxyServiceRunning {
		return fmt.Errorf("krb5 proxy service is not running")
	}

	primaryKDCs := krbServersForDomain(primary)
	if len(primaryKDCs) == 0 {
		return fmt.Errorf("primary domain %s has no KRB-enabled DCs", primary)
	}

	realms := collectKrbRealms(primary)
	if len(realms) == 0 {
		return fmt.Errorf("no realms with KRB-enabled DCs discovered")
	}

	content := buildLocalKrb5Conf(primary, realms)
	if err := os.WriteFile(localKrb5ConfPath, []byte(content), 0644); err != nil {
		return fmt.Errorf("failed to write %s: %w", localKrb5ConfPath, err)
	}

	logging.Infof("[KRB5-PROXY] Updated %s with %d realm(s): %s", localKrb5ConfPath, len(realms), strings.Join(realms, ", "))
	return nil
}

// RestoreLocalKrb5ConfAfterProxy rewrites /etc/krb5.conf with explicit detected KDCs per realm.
// It is intended for proxy shutdown cleanup so Kerberos continues working without local proxy routing.
func RestoreLocalKrb5ConfAfterProxy(primaryDomain string) error {
	primary := normalizeDomainForConf(primaryDomain)
	if primary == "" {
		return fmt.Errorf("primary domain is required")
	}

	proxyConfigMu.Lock()
	defer proxyConfigMu.Unlock()

	realms := collectKrbRealms(primary)
	if len(realms) == 0 {
		return fmt.Errorf("no realms with KRB-enabled DCs discovered")
	}

	realmKDCs := make(map[string][]string, len(realms))
	for _, realm := range realms {
		domain := normalizeDomainForConf(realm)
		kdcs := uniqueSortedKDCs(krbServersForDomain(domain))
		if len(kdcs) == 0 {
			continue
		}
		realmKDCs[realm] = kdcs
	}

	if len(realmKDCs) == 0 {
		return fmt.Errorf("no explicit KDCs available for discovered realms")
	}

	content := buildDirectKrb5Conf(primary, realms, realmKDCs)
	if err := os.WriteFile(localKrb5ConfPath, []byte(content), 0644); err != nil {
		return fmt.Errorf("failed to write %s: %w", localKrb5ConfPath, err)
	}

	logging.Infof("[KRB5-PROXY] Restored %s with explicit KDCs for %d realm(s): %s", localKrb5ConfPath, len(realmKDCs), strings.Join(realms, ", "))
	return nil
}

// BuildDirectKrb5ConfFromTopology renders a direct /etc/krb5.conf style
// configuration using the discovered KDC topology for the primary domain and
// any discovered trusted domains.
func BuildDirectKrb5ConfFromTopology(primaryDomain string) (string, error) {
	primary := normalizeDomainForConf(primaryDomain)
	if primary == "" {
		return "", fmt.Errorf("primary domain is required")
	}

	realms := collectKrbRealms(primary)
	if len(realms) == 0 {
		return "", fmt.Errorf("no realms with KRB-enabled DCs discovered")
	}

	realmKDCs := make(map[string][]string, len(realms))
	for _, realm := range realms {
		domain := normalizeDomainForConf(realm)
		kdcs := uniqueSortedKDCs(krbServersForDomain(domain))
		if len(kdcs) == 0 {
			continue
		}
		realmKDCs[realm] = kdcs
	}

	if len(realmKDCs) == 0 {
		return "", fmt.Errorf("no explicit KDCs available for discovered realms")
	}

	return buildDirectKrb5Conf(primary, realms, realmKDCs), nil
}

// WriteDirectKrb5ConfFromTopology writes a best-effort direct krb5.conf using
// the discovered KDC topology.
func WriteDirectKrb5ConfFromTopology(primaryDomain string, path string) error {
	content, err := BuildDirectKrb5ConfFromTopology(primaryDomain)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		return fmt.Errorf("failed to write %s: %w", path, err)
	}
	return nil
}

func collectKrbRealms(primaryDomain string) []string {
	knownDomains := knownDomains()
	realmSet := make(map[string]struct{}, len(knownDomains)+1)

	for _, domain := range knownDomains {
		normalized := normalizeDomainForConf(domain)
		if normalized == "" {
			continue
		}
		if len(krbServersForDomain(normalized)) == 0 {
			continue
		}
		realmSet[strings.ToUpper(normalized)] = struct{}{}
	}

	if len(krbServersForDomain(primaryDomain)) > 0 {
		realmSet[strings.ToUpper(primaryDomain)] = struct{}{}
	}

	realms := make([]string, 0, len(realmSet))
	for realm := range realmSet {
		realms = append(realms, realm)
	}
	sort.Strings(realms)
	return realms
}

func buildLocalKrb5Conf(primaryDomain string, realms []string) string {
	primaryRealm := strings.ToUpper(normalizeDomainForConf(primaryDomain))

	b := &strings.Builder{}
	b.WriteString("[libdefaults]\n")
	b.WriteString(" default_realm = ")
	b.WriteString(primaryRealm)
	b.WriteString("\n")
	b.WriteString(" dns_lookup_kdc = false\n")
	b.WriteString(" dns_lookup_realm = false\n")
	b.WriteString(" rdns = false\n\n")
	b.WriteString(" default_tkt_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96\n")
	b.WriteString(" default_tgs_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96\n")
	b.WriteString(" permitted_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96\n\n")

	b.WriteString("[realms]\n")
	for _, realm := range realms {
		b.WriteString(" ")
		b.WriteString(realm)
		b.WriteString(" = {\n")
		b.WriteString("  kdc = localhost\n")
		b.WriteString(" }\n")
	}
	b.WriteString("\n")

	b.WriteString("[domain_realm]\n")
	for _, realm := range realms {
		domain := strings.ToLower(realm)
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
	}

	return b.String()
}

func buildDirectKrb5Conf(primaryDomain string, realms []string, realmKDCs map[string][]string) string {
	primaryRealm := strings.ToUpper(normalizeDomainForConf(primaryDomain))

	b := &strings.Builder{}
	b.WriteString("[libdefaults]\n")
	b.WriteString(" default_realm = ")
	b.WriteString(primaryRealm)
	b.WriteString("\n")
	b.WriteString(" dns_lookup_kdc = false\n")
	b.WriteString(" dns_lookup_realm = false\n")
	b.WriteString(" rdns = false\n\n")
	b.WriteString(" default_tkt_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96\n")
	b.WriteString(" default_tgs_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96\n")
	b.WriteString(" permitted_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96\n\n")

	b.WriteString("[realms]\n")
	for _, realm := range realms {
		kdcs := realmKDCs[realm]
		if len(kdcs) == 0 {
			continue
		}
		b.WriteString(" ")
		b.WriteString(realm)
		b.WriteString(" = {\n")
		for _, kdc := range kdcs {
			b.WriteString("  kdc = ")
			b.WriteString(kdc)
			b.WriteString("\n")
		}
		b.WriteString(" }\n")
	}
	b.WriteString("\n")

	b.WriteString("[domain_realm]\n")
	for _, realm := range realms {
		if len(realmKDCs[realm]) == 0 {
			continue
		}
		domain := strings.ToLower(realm)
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
	}

	return b.String()
}

func uniqueSortedKDCs(input []string) []string {
	seen := make(map[string]struct{}, len(input))
	result := make([]string, 0, len(input))
	for _, raw := range input {
		kdc := strings.TrimSpace(raw)
		if kdc == "" {
			continue
		}
		key := strings.ToLower(kdc)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, kdc)
	}
	sort.Strings(result)
	return result
}

func normalizeDomainForConf(domain string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
}
