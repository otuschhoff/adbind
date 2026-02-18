package krb5

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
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

	primaryKDCs := dcrouter.GetKRBServersForDomain(primary)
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

func collectKrbRealms(primaryDomain string) []string {
	knownDomains := dcrouter.GetKnownDomains()
	realmSet := make(map[string]struct{}, len(knownDomains)+1)

	for _, domain := range knownDomains {
		normalized := normalizeDomainForConf(domain)
		if normalized == "" {
			continue
		}
		if len(dcrouter.GetKRBServersForDomain(normalized)) == 0 {
			continue
		}
		realmSet[strings.ToUpper(normalized)] = struct{}{}
	}

	if len(dcrouter.GetKRBServersForDomain(primaryDomain)) > 0 {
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

func normalizeDomainForConf(domain string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
}
