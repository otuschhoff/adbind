package krb5

import (
	"errors"
	"slices"
	"strings"
	"unicode"
)

const krb5ConfDisallowedChars = "{}[]="

// isValidKrb5ConfToken rejects control characters, whitespace, and MIT krb5.conf
// structural delimiters so untrusted domain/KDC values cannot inject sections or keys.
func isValidKrb5ConfToken(value string) bool {
	if value == "" || strings.ContainsAny(value, krb5ConfDisallowedChars) {
		return false
	}
	return strings.IndexFunc(value, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r)
	}) < 0
}

// SyncLocalKrb5ConfForProxy rejects unowned proxy Kerberos configuration writes.
//
// Deprecated: configure explicit host_integration.kerberos ownership instead.
func (o *Owner) SyncLocalKrb5ConfForProxy(primaryDomain string) error {
	if o == nil {
		return errors.New("krb5 owner is nil")
	}
	primary := normalizeDomainForConf(primaryDomain)
	if !isValidKrb5ConfToken(primary) {
		return errors.New("primary domain is required")
	}

	if o.proxies.Load() == 0 {
		return errors.New("krb5 proxy service is not running")
	}

	return errors.New("unowned Kerberos writes disabled; configure host_integration.kerberos")
}

// RestoreLocalKrb5ConfAfterProxy rejects unowned proxy Kerberos restoration.
//
// Deprecated: the explicit host ownership manager restores its exact baseline.
func RestoreLocalKrb5ConfAfterProxy(_ string) error {
	return errors.New("unowned Kerberos restore disabled; use the host ownership journal")
}

// BuildDirectKrb5ConfFromTopology renders a direct configuration using this owner's topology.
func (o *Owner) BuildDirectKrb5ConfFromTopology(primaryDomain string) (string, error) {
	if o == nil {
		return "", errors.New("krb5 owner is nil")
	}
	primary := normalizeDomainForConf(primaryDomain)
	if !isValidKrb5ConfToken(primary) {
		return "", errors.New("primary domain is required")
	}

	realms := o.topology.collectKrbRealms(primary)
	if len(realms) == 0 {
		return "", errors.New("no realms with KRB-enabled DCs discovered")
	}

	realmKDCs := make(map[string][]string, len(realms))
	for _, realm := range realms {
		domain := normalizeDomainForConf(realm)
		kdcs := uniqueSortedKDCs(o.topology.servers(domain))
		if len(kdcs) == 0 {
			continue
		}
		realmKDCs[realm] = kdcs
	}

	if len(realmKDCs) == 0 {
		return "", errors.New("no explicit KDCs available for discovered realms")
	}

	return buildDirectKrb5Conf(primary, realms, realmKDCs), nil
}

// WriteDirectKrb5ConfFromTopology writes a best-effort direct krb5.conf using
// the discovered KDC topology.
func WriteDirectKrb5ConfFromTopology(_ string, _ string) error {
	return errors.New("unowned Kerberos writes disabled; render BuildDirectKrb5ConfFromTopology and apply with explicit ownership")
}

func (t topology) collectKrbRealms(primaryDomain string) []string {
	knownDomains := t.domains()
	realmSet := make(map[string]struct{}, len(knownDomains)+1)

	for _, domain := range knownDomains {
		normalized := normalizeDomainForConf(domain)
		if !isValidKrb5ConfToken(normalized) {
			continue
		}
		if len(t.servers(normalized)) == 0 {
			continue
		}
		realmSet[strings.ToUpper(normalized)] = struct{}{}
	}

	if isValidKrb5ConfToken(primaryDomain) && len(t.servers(primaryDomain)) > 0 {
		realmSet[strings.ToUpper(primaryDomain)] = struct{}{}
	}

	realms := make([]string, 0, len(realmSet))
	for realm := range realmSet {
		realms = append(realms, realm)
	}
	slices.Sort(realms)
	return realms
}

func writeKrb5LibDefaults(b *strings.Builder, primaryDomain string) {
	primaryRealm := strings.ToUpper(normalizeDomainForConf(primaryDomain))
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
}

func writeKrb5DomainRealmEntry(b *strings.Builder, realm string) {
	domain := strings.ToLower(realm)
	b.WriteString(" .")
	b.WriteString(domain)
	b.WriteString(" = ")
	b.WriteString(realm)
	b.WriteString("\n ")
	b.WriteString(domain)
	b.WriteString(" = ")
	b.WriteString(realm)
	b.WriteByte('\n')
}

func buildLocalKrb5Conf(primaryDomain string, realms []string) string {
	var b strings.Builder
	writeKrb5LibDefaults(&b, primaryDomain)

	b.WriteString("[realms]\n")
	for _, realm := range realms {
		if !isValidKrb5ConfToken(realm) {
			continue
		}
		b.WriteString(" ")
		b.WriteString(realm)
		b.WriteString(" = {\n")
		b.WriteString("  kdc = localhost\n")
		b.WriteString(" }\n")
	}
	b.WriteString("\n[domain_realm]\n")
	for _, realm := range realms {
		if !isValidKrb5ConfToken(realm) {
			continue
		}
		writeKrb5DomainRealmEntry(&b, realm)
	}

	return b.String()
}

func buildDirectKrb5Conf(primaryDomain string, realms []string, realmKDCs map[string][]string) string {
	var b strings.Builder
	writeKrb5LibDefaults(&b, primaryDomain)

	b.WriteString("[realms]\n")
	for _, realm := range realms {
		if !isValidKrb5ConfToken(realm) {
			continue
		}
		kdcs := realmKDCs[realm]
		if len(kdcs) == 0 {
			continue
		}
		b.WriteString(" ")
		b.WriteString(realm)
		b.WriteString(" = {\n")
		for _, kdc := range kdcs {
			if !isValidKrb5ConfToken(kdc) {
				continue
			}
			b.WriteString("  kdc = ")
			b.WriteString(kdc)
			b.WriteByte('\n')
		}
		b.WriteString(" }\n")
	}
	b.WriteString("\n[domain_realm]\n")
	for _, realm := range realms {
		if !isValidKrb5ConfToken(realm) || len(realmKDCs[realm]) == 0 {
			continue
		}
		writeKrb5DomainRealmEntry(&b, realm)
	}
	return b.String()
}

func uniqueSortedKDCs(input []string) []string {
	seen := make(map[string]struct{}, len(input))
	result := make([]string, 0, len(input))
	for _, raw := range input {
		kdc := strings.TrimSpace(raw)
		if !isValidKrb5ConfToken(kdc) {
			continue
		}
		key := strings.ToLower(kdc)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, kdc)
	}
	slices.Sort(result)
	return result
}

func normalizeDomainForConf(domain string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
}
