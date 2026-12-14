package directory

import (
	"strings"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

// CollectSameDomainLinkDNs filters rawDNs to unique canonical DNs that belong
// to the same Active Directory domain as domainDN.
//
//nolint:revive // DNs is the plural of DN (Distinguished Name), not DNS.
func CollectSameDomainLinkDNs(domainDN *adldap.DN, rawDNs []string) []string {
	if domainDN == nil || len(rawDNs) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(rawDNs))
	targets := make([]string, 0, len(rawDNs))
	for _, rawDN := range rawDNs {
		dn, err := adldap.ParseDN(rawDN)
		if err != nil || !dn.InSameDomain(domainDN) {
			continue
		}
		canon := dn.String()
		key := strings.ToLower(canon)
		if _, dup := seen[key]; !dup {
			seen[key] = struct{}{}
			targets = append(targets, canon)
		}
	}
	return targets
}

// FormatLinkValue formats a raw LDAP DN using an optional lowercase-DN to
// account-name map (e.g., from [ResolveDNAccounts]) as "<label> (<OUPath>)",
// falling back to the DN leaf value or rawDN.
func FormatLinkValue(rawDN string, resolved map[string]string) string {
	dn, err := adldap.ParseDN(rawDN)
	if err != nil || dn == nil {
		return rawDN
	}
	label := resolved[strings.ToLower(dn.String())]
	if label == "" {
		label = dn.LeafValue()
		if label == "" {
			return rawDN
		}
	}
	ou := dn.OUPath()
	if ou == "" {
		return label
	}
	return label + " (" + ou + ")"
}

// POSIXUserProjectionAttrs returns the six RFC 2307 POSIX user attribute names
// (uidNumber, gidNumber, homeAttr, loginShell, gecos, uid). When homeAttr is
// empty it defaults to "unixHomeDirectory".
func POSIXUserProjectionAttrs(homeAttr string) []string {
	if homeAttr == "" {
		homeAttr = attrUnixHomeDirectory
	}
	return []string{
		schema.AttrUIDNumber,
		schema.AttrGIDNumber,
		homeAttr,
		attrLoginShell,
		attrGECOS,
		attrUID,
	}
}

// FilterGroupMatrixExtra builds an optional LDAP extra-filter for
// [ListEffectiveUserGroupMatrix] that excludes groups whose sAMAccountName
// starts with excludePrefix and/or matches groupFilter as a substring of
// sAMAccountName, cn, or description.
func FilterGroupMatrixExtra(excludePrefix, groupFilter string) string {
	var clauses []string
	if excludePrefix != "" {
		clauses = append(clauses, FilterNot(FilterPrefix(schema.AttrSAMAccountName, excludePrefix)))
	}
	if groupFilter != "" {
		clauses = append(clauses, FilterOr(
			FilterSubstring(schema.AttrSAMAccountName, groupFilter),
			FilterSubstring(attrCN, groupFilter),
			FilterSubstring(attrDescription, groupFilter),
		))
	}
	return FilterAnd(clauses...)
}
