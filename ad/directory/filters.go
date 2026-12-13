package directory

import (
	"fmt"
	"strings"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
	"github.com/otuschhoff/adbind/ad/syntax"
)

// GroupScope identifies the Active Directory scope of a group.
type GroupScope string

// Active Directory group scopes decoded from groupType.
const (
	GroupScopeGlobal      GroupScope = "global"
	GroupScopeDomainLocal GroupScope = "domain_local"
	GroupScopeUniversal   GroupScope = "universal"
	GroupScopeUnknown     GroupScope = "unknown"
)

// GroupCategory identifies whether an Active Directory group is security-enabled
// or a distribution group.
type GroupCategory string

// Active Directory group categories decoded from groupType.
const (
	GroupCategorySecurity     GroupCategory = "security"
	GroupCategoryDistribution GroupCategory = "distribution"
)

// FilterUsers returns an LDAP filter matching Active Directory user objects
// (excluding computer accounts).
func FilterUsers() string {
	return "(&(objectCategory=person)(objectClass=user)(!(objectClass=computer)))"
}

// FilterGroups returns an LDAP filter matching Active Directory group objects.
func FilterGroups() string {
	return "(objectClass=group)"
}

// FilterComputers returns an LDAP filter matching Active Directory computer objects.
func FilterComputers() string {
	return "(objectClass=computer)"
}

// FilterAccounts returns an LDAP filter matching Active Directory user or
// computer security principal accounts.
func FilterAccounts() string {
	return "(|(objectClass=user)(objectClass=computer))"
}

// FilterDisabledAccounts returns an LDAP filter matching accounts with
// ACCOUNTDISABLE set in userAccountControl.
func FilterDisabledAccounts() string {
	return FilterBitAnd(schema.AttrUserAccountControl, syntax.UACAccountDisable)
}

// FilterPOSIXUsers returns an LDAP filter matching objects that carry both
// RFC 2307 uidNumber and gidNumber attributes.
func FilterPOSIXUsers() string {
	return "(&(" + schema.AttrUIDNumber + "=*)(" + schema.AttrGIDNumber + "=*))"
}

// FilterPOSIXGroups returns an LDAP filter matching objects that carry an
// RFC 2307 gidNumber attribute.
func FilterPOSIXGroups() string {
	return "(" + schema.AttrGIDNumber + "=*)"
}

// FilterGroupScope returns an LDAP filter matching groups of the requested
// scope, or "" if scope is unrecognized.
func FilterGroupScope(scope GroupScope) string {
	switch scope {
	case GroupScopeGlobal:
		return FilterBitAnd(attrGroupType, syntax.GroupTypeAccountGlobal)
	case GroupScopeDomainLocal:
		return FilterBitAnd(attrGroupType, syntax.GroupTypeResourceLocal)
	case GroupScopeUniversal:
		return FilterBitAnd(attrGroupType, syntax.GroupTypeUniversal)
	case GroupScopeUnknown:
		return ""
	default:
		return ""
	}
}

// FilterGroupCategory returns an LDAP filter matching security groups (when
// security is true) or distribution groups (when security is false).
func FilterGroupCategory(security bool) string {
	clause := FilterBitAnd(attrGroupType, syntax.GroupTypeSecurityEnabled)
	if security {
		return clause
	}
	return FilterNot(clause)
}

// FilterBitAnd builds an Active Directory LDAP_MATCHING_RULE_BIT_AND filter.
// attr must be a trusted LDAP attribute description.
func FilterBitAnd(attr string, bit uint32) string {
	return fmt.Sprintf("(%s:%s:=%d)", attr, schema.MatchingRuleBitAnd, bit)
}

// FilterBitOr builds an Active Directory LDAP_MATCHING_RULE_BIT_OR filter.
// attr must be a trusted LDAP attribute description.
func FilterBitOr(attr string, bit uint32) string {
	return fmt.Sprintf("(%s:%s:=%d)", attr, schema.MatchingRuleBitOr, bit)
}

// FilterInChain builds an Active Directory LDAP_MATCHING_RULE_IN_CHAIN filter
// with dn escaped for RFC 4515 filter syntax. attr must be a trusted LDAP
// attribute description.
func FilterInChain(attr, dn string) string {
	return "(" + attr + ":" + schema.MatchingRuleInChain + ":=" + adldap.EscapeFilter(dn) + ")"
}

// FilterEquals builds an RFC 4515 exact equality filter with value escaped.
// attr must be a trusted LDAP attribute description.
func FilterEquals(attr, value string) string {
	return "(" + attr + "=" + adldap.EscapeFilter(value) + ")"
}

// FilterPrefix builds an RFC 4515 prefix filter (attr=escaped*) with prefix escaped.
// attr must be a trusted LDAP attribute description.
func FilterPrefix(attr, prefix string) string {
	return "(" + attr + "=" + adldap.EscapeFilter(prefix) + "*)"
}

// FilterSubstring builds an RFC 4515 substring filter (attr=*escaped*) with sub escaped.
// attr must be a trusted LDAP attribute description.
func FilterSubstring(attr, sub string) string {
	return "(" + attr + "=*" + adldap.EscapeFilter(sub) + "*)"
}

// FilterBinaryEquals builds a binary equality filter using [adldap.EscapeBinaryFilter].
// attr must be a trusted LDAP attribute description.
func FilterBinaryEquals(attr string, raw []byte) string {
	return "(" + attr + "=" + adldap.EscapeBinaryFilter(raw) + ")"
}

// FilterObjectGUID builds an (objectGUID=\xx...) equality filter.
func FilterObjectGUID(guid secdesc.GUID) string {
	return FilterBinaryEquals(schema.AttrObjectGUID, guid.Bytes())
}

// FilterObjectSID builds an (objectSid=\xx...) equality filter.
func FilterObjectSID(sid secdesc.SID) (string, error) {
	wire, err := secdesc.EncodeSID(sid)
	if err != nil {
		return "", fmt.Errorf("encode sid for filter: %w", err)
	}
	return FilterBinaryEquals(schema.AttrObjectSID, wire), nil
}

// FilterAnd combines non-empty filter clauses with an LDAP AND operator.
func FilterAnd(clauses ...string) string {
	return combineFilter('&', clauses)
}

// FilterOr combines non-empty filter clauses with an LDAP OR operator.
func FilterOr(clauses ...string) string {
	return combineFilter('|', clauses)
}

// FilterNot negates a non-empty filter clause.
func FilterNot(clause string) string {
	if clause == "" {
		return ""
	}
	return "(!" + clause + ")"
}

func combineFilter(op byte, clauses []string) string {
	count, total := 0, 0
	var single string
	for _, c := range clauses {
		if c == "" {
			continue
		}
		count++
		single = c
		total += len(c)
	}
	switch count {
	case 0:
		return ""
	case 1:
		return single
	}
	const filterWrapperBytes = 3 // "(", op, ")"
	var b strings.Builder
	b.Grow(total + filterWrapperBytes)
	b.WriteByte('(')
	b.WriteByte(op)
	for _, c := range clauses {
		if c != "" {
			b.WriteString(c)
		}
	}
	b.WriteByte(')')
	return b.String()
}
