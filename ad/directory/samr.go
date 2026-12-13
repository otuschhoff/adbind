package directory

import (
	"context"
	"errors"
	"fmt"
	"strings"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

// [MS-SAMR] 2.2.1.11 sAMAccountType decimal values returned by Active Directory.
const (
	SAMGroupObject          = "268435456" // 0x10000000 SAM_GROUP_OBJECT
	SAMGroupNonSecurity     = "268435457" // 0x10000001 SAM_NON_SECURITY_GROUP_OBJECT
	SAMAliasObject          = "536870912" // 0x20000000 SAM_ALIAS_OBJECT
	SAMAliasNonSecurity     = "536870913" // 0x20000001 SAM_NON_SECURITY_ALIAS_OBJECT
	SAMNormalUserAccount    = "805306368" // 0x30000000 SAM_USER_OBJECT
	SAMMachineAccountObject = "805306369" // 0x30000001 SAM_MACHINE_ACCOUNT

	// MinCustomRID is the lowest Active Directory relative identifier assigned
	// to non-builtin, non-well-known domain objects.
	MinCustomRID uint64 = 1000

	builtinSIDPrefix   = "S-1-5-32-"
	builtinSIDHyphens  = 4
	attrSAMAccountType = "sAMAccountType"
	attrAdminCount     = "adminCount"
	attrCriticalSystem = "isCriticalSystemObject"
	attrObjectClass    = "objectclass"
)

// ErrMemberAbsenceUnproven is returned by [CheckDirectMembers] when a member
// is not matched by `(member=<dn>)` and the directory does not also prove
// absence with a visible `(member=*)` witness (MS-ADTS §3.1.1.4.4).
var ErrMemberAbsenceUnproven = errors.New("directory: did not prove member absence or attribute visibility")

// IsLocalMemberGroupType reports whether accountType is one of the four
// [MS-SAMR] 2.2.1.11 group/alias sAMAccountType values.
func IsLocalMemberGroupType(accountType string) bool {
	switch accountType {
	case SAMGroupObject, SAMGroupNonSecurity, SAMAliasObject, SAMAliasNonSecurity:
		return true
	default:
		return false
	}
}

// IsOrdinaryGroup reports whether entry is positively proven to be a
// non-reserved, non-protected Active Directory group: custom RID >= 1000,
// standard group/alias sAMAccountType, adminCount == "0", and
// isCriticalSystemObject == "FALSE". Unset or unreadable markers return false.
func IsOrdinaryGroup(entry *adldap.Entry, rid uint64) bool {
	if entry == nil || rid < MinCustomRID {
		return false
	}
	if !IsLocalMemberGroupType(entry.Text(attrSAMAccountType)) {
		return false
	}
	return entry.Text(attrAdminCount) == "0" &&
		strings.EqualFold(entry.Text(attrCriticalSystem), "FALSE")
}

// HasExactObjectClass reports whether entry contains a single unoptioned
// objectClass attribute including class (case-insensitive). Duplicate or
// optioned objectClass attributes are rejected as untrusted evidence.
func HasExactObjectClass(entry *adldap.Entry, class string) bool {
	if entry == nil {
		return false
	}
	found, matched := false, false
	for _, attr := range entry.Attributes {
		name := strings.ToLower(attr.Name)
		if strings.HasPrefix(name, attrObjectClass+";") || (name == attrObjectClass && found) {
			return false
		}
		if name == attrObjectClass {
			found = true
			for _, value := range attr.Values {
				matched = matched || strings.EqualFold(string(value), class)
			}
		}
	}
	return matched
}

// IsNormalUser reports whether entry is a standard AD user account (person +
// user, SAM_USER_OBJECT, and neither computer nor group).
func IsNormalUser(entry *adldap.Entry) bool {
	if entry == nil {
		return false
	}
	return entry.Text(attrSAMAccountType) == SAMNormalUserAccount &&
		HasExactObjectClass(entry, "user") &&
		HasExactObjectClass(entry, "person") &&
		!HasExactObjectClass(entry, "computer") &&
		!HasExactObjectClass(entry, "group")
}

// IsPreservedDesiredStateObject reports whether a non-user direct group member
// (nested group, computer, foreignSecurityPrincipal, or contact) is a known
// Active Directory object type that should be preserved during desired-state
// user membership convergence.
func IsPreservedDesiredStateObject(entry *adldap.Entry, sidBytes []byte, sid, accountType string, local bool) bool {
	if entry == nil {
		return false
	}
	switch {
	case HasExactObjectClass(entry, "group"):
		if !IsLocalMemberGroupType(accountType) {
			return false
		}
		return local || (accountType == SAMAliasObject && strings.HasPrefix(sid, builtinSIDPrefix) && strings.Count(sid, "-") == builtinSIDHyphens)
	case HasExactObjectClass(entry, "computer"):
		return local && accountType == SAMMachineAccountObject
	case HasExactObjectClass(entry, "foreignSecurityPrincipal"):
		return sid != "" && accountType == ""
	case HasExactObjectClass(entry, "contact"):
		return sidBytes == nil && accountType == "" && !HasExactObjectClass(entry, "user")
	default:
		return false
	}
}

// CheckDirectMembers tests direct membership of each DN in members on
// groupDN (pinned by groupGUID). It returns the indices of members whose
// current state differs from wantPresent.
//
// Because Active Directory treats unreadable attributes as absent during LDAP
// filter evaluation (MS-ADTS §3.1.1.4.4), any negative match is confirmed with
// `(&(!(member=<dn>))(member=*))` on the same pinned group before accepting
// absence; if that witness fails, [ErrMemberAbsenceUnproven] is returned.
func CheckDirectMembers(
	ctx context.Context,
	q Querier,
	groupDN, groupGUID string,
	members []string,
	wantPresent bool,
) ([]int, error) {
	if ctx == nil || isNilInterface(q) {
		return nil, ErrMalformed
	}
	parsedGUID, err := secdesc.ParseGUID(groupGUID)
	if err != nil {
		return nil, ErrMalformed
	}
	guidClause := FilterObjectGUID(parsedGUID)
	var delta []int
	for i, memberDN := range members {
		present, checkErr := checkDirectMember(ctx, q, groupDN, parsedGUID, guidClause, memberDN)
		if checkErr != nil {
			return nil, checkErr
		}
		if present != wantPresent {
			delta = append(delta, i)
		}
	}
	return delta, nil
}

func checkDirectMember(
	ctx context.Context,
	q Querier,
	groupDN string,
	parsedGUID secdesc.GUID,
	guidClause, memberDN string,
) (bool, error) {
	link := FilterEquals(schema.AttrMember, memberDN)
	present, err := testDirectMemberFilter(ctx, q, groupDN, parsedGUID, guidClause, link)
	if err != nil || present {
		return present, err
	}
	absent, err := testDirectMemberFilter(
		ctx, q, groupDN, parsedGUID, guidClause,
		FilterAnd(FilterNot(link), "("+schema.AttrMember+"=*)"),
	)
	if err != nil {
		return false, err
	}
	if !absent {
		return false, ErrMemberAbsenceUnproven
	}
	return false, nil
}

func testDirectMemberFilter(
	ctx context.Context,
	q Querier,
	groupDN string,
	expectedGUID secdesc.GUID,
	guidClause, testClause string,
) (bool, error) {
	rows, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       groupDN,
		Scope:        adldap.ScopeBaseObject,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    uniqueSearchSizeLimit,
		Filter:       FilterAnd(FilterGroups(), guidClause, testClause),
		Attributes:   []string{schema.AttrObjectGUID},
	})
	if err != nil {
		return false, fmt.Errorf("test direct member filter: %w", err)
	}
	if len(rows) == 0 {
		return false, nil
	}
	if len(rows) != 1 || !equalCanonicalDN(rows[0].DN, groupDN) {
		return false, ErrMalformed
	}
	gotGUID, ok := rows[0].GUID()
	if !ok || gotGUID != expectedGUID {
		return false, ErrMalformed
	}
	return true, nil
}
