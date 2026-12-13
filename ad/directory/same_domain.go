package directory

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

// ErrProtectedGroup is returned by [FindOrdinaryGroupByGUID] when a matched
// group fails ordinary-group protection checks (RID < 1000, adminCount != 0,
// or isCriticalSystemObject != FALSE).
var ErrProtectedGroup = errors.New("directory: group is protected or protection status is not established")

// SameDomainIdentity is a verified same-domain Active Directory object
// identity with its parsed domain RID.
type SameDomainIdentity struct {
	GUID    string
	DN      string
	Account string
	RID     uint64
}

// ParseSameDomainIdentity verifies that entry lies strictly below base, has a
// valid objectGUID and objectSid within localSID, and has a non-empty valid
// sAMAccountName.
func ParseSameDomainIdentity(entry *adldap.Entry, base *adldap.DN, localSID string) (SameDomainIdentity, bool) {
	if entry == nil || base == nil || localSID == "" {
		return SameDomainIdentity{}, false
	}
	dn, err := adldap.ParseDN(entry.DN)
	if err != nil || !base.AncestorOf(dn) {
		return SameDomainIdentity{}, false
	}
	guid, guidOK := entry.GUID()
	sid, sidOK := entry.SID()
	account := entry.Text(schema.AttrSAMAccountName)
	if !guidOK || !sidOK || account == "" || !validSameDomainText(account) {
		return SameDomainIdentity{}, false
	}
	rest, found := strings.CutPrefix(sid.String(), localSID+"-")
	rid, ridErr := strconv.ParseUint(rest, decimalBase, uint32BitSize)
	if !found || ridErr != nil || rid == 0 {
		return SameDomainIdentity{}, false
	}
	return SameDomainIdentity{
		GUID:    guid.String(),
		DN:      entry.DN,
		Account: account,
		RID:     rid,
	}, true
}

// FindOrdinaryGroupByGUID resolves a unique same-domain group by objectGUID
// under baseDN and verifies [IsOrdinaryGroup].
func FindOrdinaryGroupByGUID(
	ctx context.Context,
	q Querier,
	baseDN, localSID, guid string,
) (SameDomainIdentity, error) {
	if ctx == nil || isNilInterface(q) {
		return SameDomainIdentity{}, ErrMalformed
	}
	base, err := adldap.ParseDN(strings.TrimSpace(baseDN))
	if err != nil {
		return SameDomainIdentity{}, ErrMalformed
	}
	parsedGUID, err := secdesc.ParseGUID(guid)
	if err != nil {
		return SameDomainIdentity{}, ErrMalformed
	}
	rows, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       base.String(),
		Scope:        adldap.ScopeWholeSubtree,
		DerefAliases: adldap.NeverDerefAliases,
		Filter:       FilterAnd(FilterGroups(), FilterObjectGUID(parsedGUID)),
		Attributes: []string{
			schema.AttrObjectGUID, schema.AttrObjectSID, schema.AttrSAMAccountName,
			attrSAMAccountType, attrAdminCount, attrCriticalSystem,
		},
	})
	if err != nil {
		return SameDomainIdentity{}, fmt.Errorf("query ordinary group %q: %w", parsedGUID.String(), err)
	}
	if len(rows) != 1 {
		return SameDomainIdentity{}, ErrNotFound
	}
	id, ok := ParseSameDomainIdentity(&rows[0], base, localSID)
	if !ok || id.GUID != parsedGUID.String() {
		return SameDomainIdentity{}, ErrMalformed
	}
	if !IsOrdinaryGroup(&rows[0], id.RID) {
		return SameDomainIdentity{}, ErrProtectedGroup
	}
	return id, nil
}

// ResolveSameDomainMembers resolves a batch of exact same-domain normal users
// or groups by objectGUID (when byGUID is true) or unqualified sAMAccountName
// (when byGUID is false). Every requested key must resolve uniquely and no
// unrequested rows may be returned.
func ResolveSameDomainMembers(
	ctx context.Context,
	q Querier,
	baseDN, localSID string,
	keys []string,
	byGUID bool,
) ([]SameDomainIdentity, error) {
	if ctx == nil || isNilInterface(q) || len(keys) == 0 {
		return nil, ErrMalformed
	}
	base, err := adldap.ParseDN(strings.TrimSpace(baseDN))
	if err != nil {
		return nil, ErrMalformed
	}
	filter, err := buildSameDomainMemberFilter(keys, byGUID)
	if err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       base.String(),
		Scope:        adldap.ScopeWholeSubtree,
		DerefAliases: adldap.NeverDerefAliases,
		Filter:       filter,
		Attributes: []string{
			schema.AttrObjectGUID, schema.AttrObjectSID, "objectClass",
			schema.AttrSAMAccountName, attrSAMAccountType,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("query same-domain members: %w", err)
	}
	return selectSameDomainMembers(rows, base, localSID, keys, byGUID)
}

func buildSameDomainMemberFilter(keys []string, byGUID bool) (string, error) {
	var filter strings.Builder
	filter.WriteString("(&(|(&(objectCategory=person)(objectClass=user)(sAMAccountType=")
	filter.WriteString(SAMNormalUserAccount)
	filter.WriteString("))(objectClass=group))(|")
	for _, key := range keys {
		if byGUID {
			parsed, err := secdesc.ParseGUID(key)
			if err != nil {
				return "", ErrMalformed
			}
			filter.WriteString(FilterObjectGUID(parsed))
			continue
		}
		if key == "" || !validSameDomainText(key) || strings.ContainsAny(key, "\\/@") {
			return "", ErrMalformed
		}
		filter.WriteString(FilterEquals(schema.AttrSAMAccountName, key))
	}
	filter.WriteString("))")
	return filter.String(), nil
}

func selectSameDomainMembers(
	rows []adldap.Entry,
	base *adldap.DN,
	localSID string,
	keys []string,
	byGUID bool,
) ([]SameDomainIdentity, error) {
	candidates, err := indexSameDomainCandidates(rows, base, localSID, byGUID)
	if err != nil {
		return nil, err
	}
	users := make([]SameDomainIdentity, 0, len(keys))
	seen := make(map[string]bool, len(keys))
	for _, key := range keys {
		user, ok := candidates[strings.ToLower(key)]
		if !ok {
			return nil, ErrNotFound
		}
		if !sameDomainKeyMatches(user, key, byGUID) {
			return nil, ErrMalformed
		}
		if !seen[user.GUID] {
			users = append(users, user)
			seen[user.GUID] = true
		}
	}
	if len(users) != len(rows) {
		return nil, ErrMalformed
	}
	return users, nil
}

func indexSameDomainCandidates(
	rows []adldap.Entry,
	base *adldap.DN,
	localSID string,
	byGUID bool,
) (map[string]SameDomainIdentity, error) {
	candidates := make(map[string]SameDomainIdentity, len(rows))
	for i := range rows {
		id, ok := ParseSameDomainIdentity(&rows[i], base, localSID)
		accountType := rows[i].Text(attrSAMAccountType)
		if !ok || (accountType != SAMNormalUserAccount && !IsLocalMemberGroupType(accountType)) {
			return nil, ErrMalformed
		}
		k := id.GUID
		if !byGUID {
			k = strings.ToLower(id.Account)
		}
		if _, exists := candidates[k]; exists {
			return nil, ErrAmbiguous
		}
		candidates[k] = id
	}
	return candidates, nil
}

func sameDomainKeyMatches(user SameDomainIdentity, key string, byGUID bool) bool {
	if byGUID {
		return user.GUID == strings.ToLower(key)
	}
	return strings.EqualFold(user.Account, key)
}

func validSameDomainText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
