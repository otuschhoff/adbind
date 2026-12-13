package directory

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

// DirectGroupRef identifies one direct group membership discovered under a
// search base.
type DirectGroupRef struct {
	GUID    string
	DN      string
	Account string
}

// ListDirectGroupsForMember queries searchBase for all Active Directory groups
// whose direct `member` attribute contains memberDN, returning results sorted
// ascending by GUID. If allowGUIDs is non-nil, only groups whose lowercase
// GUID appears in allowGUIDs are returned.
func ListDirectGroupsForMember(
	ctx context.Context,
	q Querier,
	searchBase, memberDN string,
	allowGUIDs map[string]bool,
) ([]DirectGroupRef, error) {
	if ctx == nil || isNilInterface(q) {
		return nil, ErrMalformed
	}
	base, err := adldap.ParseDN(strings.TrimSpace(searchBase))
	if err != nil {
		return nil, ErrMalformed
	}
	if _, parseErr := adldap.ParseDN(strings.TrimSpace(memberDN)); parseErr != nil {
		return nil, ErrMalformed
	}
	rows, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       base.String(),
		Scope:        adldap.ScopeWholeSubtree,
		DerefAliases: adldap.NeverDerefAliases,
		Filter:       FilterAnd(FilterGroups(), FilterEquals(schema.AttrMember, memberDN)),
		Attributes:   []string{schema.AttrObjectGUID, schema.AttrSAMAccountName},
	})
	if err != nil {
		return nil, fmt.Errorf("query direct groups for member: %w", err)
	}
	groups := make([]DirectGroupRef, 0, len(rows))
	for i := range rows {
		dn, dnErr := adldap.ParseDN(rows[i].DN)
		guid, guidOK := rows[i].GUID()
		account := rows[i].Text(schema.AttrSAMAccountName)
		if dnErr != nil || !base.EqualOrAncestorOf(dn) || !guidOK || account == "" {
			return nil, fmt.Errorf("direct group %q: %w", rows[i].DN, ErrMalformed)
		}
		guidStr := guid.String()
		if allowGUIDs != nil && !allowGUIDs[strings.ToLower(guidStr)] {
			continue
		}
		groups = append(groups, DirectGroupRef{
			GUID:    guidStr,
			DN:      dn.String(),
			Account: account,
		})
	}
	slices.SortFunc(groups, func(a, b DirectGroupRef) int {
		return cmp.Compare(a.GUID, b.GUID)
	})
	return groups, nil
}
