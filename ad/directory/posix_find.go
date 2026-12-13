package directory

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

// POSIXUserAttributesList returns the standard LDAP attributes needed to read
// and plan RFC 2307 POSIX user attributes. When homeAttr is empty it defaults
// to "unixHomeDirectory".
func POSIXUserAttributesList(homeAttr string) []string {
	if homeAttr == "" {
		homeAttr = attrUnixHomeDirectory
	}
	return []string{
		schema.AttrObjectGUID,
		schema.AttrSAMAccountName,
		attrCN,
		attrDisplayName,
		"userPrincipalName",
		attrObjectClassName,
		schema.AttrUIDNumber,
		schema.AttrGIDNumber,
		homeAttr,
		attrLoginShell,
		attrGECOS,
		attrUID,
	}
}

// POSIXGroupAttributesList returns the standard LDAP attributes needed to read
// and plan RFC 2307 POSIX group attributes.
func POSIXGroupAttributesList() []string {
	return []string{
		schema.AttrObjectGUID,
		schema.AttrSAMAccountName,
		attrCN,
		schema.AttrGIDNumber,
	}
}

// HasPOSIXUserAttrs reports whether entry carries both uidNumber and gidNumber.
func HasPOSIXUserAttrs(entry *adldap.Entry) bool {
	return entry != nil &&
		entry.Text(schema.AttrUIDNumber) != "" &&
		entry.Text(schema.AttrGIDNumber) != ""
}

// HasPOSIXGroupAttrs reports whether entry carries a gidNumber attribute.
func HasPOSIXGroupAttrs(entry *adldap.Entry) bool {
	return entry != nil && entry.Text(schema.AttrGIDNumber) != ""
}

// FindPOSIXUsers searches under baseDN for user objects matching term and
// decodes their RFC 2307 POSIX attributes sorted by sAMAccountName then DN.
// Returns (nil, nil) when no users match.
func FindPOSIXUsers(
	ctx context.Context,
	q Querier,
	baseDN, term, homeAttr string,
) ([]POSIXUser, error) {
	if homeAttr == "" {
		homeAttr = attrUnixHomeDirectory
	}
	rows, err := MatchPrincipals(ctx, q, baseDN, term, MatchOptions{
		Kinds:      []PrincipalKind{PrincipalUser},
		Attributes: POSIXUserAttributesList(homeAttr),
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return decodePOSIXUsers(rows, homeAttr)
}

// FindUniquePOSIXUser matches a single POSIX user under baseDN, narrowing
// multiple matches by exact sAMAccountName or userPrincipalName. When 0 users
// match it returns (POSIXUser{}, nil, ErrNotFound); when multiple users remain
// ambiguous it returns (POSIXUser{}, candidates, ErrAmbiguous).
func FindUniquePOSIXUser(
	ctx context.Context,
	q Querier,
	baseDN, term, homeAttr string,
) (POSIXUser, []POSIXUser, error) {
	if homeAttr == "" {
		homeAttr = attrUnixHomeDirectory
	}
	hit, matches, err := MatchUniquePrincipal(ctx, q, baseDN, term, MatchOptions{
		Kinds:      []PrincipalKind{PrincipalUser},
		Attributes: POSIXUserAttributesList(homeAttr),
	})
	if err != nil {
		if errors.Is(err, ErrAmbiguous) {
			candidates, decErr := decodePOSIXUsers(matches, homeAttr)
			if decErr != nil {
				return POSIXUser{}, nil, decErr
			}
			return POSIXUser{}, candidates, err
		}
		return POSIXUser{}, nil, err
	}
	decoded, decErr := decodePOSIXUsers([]*adldap.Entry{hit}, homeAttr)
	if decErr != nil {
		return POSIXUser{}, nil, decErr
	}
	return decoded[0], nil, nil
}

// FindPOSIXGroups searches under baseDN for group objects matching term and
// optional extraFilter, returning decoded [POSIXGroup] entries sorted by
// sAMAccountName then DN. Returns (nil, nil) when no groups match.
func FindPOSIXGroups(
	ctx context.Context,
	q Querier,
	baseDN, term, extraFilter string,
) ([]POSIXGroup, error) {
	rows, err := MatchPrincipals(ctx, q, baseDN, term, MatchOptions{
		Kinds:       []PrincipalKind{PrincipalGroup},
		Attributes:  POSIXGroupAttributesList(),
		ExtraFilter: extraFilter,
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return decodePOSIXGroups(rows)
}

// FindUniquePOSIXGroup matches a single POSIX group under baseDN, narrowing
// multiple matches by exact sAMAccountName. When 0 groups match it returns
// (POSIXGroup{}, nil, ErrNotFound); when multiple groups remain ambiguous it
// returns (POSIXGroup{}, candidates, ErrAmbiguous).
func FindUniquePOSIXGroup(
	ctx context.Context,
	q Querier,
	baseDN, term, extraFilter string,
) (POSIXGroup, []POSIXGroup, error) {
	hit, matches, err := MatchUniquePrincipal(ctx, q, baseDN, term, MatchOptions{
		Kinds:       []PrincipalKind{PrincipalGroup},
		Attributes:  POSIXGroupAttributesList(),
		ExtraFilter: extraFilter,
	})
	if err != nil {
		if errors.Is(err, ErrAmbiguous) {
			candidates, decErr := decodePOSIXGroups(matches)
			if decErr != nil {
				return POSIXGroup{}, nil, decErr
			}
			return POSIXGroup{}, candidates, err
		}
		return POSIXGroup{}, nil, err
	}
	decoded, decErr := decodePOSIXGroups([]*adldap.Entry{hit})
	if decErr != nil {
		return POSIXGroup{}, nil, decErr
	}
	return decoded[0], nil, nil
}

func decodePOSIXUsers(rows []*adldap.Entry, homeAttr string) ([]POSIXUser, error) {
	out := make([]POSIXUser, 0, len(rows))
	for _, row := range rows {
		dn, dnErr := adldap.ParseDN(row.DN)
		guid, ok := row.GUID()
		if dnErr != nil || !ok {
			return nil, fmt.Errorf("decode posix user %q: %w", row.DN, ErrMalformed)
		}
		out = append(out, POSIXUser{
			Account:       row.Text(schema.AttrSAMAccountName),
			Name:          row.Text(attrCN),
			DisplayName:   row.Text(attrDisplayName),
			UPN:           row.Text("userPrincipalName"),
			DN:            dn.String(),
			GUID:          guid.String(),
			ObjectClasses: row.Texts(attrObjectClassName),
			UIDNumber:     row.Text(schema.AttrUIDNumber),
			GIDNumber:     row.Text(schema.AttrGIDNumber),
			HomeDirectory: row.Text(homeAttr),
			LoginShell:    row.Text(attrLoginShell),
			GECOS:         row.Text(attrGECOS),
			UID:           row.Text(attrUID),
		})
	}
	slices.SortFunc(out, func(a, b POSIXUser) int {
		return cmp.Or(compareFold(a.Account, b.Account), compareFold(a.DN, b.DN))
	})
	return out, nil
}

func decodePOSIXGroups(rows []*adldap.Entry) ([]POSIXGroup, error) {
	out := make([]POSIXGroup, 0, len(rows))
	for _, row := range rows {
		dn, dnErr := adldap.ParseDN(row.DN)
		guid, ok := row.GUID()
		if dnErr != nil || !ok {
			return nil, fmt.Errorf("decode posix group %q: %w", row.DN, ErrMalformed)
		}
		out = append(out, POSIXGroup{
			Account:   row.Text(schema.AttrSAMAccountName),
			Name:      row.Text(attrCN),
			DN:        dn.String(),
			GUID:      guid.String(),
			GIDNumber: row.Text(schema.AttrGIDNumber),
		})
	}
	slices.SortFunc(out, func(a, b POSIXGroup) int {
		return cmp.Or(compareFold(a.Account, b.Account), compareFold(a.DN, b.DN))
	})
	return out, nil
}
