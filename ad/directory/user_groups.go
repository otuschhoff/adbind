package directory

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

// UserGroupSummary describes one resolved direct memberOf group for a user.
type UserGroupSummary struct {
	DN          string
	Account     string
	Category    GroupCategory
	HasCategory bool
	HasPOSIX    bool
}

// UserGroupsDetail holds a user's resolved direct groups and optional RFC 2307
// POSIX primary group name.
type UserGroupsDetail struct {
	Groups            []UserGroupSummary
	POSIXPrimaryGroup string
	Complete          bool
}

// ResolveUserGroups resolves a user's direct memberOf DNs (partitioned by
// domainBase) and optionally resolves gidNumber to its POSIX primary group
// account name.
func ResolveUserGroups(
	ctx context.Context,
	q Querier,
	domainBase string,
	memberOfDNs []string,
	gidNumber string,
) (UserGroupsDetail, error) {
	if ctx == nil || isNilInterface(q) {
		return UserGroupsDetail{}, ErrMalformed
	}
	baseDN, err := adldap.ParseDN(strings.TrimSpace(domainBase))
	if err != nil {
		return UserGroupsDetail{}, ErrMalformed
	}

	detail := UserGroupsDetail{Complete: true}
	var resolveErr error
	if len(memberOfDNs) > 0 {
		groups, ok, gErr := resolveDirectUserGroups(ctx, q, baseDN, memberOfDNs)
		detail.Groups = groups
		detail.Complete = detail.Complete && ok
		resolveErr = errors.Join(resolveErr, gErr)
	}
	if strings.TrimSpace(gidNumber) != "" {
		row, gidErr := FindGroupByGID(ctx, q, baseDN.String(), gidNumber, []string{schema.AttrSAMAccountName, attrCN})
		switch {
		case gidErr == nil:
			account := row.AccountOrCN()
			if account == "" {
				detail.Complete = false
			} else {
				detail.POSIXPrimaryGroup = account
			}
		case errors.Is(gidErr, ErrNotFound), errors.Is(gidErr, ErrAmbiguous), errors.Is(gidErr, ErrMalformed):
			detail.Complete = false
		default:
			detail.Complete = false
			resolveErr = errors.Join(resolveErr, gidErr)
		}
	}
	return detail, resolveErr
}

func resolveDirectUserGroups(
	ctx context.Context,
	q Querier,
	baseDN *adldap.DN,
	groupLinks []string,
) ([]UserGroupSummary, bool, error) {
	local, foreign, invalid := PartitionDNsByDomain(baseDN, groupLinks)
	resolved := make(map[string]UserGroupSummary, len(groupLinks))
	complete := len(invalid) == 0
	for _, rawDN := range foreign {
		if dn, err := adldap.ParseDN(rawDN); err == nil {
			resolved[strings.ToLower(dn.String())] = UserGroupSummary{DN: rawDN}
		}
	}
	entries, err := ResolveDNs(
		ctx, q, baseDN.String(), local,
		[]string{schema.AttrSAMAccountName, attrCN, attrGroupType, schema.AttrGIDNumber},
	)
	if err != nil {
		complete = false
	}
	for _, row := range entries {
		dn, parseErr := adldap.ParseDN(row.DN)
		if parseErr != nil {
			continue
		}
		_, cat, catOK := GroupKind(row)
		resolved[strings.ToLower(dn.String())] = UserGroupSummary{
			DN:          dn.String(),
			Account:     row.AccountOrCN(),
			Category:    cat,
			HasCategory: catOK,
			HasPOSIX:    row.Text(schema.AttrGIDNumber) != "",
		}
	}
	groups := make([]UserGroupSummary, 0, len(groupLinks))
	for _, rawDN := range groupLinks {
		if dn, dnErr := adldap.ParseDN(rawDN); dnErr == nil {
			if summary, ok := resolved[strings.ToLower(dn.String())]; ok {
				groups = append(groups, summary)
				continue
			}
		}
		complete = false
		groups = append(groups, UserGroupSummary{DN: rawDN})
	}
	slices.SortFunc(groups, func(a, b UserGroupSummary) int {
		if c := compareFold(a.Account, b.Account); c != 0 {
			return c
		}
		return compareFold(a.DN, b.DN)
	})
	return groups, complete, err
}

// MatchUniquePrincipal matches term under baseDN via [MatchPrincipals] and
// disambiguates multiple results by exact case-insensitive sAMAccountName or
// userPrincipalName match.
//
// On a unique match it returns (entry, nil, nil). When 0 entries match it
// returns (nil, nil, ErrNotFound). When multiple entries remain ambiguous it
// returns (nil, matches, ErrAmbiguous) so callers can format candidate previews.
func MatchUniquePrincipal(
	ctx context.Context,
	q Querier,
	baseDN, term string,
	opts MatchOptions,
) (*adldap.Entry, []*adldap.Entry, error) {
	rows, err := MatchPrincipals(ctx, q, baseDN, term, opts)
	if err != nil {
		return nil, nil, err
	}
	if len(rows) == 1 {
		return rows[0], nil, nil
	}
	trimmed := strings.TrimSpace(term)
	var exact []*adldap.Entry
	for _, row := range rows {
		sam := row.Text(schema.AttrSAMAccountName)
		upn := row.Text("userPrincipalName")
		if strings.EqualFold(sam, trimmed) || (upn != "" && strings.EqualFold(upn, trimmed)) {
			exact = append(exact, row)
		}
	}
	if len(exact) == 1 {
		return exact[0], nil, nil
	}
	return nil, rows, fmt.Errorf("match unique principal %q: %w", term, ErrAmbiguous)
}
