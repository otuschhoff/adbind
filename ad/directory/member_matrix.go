package directory

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

const maxMatrixPreallocHint = 64

// MatrixGroup describes one group in an effective membership matrix.
type MatrixGroup struct {
	GUID        string
	DN          string
	Name        string
	Account     string
	Scope       string
	Description string
	TotalUsers  int
	Incomplete  bool
	Users       []string
}

// MatrixUser describes one user in an effective membership matrix.
type MatrixUser struct {
	GUID        string
	DN          string
	Account     string
	DisplayName string
	Enabled     *bool
	TotalGroups int
	Incomplete  bool
	Groups      []string
}

// EffectiveGroupMatrix holds the cross-tabulated effective user memberships of
// one or more matched groups.
type EffectiveGroupMatrix struct {
	Groups     []MatrixGroup
	Users      []MatrixUser
	Incomplete bool
}

// EffectiveUserMatrix holds the cross-tabulated effective group memberships of
// one or more matched users.
type EffectiveUserMatrix struct {
	Users      []MatrixUser
	Groups     []MatrixGroup
	Incomplete bool
}

// MatrixOptions configures [ListEffectiveGroupMemberMatrix] and
// [ListEffectiveUserGroupMatrix].
type MatrixOptions struct {
	MaxObjects   int
	MaxLinks     int
	MemberFilter string
	ExtraFilter  string
	ExcludeGroup func(account string) bool
}

// ListEffectiveGroupMemberMatrix queries searchBase using groupFilter for
// groups, resolves each group's effective users under domainBase, and returns
// the deduplicated, sorted group-to-user membership matrix.
func ListEffectiveGroupMemberMatrix(
	ctx context.Context,
	q Querier,
	domainBase, searchBase, groupFilter string,
	opts MatrixOptions,
) (EffectiveGroupMatrix, error) {
	result := EffectiveGroupMatrix{Groups: []MatrixGroup{}, Users: []MatrixUser{}}
	if ctx == nil || isNilInterface(q) {
		return result, ErrMalformed
	}
	domainDN, err := adldap.ParseDN(strings.TrimSpace(domainBase))
	if err != nil {
		return result, ErrMalformed
	}
	baseDN, err := adldap.ParseDN(strings.TrimSpace(searchBase))
	if err != nil {
		return result, ErrMalformed
	}

	matched, capped, err := findMatrixGroups(ctx, q, baseDN, groupFilter, opts.MaxObjects)
	if err != nil {
		return result, err
	}
	result.Incomplete = capped
	if len(matched) == 0 {
		return result, nil
	}

	users := map[string]*matrixUserAccum{}
	for i := range matched {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return result, fmt.Errorf("list effective group member matrix: %w", ctxErr)
		}
		total, gErr := collectMatrixGroupUsers(ctx, q, domainDN, matched[i], opts, users)
		matched[i].info.TotalUsers = total
		if gErr != nil {
			matched[i].info.Incomplete = true
			result.Incomplete = true
		}
		result.Groups = append(result.Groups, matched[i].info)
	}
	result.Users = finalizeMatrixUsers(users)
	return result, nil
}

// ListEffectiveUserGroupMatrix queries searchBase using userFilter for users,
// resolves each user's effective groups (including primaryGroupID) under
// domainBase, and returns the deduplicated, sorted user-to-group membership
// matrix.
func ListEffectiveUserGroupMatrix(
	ctx context.Context,
	q Querier,
	domainBase, searchBase, userFilter string,
	opts MatrixOptions,
) (EffectiveUserMatrix, error) {
	result := EffectiveUserMatrix{Users: []MatrixUser{}, Groups: []MatrixGroup{}}
	if ctx == nil || isNilInterface(q) {
		return result, ErrMalformed
	}
	domainDN, err := adldap.ParseDN(strings.TrimSpace(domainBase))
	if err != nil {
		return result, ErrMalformed
	}
	baseDN, err := adldap.ParseDN(strings.TrimSpace(searchBase))
	if err != nil {
		return result, ErrMalformed
	}

	matched, capped, err := findMatrixUsers(ctx, q, baseDN, userFilter, opts.MaxObjects)
	if err != nil {
		return result, err
	}
	result.Incomplete = capped
	if len(matched) == 0 {
		return result, nil
	}

	hint := maxMatrixPreallocHint
	if opts.MaxObjects > 0 && opts.MaxObjects < hint {
		hint = opts.MaxObjects
	}
	groups := make(map[string]*matrixGroupAccum, hint)
	for i := range matched {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return result, fmt.Errorf("list effective user group matrix: %w", ctxErr)
		}
		total, uErr := collectMatrixUserGroups(ctx, q, domainDN, matched[i], opts, groups)
		matched[i].info.TotalGroups = total
		if uErr != nil {
			matched[i].info.Incomplete = true
			result.Incomplete = true
		}
		result.Users = append(result.Users, matched[i].info)
	}
	result.Groups = finalizeMatrixGroups(groups)
	return result, nil
}

type matrixGroupMatch struct {
	info MatrixGroup
	sid  secdesc.SID
}

type matrixUserMatch struct {
	info         MatrixUser
	sid          secdesc.SID
	primaryGroup uint32
}

type matrixUserAccum struct {
	info   MatrixUser
	groups map[string]bool
}

type matrixGroupAccum struct {
	info  MatrixGroup
	users map[string]bool
}

func findMatrixGroups(
	ctx context.Context,
	q Querier,
	baseDN *adldap.DN,
	filter string,
	maxGroups int,
) ([]matrixGroupMatch, bool, error) {
	rows, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       baseDN.String(),
		Scope:        adldap.ScopeWholeSubtree,
		DerefAliases: adldap.NeverDerefAliases,
		Filter:       filter,
		Attributes:   []string{schema.AttrObjectGUID, schema.AttrObjectSID, attrCN, schema.AttrSAMAccountName},
	})
	if err != nil {
		return nil, false, fmt.Errorf("query matrix groups: %w", err)
	}
	seen := make(map[string]bool, len(rows))
	groups := make([]matrixGroupMatch, 0, len(rows))
	for i := range rows {
		dn, dnErr := adldap.ParseDN(rows[i].DN)
		guid, guidOK := rows[i].GUID()
		sid, sidOK := rows[i].SID()
		account := rows[i].Text(schema.AttrSAMAccountName)
		if dnErr != nil || !baseDN.EqualOrAncestorOf(dn) || !guidOK || !sidOK || account == "" {
			return nil, false, ErrMalformed
		}
		guidStr := guid.String()
		if seen[guidStr] {
			continue
		}
		seen[guidStr] = true
		groups = append(groups, matrixGroupMatch{
			info: MatrixGroup{GUID: guidStr, DN: dn.String(), Name: rows[i].Text(attrCN), Account: account},
			sid:  sid,
		})
	}
	slices.SortFunc(groups, func(a, b matrixGroupMatch) int {
		return cmp.Or(compareFold(a.info.Account, b.info.Account), cmp.Compare(a.info.GUID, b.info.GUID))
	})
	capped := false
	if maxGroups > 0 && len(groups) > maxGroups {
		groups = groups[:maxGroups]
		capped = true
	}
	return groups, capped, nil
}

func collectMatrixGroupUsers(
	ctx context.Context,
	q Querier,
	domainDN *adldap.DN,
	group matrixGroupMatch,
	opts MatrixOptions,
	users map[string]*matrixUserAccum,
) (int, error) {
	rows, complete, err := EffectiveGroupUsersQuery(
		ctx, q, domainDN.String(), group.info.DN, group.sid,
		MembershipOptions{
			MaxEntries:  opts.MaxLinks,
			Attributes:  []string{schema.AttrObjectGUID, schema.AttrSAMAccountName, attrDisplayName, attrCN, schema.AttrUserAccountControl},
			ExtraFilter: matrixGroupUserExtraFilter(opts),
		},
	)
	if err != nil {
		return 0, err
	}
	groupSeen := make(map[string]bool, len(rows))
	needle := strings.ToLower(opts.MemberFilter)
	for _, row := range rows {
		if rowErr := recordMatrixGroupUserRow(row, domainDN, group.info.Account, needle, opts.MaxLinks, groupSeen, users); rowErr != nil {
			return len(groupSeen), rowErr
		}
	}
	if !complete {
		return len(groupSeen), ErrMalformed
	}
	return len(groupSeen), nil
}

func matrixGroupUserExtraFilter(opts MatrixOptions) string {
	if opts.ExtraFilter != "" || opts.MemberFilter == "" {
		return opts.ExtraFilter
	}
	return FilterOr(
		FilterSubstring(schema.AttrSAMAccountName, opts.MemberFilter),
		FilterSubstring(attrDisplayName, opts.MemberFilter),
		FilterSubstring(attrCN, opts.MemberFilter),
	)
}

func recordMatrixGroupUserRow(
	row *adldap.Entry,
	domainDN *adldap.DN,
	groupAccount, needle string,
	maxLinks int,
	groupSeen map[string]bool,
	users map[string]*matrixUserAccum,
) error {
	guid, guidOK := row.GUID()
	dn, dnErr := adldap.ParseDN(row.DN)
	if !guidOK || dnErr != nil || !dn.InSameDomain(domainDN) {
		return ErrMalformed
	}
	account := row.Text(schema.AttrSAMAccountName)
	display := row.Text(attrDisplayName)
	cn := row.Text(attrCN)
	if display == "" {
		display = cn
	}
	if !matrixMatchesFilter(needle, account, display, cn) {
		return nil
	}
	guidStr := guid.String()
	groupSeen[guidStr] = true
	if maxLinks > 0 && len(groupSeen) > maxLinks {
		return ErrMalformed
	}
	entry, exists := users[guidStr]
	if !exists {
		entry = &matrixUserAccum{
			info: MatrixUser{
				GUID:        guidStr,
				Account:     account,
				DisplayName: display,
				Enabled:     matrixAccountEnabled(row),
			},
			groups: map[string]bool{},
		}
		users[guidStr] = entry
	}
	entry.groups[groupAccount] = true
	return nil
}

func findMatrixUsers(
	ctx context.Context,
	q Querier,
	baseDN *adldap.DN,
	filter string,
	maxUsers int,
) ([]matrixUserMatch, bool, error) {
	rows, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       baseDN.String(),
		Scope:        adldap.ScopeWholeSubtree,
		DerefAliases: adldap.NeverDerefAliases,
		Filter:       filter,
		Attributes: []string{
			schema.AttrObjectGUID, schema.AttrObjectSID, schema.AttrSAMAccountName,
			attrDisplayName, attrCN, schema.AttrUserAccountControl, attrPrimaryGroupID,
		},
	})
	if err != nil {
		return nil, false, fmt.Errorf("query matrix users: %w", err)
	}
	seen := make(map[string]bool, len(rows))
	users := make([]matrixUserMatch, 0, len(rows))
	for i := range rows {
		match, parseErr := parseMatrixUserRow(&rows[i], baseDN)
		if parseErr != nil {
			return nil, false, parseErr
		}
		if seen[match.info.GUID] {
			continue
		}
		seen[match.info.GUID] = true
		users = append(users, match)
	}
	slices.SortFunc(users, func(a, b matrixUserMatch) int {
		return cmp.Or(compareFold(a.info.Account, b.info.Account), cmp.Compare(a.info.GUID, b.info.GUID))
	})
	capped := false
	if maxUsers > 0 && len(users) > maxUsers {
		users = users[:maxUsers]
		capped = true
	}
	return users, capped, nil
}

func parseMatrixUserRow(row *adldap.Entry, baseDN *adldap.DN) (matrixUserMatch, error) {
	dn, dnErr := adldap.ParseDN(row.DN)
	guid, guidOK := row.GUID()
	sid, sidOK := row.SID()
	account := row.Text(schema.AttrSAMAccountName)
	if dnErr != nil || !baseDN.EqualOrAncestorOf(dn) || !guidOK || !sidOK || account == "" {
		return matrixUserMatch{}, ErrMalformed
	}
	display := row.Text(attrDisplayName)
	if display == "" {
		display = row.Text(attrCN)
	}
	var primaryRID uint32
	if rawRID := row.Text(attrPrimaryGroupID); rawRID != "" {
		if rid, parseErr := strconv.ParseUint(rawRID, decimalBase, uint32BitSize); parseErr == nil {
			primaryRID = uint32(rid)
		}
	}
	return matrixUserMatch{
		info: MatrixUser{
			GUID:        guid.String(),
			DN:          dn.String(),
			Account:     account,
			DisplayName: display,
			Enabled:     matrixAccountEnabled(row),
		},
		sid:          sid,
		primaryGroup: primaryRID,
	}, nil
}

func collectMatrixUserGroups(
	ctx context.Context,
	q Querier,
	domainDN *adldap.DN,
	user matrixUserMatch,
	opts MatrixOptions,
	groups map[string]*matrixGroupAccum,
) (int, error) {
	rows, complete, err := EffectiveUserGroupsQuery(
		ctx, q, domainDN.String(), user.info.DN, user.sid, user.primaryGroup,
		MembershipOptions{
			MaxEntries:  opts.MaxLinks,
			Attributes:  []string{schema.AttrObjectGUID, schema.AttrSAMAccountName, attrCN, attrGroupType, attrDescription},
			ExtraFilter: opts.ExtraFilter,
		},
	)
	if err != nil {
		return 0, err
	}
	userSeen := make(map[string]bool, len(rows))
	needle := strings.ToLower(opts.MemberFilter)
	for _, row := range rows {
		if rowErr := recordMatrixUserGroupRow(row, domainDN, user.info.Account, needle, opts, userSeen, groups); rowErr != nil {
			return len(userSeen), rowErr
		}
	}
	if !complete {
		return len(userSeen), ErrMalformed
	}
	return len(userSeen), nil
}

func recordMatrixUserGroupRow(
	row *adldap.Entry,
	domainDN *adldap.DN,
	userAccount, needle string,
	opts MatrixOptions,
	userSeen map[string]bool,
	groups map[string]*matrixGroupAccum,
) error {
	guid, guidOK := row.GUID()
	dn, dnErr := adldap.ParseDN(row.DN)
	account := row.Text(schema.AttrSAMAccountName)
	if !guidOK || dnErr != nil || !dn.InSameDomain(domainDN) || account == "" {
		return ErrMalformed
	}
	name := row.Text(attrCN)
	desc := row.Text(attrDescription)
	if opts.ExcludeGroup != nil && opts.ExcludeGroup(account) {
		return nil
	}
	if !matrixMatchesFilter(needle, account, name, desc) {
		return nil
	}
	guidStr := guid.String()
	userSeen[guidStr] = true
	if opts.MaxLinks > 0 && len(userSeen) > opts.MaxLinks {
		return ErrMalformed
	}
	entry, exists := groups[guidStr]
	if !exists {
		scopeStr := ""
		if scope, _, ok := GroupKind(row); ok {
			scopeStr = string(scope)
		}
		entry = &matrixGroupAccum{
			info: MatrixGroup{
				GUID:        guidStr,
				Account:     account,
				Name:        name,
				Scope:       scopeStr,
				Description: desc,
			},
			users: map[string]bool{},
		}
		groups[guidStr] = entry
	}
	entry.users[userAccount] = true
	return nil
}

func matrixAccountEnabled(row *adldap.Entry) *bool {
	rawUAC := row.Text(schema.AttrUserAccountControl)
	if rawUAC == "" {
		return nil
	}
	uac, err := strconv.ParseUint(rawUAC, decimalBase, uint32BitSize)
	if err != nil {
		return nil
	}
	v := uint32(uac)&uacAccountDisable == 0
	return &v
}

func matrixMatchesFilter(needle, a, b, c string) bool {
	if needle == "" {
		return true
	}
	return strings.Contains(strings.ToLower(a), needle) ||
		strings.Contains(strings.ToLower(b), needle) ||
		strings.Contains(strings.ToLower(c), needle)
}

func finalizeMatrixUsers(users map[string]*matrixUserAccum) []MatrixUser {
	out := make([]MatrixUser, 0, len(users))
	for _, u := range users {
		groups := make([]string, 0, len(u.groups))
		for g := range u.groups {
			groups = append(groups, g)
		}
		slices.SortFunc(groups, compareFold)
		u.info.Groups = groups
		out = append(out, u.info)
	}
	slices.SortFunc(out, func(a, b MatrixUser) int {
		return cmp.Or(compareFold(a.Account, b.Account), compareFold(a.DisplayName, b.DisplayName), cmp.Compare(a.GUID, b.GUID))
	})
	return out
}

func finalizeMatrixGroups(groups map[string]*matrixGroupAccum) []MatrixGroup {
	out := make([]MatrixGroup, 0, len(groups))
	for _, g := range groups {
		users := make([]string, 0, len(g.users))
		for u := range g.users {
			users = append(users, u)
		}
		slices.SortFunc(users, compareFold)
		g.info.Users = users
		out = append(out, g.info)
	}
	slices.SortFunc(out, func(a, b MatrixGroup) int {
		return cmp.Or(compareFold(a.Account, b.Account), cmp.Compare(a.GUID, b.GUID))
	})
	return out
}
