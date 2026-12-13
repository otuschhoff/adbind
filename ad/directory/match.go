package directory

import (
	"context"
	"errors"
	"fmt"
	"strings"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
	"github.com/otuschhoff/adbind/ad/syntax"
)

const (
	filterContacts                  = "(&(objectCategory=person)(objectClass=contact))"
	filterForeignSecurityPrincipals = "(objectClass=foreignSecurityPrincipal)"
)

// PrincipalKind classifies an Active Directory directory object.
type PrincipalKind string

// Supported Active Directory principal classifications.
const (
	PrincipalUser     PrincipalKind = "user"
	PrincipalGroup    PrincipalKind = "group"
	PrincipalComputer PrincipalKind = "computer"
	PrincipalContact  PrincipalKind = "contact"
	PrincipalForeign  PrincipalKind = "foreign"
	PrincipalOther    PrincipalKind = "other"
)

// ErrTooManyMatches is the sentinel unwrapped by [*TooManyMatchesError] when
// [MatchPrincipals] finds more entries than [MatchOptions.MaxResults].
var ErrTooManyMatches = errors.New("too many matching directory principals")

// TooManyMatchesError reports that [MatchPrincipals] exceeded MaxResults,
// carrying the matched count, limit, and up to Limit preview labels.
type TooManyMatchesError struct {
	Matched  int
	Limit    int
	Previews []string
}

func (e *TooManyMatchesError) Error() string {
	return fmt.Sprintf("%s: matched %d entries (limit %d)", ErrTooManyMatches.Error(), e.Matched, e.Limit)
}

func (e *TooManyMatchesError) Unwrap() error { return ErrTooManyMatches }

// MatchOptions configures fuzzy principal matching in [MatchPrincipals].
type MatchOptions struct {
	Kinds          []PrincipalKind
	Attributes     []string
	ExtraFilter    string
	MaxResults     int
	PreviewLimit   int
	PreferExactSAM bool
}

// MatchPrincipals matches term against Active Directory objects under baseDN,
// supporting SIDs ("S-1-..."), bare DNs, wildcard patterns ("*"), and general
// search terms across sAMAccountName, userPrincipalName, cn, and displayName.
//
// When opts.PreferExactSAM is true and multiple rows match, if exactly one row
// has sAMAccountName equal to term (case-insensitively), MatchPrincipals
// narrows to that single row. Returns [ErrNotFound] when 0 rows match, or a
// [*TooManyMatchesError] (matching [ErrTooManyMatches]) when
// opts.MaxResults > 0 and more than opts.MaxResults rows remain.
func MatchPrincipals(
	ctx context.Context,
	q Querier,
	baseDN, term string,
	opts MatchOptions,
) ([]*adldap.Entry, error) {
	baseDN, term, err := validateMatchInputs(ctx, q, baseDN, term, opts)
	if err != nil {
		return nil, err
	}

	baseFilter, err := buildMatchBaseFilter(opts.Kinds, opts.ExtraFilter)
	if err != nil {
		return nil, err
	}
	attrs := append([]string(nil), opts.Attributes...)
	if opts.PreferExactSAM && len(attrs) > 0 {
		attrs = ensureAttrPresent(attrs, schema.AttrSAMAccountName)
	}

	rows, err := executeMatchQuery(ctx, q, baseDN, term, baseFilter, attrs, opts)
	if err != nil {
		if opts.MaxResults > 0 && adldap.IsResultCode(err, adldap.ResultSizeLimitExceeded) {
			return nil, &TooManyMatchesError{Matched: opts.MaxResults + 1, Limit: opts.MaxResults}
		}
		return nil, err
	}
	if len(rows) == 0 {
		return nil, ErrNotFound
	}
	if opts.PreferExactSAM && len(rows) > 1 {
		rows = narrowExactSAM(rows, term)
	}
	if opts.MaxResults > 0 && len(rows) > opts.MaxResults {
		previewLimit := opts.MaxResults
		if opts.PreviewLimit > 0 {
			previewLimit = opts.PreviewLimit
		}
		return nil, &TooManyMatchesError{
			Matched:  len(rows),
			Limit:    opts.MaxResults,
			Previews: buildMatchPreviews(rows, previewLimit),
		}
	}
	return rows, nil
}

func validateMatchInputs(ctx context.Context, q Querier, baseDN, term string, opts MatchOptions) (string, string, error) {
	if ctx == nil || isNilInterface(q) {
		return "", "", fmt.Errorf("match principals: %w: context and querier required", ErrMalformed)
	}
	baseDN = strings.TrimSpace(baseDN)
	if err := validateDirectoryDN(baseDN); err != nil {
		return "", "", fmt.Errorf("match principals base dn: %w", err)
	}
	term = strings.TrimSpace(term)
	if term == "" || strings.Trim(term, "*") == "" {
		return "", "", fmt.Errorf("match principals: %w: non-empty non-wildcard term required", ErrMalformed)
	}
	if opts.MaxResults < 0 {
		return "", "", fmt.Errorf("match principals: %w: MaxResults must be non-negative", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return "", "", fmt.Errorf("start match principals: %w", err)
	}
	return baseDN, term, nil
}

func buildMatchBaseFilter(kinds []PrincipalKind, extraFilter string) (string, error) {
	kindClause, err := buildPrincipalKindsFilter(kinds)
	if err != nil {
		return "", err
	}
	extra := strings.TrimSpace(extraFilter)
	if extra != "" {
		if err := adldap.ValidateFilter(extra); err != nil {
			return "", fmt.Errorf("match principals extra filter: %w", err)
		}
		return FilterAnd(kindClause, extra), nil
	}
	return kindClause, nil
}

func buildPrincipalKindsFilter(kinds []PrincipalKind) (string, error) {
	if len(kinds) == 0 {
		return filterAllObjects, nil
	}
	clauses := make([]string, 0, len(kinds))
	hasOther := false
	for _, kind := range kinds {
		switch kind {
		case PrincipalUser:
			clauses = append(clauses, FilterUsers())
		case PrincipalGroup:
			clauses = append(clauses, FilterGroups())
		case PrincipalComputer:
			clauses = append(clauses, FilterComputers())
		case PrincipalContact:
			clauses = append(clauses, filterContacts)
		case PrincipalForeign:
			clauses = append(clauses, filterForeignSecurityPrincipals)
		case PrincipalOther:
			hasOther = true
		default:
			return "", fmt.Errorf("match principals: %w: unsupported principal kind %q", ErrMalformed, kind)
		}
	}
	if hasOther {
		return filterAllObjects, nil
	}
	return FilterOr(clauses...), nil
}

func executeMatchQuery(
	ctx context.Context,
	q Querier,
	baseDN, term, baseFilter string,
	attrs []string,
	opts MatchOptions,
) ([]*adldap.Entry, error) {
	if strings.HasPrefix(strings.ToUpper(term), "S-1-") {
		sid, err := secdesc.ParseSID(term)
		if err != nil {
			return nil, fmt.Errorf("match principals sid %q: %w", term, err)
		}
		sidFilter, err := FilterObjectSID(sid)
		if err != nil {
			return nil, fmt.Errorf("match principals sid %q: %w", term, err)
		}
		return runBoundedQuery(ctx, q, baseDN, FilterAnd(baseFilter, sidFilter), attrs, uniqueSearchSizeLimit)
	}
	if entries, handled, dnErr := tryResolveBareDN(ctx, q, baseDN, baseFilter, term, attrs); handled {
		return entries, dnErr
	}

	termFilter := buildMatchTermFilter(term)
	limit := defaultSearchMaxEntries
	if opts.MaxResults > 0 {
		if opts.PreferExactSAM {
			limit = max(defaultSearchMaxEntries, opts.MaxResults+1)
		} else {
			limit = opts.MaxResults + 1
		}
	}
	return runBoundedQuery(ctx, q, baseDN, FilterAnd(baseFilter, termFilter), attrs, limit)
}

func buildMatchTermFilter(term string) string {
	if strings.Contains(term, "*") {
		return FilterOr(
			wildcardFilter(schema.AttrSAMAccountName, term),
			wildcardFilter(attrUPN, term),
			wildcardFilter(schema.AttrCN, term),
			wildcardFilter(schema.AttrDisplayName, term),
		)
	}
	return FilterOr(
		FilterEquals(schema.AttrSAMAccountName, term),
		FilterEquals(attrUPN, term),
		FilterSubstring(schema.AttrSAMAccountName, term),
		FilterSubstring(schema.AttrCN, term),
		FilterSubstring(schema.AttrDisplayName, term),
	)
}

func wildcardFilter(attr, pattern string) string {
	var b strings.Builder
	b.Grow(len(attr) + len(pattern) + len("(=)"))
	b.WriteByte('(')
	b.WriteString(attr)
	b.WriteByte('=')
	wroteStar := false
	for i := 0; i < len(pattern); {
		if pattern[i] == '*' {
			if !wroteStar {
				b.WriteByte('*')
				wroteStar = true
			}
			i++
			continue
		}
		wroteStar = false
		next := strings.IndexByte(pattern[i:], '*')
		if next < 0 {
			b.WriteString(adldap.EscapeFilter(pattern[i:]))
			break
		}
		b.WriteString(adldap.EscapeFilter(pattern[i : i+next]))
		i += next
	}
	b.WriteByte(')')
	return b.String()
}

func narrowExactSAM(rows []*adldap.Entry, term string) []*adldap.Entry {
	var match *adldap.Entry
	count := 0
	for _, entry := range rows {
		if strings.EqualFold(entry.Text(schema.AttrSAMAccountName), term) {
			match = entry
			count++
		}
	}
	if count == 1 {
		return []*adldap.Entry{match}
	}
	return rows
}

func buildMatchPreviews(rows []*adldap.Entry, limit int) []string {
	n := min(len(rows), limit)
	previews := make([]string, 0, n)
	for _, entry := range rows[:n] {
		if label := entry.AccountOrCN(); label != "" {
			previews = append(previews, label)
		} else {
			previews = append(previews, entry.DN)
		}
	}
	return previews
}

// ClassifyObjectClass inspects entry's objectClass values and classifies it
// as computer (checked before user), group, contact, foreignSecurityPrincipal,
// user, or other.
func ClassifyObjectClass(entry *adldap.Entry) PrincipalKind {
	if entry == nil {
		return PrincipalOther
	}
	classes := entry.Texts(schema.AttrObjectClass)
	var hasUser, hasGroup, hasContact, hasForeign bool
	for _, c := range classes {
		switch strings.ToLower(c) {
		case "computer":
			return PrincipalComputer
		case "group":
			hasGroup = true
		case "contact":
			hasContact = true
		case "foreignsecurityprincipal":
			hasForeign = true
		case "user":
			hasUser = true
		}
	}
	switch {
	case hasGroup:
		return PrincipalGroup
	case hasContact:
		return PrincipalContact
	case hasForeign:
		return PrincipalForeign
	case hasUser:
		return PrincipalUser
	default:
		return PrincipalOther
	}
}

// GroupKind decodes entry's groupType attribute into its [GroupScope] and
// [GroupCategory], returning (GroupScopeUnknown, "", false) when groupType is
// absent or unparseable.
func GroupKind(entry *adldap.Entry) (GroupScope, GroupCategory, bool) {
	if entry == nil {
		return GroupScopeUnknown, "", false
	}
	gt, ok := entry.Uint32(attrGroupType)
	if !ok {
		return GroupScopeUnknown, "", false
	}
	var scope GroupScope
	switch {
	case gt&syntax.GroupTypeAccountGlobal != 0:
		scope = GroupScopeGlobal
	case gt&syntax.GroupTypeResourceLocal != 0:
		scope = GroupScopeDomainLocal
	case gt&syntax.GroupTypeUniversal != 0:
		scope = GroupScopeUniversal
	default:
		scope = GroupScopeUnknown
	}
	category := GroupCategoryDistribution
	if gt&syntax.GroupTypeSecurityEnabled != 0 {
		category = GroupCategorySecurity
	}
	return scope, category, true
}
