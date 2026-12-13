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

const defaultSearchMaxEntries = 1_000

// ObjectKind classifies the Active Directory object type targeted by
// [ResolveSelector].
type ObjectKind string

// Supported Active Directory object kinds for [ResolveSelector].
const (
	ObjectKindAny      ObjectKind = "any"
	ObjectKindUser     ObjectKind = "user"
	ObjectKindGroup    ObjectKind = "group"
	ObjectKindComputer ObjectKind = "computer"
)

// UserSearchOptions configures structured Active Directory user searches in
// [SearchUsers]. Zero MaxEntries defaults to 1,000.
type UserSearchOptions struct {
	// Name matches cn, displayName, or sAMAccountName by prefix (or substring
	// when Substring is true).
	Name           string
	Substring      bool
	SAMAccountName string
	UPN            string
	Mail           string
	Department     string
	Description    string
	// Enabled, when non-nil, filters by ACCOUNTDISABLE in userAccountControl
	// (true = enabled accounts only, false = disabled accounts only).
	Enabled      *bool
	MemberOfDN   string
	ExtraFilters []string
	Attributes   []string
	MaxEntries   int
}

// GroupSearchOptions configures structured Active Directory group searches in
// [SearchGroups]. Zero MaxEntries defaults to 1,000.
type GroupSearchOptions struct {
	// Name matches cn, displayName, or sAMAccountName by prefix (or substring
	// when Substring is true).
	Name           string
	Substring      bool
	SAMAccountName string
	Mail           string
	Description    string
	Scope          GroupScope
	Category       GroupCategory
	MemberDN       string
	MemberOfDN     string
	ExtraFilters   []string
	Attributes     []string
	MaxEntries     int
}

// SearchUsers runs a bounded structured LDAP search for AD user objects under
// baseDN, escaping all filter values and validating any ExtraFilters.
func SearchUsers(
	ctx context.Context,
	q Querier,
	baseDN string,
	opts UserSearchOptions,
) ([]*adldap.Entry, error) {
	if err := validateSearchCommon(ctx, q, baseDN, opts.MaxEntries); err != nil {
		return nil, fmt.Errorf("search users: %w", err)
	}
	filter, err := buildUserSearchFilter(opts)
	if err != nil {
		return nil, fmt.Errorf("search users filter: %w", err)
	}
	return runBoundedQuery(ctx, q, baseDN, filter, opts.Attributes, opts.MaxEntries)
}

// SearchGroups runs a bounded structured LDAP search for AD group objects
// under baseDN, escaping all filter values and validating any ExtraFilters.
func SearchGroups(
	ctx context.Context,
	q Querier,
	baseDN string,
	opts GroupSearchOptions,
) ([]*adldap.Entry, error) {
	if err := validateSearchCommon(ctx, q, baseDN, opts.MaxEntries); err != nil {
		return nil, fmt.Errorf("search groups: %w", err)
	}
	filter, err := buildGroupSearchFilter(opts)
	if err != nil {
		return nil, fmt.Errorf("search groups filter: %w", err)
	}
	return runBoundedQuery(ctx, q, baseDN, filter, opts.Attributes, opts.MaxEntries)
}

// BuildUserSearchFilter builds the RFC 4515 LDAP filter for [UserSearchOptions]
// without executing a search, allowing callers to validate and reuse one filter
// across multiple domain controllers.
func BuildUserSearchFilter(opts UserSearchOptions) (string, error) {
	return buildUserSearchFilter(opts)
}

// BuildGroupSearchFilter builds the RFC 4515 LDAP filter for
// [GroupSearchOptions] without executing a search, allowing callers to validate
// and reuse one filter across multiple domain controllers.
func BuildGroupSearchFilter(opts GroupSearchOptions) (string, error) {
	return buildGroupSearchFilter(opts)
}

func validateSearchCommon(ctx context.Context, q Querier, baseDN string, maxEntries int) error {
	if ctx == nil || q == nil {
		return fmt.Errorf("%w: context and querier required", ErrMalformed)
	}
	if err := validateDirectoryDN(strings.TrimSpace(baseDN)); err != nil {
		return err
	}
	if maxEntries < 0 {
		return fmt.Errorf("%w: MaxEntries must be non-negative", ErrMalformed)
	}
	return ctx.Err() //nolint:wrapcheck // Wrapped by caller.
}

func buildUserSearchFilter(opts UserSearchOptions) (string, error) {
	clauses := []string{FilterUsers()}
	clauses = appendNameClause(clauses, opts.Name, opts.Substring)
	clauses = appendOptionalFilter(clauses, schema.AttrSAMAccountName, opts.SAMAccountName, opts.Substring)
	clauses = appendOptionalFilter(clauses, attrUPN, opts.UPN, opts.Substring)
	clauses = appendOptionalFilter(clauses, attrMail, opts.Mail, opts.Substring)
	clauses = appendOptionalFilter(clauses, attrDepartment, opts.Department, opts.Substring)
	clauses = appendOptionalFilter(clauses, attrDescription, opts.Description, opts.Substring)
	if opts.Enabled != nil {
		if *opts.Enabled {
			clauses = append(clauses, FilterNot(FilterDisabledAccounts()))
		} else {
			clauses = append(clauses, FilterDisabledAccounts())
		}
	}
	if opts.MemberOfDN != "" {
		dn := strings.TrimSpace(opts.MemberOfDN)
		if err := validateDirectoryDN(dn); err != nil {
			return "", fmt.Errorf("memberOf dn: %w", err)
		}
		clauses = append(clauses, FilterEquals(schema.AttrMemberOf, dn))
	}
	return finalizeExtraFilters(clauses, opts.ExtraFilters)
}

func buildGroupSearchFilter(opts GroupSearchOptions) (string, error) {
	clauses := []string{FilterGroups()}
	clauses = appendNameClause(clauses, opts.Name, opts.Substring)
	clauses = appendOptionalFilter(clauses, schema.AttrSAMAccountName, opts.SAMAccountName, opts.Substring)
	clauses = appendOptionalFilter(clauses, attrMail, opts.Mail, opts.Substring)
	clauses = appendOptionalFilter(clauses, attrDescription, opts.Description, opts.Substring)
	if opts.Scope != "" {
		scopeClause := FilterGroupScope(opts.Scope)
		if scopeClause == "" {
			return "", fmt.Errorf("%w: unsupported group scope %q", ErrMalformed, opts.Scope)
		}
		clauses = append(clauses, scopeClause)
	}
	if opts.Category != "" {
		switch opts.Category {
		case GroupCategorySecurity:
			clauses = append(clauses, FilterGroupCategory(true))
		case GroupCategoryDistribution:
			clauses = append(clauses, FilterGroupCategory(false))
		default:
			return "", fmt.Errorf("%w: unsupported group category %q", ErrMalformed, opts.Category)
		}
	}
	var err error
	if clauses, err = appendDNClause(clauses, schema.AttrMember, opts.MemberDN); err != nil {
		return "", err
	}
	if clauses, err = appendDNClause(clauses, schema.AttrMemberOf, opts.MemberOfDN); err != nil {
		return "", err
	}
	return finalizeExtraFilters(clauses, opts.ExtraFilters)
}

func appendNameClause(clauses []string, name string, substring bool) []string {
	name = strings.TrimSpace(name)
	if name == "" {
		return clauses
	}
	fn := FilterPrefix
	if substring {
		fn = FilterSubstring
	}
	return append(clauses, FilterOr(
		fn(schema.AttrCN, name),
		fn(schema.AttrDisplayName, name),
		fn(schema.AttrSAMAccountName, name),
	))
}

func appendOptionalFilter(clauses []string, attr, val string, substring bool) []string {
	val = strings.TrimSpace(val)
	if val == "" {
		return clauses
	}
	if substring {
		return append(clauses, FilterSubstring(attr, val))
	}
	return append(clauses, FilterEquals(attr, val))
}

func appendDNClause(clauses []string, attr, rawDN string) ([]string, error) {
	if rawDN == "" {
		return clauses, nil
	}
	dn := strings.TrimSpace(rawDN)
	if err := validateDirectoryDN(dn); err != nil {
		return nil, fmt.Errorf("%s dn: %w", attr, err)
	}
	return append(clauses, FilterEquals(attr, dn)), nil
}

func finalizeExtraFilters(clauses, extra []string) (string, error) {
	for _, f := range extra {
		trimmed := strings.TrimSpace(f)
		if trimmed == "" {
			continue
		}
		if err := adldap.ValidateFilter(trimmed); err != nil {
			return "", fmt.Errorf("extra filter %q: %w", trimmed, err)
		}
		clauses = append(clauses, trimmed)
	}
	return FilterAnd(clauses...), nil
}

func runBoundedQuery(
	ctx context.Context,
	q Querier,
	baseDN, filter string,
	attrs []string,
	maxEntries int,
) ([]*adldap.Entry, error) {
	limit := maxEntries
	if limit == 0 {
		limit = defaultSearchMaxEntries
	}
	req := adldap.SearchRequest{
		BaseDN:       strings.TrimSpace(baseDN),
		Scope:        adldap.ScopeWholeSubtree,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    limit,
		Filter:       filter,
		Attributes:   append([]string(nil), attrs...),
	}
	rows, err := q.Query(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("query %q: %w", baseDN, err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("finish query %q: %w", baseDN, ctxErr)
	}
	out := make([]*adldap.Entry, len(rows))
	for i := range rows {
		out[i] = ownedEntry(rows[i])
	}
	return out, nil
}

// ResolveSelector resolves an object selector under domainBase / searchBase.
// Supported forms:
//   - Typed prefixes (case-insensitive): "guid:<uuid>", "dn:<dn>",
//     "sam:<sAMAccountName>", "upn:<userPrincipalName>", "sid:<S-1-...>"
//   - Bare DN (parsed via adldap.ParseDN and within domainBase)
//   - Flexible search term: prefers exact sAMAccountName or userPrincipalName
//     matches first; falls back to exact/prefix cn, displayName, or mail
//     matches. Returns [ErrNotFound] when no entries match; multiple returned
//     entries indicate ambiguity for the caller to report.
func ResolveSelector(
	ctx context.Context,
	q Querier,
	domainBase, searchBase string,
	kind ObjectKind,
	raw string,
	attrs []string,
) ([]*adldap.Entry, error) {
	if ctx == nil || q == nil {
		return nil, fmt.Errorf("resolve selector: %w: context and querier required", ErrMalformed)
	}
	domainBase = strings.TrimSpace(domainBase)
	if err := validateDirectoryDN(domainBase); err != nil {
		return nil, fmt.Errorf("resolve selector domain base: %w", err)
	}
	searchBase = strings.TrimSpace(searchBase)
	if searchBase == "" {
		searchBase = domainBase
	} else if err := validateDirectoryDN(searchBase); err != nil {
		return nil, fmt.Errorf("resolve selector search base: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start resolve selector: %w", err)
	}
	term := strings.TrimSpace(raw)
	if term == "" {
		return nil, fmt.Errorf("resolve selector: %w: empty selector", ErrMalformed)
	}
	kindFilter, err := objectKindFilter(kind)
	if err != nil {
		return nil, err
	}

	if prefix, val, ok := splitSelectorPrefix(term); ok {
		return resolveTypedSelector(ctx, q, domainBase, searchBase, kindFilter, prefix, val, attrs)
	}
	if entries, handled, dnErr := tryResolveBareDN(ctx, q, domainBase, kindFilter, term, attrs); handled {
		return entries, dnErr
	}
	return resolveFlexibleSelector(ctx, q, searchBase, kindFilter, term, attrs)
}

// ResolvePrincipal resolves a unique security principal (user, group, or
// computer) under domainBase by DN, SID ("S-1-..."), sAMAccountName, or
// userPrincipalName. Returns [ErrNotFound] or [ErrAmbiguous] when the match is
// not unique.
func ResolvePrincipal(
	ctx context.Context,
	q Querier,
	domainBase, raw string,
	attrs []string,
) (*adldap.Entry, error) {
	if ctx == nil || q == nil {
		return nil, fmt.Errorf("resolve principal: %w: context and querier required", ErrMalformed)
	}
	domainBase = strings.TrimSpace(domainBase)
	if err := validateDirectoryDN(domainBase); err != nil {
		return nil, fmt.Errorf("resolve principal domain base: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start resolve principal: %w", err)
	}
	term := strings.TrimSpace(raw)
	if term == "" {
		return nil, fmt.Errorf("resolve principal: %w: empty principal", ErrMalformed)
	}
	principalFilter := FilterOr(FilterUsers(), FilterGroups(), FilterComputers())

	if strings.HasPrefix(strings.ToUpper(term), "S-1-") {
		sid, err := secdesc.ParseSID(term)
		if err != nil {
			return nil, fmt.Errorf("resolve principal sid %q: %w", term, err)
		}
		sidFilter, err := FilterObjectSID(sid)
		if err != nil {
			return nil, fmt.Errorf("resolve principal sid %q: %w", term, err)
		}
		entries, err := runBoundedQuery(ctx, q, domainBase, FilterAnd(principalFilter, sidFilter), attrs, uniqueSearchSizeLimit)
		return pickUniqueEntry(entries, err)
	}
	if entries, handled, dnErr := tryResolveBareDN(ctx, q, domainBase, principalFilter, term, attrs); handled {
		return pickUniqueEntry(entries, dnErr)
	}
	filter := FilterAnd(principalFilter, FilterOr(
		FilterEquals(schema.AttrSAMAccountName, term),
		FilterEquals(attrUPN, term),
	))
	entries, err := runBoundedQuery(ctx, q, domainBase, filter, attrs, uniqueSearchSizeLimit)
	return pickUniqueEntry(entries, err)
}

func pickUniqueEntry(entries []*adldap.Entry, err error) (*adldap.Entry, error) {
	if err != nil {
		return nil, err
	}
	switch len(entries) {
	case 0:
		return nil, ErrNotFound
	case 1:
		return entries[0], nil
	default:
		return nil, ErrAmbiguous
	}
}

func objectKindFilter(kind ObjectKind) (string, error) {
	switch kind {
	case "", ObjectKindAny:
		return filterAllObjects, nil
	case ObjectKindUser:
		return FilterUsers(), nil
	case ObjectKindGroup:
		return FilterGroups(), nil
	case ObjectKindComputer:
		return FilterComputers(), nil
	default:
		return "", fmt.Errorf("resolve selector: %w: unsupported object kind %q", ErrMalformed, kind)
	}
}

func splitSelectorPrefix(term string) (string, string, bool) {
	prefix, val, ok := strings.Cut(term, ":")
	if !ok {
		return "", "", false
	}
	switch strings.ToLower(strings.TrimSpace(prefix)) {
	case "guid", "dn", "sam", "upn", "sid":
		return strings.ToLower(strings.TrimSpace(prefix)), strings.TrimSpace(val), true
	default:
		return "", "", false
	}
}

func resolveTypedSelector(
	ctx context.Context,
	q Querier,
	domainBase, searchBase, kindFilter, prefix, val string,
	attrs []string,
) ([]*adldap.Entry, error) {
	if val == "" {
		return nil, fmt.Errorf("resolve selector %s: %w: empty value", prefix, ErrMalformed)
	}
	switch prefix {
	case "guid":
		g, err := secdesc.ParseGUID(val)
		if err != nil {
			return nil, fmt.Errorf("resolve selector guid %q: %w", val, err)
		}
		return requireNonEmpty(runBoundedQuery(ctx, q, domainBase, FilterAnd(kindFilter, FilterObjectGUID(g)), attrs, uniqueSearchSizeLimit))
	case "sid":
		sid, err := secdesc.ParseSID(val)
		if err != nil {
			return nil, fmt.Errorf("resolve selector sid %q: %w", val, err)
		}
		sidFilter, err := FilterObjectSID(sid)
		if err != nil {
			return nil, fmt.Errorf("resolve selector sid %q: %w", val, err)
		}
		return requireNonEmpty(runBoundedQuery(ctx, q, domainBase, FilterAnd(kindFilter, sidFilter), attrs, uniqueSearchSizeLimit))
	case "dn":
		return resolveBaseDNEntry(ctx, q, domainBase, kindFilter, val, attrs)
	case "sam":
		return requireNonEmpty(runBoundedQuery(ctx, q, searchBase, FilterAnd(kindFilter, FilterEquals(schema.AttrSAMAccountName, val)), attrs, uniqueSearchSizeLimit))
	case "upn":
		return requireNonEmpty(runBoundedQuery(ctx, q, searchBase, FilterAnd(kindFilter, FilterEquals(attrUPN, val)), attrs, uniqueSearchSizeLimit))
	default:
		return nil, fmt.Errorf("resolve selector: %w: unsupported prefix %q", ErrMalformed, prefix)
	}
}

func tryResolveBareDN(
	ctx context.Context,
	q Querier,
	domainBase, kindFilter, term string,
	attrs []string,
) ([]*adldap.Entry, bool, error) {
	if !strings.Contains(term, "=") {
		return nil, false, nil
	}
	parsed, err := adldap.ParseDN(term)
	if err != nil {
		return nil, false, nil //nolint:nilerr // Non-DN selector falls through to flexible search.
	}
	domainDN, err := adldap.ParseDN(domainBase)
	if err != nil || !domainDN.EqualOrAncestorOf(parsed) {
		return nil, false, nil //nolint:nilerr // Out-of-domain or unparseable selector falls through.
	}
	entries, resErr := resolveBaseDNEntry(ctx, q, domainBase, kindFilter, term, attrs)
	return entries, true, resErr
}

func resolveBaseDNEntry(
	ctx context.Context,
	q Querier,
	domainBase, kindFilter, dn string,
	attrs []string,
) ([]*adldap.Entry, error) {
	if err := validateDirectoryDN(dn); err != nil {
		return nil, fmt.Errorf("resolve selector dn: %w", err)
	}
	parsed, err := adldap.ParseDN(dn)
	if err != nil {
		return nil, fmt.Errorf("parse selector dn: %w", err)
	}
	domainDN, err := adldap.ParseDN(domainBase)
	if err != nil {
		return nil, fmt.Errorf("parse domain base: %w", err)
	}
	if !domainDN.EqualOrAncestorOf(parsed) {
		return nil, fmt.Errorf("resolve selector dn %q outside domain %q: %w", dn, domainBase, ErrMalformed)
	}
	req := adldap.SearchRequest{
		BaseDN:       dn,
		Scope:        adldap.ScopeBaseObject,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    uniqueSearchSizeLimit,
		Filter:       kindFilter,
		Attributes:   append([]string(nil), attrs...),
	}
	rows, err := q.Query(ctx, req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("resolve selector dn %q: %w", dn, ctxErr)
		}
		if adldap.IsResultCode(err, adldap.ResultNoSuchObject) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("resolve selector dn %q: %w", dn, err)
	}
	if len(rows) == 0 {
		return nil, ErrNotFound
	}
	out := make([]*adldap.Entry, len(rows))
	for i := range rows {
		out[i] = ownedEntry(rows[i])
	}
	return out, nil
}

func resolveFlexibleSelector(
	ctx context.Context,
	q Querier,
	searchBase, kindFilter, term string,
	attrs []string,
) ([]*adldap.Entry, error) {
	// Prefer exact sAMAccountName / userPrincipalName match first.
	exactFilter := FilterAnd(kindFilter, FilterOr(
		FilterEquals(schema.AttrSAMAccountName, term),
		FilterEquals(attrUPN, term),
	))
	exact, err := runBoundedQuery(ctx, q, searchBase, exactFilter, attrs, defaultSearchMaxEntries)
	if err != nil {
		return nil, err
	}
	if len(exact) > 0 {
		return exact, nil
	}

	// Fall back to cn, displayName, or mail prefix match.
	fallbackFilter := FilterAnd(kindFilter, FilterOr(
		FilterPrefix(schema.AttrCN, term),
		FilterPrefix(schema.AttrDisplayName, term),
		FilterPrefix(attrMail, term),
	))
	return requireNonEmpty(runBoundedQuery(ctx, q, searchBase, fallbackFilter, attrs, defaultSearchMaxEntries))
}

func requireNonEmpty(entries []*adldap.Entry, err error) ([]*adldap.Entry, error) {
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, ErrNotFound
	}
	return entries, nil
}

// IsNotFound reports whether err is or wraps [ErrNotFound].
func IsNotFound(err error) bool {
	return errors.Is(err, ErrNotFound)
}
