package directory

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

const (
	resolveSIDBatchSize      = 32
	defaultMembershipMaxRows = 10_000
	minDomainSIDSubAuths     = 2
	attrTokenGroups          = "tokenGroups"
)

// MembershipOptions configures bounds and projected attributes for transitive
// group/user membership queries. Zero MaxEntries defaults to 10,000.
type MembershipOptions struct {
	MaxEntries  int
	Attributes  []string
	ExtraFilter string
}

// ResolvePrimaryGroupSID synthesizes the primary group's SID by replacing the
// final sub-authority (RID) of objectSID with primaryGroupID.
func ResolvePrimaryGroupSID(objectSID secdesc.SID, primaryGroupID uint32) (secdesc.SID, error) {
	if objectSID.Revision != 1 || len(objectSID.SubAuthorities) < minDomainSIDSubAuths {
		return secdesc.SID{}, fmt.Errorf("resolve primary group sid: %w: object SID requires at least 2 sub-authorities", ErrMalformed)
	}
	if primaryGroupID == 0 {
		return secdesc.SID{}, fmt.Errorf("resolve primary group sid: %w: primaryGroupID must be nonzero", ErrMalformed)
	}
	subs := slices.Clone(objectSID.SubAuthorities)
	subs[len(subs)-1] = primaryGroupID
	return secdesc.SID{
		Revision:            objectSID.Revision,
		IdentifierAuthority: objectSID.IdentifierAuthority,
		SubAuthorities:      subs,
	}, nil
}

// ResolveSIDs resolves a slice of SIDs under domainBase in bounded batches of
// 32 via (objectSid=\xx...) filters, returning caller-owned entries keyed by
// canonical SID string.
func ResolveSIDs(
	ctx context.Context,
	searcher Searcher,
	domainBase string,
	sids []secdesc.SID,
	attrs []string,
) (map[string]*adldap.Entry, error) {
	if ctx == nil || searcher == nil {
		return nil, fmt.Errorf("resolve sids: %w: context and searcher required", ErrMalformed)
	}
	if err := validateDirectoryDN(domainBase); err != nil {
		return nil, fmt.Errorf("resolve sids base: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start resolve sids: %w", err)
	}
	if len(sids) == 0 {
		return map[string]*adldap.Entry{}, nil
	}

	reqAttrs := ensureAttrPresent(attrs, schema.AttrObjectSID)
	result := make(map[string]*adldap.Entry, len(sids))
	for start := 0; start < len(sids); start += resolveSIDBatchSize {
		end := min(start+resolveSIDBatchSize, len(sids))
		if err := resolveSIDBatch(ctx, searcher, domainBase, sids[start:end], reqAttrs, result); err != nil {
			return nil, err
		}
	}
	return result, nil
}

func resolveSIDBatch(
	ctx context.Context,
	searcher Searcher,
	domainBase string,
	batch []secdesc.SID,
	attrs []string,
	dest map[string]*adldap.Entry,
) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("resolve sid batch: %w", err)
	}
	clauses := make([]string, 0, len(batch))
	for _, sid := range batch {
		clause, err := FilterObjectSID(sid)
		if err != nil {
			return err
		}
		clauses = append(clauses, clause)
	}
	req := ldap.NewSearchRequest(
		domainBase,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		FilterOr(clauses...),
		attrs,
		nil,
	)
	entries, err := searcher.Search(ctx, req)
	if err != nil {
		return fmt.Errorf("search sids batch: %w", err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("finish search sids batch: %w", ctxErr)
	}
	for i := range entries {
		sidBytes, sidErr := enrollmentBinaryScalar(&entries[i], schema.AttrObjectSID)
		if sidErr != nil || len(sidBytes) == 0 {
			continue
		}
		decoded, consumed, decErr := secdesc.DecodeSID(sidBytes)
		if decErr != nil || consumed != len(sidBytes) {
			continue
		}
		dest[decoded.String()] = ownedEntry(entries[i])
	}
	return nil
}

// EffectiveGroupUsers returns all distinct user objects (excluding computers
// and foreign security principals) that are effective members of groupDN,
// combining transitive memberOf:1.2.840.113556.1.4.1941:= membership with
// primaryGroupID membership across groupDN and any nested same-domain groups.
// The bool return value is true when results are complete, or false if truncated
// at opts.MaxEntries.
func EffectiveGroupUsers(
	ctx context.Context,
	searcher Searcher,
	domainBase string,
	groupDN string,
	groupSID secdesc.SID,
	opts MembershipOptions,
) ([]*adldap.Entry, bool, error) {
	maxRows, err := validateMembershipInputs(ctx, searcher, domainBase, groupDN, opts)
	if err != nil {
		return nil, false, err
	}
	rids, err := collectGroupPrimaryRIDs(ctx, searcher, domainBase, groupDN, groupSID)
	if err != nil {
		return nil, false, err
	}

	seen := make(map[string]struct{})
	var out []*adldap.Entry
	complete := true
	linked := FilterInChain(schema.AttrMemberOf, groupDN)
	runBatch := func(batch []uint32) error {
		clauses := make([]string, 0, 1+len(batch))
		if linked != "" {
			clauses = append(clauses, linked)
			linked = ""
		}
		for _, rid := range batch {
			clauses = append(clauses, FilterEquals(attrPrimaryGroupID, strconv.FormatUint(uint64(rid), decimalBase)))
		}
		filter := FilterAnd(FilterUsers(), FilterOr(clauses...), opts.ExtraFilter)
		batchRows, batchComplete, batchErr := searchBoundedMembershipInto(ctx, searcher, domainBase, filter, opts.Attributes, maxRows, seen, out)
		if batchErr != nil {
			return batchErr
		}
		out = batchRows
		if !batchComplete {
			complete = false
		}
		return nil
	}
	for batch := range slices.Chunk(rids, resolveSIDBatchSize) {
		if err := runBatch(batch); err != nil {
			return nil, false, err
		}
		if !complete {
			return out, false, nil
		}
	}
	if linked != "" {
		if err := runBatch(nil); err != nil {
			return nil, false, err
		}
	}
	return out, complete, nil
}

// EffectiveUserGroups returns all distinct groups userDN belongs to via
// transitive member:1.2.840.113556.1.4.1941:= membership plus the user's
// primary group (synthesized from userSID and primaryGroupID) and any groups
// transitively containing that primary group. The bool return value is true
// when results are complete, or false if truncated at opts.MaxEntries.
func EffectiveUserGroups(
	ctx context.Context,
	searcher Searcher,
	domainBase string,
	userDN string,
	userSID secdesc.SID,
	primaryGroupID uint32,
	opts MembershipOptions,
) ([]*adldap.Entry, bool, error) {
	maxRows, err := validateMembershipInputs(ctx, searcher, domainBase, userDN, opts)
	if err != nil {
		return nil, false, err
	}

	pgClauses, err := primaryGroupMembershipClauses(ctx, searcher, domainBase, userSID, primaryGroupID)
	if err != nil {
		return nil, false, err
	}
	clauses := make([]string, 0, 1+len(pgClauses))
	clauses = append(clauses, FilterInChain(schema.AttrMember, userDN))
	clauses = append(clauses, pgClauses...)

	filter := FilterAnd(FilterGroups(), FilterOr(clauses...), opts.ExtraFilter)
	return searchBoundedMembership(ctx, searcher, domainBase, filter, opts.Attributes, maxRows)
}

func primaryGroupMembershipClauses(
	ctx context.Context,
	searcher Searcher,
	domainBase string,
	userSID secdesc.SID,
	primaryGroupID uint32,
) ([]string, error) {
	if primaryGroupID == 0 {
		return nil, nil
	}
	pgSID, err := ResolvePrimaryGroupSID(userSID, primaryGroupID)
	if err != nil {
		return nil, err
	}
	pgMap, err := ResolveSIDs(ctx, searcher, domainBase, []secdesc.SID{pgSID}, nil)
	if err != nil {
		return nil, err
	}
	pgEntry, ok := pgMap[pgSID.String()]
	if !ok || pgEntry.DN == "" {
		return nil, nil
	}
	sidFilter, err := FilterObjectSID(pgSID)
	if err != nil {
		return nil, err
	}
	return []string{sidFilter, FilterInChain(schema.AttrMember, pgEntry.DN)}, nil
}

// ReadTokenGroups reads the computed tokenGroups attribute from objectDN using
// ScopeBaseObject and decodes all returned binary SIDs.
func ReadTokenGroups(ctx context.Context, searcher Searcher, objectDN string) ([]secdesc.SID, error) {
	if ctx == nil || searcher == nil {
		return nil, fmt.Errorf("read tokenGroups: %w: context and searcher required", ErrMalformed)
	}
	if err := validateDirectoryDN(objectDN); err != nil {
		return nil, fmt.Errorf("read tokenGroups dn: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start read tokenGroups: %w", err)
	}

	req := ldap.NewSearchRequest(
		objectDN,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		uniqueSearchSizeLimit,
		0,
		false,
		"(objectClass=*)",
		[]string{attrTokenGroups},
		nil,
	)
	entries, err := searcher.Search(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("search tokenGroups: %w", err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("finish search tokenGroups: %w", ctxErr)
	}
	if len(entries) == 0 {
		return nil, ErrNotFound
	}
	if len(entries) != 1 {
		return nil, fmt.Errorf("read tokenGroups: %w: expected 1 entry", ErrMalformed)
	}
	attr, err := findAttribute(&entries[0], attrTokenGroups)
	if err != nil {
		return nil, err
	}
	if attr == nil || len(attr.Values) == 0 {
		return nil, nil
	}
	sids := make([]secdesc.SID, 0, len(attr.Values))
	for _, raw := range attr.Values {
		sid, consumed, decErr := secdesc.DecodeSID(raw)
		if decErr != nil || consumed != len(raw) {
			return nil, fmt.Errorf("decode tokenGroups sid: %w", ErrMalformed)
		}
		sids = append(sids, sid)
	}
	return sids, nil
}

func validateMembershipInputs(
	ctx context.Context,
	searcher Searcher,
	domainBase, objectDN string,
	opts MembershipOptions,
) (int, error) {
	if ctx == nil || searcher == nil {
		return 0, fmt.Errorf("membership query: %w: context and searcher required", ErrMalformed)
	}
	if err := validateDirectoryDN(domainBase); err != nil {
		return 0, fmt.Errorf("membership domain base: %w", err)
	}
	if err := validateDirectoryDN(objectDN); err != nil {
		return 0, fmt.Errorf("membership object dn: %w", err)
	}
	if opts.MaxEntries < 0 {
		return 0, fmt.Errorf("membership max entries must be non-negative: %w", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("start membership query: %w", err)
	}
	maxRows := opts.MaxEntries
	if maxRows == 0 {
		maxRows = defaultMembershipMaxRows
	}
	return maxRows, nil
}

func collectGroupPrimaryRIDs(
	ctx context.Context,
	searcher Searcher,
	domainBase, groupDN string,
	groupSID secdesc.SID,
) ([]uint32, error) {
	seen := make(map[uint32]struct{})
	var rids []uint32
	var domainPrefix []uint32
	if len(groupSID.SubAuthorities) >= minDomainSIDSubAuths {
		domainPrefix = groupSID.SubAuthorities[:len(groupSID.SubAuthorities)-1]
		rootRID := groupSID.SubAuthorities[len(groupSID.SubAuthorities)-1]
		seen[rootRID] = struct{}{}
		rids = append(rids, rootRID)
	}

	req := ldap.NewSearchRequest(
		domainBase,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		FilterAnd(FilterGroups(), FilterInChain(schema.AttrMemberOf, groupDN)),
		[]string{schema.AttrObjectSID},
		nil,
	)
	entries, err := searcher.Search(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("search nested groups: %w", err)
	}
	for i := range entries {
		sidBytes, sidErr := enrollmentBinaryScalar(&entries[i], schema.AttrObjectSID)
		if sidErr != nil || len(sidBytes) == 0 {
			continue
		}
		nestedSID, consumed, decErr := secdesc.DecodeSID(sidBytes)
		if decErr != nil || consumed != len(sidBytes) || len(nestedSID.SubAuthorities) < minDomainSIDSubAuths {
			continue
		}
		if len(domainPrefix) > 0 && !slices.Equal(nestedSID.SubAuthorities[:len(nestedSID.SubAuthorities)-1], domainPrefix) {
			continue
		}
		rid := nestedSID.SubAuthorities[len(nestedSID.SubAuthorities)-1]
		if _, dup := seen[rid]; !dup {
			seen[rid] = struct{}{}
			rids = append(rids, rid)
		}
	}
	return rids, nil
}

func searchBoundedMembership(
	ctx context.Context,
	searcher Searcher,
	domainBase, filter string,
	attrs []string,
	maxRows int,
) ([]*adldap.Entry, bool, error) {
	return searchBoundedMembershipInto(ctx, searcher, domainBase, filter, attrs, maxRows, make(map[string]struct{}), nil)
}

func searchBoundedMembershipInto(
	ctx context.Context,
	searcher Searcher,
	domainBase, filter string,
	attrs []string,
	maxRows int,
	seen map[string]struct{},
	out []*adldap.Entry,
) ([]*adldap.Entry, bool, error) {
	req := ldap.NewSearchRequest(
		domainBase,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		slices.Clone(attrs),
		nil,
	)
	entries, err := searcher.Search(ctx, req)
	if err != nil {
		return nil, false, fmt.Errorf("search effective membership: %w", err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, false, fmt.Errorf("finish effective membership search: %w", ctxErr)
	}
	if out == nil {
		out = make([]*adldap.Entry, 0, min(len(entries), maxRows))
	}
	complete := true
	for i := range entries {
		key := strings.ToLower(entries[i].DN)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		if len(out) >= maxRows {
			complete = false
			break
		}
		out = append(out, ownedEntry(entries[i]))
	}
	return out, complete, nil
}

func ensureAttrPresent(attrs []string, required string) []string {
	for _, a := range attrs {
		if strings.EqualFold(a, required) {
			return slices.Clone(attrs)
		}
	}
	out := make([]string, 0, len(attrs)+1)
	out = append(out, attrs...)
	out = append(out, required)
	return out
}
