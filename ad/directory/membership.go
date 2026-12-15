package directory

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
	"github.com/otuschhoff/ldap/v3"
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

// PrimaryGroupInfo identifies a user's resolved primary group in Active Directory.
type PrimaryGroupInfo struct {
	DN   string
	GUID secdesc.GUID
	SID  secdesc.SID
}

// ResolveUserPrimaryGroup reads objectGUID, objectSid, and primaryGroupID from
// userDN, synthesizes the primary group SID via [ResolvePrimaryGroupSID], and
// resolves and verifies the primary group object under domainBase.
//
// When expectedUserGUID is non-zero, userDN's objectGUID must match it.
// When expectedDomainSID.Revision != 0, userDN's objectSid must belong to that
// domain.
func ResolveUserPrimaryGroup(
	ctx context.Context,
	q Querier,
	domainBase string,
	expectedDomainSID secdesc.SID,
	userDN string,
	expectedUserGUID secdesc.GUID,
) (PrimaryGroupInfo, error) {
	if ctx == nil || isNilInterface(q) {
		return PrimaryGroupInfo{}, fmt.Errorf("resolve user primary group: %w: context and querier required", ErrMalformed)
	}
	domainDN, err := adldap.ParseDN(strings.TrimSpace(domainBase))
	if err != nil {
		return PrimaryGroupInfo{}, fmt.Errorf("resolve user primary group domain base: %w", ErrMalformed)
	}
	if dnErr := validateDirectoryDN(userDN); dnErr != nil {
		return PrimaryGroupInfo{}, fmt.Errorf("resolve user primary group user dn: %w", dnErr)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return PrimaryGroupInfo{}, fmt.Errorf("start resolve user primary group: %w", ctxErr)
	}

	primarySID, err := queryUserPrimaryGroupSID(ctx, q, expectedDomainSID, userDN, expectedUserGUID)
	if err != nil {
		return PrimaryGroupInfo{}, err
	}
	sidFilter, err := FilterObjectSID(primarySID)
	if err != nil {
		return PrimaryGroupInfo{}, err
	}
	groupRows, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       domainDN.String(),
		Scope:        adldap.ScopeWholeSubtree,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    uniqueSearchSizeLimit,
		Filter:       FilterAnd(FilterGroups(), sidFilter),
		Attributes:   []string{schema.AttrObjectGUID, schema.AttrObjectSID},
	})
	if err != nil {
		return PrimaryGroupInfo{}, fmt.Errorf("search user primary group: %w", err)
	}
	if len(groupRows) == 0 {
		return PrimaryGroupInfo{}, ErrNotFound
	}
	if len(groupRows) != 1 {
		return PrimaryGroupInfo{}, fmt.Errorf("resolve user primary group: %w: expected 1 group, got %d", ErrMalformed, len(groupRows))
	}
	groupDN, dnErr := adldap.ParseDN(groupRows[0].DN)
	groupGUID, gOK := groupRows[0].GUID()
	gotSID, sOK := groupRows[0].SID()
	if dnErr != nil || !groupDN.InSameDomain(domainDN) || !gOK || !sOK || gotSID.String() != primarySID.String() {
		return PrimaryGroupInfo{}, fmt.Errorf("resolve user primary group: %w: primary group identity mismatch", ErrMalformed)
	}
	return PrimaryGroupInfo{DN: groupDN.String(), GUID: groupGUID, SID: gotSID}, nil
}

// IsEffectiveMemberOf checks whether memberDN (directly, transitively, or via
// optional primaryGroup) is a member of groupDN using a single ScopeBaseObject
// LDAP_MATCHING_RULE_IN_CHAIN query verified against groupGUID.
func IsEffectiveMemberOf(
	ctx context.Context,
	q Querier,
	groupDN string,
	groupGUID secdesc.GUID,
	memberDN string,
	primaryGroup *PrimaryGroupInfo,
) (bool, error) {
	if ctx == nil || isNilInterface(q) {
		return false, fmt.Errorf("effective member check: %w: context and querier required", ErrMalformed)
	}
	if err := validateDirectoryDN(groupDN); err != nil {
		return false, fmt.Errorf("effective member check group dn: %w", err)
	}
	if err := validateDirectoryDN(memberDN); err != nil {
		return false, fmt.Errorf("effective member check member dn: %w", err)
	}
	if groupGUID == (secdesc.GUID{}) {
		return false, fmt.Errorf("effective member check: %w: groupGUID required", ErrMalformed)
	}
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("start effective member check: %w", err)
	}

	linkClause := FilterInChain(schema.AttrMember, memberDN)
	if primaryGroup != nil && primaryGroup.DN != "" && primaryGroup.GUID != (secdesc.GUID{}) {
		linkClause = FilterOr(
			linkClause,
			FilterInChain(schema.AttrMember, primaryGroup.DN),
			FilterObjectGUID(primaryGroup.GUID),
		)
	}
	filter := FilterAnd(FilterGroups(), FilterObjectGUID(groupGUID), linkClause)
	rows, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       groupDN,
		Scope:        adldap.ScopeBaseObject,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    uniqueSearchSizeLimit,
		Filter:       filter,
		Attributes:   []string{schema.AttrObjectGUID},
	})
	if err != nil {
		return false, fmt.Errorf("effective member check on %q: %w", groupDN, err)
	}
	if len(rows) == 0 {
		return false, nil
	}
	if len(rows) != 1 || !equalCanonicalDN(groupDN, rows[0].DN) {
		return false, fmt.Errorf("effective member check on %q: %w: unexpected entry", groupDN, ErrMalformed)
	}
	gotGUID, ok := rows[0].GUID()
	if !ok || gotGUID != groupGUID {
		return false, fmt.Errorf("effective member check on %q: %w: objectGUID mismatch", groupDN, ErrMalformed)
	}
	return true, nil
}

func sidInDomain(objectSID, domainSID secdesc.SID) bool {
	if objectSID.Revision != domainSID.Revision || objectSID.IdentifierAuthority != domainSID.IdentifierAuthority {
		return false
	}
	return len(objectSID.SubAuthorities) == len(domainSID.SubAuthorities)+1 &&
		slices.Equal(objectSID.SubAuthorities[:len(domainSID.SubAuthorities)], domainSID.SubAuthorities)
}

func equalCanonicalDN(a, b string) bool {
	ka, errA := canonicalDNKey(a)
	kb, errB := canonicalDNKey(b)
	return errA == nil && errB == nil && ka == kb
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
	for batch := range slices.Chunk(rids, resolveSIDBatchSize) {
		filter := buildEffectiveGroupBatchFilter(linked, batch, opts.ExtraFilter)
		linked = ""
		var batchErr error
		out, complete, batchErr = searchBoundedMembershipInto(ctx, searcher, domainBase, filter, opts.Attributes, maxRows, seen, out)
		if batchErr != nil {
			return nil, false, batchErr
		}
		if !complete {
			return out, false, nil
		}
	}
	if linked != "" {
		filter := buildEffectiveGroupBatchFilter(linked, nil, opts.ExtraFilter)
		var batchErr error
		out, complete, batchErr = searchBoundedMembershipInto(ctx, searcher, domainBase, filter, opts.Attributes, maxRows, seen, out)
		if batchErr != nil {
			return nil, false, batchErr
		}
	}
	return out, complete, nil
}

func buildEffectiveGroupBatchFilter(linked string, batch []uint32, extraFilter string) string {
	clauses := make([]string, 0, 1+len(batch))
	if linked != "" {
		clauses = append(clauses, linked)
	}
	for _, rid := range batch {
		clauses = append(clauses, FilterEquals(attrPrimaryGroupID, strconv.FormatUint(uint64(rid), decimalBase)))
	}
	return FilterAnd(FilterUsers(), FilterOr(clauses...), extraFilter)
}

func queryUserPrimaryGroupSID(
	ctx context.Context,
	q Querier,
	expectedDomainSID secdesc.SID,
	userDN string,
	expectedUserGUID secdesc.GUID,
) (secdesc.SID, error) {
	userRows, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       userDN,
		Scope:        adldap.ScopeBaseObject,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    uniqueSearchSizeLimit,
		Filter:       FilterUsers(),
		Attributes:   []string{schema.AttrObjectGUID, schema.AttrObjectSID, attrPrimaryGroupID},
	})
	if err != nil {
		return secdesc.SID{}, fmt.Errorf("query user primary group attributes: %w", err)
	}
	if len(userRows) == 0 {
		return secdesc.SID{}, ErrNotFound
	}
	if len(userRows) != 1 || !equalCanonicalDN(userDN, userRows[0].DN) {
		return secdesc.SID{}, fmt.Errorf("resolve user primary group: %w: unexpected user entry", ErrMalformed)
	}
	userGUID, guidOK := userRows[0].GUID()
	userSID, sidOK := userRows[0].SID()
	rid, ridErr := strconv.ParseUint(strings.TrimSpace(userRows[0].Text(attrPrimaryGroupID)), decimalBase, uint32BitSize)
	if !guidOK || !sidOK || ridErr != nil || rid == 0 {
		return secdesc.SID{}, fmt.Errorf("resolve user primary group: %w: incomplete user identity or primaryGroupID", ErrMissingAttribute)
	}
	if expectedUserGUID != (secdesc.GUID{}) && userGUID != expectedUserGUID {
		return secdesc.SID{}, fmt.Errorf("resolve user primary group: %w: user objectGUID mismatch", ErrMalformed)
	}
	if expectedDomainSID.Revision != 0 && !sidInDomain(userSID, expectedDomainSID) {
		return secdesc.SID{}, fmt.Errorf("resolve user primary group: %w: user SID outside domain", ErrMalformed)
	}
	return ResolvePrimaryGroupSID(userSID, uint32(rid))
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
