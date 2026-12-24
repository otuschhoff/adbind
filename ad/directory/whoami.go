package directory

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

// Canonical delegation inspection statuses returned in [ManagedGroup.Status].
const (
	DelegationObserved        = "delegation_observed"
	DelegationDenyPresent     = "deny_present"
	DelegationNoMatchingGrant = "no_matching_grant"
	DelegationUnverified      = "unverified"
)

const (
	defaultWhoAmIMaxGroups = 1_000
	defaultWhoAmIMaxLinks  = 10_000
	whoAmIMaxRangePages    = 512
)

// Identity is a verified Active Directory security principal identity.
type Identity struct {
	DN      string
	SID     string
	Account string
}

// ManagedGroup describes one group linked via managedBy to an admin group and
// its verified DACL member WriteProperty delegation status.
type ManagedGroup struct {
	Identity
	Status        string
	Reason        string
	AllowObserved bool
	DenyObserved  bool
}

// AdminGroup describes one security group from the authenticated account's
// tokenGroups and the resource groups it manages.
type AdminGroup struct {
	Identity
	Resources []ManagedGroup
	Issue     string
}

// ManagedGroupLink records a direct or indirect memberOf edge between two
// observed delegated resource groups.
type ManagedGroupLink struct {
	MemberSID     string
	ContainingSID string
	Indirect      bool
}

// ManagedGroupNesting holds the nesting graph among observed delegated groups.
type ManagedGroupNesting struct {
	Links []ManagedGroupLink
	Issue string
}

// WhoAmIOptions configures [WhoAmI] directory inspection.
type WhoAmIOptions struct {
	// ResourceBaseDN scopes managedBy resource discovery (defaults to domainBase).
	ResourceBaseDN string
	// AdminGroupFilter selects which same-domain security groups from
	// tokenGroups are treated as admin groups. Nil accepts all security groups.
	AdminGroupFilter func(account string) bool
	// InspectDelegation enables managedBy discovery, DACL member WriteProperty
	// proof, and managed-group nesting inspection.
	InspectDelegation bool
	// MaxGroups caps admin/managed groups inspected (default 1,000).
	MaxGroups int
	// MaxLinks caps tokenGroups/memberOf links inspected (default 10,000).
	MaxLinks int
}

// WhoAmIReport is the caller-owned result of [WhoAmI].
type WhoAmIReport struct {
	Account      *Identity
	ResourceBase string
	AdminGroups  []AdminGroup
	Nesting      *ManagedGroupNesting
	Issue        string
	Complete     bool
}

// ObservedResources returns all deduplicated managed resource groups with
// [DelegationObserved] status across AdminGroups.
func (r WhoAmIReport) ObservedResources() []Identity {
	seen := map[string]bool{}
	var out []Identity
	for _, admin := range r.AdminGroups {
		for _, res := range admin.Resources {
			if res.Status != DelegationObserved || seen[res.SID] {
				continue
			}
			seen[res.SID] = true
			out = append(out, res.Identity)
		}
	}
	return out
}

// WhoAmI resolves the authenticated Kerberos principal ("user@REALM") to its
// Active Directory account, reads its tokenGroups SIDs, resolves matching
// same-domain security groups, and optionally verifies managedBy + DACL
// member-write delegations and nesting among delegated resource groups.
func WhoAmI(
	ctx context.Context,
	q Querier,
	domainBase, principal, expectedRealm string,
	opts WhoAmIOptions,
) WhoAmIReport {
	report := WhoAmIReport{AdminGroups: []AdminGroup{}}
	domainDN, resourceDN, maxGroups, maxLinks, err := whoAmIParseConfig(ctx, q, domainBase, opts)
	if err != nil {
		report.Issue = err.Error()
		return report
	}
	report.ResourceBase = resourceDN.String()

	account, guid, ok := whoAmIResolveAccount(ctx, q, domainDN, principal, expectedRealm)
	if !ok {
		report.Issue = "bound account could not be resolved uniquely"
		return report
	}
	report.Account = &account

	tokens, err := whoAmIReadTokenGroups(ctx, q, account.DN, guid, maxLinks)
	if err != nil {
		report.Issue = "tokenGroups unavailable, malformed, or over the read limit"
		return report
	}
	admins, err := whoAmIResolveAdmins(ctx, q, domainDN, tokens, account.SID, maxGroups, opts.AdminGroupFilter)
	if err != nil {
		report.Issue = "same-domain admin group SID join failed or exceeded the group limit"
		return report
	}
	report.AdminGroups = admins

	complete := true
	if opts.InspectDelegation {
		complete = whoAmIInspectDelegations(ctx, q, domainDN, resourceDN, maxGroups, maxLinks, &report)
	}
	if ctx.Err() != nil {
		report.Issue = "diagnostic read budget expired or was canceled"
	}
	report.Complete = complete && report.Issue == ""
	return report
}

func whoAmIParseConfig(
	ctx context.Context,
	q Querier,
	domainBase string,
	opts WhoAmIOptions,
) (*adldap.DN, *adldap.DN, int, int, error) {
	if ctx == nil || isNilInterface(q) {
		return nil, nil, 0, 0, errors.New("protected diagnostic session unavailable")
	}
	domainDN, err := adldap.ParseDN(strings.TrimSpace(domainBase))
	if err != nil {
		return nil, nil, 0, 0, errors.New("domain naming context unavailable")
	}
	resBaseText := strings.TrimSpace(opts.ResourceBaseDN)
	if resBaseText == "" {
		resBaseText = domainDN.String()
	}
	resourceDN, err := adldap.ParseDN(resBaseText)
	if err != nil || !domainDN.EqualOrAncestorOf(resourceDN) {
		return nil, nil, 0, 0, errors.New("invalid diagnostic search base")
	}
	maxGroups := opts.MaxGroups
	if maxGroups <= 0 {
		maxGroups = defaultWhoAmIMaxGroups
	}
	maxLinks := opts.MaxLinks
	if maxLinks <= 0 {
		maxLinks = defaultWhoAmIMaxLinks
	}
	return domainDN, resourceDN, maxGroups, maxLinks, nil
}

func whoAmIResolveAccount(
	ctx context.Context,
	q Querier,
	domainDN *adldap.DN,
	principal, expectedRealm string,
) (Identity, secdesc.GUID, bool) {
	acctEntry, err := ResolveKerberosAccount(ctx, q, domainDN.String(), principal, expectedRealm)
	if err != nil {
		return Identity{}, secdesc.GUID{}, false
	}
	account, ok := whoAmIIdentity(acctEntry, domainDN)
	guid, guidOK := acctEntry.GUID()
	if !ok || !guidOK {
		return Identity{}, secdesc.GUID{}, false
	}
	return account, guid, true
}

func whoAmIInspectDelegations(
	ctx context.Context,
	q Querier,
	domainDN, resourceDN *adldap.DN,
	maxGroups, maxLinks int,
	report *WhoAmIReport,
) bool {
	complete := true
	remaining := maxGroups
	for i := range report.AdminGroups {
		if !whoAmIInspectManagedLinks(ctx, q, resourceDN, &report.AdminGroups[i], &remaining) {
			complete = false
		}
	}
	if groups := report.ObservedResources(); len(groups) > 0 {
		report.Nesting = whoAmIInspectNesting(ctx, q, domainDN, maxGroups, maxLinks, groups)
		complete = complete && report.Nesting.Issue == ""
	}
	return complete
}

func whoAmIIdentity(row *adldap.Entry, base *adldap.DN) (Identity, bool) {
	dn, err := adldap.ParseDN(row.DN)
	sam := row.Text(schema.AttrSAMAccountName)
	sid, sidOK := row.SID()
	if err != nil || !base.EqualOrAncestorOf(dn) || sam == "" || !utf8.ValidString(sam) || !sidOK {
		return Identity{}, false
	}
	return Identity{DN: dn.String(), SID: sid.String(), Account: sam}, true
}

func whoAmIReadTokenGroups(ctx context.Context, q Querier, dn string, expectedGUID secdesc.GUID, limit int) ([]secdesc.SID, error) {
	rows, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       dn,
		Scope:        adldap.ScopeBaseObject,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    uniqueSearchSizeLimit,
		Filter:       filterKerberosAccount,
		Attributes:   []string{schema.AttrObjectGUID, attrTokenGroups},
	})
	if err != nil || len(rows) != 1 || !equalCanonicalDN(dn, rows[0].DN) {
		return nil, ErrMalformed
	}
	gotGUID, ok := rows[0].GUID()
	if !ok || gotGUID != expectedGUID || !whoAmIHasAttr(&rows[0], attrTokenGroups) {
		return nil, ErrMalformed
	}
	rawTokens, err := ReadRangedBytesQuery(ctx, q, &rows[0], attrTokenGroups, RangedOptions{
		MaxPages:  whoAmIMaxRangePages,
		MaxValues: limit,
	})
	if err != nil {
		return nil, err
	}
	sids := make([]secdesc.SID, 0, len(rawTokens))
	seen := make(map[string]struct{}, len(rawTokens))
	for _, raw := range rawTokens {
		sid, consumed, decErr := secdesc.DecodeSID(raw)
		if decErr != nil || consumed != len(raw) {
			return nil, ErrMalformed
		}
		key := sid.String()
		if _, dup := seen[key]; dup {
			return nil, ErrMalformed
		}
		seen[key] = struct{}{}
		sids = append(sids, sid)
	}
	return sids, nil
}

func whoAmIHasAttr(row *adldap.Entry, attr string) bool {
	n := len(attr)
	for i := range row.Attributes {
		name := row.Attributes[i].Name
		if strings.EqualFold(name, attr) || (len(name) > n && name[n] == ';' && strings.EqualFold(name[:n], attr)) {
			return true
		}
	}
	return false
}

func whoAmIResolveAdmins(
	ctx context.Context,
	q Querier,
	domainDN *adldap.DN,
	tokens []secdesc.SID,
	accountSID string,
	limit int,
	filter func(string) bool,
) ([]AdminGroup, error) {
	if len(tokens) == 0 {
		return []AdminGroup{}, nil
	}
	expected := make(map[string]bool, len(tokens))
	for _, sid := range tokens {
		expected[sid.String()] = true
	}
	resolved, err := ResolveSIDsQuery(
		ctx, q, domainDN.String(), tokens,
		[]string{schema.AttrSAMAccountName, schema.AttrObjectSID, attrGroupType},
	)
	if err != nil {
		return nil, err
	}
	admins := []AdminGroup{}
	for _, row := range resolved {
		admin, include, rowErr := whoAmIAdminRow(row, domainDN, expected, filter)
		if rowErr != nil {
			return nil, rowErr
		}
		if !include {
			continue
		}
		if len(admins) >= limit {
			return nil, ErrMalformed
		}
		admins = append(admins, admin)
	}
	if whoAmIHasUnresolvedLocalSID(expected, accountSID) {
		return nil, ErrMalformed
	}
	slices.SortFunc(admins, func(a, b AdminGroup) int { return cmp.Compare(a.SID, b.SID) })
	return admins, nil
}

func whoAmIAdminRow(
	row *adldap.Entry,
	domainDN *adldap.DN,
	expected map[string]bool,
	filter func(string) bool,
) (AdminGroup, bool, error) {
	id, ok := whoAmIIdentity(row, domainDN)
	gt, gtErr := strconv.ParseInt(strings.TrimSpace(row.Text(attrGroupType)), decimalBase, uint32BitSize)
	if !ok || !expected[id.SID] || gtErr != nil {
		return AdminGroup{}, false, ErrMalformed
	}
	delete(expected, id.SID)
	if gt >= 0 || (filter != nil && !filter(id.Account)) {
		return AdminGroup{}, false, nil
	}
	return AdminGroup{Identity: id, Resources: []ManagedGroup{}}, true, nil
}

func whoAmIHasUnresolvedLocalSID(expected map[string]bool, accountSID string) bool {
	localPrefix := whoAmISIDPrefix(accountSID)
	for sid := range expected {
		if whoAmISIDPrefix(sid) == localPrefix {
			return true
		}
	}
	return false
}

func whoAmISIDPrefix(sid string) string {
	return sid[:strings.LastIndexByte(sid, '-')+1]
}

func whoAmIInspectManagedLinks(
	ctx context.Context,
	q Querier,
	base *adldap.DN,
	admin *AdminGroup,
	remaining *int,
) bool {
	if ctx.Err() != nil {
		admin.Issue = "diagnostic read budget expired or was canceled"
		return false
	}
	filter := FilterAnd(FilterGroups(), FilterEquals(attrManagedBy, admin.DN))
	attrs := []string{schema.AttrSAMAccountName, schema.AttrObjectSID, attrManagedBy}
	rows, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       base.String(),
		Scope:        adldap.ScopeWholeSubtree,
		DerefAliases: adldap.NeverDerefAliases,
		Filter:       filter,
		Attributes:   attrs,
	})
	if err != nil || len(rows) > *remaining {
		admin.Issue = "managedBy search failed or exceeded the group limit"
		return false
	}
	*remaining -= len(rows)
	seen := make(map[string]bool, len(rows))
	complete := true
	for i := range rows {
		id, valid := whoAmIIdentity(&rows[i], base)
		if !valid || !whoAmILinkedTo(&rows[i], admin.DN) || seen[id.SID] {
			admin.Issue = "invalid, changed, or duplicate managedBy search result"
			complete = false
			continue
		}
		seen[id.SID] = true
		grp := whoAmIReadDelegation(ctx, q, base, filter, attrs, admin.Identity, id)
		admin.Resources = append(admin.Resources, grp)
		complete = complete && grp.Status != DelegationUnverified
	}
	slices.SortFunc(admin.Resources, func(a, b ManagedGroup) int { return cmp.Compare(a.SID, b.SID) })
	return complete
}

func whoAmILinkedTo(row *adldap.Entry, adminDN string) bool {
	link := row.Text(attrManagedBy)
	return link != "" && equalCanonicalDN(link, adminDN)
}

func whoAmIReadDelegation(
	ctx context.Context,
	q Querier,
	base *adldap.DN,
	filter string,
	attrs []string,
	admin, resource Identity,
) ManagedGroup {
	result := ManagedGroup{Identity: resource, Status: DelegationUnverified}
	if ctx.Err() != nil {
		result.Reason = "diagnostic read budget expired or was canceled"
		return result
	}
	rows, err := q.Query(ctx, adldap.SearchRequest{
		BaseDN:       resource.DN,
		Scope:        adldap.ScopeBaseObject,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    uniqueSearchSizeLimit,
		Filter:       filter,
		Attributes:   append(slices.Clone(attrs), attrNTSecurityDescriptor),
		Controls:     []adldap.SearchControl{adldap.SDFlagsControl(sdFlagsDACL)},
	})
	if err != nil || len(rows) != 1 {
		result.Reason = "DACL-only read failed, control unavailable, or link no longer visible"
		return result
	}
	current, ok := whoAmIIdentity(&rows[0], base)
	if !ok || current.SID != resource.SID || !equalCanonicalDN(current.DN, resource.DN) || !whoAmILinkedTo(&rows[0], admin.DN) {
		result.Reason = "resource identity or managedBy link changed"
		return result
	}
	raw, rawErr := enrollmentBinaryScalar(&rows[0], attrNTSecurityDescriptor)
	allow, deny, uncertain, daclErr := secdesc.InspectMemberWriteRights(raw, admin.SID)
	result.AllowObserved, result.DenyObserved = allow, deny
	switch {
	case rawErr != nil || daclErr != nil:
		result.Reason = "DACL unavailable, malformed, or unsupported"
	case uncertain:
		result.Reason = "conditional or unsupported ACE prevents complete interpretation"
	case deny:
		result.Status = DelegationDenyPresent
		result.Reason = "matching applicable deny ACE for member Write Property"
	case allow:
		result.Status = DelegationObserved
		result.Reason = "managedBy link and matching applicable allow ACE for member Write Property"
	default:
		result.Status = DelegationNoMatchingGrant
		result.Reason = "no applicable allow ACE for this managedBy trustee and member Write Property"
	}
	return result
}

type whoAmINestingWalker struct {
	q          Querier
	domainDN   *adldap.DN
	managed    map[string]string // canonical lowercase DN -> SID
	cache      map[string][]string
	groupsLeft int
	linksLeft  int
}

func whoAmIInspectNesting(
	ctx context.Context,
	q Querier,
	domainDN *adldap.DN,
	maxGroups, maxLinks int,
	groups []Identity,
) *ManagedGroupNesting {
	result := &ManagedGroupNesting{Links: []ManagedGroupLink{}}
	managed := make(map[string]string, len(groups))
	dnsBySID := make(map[string]string, len(groups))
	for _, grp := range groups {
		key := strings.ToLower(grp.DN)
		//nolint:gocritic // equalFold: must match managed map's strings.ToLower key canonicalization.
		if prev := dnsBySID[grp.SID]; prev != "" && strings.ToLower(prev) != key {
			result.Issue = "managed group identity changed during discovery"
			return result
		}
		if prev := managed[key]; prev != "" && prev != grp.SID {
			result.Issue = "managed group identity changed during discovery"
			return result
		}
		managed[key], dnsBySID[grp.SID] = grp.SID, grp.DN
	}
	walker := &whoAmINestingWalker{
		q:          q,
		domainDN:   domainDN,
		managed:    managed,
		cache:      make(map[string][]string, len(managed)),
		groupsLeft: maxGroups,
		linksLeft:  maxLinks,
	}
	links, err := walker.project(ctx, dnsBySID, maxLinks)
	if err != nil {
		result.Issue = "memberOf read failed, group identity changed, or nesting exceeded the read limits"
		return result
	}
	result.Links = links
	return result
}

func (w *whoAmINestingWalker) project(ctx context.Context, dnsBySID map[string]string, limit int) ([]ManagedGroupLink, error) {
	links := []ManagedGroupLink{}
	for _, sid := range slices.Sorted(maps.Keys(dnsBySID)) {
		targets, err := w.targets(ctx, dnsBySID[sid], limit-len(links))
		if err != nil {
			return nil, err
		}
		for _, target := range slices.Sorted(maps.Keys(targets)) {
			links = append(links, ManagedGroupLink{
				MemberSID:     sid,
				ContainingSID: target,
				Indirect:      targets[target],
			})
		}
	}
	return links, nil
}

func (w *whoAmINestingWalker) targets(ctx context.Context, source string, limit int) (map[string]bool, error) {
	targets := map[string]bool{}
	seen := map[string]bool{strings.ToLower(source): true}
	queue := []string{source}
	// visitParents appends newly discovered groups onto queue during BFS traversal;
	// pop from the front rather than using `range len(queue)`, which freezes length.
	for step := 0; len(queue) > 0; step++ {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("walk group nesting: %w", err)
		}
		current := queue[0]
		queue = queue[1:]
		parents, err := w.memberOf(ctx, current)
		if err != nil {
			return nil, err
		}
		if visitErr := w.visitParents(parents, step != 0, limit, targets, seen, &queue); visitErr != nil {
			return nil, visitErr
		}
	}
	return targets, nil
}

func (w *whoAmINestingWalker) visitParents(
	parents []string,
	indirect bool,
	limit int,
	targets, seen map[string]bool,
	queue *[]string,
) error {
	for _, parent := range parents {
		key := strings.ToLower(parent)
		sid := w.managed[key]
		if sid == "" {
			if !seen[key] {
				seen[key] = true
				*queue = append(*queue, parent)
			}
			continue
		}
		if _, exists := targets[sid]; exists {
			continue
		}
		if len(targets) >= limit {
			return ErrWalkLimitExceeded
		}
		targets[sid] = indirect
	}
	return nil
}

func (w *whoAmINestingWalker) memberOf(ctx context.Context, dn string) ([]string, error) {
	key := strings.ToLower(dn)
	if cached, ok := w.cache[key]; ok {
		return cached, nil
	}
	if w.groupsLeft <= 0 {
		return nil, ErrWalkLimitExceeded
	}
	w.groupsLeft--
	rows, err := w.q.Query(ctx, adldap.SearchRequest{
		BaseDN:       dn,
		Scope:        adldap.ScopeBaseObject,
		DerefAliases: adldap.NeverDerefAliases,
		SizeLimit:    uniqueSearchSizeLimit,
		Filter:       FilterGroups(),
		Attributes:   []string{schema.AttrObjectGUID, schema.AttrObjectSID, schema.AttrMemberOf},
	})
	if err != nil || len(rows) != 1 || !equalCanonicalDN(dn, rows[0].DN) {
		return nil, ErrMalformed
	}
	_, guidOK := rows[0].GUID()
	sid, sidOK := rows[0].SID()
	if !guidOK || !sidOK {
		return nil, ErrMalformed
	}
	if expected := w.managed[key]; expected != "" && sid.String() != expected {
		return nil, ErrMalformed
	}
	rawLinks, err := ReadRangedValuesQuery(ctx, w.q, &rows[0], schema.AttrMemberOf, RangedOptions{
		MaxPages:  whoAmIMaxRangePages,
		MaxValues: w.linksLeft,
	})
	if err != nil {
		return nil, err
	}
	w.linksLeft -= len(rawLinks)
	local, err := filterLocalMemberOf(rawLinks, w.domainDN)
	if err != nil {
		return nil, err
	}
	w.cache[key] = local
	return local, nil
}

func filterLocalMemberOf(rawLinks []string, domainDN *adldap.DN) ([]string, error) {
	local := make([]string, 0, len(rawLinks))
	seen := make(map[string]struct{}, len(rawLinks))
	for _, raw := range rawLinks {
		parsed, parseErr := adldap.ParseDN(raw)
		if parseErr != nil || len(parsed.RDNs()) == 0 {
			return nil, ErrMalformed
		}
		canonical := parsed.String()
		k := strings.ToLower(canonical)
		if _, dup := seen[k]; dup {
			return nil, ErrMalformed
		}
		seen[k] = struct{}{}
		if parsed.InSameDomain(domainDN) {
			local = append(local, canonical)
		}
	}
	slices.Sort(local)
	return local, nil
}
