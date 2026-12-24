package domain

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/domaininfo"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
)

type nativeMembershipSearch func(*ldap.SearchRequest) (*ldap.SearchResult, error)

const (
	nativeMembershipByteLimit = 512 << 10
	nativeUniqueSearchLimit   = 2
	maxNativeGroupDepth       = 32

	// Active Directory groupType scope bits (MS-ADTS 2.2.14).
	adGroupScopeMask        = 0xE
	adGroupScopeGlobal      = 2
	adGroupScopeDomainLocal = 4
	adGroupScopeUniversal   = 8

	// Winbind SID_NAME_USE values.
	sidNameTypeUser  = 1
	sidNameTypeGroup = 2
	sidNameTypeAlias = 4
)

// NativeSIDNameType resolves a SID's native account type in the joined domain
// over a pinned machine read session, rejecting results from a retired session.
func (d *Domain) NativeSIDNameType(sid string) (uint32, error) {
	if err := d.queryContext().Err(); err != nil {
		return 0, fmt.Errorf("start native SID classification: %w", err)
	}
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return 0, fmt.Errorf("validate SID for account classification: %w", err)
	}
	session, err := d.BorrowMachineReadSession()
	if err != nil {
		return 0, err
	}
	defer session.Close()
	kind, err := readNativeSIDNameType(d.queryContext(), domaininfo.DomainToBaseDN(d.dnsDomain), canonical,
		func(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
			return session.Search(d.queryContext(), request)
		})
	if !session.Current() {
		return 0, identityChanged()
	}
	if err != nil {
		return 0, err
	}
	return kind, nil
}

func readNativeSIDNameType(ctx context.Context, base, sid string, search nativeMembershipSearch) (uint32, error) {
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("classify native SID: %w", err)
	}
	result, err := search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		nativeUniqueSearchLimit, nativeMembershipSeconds, false, "(objectSid="+ldap.EscapeFilter(sid)+")",
		[]string{schema.AttrObjectSID, attrObjectClass, attrGroupType}, nil))
	if err != nil {
		return 0, err
	}
	entry, actualSID, err := membershipEntry(result, "", base)
	if err != nil {
		return 0, err
	}
	if actualSID != sid {
		return 0, membershipFailure(schema.AttrObjectSID)
	}
	classes := entry.GetEqualFoldAttributeValues(attrObjectClass)
	user, group := containsFold(classes, objectClassUser), containsFold(classes, objectClassGroup)
	if user == group {
		return 0, membershipFailure(attrObjectClass)
	}
	if user {
		return nativeSIDTypeResult(ctx, sidNameTypeUser)
	}
	raw, err := ldapattr.SingleAttribute(entry, attrGroupType)
	if err != nil {
		return 0, fmt.Errorf("read group type for SID classification: %w", err)
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || value < -1<<31 || value > 1<<32-1 {
		return 0, membershipFailure(attrGroupType)
	}
	switch uint32(value) & adGroupScopeMask {
	case adGroupScopeDomainLocal:
		return nativeSIDTypeResult(ctx, sidNameTypeAlias)
	case adGroupScopeGlobal, adGroupScopeUniversal:
		return nativeSIDTypeResult(ctx, sidNameTypeGroup)
	default:
		return 0, membershipFailure(attrGroupType)
	}
}

func nativeSIDTypeResult(ctx context.Context, kind uint32) (uint32, error) {
	if err := ctx.Err(); err != nil {
		return kind, fmt.Errorf("finish native SID classification: %w", err)
	}
	return kind, nil
}

func membershipFailure(attribute string) error {
	return &ldapattr.MappingError{Attribute: attribute, Kind: ldapattr.ErrInvalidMapping}
}

func membershipAttribute(entry *ldap.Entry, name string) (*ldap.EntryAttribute, error) {
	var selected *ldap.EntryAttribute
	for _, attribute := range entry.Attributes {
		if attribute != nil && strings.EqualFold(attribute.Name, name) {
			if selected != nil {
				return nil, membershipFailure(name)
			}
			selected = attribute
		}
	}
	return selected, nil
}

func membershipTooLarge() error {
	return &identityquery.Error{Code: identityquery.TooLarge, Cause: errors.New("native membership exceeds bounds")}
}

// NativeGroupMemberSIDs flattens explicit and primaryGroupID membership,
// including non-POSIX nested groups. This is a group-record projection;
// groupType does not turn an explicit distribution-group edge into absence.
func (d *Domain) NativeGroupMemberSIDs(sid string) ([]string, error) {
	if err := d.queryContext().Err(); err != nil {
		return nil, fmt.Errorf("start native group member lookup: %w", err)
	}
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return nil, fmt.Errorf("validate group SID for member lookup: %w", err)
	}
	session, err := d.BorrowMachineReadSession()
	if err != nil {
		return nil, err
	}
	defer session.Close()
	result, err := readNativeGroupMembers(d.queryContext(), domaininfo.DomainToBaseDN(d.dnsDomain), canonical,
		func(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
			return session.Search(d.queryContext(), request)
		})
	if err != nil {
		return nil, err
	}
	if !session.Current() {
		return nil, identityChanged()
	}
	return result, nil
}

func membershipEntry(result *ldap.SearchResult, expectedDN, base string) (*ldap.Entry, string, error) {
	entry, err := ldapattr.EntryFromResult(result, attrMember)
	if err != nil {
		return nil, "", fmt.Errorf("select membership entry: %w", err)
	}
	if len(result.Referrals) != 0 {
		return nil, "", membershipFailure("member referral")
	}
	actual, err := ldap.ParseDN(entry.DN)
	owner, ownerErr := ldap.ParseDN(base)
	if err != nil || ownerErr != nil || !owner.AncestorOfFold(actual) {
		return nil, "", membershipFailure("member DN")
	}
	if expectedDN != "" {
		expected, expectedErr := ldap.ParseDN(expectedDN)
		if expectedErr != nil || !actual.EqualFold(expected) {
			return nil, "", membershipFailure("member DN")
		}
	}
	sid, err := ldapattr.EntrySID(entry)
	if err == nil {
		_, err = membershipAttribute(entry, attrObjectClass)
	}
	return entry, sid, err
}

func readNativeGroupMembers(ctx context.Context, base, sid string, search nativeMembershipSearch) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("read native group members: %w", err)
	}
	domainSID, err := readNativeMembershipDomainSID(base, search)
	if err != nil {
		return nil, err
	}
	attributes := []string{schema.AttrObjectSID, attrObjectClass, attrGroupType, attrMember}
	result, err := search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		nativeUniqueSearchLimit, nativeMembershipSeconds, false, "(&(objectClass=group)(objectSid="+ldap.EscapeFilter(sid)+"))", attributes, nil))
	if err != nil {
		return nil, err
	}
	root, actualSID, err := membershipEntry(result, "", base)
	if err != nil {
		return nil, err
	}
	if actualSID != sid || !containsFold(root.GetEqualFoldAttributeValues(attrObjectClass), objectClassGroup) {
		return nil, membershipFailure("group SID")
	}
	walk := nativeGroupWalk{
		base: base, domainSID: domainSID, search: search, attributes: attributes,
		queue: []nativeGroupNode{{dn: root.DN, entry: root}}, bytes: len(root.DN),
		seen: make(map[string]*ldap.DN),
	}
	var users []string
	//nolint:intrange // walk.visit appends to walk.queue and checks cumulative len(walk.queue) against maxNativeMembershipSIDs.
	for index := 0; index < len(walk.queue); index++ {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("resolve native group member SIDs: %w", err)
		}
		userSID, err := walk.visit(ctx, walk.queue[index])
		if err != nil {
			return nil, err
		}
		if userSID != "" {
			users = append(users, userSID)
		}
	}
	if err := ctx.Err(); err != nil {
		return users, fmt.Errorf("finish native group member lookup: %w", err)
	}
	return users, nil
}

type nativeGroupNode struct {
	dn    string
	depth int
	entry *ldap.Entry
}

type nativeGroupWalk struct {
	base, domainSID string
	search          nativeMembershipSearch
	attributes      []string
	queue           []nativeGroupNode
	bytes           int
	seen            map[string]*ldap.DN
}

func (w *nativeGroupWalk) loadNode(node nativeGroupNode) (*ldap.Entry, error) {
	if node.depth > maxNativeGroupDepth || len(w.queue) > maxNativeMembershipSIDs {
		return nil, membershipTooLarge()
	}
	if node.entry != nil {
		return node.entry, nil
	}
	result, err := w.search(ldap.NewSearchRequest(node.dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		nativeUniqueSearchLimit, nativeMembershipSeconds, false, "(objectClass=*)", w.attributes, nil))
	if err != nil {
		return nil, err
	}
	entry, _, err := membershipEntry(result, node.dn, w.base)
	return entry, err
}

func (w *nativeGroupWalk) visit(ctx context.Context, node nativeGroupNode) (string, error) {
	entry, err := w.loadNode(node)
	if err != nil {
		return "", err
	}
	sid, err := ldapattr.EntrySID(entry)
	if err != nil {
		return "", fmt.Errorf("decode group member SID: %w", err)
	}
	dn, err := ldap.ParseDN(entry.DN)
	if err != nil {
		return "", fmt.Errorf("parse group member DN: %w", err)
	}
	if other, exists := w.seen[sid]; exists {
		if !other.EqualFold(dn) {
			return "", &ldapattr.MappingError{Attribute: schema.AttrObjectSID, Kind: ldapattr.ErrAmbiguousMapping}
		}
		return "", nil
	}
	w.seen[sid] = dn
	classes := entry.GetEqualFoldAttributeValues(attrObjectClass)
	user, group := containsFold(classes, objectClassUser), containsFold(classes, objectClassGroup)
	if user == group || containsFold(classes, "computer") {
		return "", membershipFailure("member objectClass")
	}
	if user {
		return sid, nil
	}
	return "", w.expand(ctx, entry, sid, node.depth+1)
}

func (w *nativeGroupWalk) expand(ctx context.Context, entry *ldap.Entry, sid string, depth int) error {
	prefix := sid[:strings.LastIndexByte(sid, '-')]
	if prefix != w.domainSID {
		if err := validateBuiltinMemberGroup(entry, prefix); err != nil {
			return err
		}
	}
	if err := w.enqueueMembers(entry, depth); err != nil {
		return err
	}
	// AD omits primary-only users from member. Samba's AD group-record
	// provider adds those users for every traversed group, not just root.
	if prefix != w.domainSID {
		return nil
	}
	return readNativePrimaryGroupMembers(ctx, w.base, w.domainSID, sid, w.search, func(entry *ldap.Entry) error {
		return w.enqueue(nativeGroupNode{dn: entry.DN, depth: depth, entry: entry})
	})
}

func validateBuiltinMemberGroup(entry *ldap.Entry, sidPrefix string) error {
	if sidPrefix != "S-1-5-32" {
		return membershipFailure("group SID domain")
	}
	raw, err := ldapattr.SingleAttribute(entry, attrGroupType)
	if err != nil {
		return fmt.Errorf("read nested group type: %w", err)
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || value < -1<<31 || value > 1<<32-1 || uint32(value)&0x8000000F != 0x80000005 {
		return membershipFailure("group SID domain")
	}
	return nil
}

func (w *nativeGroupWalk) enqueueMembers(entry *ldap.Entry, depth int) error {
	if err := ldapattr.RejectRangedAttributes(entry, attrMember); err != nil {
		return fmt.Errorf("check group member list completeness: %w", err)
	}
	members := entry.GetEqualFoldAttributeValues(attrMember)
	if _, err := membershipAttribute(entry, attrMember); err != nil {
		return err
	}
	if len(members) > maxNativeMembershipSIDs-len(w.queue) {
		return membershipTooLarge()
	}
	for _, member := range members {
		dn, err := ldap.ParseDN(member)
		owner, _ := ldap.ParseDN(w.base)
		if err != nil || !owner.AncestorOfFold(dn) {
			return membershipFailure("member DN")
		}
		if err := w.enqueue(nativeGroupNode{dn: member, depth: depth}); err != nil {
			return err
		}
	}
	return nil
}

func (w *nativeGroupWalk) enqueue(node nativeGroupNode) error {
	w.bytes += len(node.dn) + 64
	if len(w.queue) == maxNativeMembershipSIDs || w.bytes > nativeMembershipByteLimit {
		return membershipTooLarge()
	}
	w.queue = append(w.queue, node)
	return nil
}

func readNativeMembershipDomainSID(base string, search nativeMembershipSearch) (string, error) {
	result, err := search(ldap.NewSearchRequest(base, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 2,
		nativeMembershipSeconds, false, "(objectClass=*)", []string{schema.AttrObjectSID, attrObjectClass}, nil))
	if err != nil {
		return "", err
	}
	root, err := ldapattr.EntryFromResult(result, "domain SID")
	if err != nil {
		return "", fmt.Errorf("select domain root for membership lookup: %w", err)
	}
	actual, dnErr := ldap.ParseDN(root.DN)
	expected, _ := ldap.ParseDN(base)
	sid, sidErr := ldapattr.EntrySID(root)
	if _, err := membershipAttribute(root, attrObjectClass); err != nil {
		return "", err
	}
	if dnErr != nil || !actual.EqualFold(expected) || sidErr != nil ||
		!containsFold(root.GetEqualFoldAttributeValues(attrObjectClass), "domainDNS") || len(result.Referrals) != 0 {
		return "", membershipFailure("domain SID")
	}
	return sid, nil
}

func readNativePrimaryGroupMembers(ctx context.Context, base, domainSID, groupSID string, search nativeMembershipSearch, add func(*ldap.Entry) error) error {
	rid := groupSID[strings.LastIndexByte(groupSID, '-')+1:]
	filter := "(&(objectClass=user)(!(objectClass=computer))(primaryGroupID=" + rid + ")(uidNumber=*)(!(uidNumber=0)))"
	seenCookies := make(map[string]bool)
	var cookie []byte
	for range 64 {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("read next native group membership page: %w", err)
		}
		paging := ldap.NewControlPaging(256)
		paging.SetCookie(cookie)
		result, err := search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0,
			nativeMembershipSeconds, false, filter, []string{schema.AttrObjectSID, attrObjectClass, attrPrimaryGroupID, attrUIDNumber}, []ldap.Control{paging}))
		if err != nil {
			return err
		}
		next, err := primaryMemberPageCookie(result, base, domainSID, rid, add, seenCookies)
		if err != nil {
			return err
		}
		if len(next) == 0 {
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("finish native group membership paging: %w", err)
			}
			return nil
		}
		cookie = append(cookie[:0], next...)
	}
	return membershipTooLarge()
}

func primaryMemberPageCookie(result *ldap.SearchResult, base, domainSID, rid string, add func(*ldap.Entry) error, seenCookies map[string]bool) ([]byte, error) {
	if result == nil || len(result.Referrals) != 0 {
		return nil, membershipFailure("primary member page")
	}
	for _, entry := range result.Entries {
		if err := validatePrimaryMember(entry, base, domainSID, rid); err != nil {
			return nil, err
		}
		if err := add(entry); err != nil {
			return nil, err
		}
	}
	return nextPrimaryMemberCookie(result.Controls, seenCookies)
}

func validatePrimaryMember(entry *ldap.Entry, base, domainSID, rid string) error {
	_, sid, err := membershipEntry(&ldap.SearchResult{Entries: []*ldap.Entry{entry}}, "", base)
	if err != nil {
		return err
	}
	classes := entry.GetEqualFoldAttributeValues(attrObjectClass)
	if !containsFold(classes, objectClassUser) || containsFold(classes, objectClassGroup) || containsFold(classes, "computer") ||
		sid[:strings.LastIndexByte(sid, '-')] != domainSID {
		return membershipFailure("primary member identity")
	}
	primary, err := ldapattr.SingleAttribute(entry, attrPrimaryGroupID)
	if err != nil {
		return fmt.Errorf("read primary group of candidate member: %w", err)
	}
	value, err := strconv.ParseUint(primary, 10, 32)
	if err != nil || strconv.FormatUint(value, 10) != rid {
		return membershipFailure(attrPrimaryGroupID)
	}
	if _, err := ldapattr.POSIXID(entry, attrUIDNumber); err != nil {
		return fmt.Errorf("validate primary group member's UID: %w", err)
	}
	return nil
}

func nextPrimaryMemberCookie(controls []ldap.Control, seenCookies map[string]bool) ([]byte, error) {
	count := 0
	for _, control := range controls {
		if control == nil {
			return nil, membershipFailure("primary member paging control")
		}
		if control.GetControlType() == ldap.ControlTypePaging {
			count++
		}
	}
	control, ok := ldap.FindControl(controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
	if !ok || control == nil || count != 1 {
		return nil, membershipFailure("primary member paging control")
	}
	cookie := control.Cookie
	if len(cookie) == 0 {
		return nil, nil
	}
	if len(cookie) > 4096 || seenCookies[string(cookie)] {
		return nil, membershipFailure("primary member paging cookie")
	}
	seenCookies[string(cookie)] = true
	return cookie, nil
}

// NativeAliasSIDs implements direct SAMR alias-set membership for this AD
// domain. Resolving FSPs as well as users/groups makes arbitrary foreign SIDs
// meaningful without pretending that a user token is an alias-set lookup.
func (d *Domain) NativeAliasSIDs(domainSID string, members []string) ([]string, error) {
	if err := d.queryContext().Err(); err != nil {
		return nil, fmt.Errorf("start native alias lookup: %w", err)
	}
	canonical, err := ldapattr.CanonicalSID(domainSID)
	if err != nil {
		return nil, fmt.Errorf("validate domain SID for alias lookup: %w", err)
	}
	session, err := d.BorrowMachineReadSession()
	if err != nil {
		return nil, err
	}
	defer session.Close()
	result, err := readNativeAliases(d.queryContext(), domaininfo.DomainToBaseDN(d.dnsDomain), canonical, members,
		func(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
			return session.Search(d.queryContext(), request)
		})
	if err != nil {
		return nil, err
	}
	if !session.Current() {
		return nil, identityChanged()
	}
	return result, nil
}

func readNativeAliases(ctx context.Context, base, domainSID string, members []string, search nativeMembershipSearch) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("resolve native alias member SIDs: %w", err)
	}
	if len(members) > maxNativeMembershipSIDs {
		return nil, membershipTooLarge()
	}
	actualSID, err := readNativeMembershipDomainSID(base, search)
	if err != nil {
		return nil, err
	}
	if actualSID != domainSID {
		return nil, membershipFailure("domain SID")
	}
	dns, filter, err := resolveAliasMemberFilter(ctx, base, members, search)
	if err != nil {
		return nil, err
	}
	if len(dns) == 0 {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("finish native alias lookup without members: %w", err)
		}
		return nil, nil
	}
	walk := nativeAliasWalk{
		base: base, domainSID: domainSID, filter: filter, search: search, members: dns,
		seen: make(map[string]string), cookies: make(map[string]bool),
	}
	return walk.read(ctx)
}

func resolveAliasMemberFilter(ctx context.Context, base string, members []string, search nativeMembershipSearch) ([]*ldap.DN, string, error) {
	seenSID := make(map[string]bool)
	var dns []*ldap.DN
	var filters strings.Builder
	for _, member := range members {
		if err := ctx.Err(); err != nil {
			return nil, "", fmt.Errorf("build native alias member filter: %w", err)
		}
		sid, err := ldapattr.CanonicalSID(member)
		if err != nil {
			return nil, "", fmt.Errorf("validate member SID for alias lookup: %w", err)
		}
		if seenSID[sid] {
			continue
		}
		seenSID[sid] = true
		entry, found, err := resolveAliasMember(base, sid, search)
		if err != nil {
			return nil, "", err
		}
		if !found || entry == nil {
			continue
		}
		dn, _ := ldap.ParseDN(entry.DN)
		dns = append(dns, dn)
		filters.WriteString("(member=" + ldap.EscapeFilter(entry.DN) + ")")
		if filters.Len() > 64<<10 {
			return nil, "", membershipTooLarge()
		}
	}
	filter := "(&(objectClass=group)(groupType:1.2.840.113556.1.4.803:=2147483648)(groupType:1.2.840.113556.1.4.803:=4)(!(groupType:1.2.840.113556.1.4.803:=1))(|" + filters.String() + "))"
	return dns, filter, nil
}

func resolveAliasMember(base, sid string, search nativeMembershipSearch) (*ldap.Entry, bool, error) {
	result, err := search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2,
		nativeMembershipSeconds, false, "(objectSid="+ldap.EscapeFilter(sid)+")", []string{schema.AttrObjectSID, attrObjectClass}, nil))
	if err != nil {
		return nil, false, err
	}
	if result != nil && len(result.Entries) == 0 && len(result.Referrals) == 0 {
		return nil, false, nil
	}
	entry, actualSID, err := membershipEntry(result, "", base)
	if err != nil {
		return nil, false, err
	}
	if actualSID != sid {
		return nil, false, membershipFailure("alias member SID")
	}
	return entry, true, nil
}

type nativeAliasWalk struct {
	base, domainSID, filter string
	search                  nativeMembershipSearch
	members                 []*ldap.DN
	seen                    map[string]string
	cookies                 map[string]bool
	aliases                 []string
	records, bytes          int
}

func (w *nativeAliasWalk) read(ctx context.Context) ([]string, error) {
	var cookie []byte
	for range 64 {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("read native alias membership page: %w", err)
		}
		paging := ldap.NewControlPaging(256)
		paging.SetCookie(cookie)
		result, err := w.search(ldap.NewSearchRequest(w.base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0,
			nativeMembershipSeconds, false, w.filter, []string{schema.AttrObjectSID, attrObjectClass, attrGroupType, attrMember}, []ldap.Control{paging}))
		if err != nil {
			return nil, err
		}
		next, err := w.consumePage(result)
		if err != nil {
			return nil, err
		}
		if len(next) == 0 {
			if err := ctx.Err(); err != nil {
				return w.aliases, fmt.Errorf("finish native alias membership paging: %w", err)
			}
			return w.aliases, nil
		}
		cookie = append(cookie[:0], next...)
	}
	return nil, membershipTooLarge()
}

func (w *nativeAliasWalk) consumePage(result *ldap.SearchResult) ([]byte, error) {
	if result == nil || len(result.Referrals) != 0 {
		return nil, membershipFailure("alias page")
	}
	w.records += len(result.Entries)
	if w.records > maxNativeMembershipSIDs {
		return nil, membershipTooLarge()
	}
	for _, entry := range result.Entries {
		if err := w.recordAlias(entry); err != nil {
			return nil, err
		}
	}
	return w.nextCookie(result.Controls)
}

func (w *nativeAliasWalk) nextCookie(controls []ldap.Control) ([]byte, error) {
	pagingControls := 0
	for _, control := range controls {
		if control == nil {
			return nil, membershipFailure("alias paging control")
		}
		if control.GetControlType() == ldap.ControlTypePaging {
			pagingControls++
		}
	}
	control, ok := ldap.FindControl(controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
	if !ok || control == nil || pagingControls != 1 {
		return nil, membershipFailure("alias paging control")
	}
	cookie := control.Cookie
	if len(cookie) == 0 {
		return nil, nil
	}
	if len(cookie) > 4096 || w.cookies[string(cookie)] {
		return nil, membershipFailure("alias paging cookie")
	}
	w.cookies[string(cookie)] = true
	return cookie, nil
}

func (w *nativeAliasWalk) recordAlias(entry *ldap.Entry) error {
	_, sid, err := membershipEntry(&ldap.SearchResult{Entries: []*ldap.Entry{entry}}, "", w.base)
	if err != nil {
		return err
	}
	if sid[:strings.LastIndexByte(sid, '-')] != w.domainSID || !containsFold(entry.GetEqualFoldAttributeValues(attrObjectClass), objectClassGroup) {
		return membershipFailure("alias SID")
	}
	if err := w.validateAliasMembership(entry); err != nil {
		return err
	}
	if other, exists := w.seen[sid]; exists {
		first, _ := ldap.ParseDN(other)
		current, _ := ldap.ParseDN(entry.DN)
		if !first.EqualFold(current) {
			return &ldapattr.MappingError{Attribute: schema.AttrObjectSID, Kind: ldapattr.ErrAmbiguousMapping}
		}
		return nil
	}
	w.seen[sid] = entry.DN
	w.bytes += len(sid) + len(entry.DN) + 64
	if w.bytes > nativeMembershipByteLimit {
		return membershipTooLarge()
	}
	w.aliases = append(w.aliases, sid)
	return nil
}

func (w *nativeAliasWalk) validateAliasMembership(entry *ldap.Entry) error {
	rawType, err := ldapattr.SingleAttribute(entry, attrGroupType)
	if err != nil {
		return fmt.Errorf("read candidate alias group type: %w", err)
	}
	value, err := strconv.ParseInt(rawType, 10, 64)
	if err != nil || value < -1<<31 || value > 1<<32-1 ||
		uint32(value)&0x80000000 == 0 || uint32(value)&0xF != 4 {
		return membershipFailure("alias groupType")
	}
	if err := ldapattr.RejectRangedAttributes(entry, attrMember); err != nil {
		return fmt.Errorf("check alias member list completeness: %w", err)
	}
	if _, err := membershipAttribute(entry, attrMember); err != nil {
		return err
	}
	matched := false
	for _, raw := range entry.GetEqualFoldAttributeValues(attrMember) {
		dn, err := ldap.ParseDN(raw)
		if err != nil {
			return fmt.Errorf("parse alias member DN: %w", err)
		}
		for _, input := range w.members {
			matched = matched || input.EqualFold(dn)
		}
	}
	if !matched {
		return membershipFailure("alias member")
	}
	return nil
}
