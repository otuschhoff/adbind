package domain

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/domaininfo"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

type nativeMembershipSearch func(*ldap.SearchRequest) (*ldap.SearchResult, error)

const nativeMembershipByteLimit = 512 << 10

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
		2, nativeMembershipSeconds, false, "(objectSid="+ldap.EscapeFilter(sid)+")",
		[]string{"objectSid", "objectClass", "groupType"}, nil))
	if err != nil {
		return 0, err
	}
	entry, actualSID, err := membershipEntry(result, "", base)
	if err != nil {
		return 0, err
	}
	if actualSID != sid {
		return 0, membershipFailure("objectSid")
	}
	classes := entry.GetEqualFoldAttributeValues("objectClass")
	user, group := containsFold(classes, "user"), containsFold(classes, "group")
	if user == group {
		return 0, membershipFailure("objectClass")
	}
	if user {
		return nativeSIDTypeResult(ctx, 1)
	}
	raw, err := ldapattr.SingleAttribute(entry, "groupType")
	if err != nil {
		return 0, fmt.Errorf("read group type for SID classification: %w", err)
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || value < -1<<31 || value > 1<<32-1 {
		return 0, membershipFailure("groupType")
	}
	switch uint32(value) & 0xE {
	case 4:
		return nativeSIDTypeResult(ctx, 4)
	case 2, 8:
		return nativeSIDTypeResult(ctx, 2)
	default:
		return 0, membershipFailure("groupType")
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
	entry, err := ldapattr.EntryFromResult(result, "member")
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
		_, err = membershipAttribute(entry, "objectClass")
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
	attributes := []string{"objectSid", "objectClass", "groupType", "member"}
	result, err := search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		2, nativeMembershipSeconds, false, "(&(objectClass=group)(objectSid="+ldap.EscapeFilter(sid)+"))", attributes, nil))
	if err != nil {
		return nil, err
	}
	root, actualSID, err := membershipEntry(result, "", base)
	if err != nil {
		return nil, err
	}
	if actualSID != sid || !containsFold(root.GetEqualFoldAttributeValues("objectClass"), "group") {
		return nil, membershipFailure("group SID")
	}
	type node struct {
		dn    string
		depth int
		entry *ldap.Entry
	}
	queue := []node{{dn: root.DN, entry: root}}
	queueBytes := len(root.DN)
	seen := make(map[string]*ldap.DN)
	var users []string
	for index := 0; index < len(queue); index++ {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("resolve native group member SIDs: %w", err)
		}
		current := queue[index]
		if current.depth > 32 || len(queue) > maxNativeMembershipSIDs {
			return nil, membershipTooLarge()
		}
		entry := current.entry
		if entry == nil {
			result, err := search(ldap.NewSearchRequest(current.dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases,
				2, nativeMembershipSeconds, false, "(objectClass=*)", attributes, nil))
			if err != nil {
				return nil, err
			}
			entry, _, err = membershipEntry(result, current.dn, base)
			if err != nil {
				return nil, err
			}
		}
		memberSID, err := ldapattr.EntrySID(entry)
		if err != nil {
			return nil, fmt.Errorf("decode group member SID: %w", err)
		}
		dn, err := ldap.ParseDN(entry.DN)
		if err != nil {
			return nil, fmt.Errorf("parse group member DN: %w", err)
		}
		if other, exists := seen[memberSID]; exists {
			if !other.EqualFold(dn) {
				return nil, &ldapattr.MappingError{Attribute: "objectSid", Kind: ldapattr.ErrAmbiguousMapping}
			}
			continue
		}
		seen[memberSID] = dn
		classes := entry.GetEqualFoldAttributeValues("objectClass")
		user, group := containsFold(classes, "user"), containsFold(classes, "group")
		if user == group || containsFold(classes, "computer") {
			return nil, membershipFailure("member objectClass")
		}
		if user {
			users = append(users, memberSID)
			continue
		}
		primaryGroup := memberSID[:strings.LastIndexByte(memberSID, '-')] == domainSID
		if !primaryGroup {
			if memberSID[:strings.LastIndexByte(memberSID, '-')] != "S-1-5-32" {
				return nil, membershipFailure("group SID domain")
			}
			raw, groupTypeErr := ldapattr.SingleAttribute(entry, "groupType")
			if groupTypeErr != nil {
				return nil, fmt.Errorf("read nested group type: %w", groupTypeErr)
			}
			value, parseErr := strconv.ParseInt(raw, 10, 64)
			if parseErr != nil || value < -1<<31 || value > 1<<32-1 ||
				uint32(value)&0x8000000F != 0x80000005 {
				return nil, membershipFailure("group SID domain")
			}
		}
		if rangeErr := ldapattr.RejectRangedAttributes(entry, "member"); rangeErr != nil {
			return nil, fmt.Errorf("check group member list completeness: %w", rangeErr)
		}
		members := entry.GetEqualFoldAttributeValues("member")
		if _, attributeErr := membershipAttribute(entry, "member"); attributeErr != nil {
			return nil, attributeErr
		}
		if len(members) > maxNativeMembershipSIDs-len(queue) {
			return nil, membershipTooLarge()
		}
		for _, member := range members {
			dn, parseErr := ldap.ParseDN(member)
			owner, _ := ldap.ParseDN(base)
			if parseErr != nil || !owner.AncestorOfFold(dn) {
				return nil, membershipFailure("member DN")
			}
			queueBytes += len(member) + 64
			if queueBytes > nativeMembershipByteLimit {
				return nil, membershipTooLarge()
			}
			queue = append(queue, node{dn: member, depth: current.depth + 1})
		}
		// AD omits primary-only users from member. Samba's AD group-record
		// provider adds those users for every traversed group, not just root.
		if !primaryGroup {
			continue
		}
		err = readNativePrimaryGroupMembers(ctx, base, domainSID, memberSID, search, func(entry *ldap.Entry) error {
			queueBytes += len(entry.DN) + 64
			if len(queue) == maxNativeMembershipSIDs || queueBytes > nativeMembershipByteLimit {
				return membershipTooLarge()
			}
			queue = append(queue, node{dn: entry.DN, depth: current.depth + 1, entry: entry})
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return users, fmt.Errorf("finish native group member lookup: %w", err)
	}
	return users, nil
}

func readNativeMembershipDomainSID(base string, search nativeMembershipSearch) (string, error) {
	result, err := search(ldap.NewSearchRequest(base, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 2,
		nativeMembershipSeconds, false, "(objectClass=*)", []string{"objectSid", "objectClass"}, nil))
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
	if _, err := membershipAttribute(root, "objectClass"); err != nil {
		return "", err
	}
	if dnErr != nil || !actual.EqualFold(expected) || sidErr != nil ||
		!containsFold(root.GetEqualFoldAttributeValues("objectClass"), "domainDNS") || len(result.Referrals) != 0 {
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
			nativeMembershipSeconds, false, filter, []string{"objectSid", "objectClass", "primaryGroupID", "uidNumber"}, []ldap.Control{paging}))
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
	classes := entry.GetEqualFoldAttributeValues("objectClass")
	if !containsFold(classes, "user") || containsFold(classes, "group") || containsFold(classes, "computer") ||
		sid[:strings.LastIndexByte(sid, '-')] != domainSID {
		return membershipFailure("primary member identity")
	}
	primary, err := ldapattr.SingleAttribute(entry, "primaryGroupID")
	if err != nil {
		return fmt.Errorf("read primary group of candidate member: %w", err)
	}
	value, err := strconv.ParseUint(primary, 10, 32)
	if err != nil || strconv.FormatUint(value, 10) != rid {
		return membershipFailure("primaryGroupID")
	}
	if _, err := ldapattr.POSIXID(entry, "uidNumber"); err != nil {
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
	seenSID := make(map[string]bool)
	var dns []*ldap.DN
	var filters strings.Builder
	for _, member := range members {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("build native alias member filter: %w", err)
		}
		sid, err := ldapattr.CanonicalSID(member)
		if err != nil {
			return nil, fmt.Errorf("validate member SID for alias lookup: %w", err)
		}
		if seenSID[sid] {
			continue
		}
		seenSID[sid] = true
		result, err := search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2,
			nativeMembershipSeconds, false, "(objectSid="+ldap.EscapeFilter(sid)+")", []string{"objectSid", "objectClass"}, nil))
		if err != nil {
			return nil, err
		}
		if result != nil && len(result.Entries) == 0 && len(result.Referrals) == 0 {
			continue
		}
		entry, actualSID, err := membershipEntry(result, "", base)
		if err != nil {
			return nil, err
		}
		if actualSID != sid {
			return nil, membershipFailure("alias member SID")
		}
		dn, _ := ldap.ParseDN(entry.DN)
		dns = append(dns, dn)
		filters.WriteString("(member=" + ldap.EscapeFilter(entry.DN) + ")")
		if filters.Len() > 64<<10 {
			return nil, membershipTooLarge()
		}
	}
	if len(dns) == 0 {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("finish native alias lookup without members: %w", err)
		}
		return nil, nil
	}
	filter := "(&(objectClass=group)(groupType:1.2.840.113556.1.4.803:=2147483648)(groupType:1.2.840.113556.1.4.803:=4)(!(groupType:1.2.840.113556.1.4.803:=1))(|" + filters.String() + "))"
	var aliases []string
	seenAliases, seenCookies := make(map[string]string), make(map[string]bool)
	var cookie []byte
	records := 0
	bytes := 0
	for page := 0; page < 64; page++ {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("read native alias membership page: %w", err)
		}
		paging := ldap.NewControlPaging(256)
		paging.SetCookie(cookie)
		result, err := search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0,
			nativeMembershipSeconds, false, filter, []string{"objectSid", "objectClass", "groupType", "member"}, []ldap.Control{paging}))
		if err != nil {
			return nil, err
		}
		if result == nil || len(result.Referrals) != 0 {
			return nil, membershipFailure("alias page")
		}
		records += len(result.Entries)
		if records > maxNativeMembershipSIDs {
			return nil, membershipTooLarge()
		}
		for _, entry := range result.Entries {
			_, sid, err := membershipEntry(&ldap.SearchResult{Entries: []*ldap.Entry{entry}}, "", base)
			if err != nil {
				return nil, err
			}
			if sid[:strings.LastIndexByte(sid, '-')] != domainSID || !containsFold(entry.GetEqualFoldAttributeValues("objectClass"), "group") {
				return nil, membershipFailure("alias SID")
			}
			rawType, err := ldapattr.SingleAttribute(entry, "groupType")
			if err != nil {
				return nil, fmt.Errorf("read candidate alias group type: %w", err)
			}
			value, err := strconv.ParseInt(rawType, 10, 64)
			if err != nil || value < -1<<31 || value > 1<<32-1 ||
				uint32(value)&0x80000000 == 0 || uint32(value)&0xF != 4 {
				return nil, membershipFailure("alias groupType")
			}
			if err := ldapattr.RejectRangedAttributes(entry, "member"); err != nil {
				return nil, fmt.Errorf("check alias member list completeness: %w", err)
			}
			if _, err := membershipAttribute(entry, "member"); err != nil {
				return nil, err
			}
			matched := false
			for _, raw := range entry.GetEqualFoldAttributeValues("member") {
				dn, err := ldap.ParseDN(raw)
				if err != nil {
					return nil, fmt.Errorf("parse alias member DN: %w", err)
				}
				for _, input := range dns {
					matched = matched || input.EqualFold(dn)
				}
			}
			if !matched {
				return nil, membershipFailure("alias member")
			}
			if other, exists := seenAliases[sid]; exists {
				first, _ := ldap.ParseDN(other)
				current, _ := ldap.ParseDN(entry.DN)
				if !first.EqualFold(current) {
					return nil, &ldapattr.MappingError{Attribute: "objectSid", Kind: ldapattr.ErrAmbiguousMapping}
				}
				continue
			}
			seenAliases[sid] = entry.DN
			bytes += len(sid) + len(entry.DN) + 64
			if bytes > nativeMembershipByteLimit {
				return nil, membershipTooLarge()
			}
			aliases = append(aliases, sid)
		}
		pagingControls := 0
		for _, control := range result.Controls {
			if control == nil {
				return nil, membershipFailure("alias paging control")
			}
			if control.GetControlType() == ldap.ControlTypePaging {
				pagingControls++
			}
		}
		control, ok := ldap.FindControl(result.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
		if !ok || control == nil || pagingControls != 1 {
			return nil, membershipFailure("alias paging control")
		}
		if len(control.Cookie) == 0 {
			if err := ctx.Err(); err != nil {
				return aliases, fmt.Errorf("finish native alias membership paging: %w", err)
			}
			return aliases, nil
		}
		if len(control.Cookie) > 4096 || seenCookies[string(control.Cookie)] {
			return nil, membershipFailure("alias paging cookie")
		}
		seenCookies[string(control.Cookie)] = true
		cookie = append(cookie[:0], control.Cookie...)
	}
	return nil, membershipTooLarge()
}
