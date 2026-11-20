package sidlookup

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/sidmapper"
)

// Searcher defines the interface for LDAP search operations.
type Searcher interface {
	Search(searchRequest *ldap.SearchRequest) (*ldap.SearchResult, error)
}

// EntryConverter defines how LDAP entries are converted to application types.
type EntryConverter interface {
	UserFromEntry(entry *ldap.Entry) (*ldapattr.UserInfo, error)
}

// DefaultEntryConverter uses ldapattr package for conversions.
type DefaultEntryConverter struct {
	homeDirBasePath string
}

func (d *DefaultEntryConverter) UserFromEntry(entry *ldap.Entry) (*ldapattr.UserInfo, error) {
	return ldapattr.EntryToUserInfoWithHomeDirBase(entry, d.homeDirBasePath)
}

// Lookup provides SID/name resolution operations.
type Lookup struct {
	searcher  Searcher
	baseDN    string
	converter EntryConverter
}

// NewLookup creates a Lookup handler with the given LDAP searcher.
func NewLookup(searcher Searcher, baseDN string, homeDirBasePath string) *Lookup {
	return &Lookup{
		searcher:  searcher,
		baseDN:    baseDN,
		converter: &DefaultEntryConverter{homeDirBasePath: homeDirBasePath},
	}
}

// GetUserBySID retrieves user information by Windows SID.
func (l *Lookup) GetUserBySID(sid string) (*ldapattr.UserInfo, error) {
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return nil, err
	}
	filter := fmt.Sprintf("(&(objectClass=user)(objectSid=%s))", ldap.EscapeFilter(canonical))
	searchRequest := ldap.NewSearchRequest(
		l.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{"sAMAccountName", "uidNumber", "gidNumber", "gecos", "homeDirectory", "unixHomeDirectory", "loginShell", "objectSid", "cn", "displayName"},
		nil,
	)

	result, err := l.searcher.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("user SID search failed: %w", err)
	}

	entry, err := ldapattr.EntryFromResult(result, "objectSid")
	if err != nil {
		return nil, err
	}
	user, err := l.converter.UserFromEntry(entry)
	if err != nil {
		return nil, err
	}
	if user.SID != canonical {
		return nil, &ldapattr.MappingError{Attribute: "objectSid", Kind: ldapattr.ErrInvalidMapping}
	}
	if err := sidmapper.NewMapper(l.searcher, l.baseDN).ValidateID(entry, "user", "uidNumber"); err != nil {
		return nil, err
	}
	return user, nil
}

// GetUserSIDsBySID returns full SID membership for a user SID using tokenGroups.
// Both identity replies must contain an unranged objectSid.
// If the initial entry has no DN, its distinguishedName must be unranged.
// Repeated or ranged tokenGroups attributes cannot establish a complete result.
func (l *Lookup) GetUserSIDsBySID(sid string) ([]string, error) {
	const dnAttr = "distinguishedName"

	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return nil, err
	}
	sid = canonical
	filter := fmt.Sprintf("(&(objectClass=user)(objectSid=%s))", ldap.EscapeFilter(sid))
	searchRequest := ldap.NewSearchRequest(
		l.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{"objectSid", dnAttr},
		nil,
	)

	result, err := l.searcher.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("user SID expansion failed: %w", err)
	}
	entry, err := ldapattr.EntryFromResult(result, "objectSid")
	if err != nil {
		return nil, err
	}
	foundSID, err := membershipEntrySID(entry)
	if err != nil {
		return nil, err
	}
	if foundSID != sid {
		return nil, &ldapattr.MappingError{Attribute: "objectSid", Kind: ldapattr.ErrInvalidMapping}
	}
	userDN := strings.TrimSpace(entry.DN)
	if userDN == "" {
		if err := ldapattr.RejectRangedAttributes(entry, dnAttr); err != nil {
			return nil, err
		}
		value, err := ldapattr.SingleAttribute(entry, dnAttr)
		if err != nil {
			return nil, err
		}
		userDN = strings.TrimSpace(value)
	}
	if userDN == "" {
		return nil, fmt.Errorf("user SID expansion failed: missing DN for SID: %s", sid)
	}
	parsedDN, err := ldap.ParseDN(userDN)
	if err != nil {
		return nil, fmt.Errorf("user SID expansion DN: %w", err)
	}

	tokenRequest := ldap.NewSearchRequest(
		userDN,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		1,
		0,
		false,
		"(objectClass=*)",
		[]string{"objectSid", "tokenGroups"},
		nil,
	)

	tokenResult, err := l.searcher.Search(tokenRequest)
	if err != nil {
		return nil, fmt.Errorf("user SID expansion failed: %w", err)
	}
	entry, err = ldapattr.EntryFromResult(tokenResult, "tokenGroups")
	if err != nil {
		return nil, err
	}
	tokenDN, dnErr := ldap.ParseDN(entry.DN)
	if dnErr != nil || !parsedDN.EqualFold(tokenDN) {
		return nil, &ldapattr.MappingError{Attribute: dnAttr, Kind: ldapattr.ErrInvalidMapping}
	}
	objectSID, err := membershipEntrySID(entry)
	if err != nil {
		return nil, err
	}
	if objectSID != sid {
		return nil, &ldapattr.MappingError{Attribute: "objectSid", Kind: ldapattr.ErrInvalidMapping}
	}
	sids := make([]string, 0, 32)
	seen := make(map[string]struct{}, 32)
	appendSID := func(candidate string) {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			return
		}
		if _, exists := seen[candidate]; exists {
			return
		}
		seen[candidate] = struct{}{}
		sids = append(sids, candidate)
	}

	appendSID(objectSID)

	tokens, err := tokenGroupValues(entry)
	if err != nil {
		return nil, err
	}
	for _, value := range tokens {
		tokenSID, err := ldapattr.CanonicalSID(value)
		if err != nil {
			return nil, fmt.Errorf("tokenGroups: %w", err)
		}
		appendSID(tokenSID)
	}
	return sids, nil
}

func tokenGroupValues(entry *ldap.Entry) ([]string, error) {
	selected, err := membershipAttribute(entry, "tokenGroups")
	if err != nil || selected == nil {
		return nil, err
	}
	if len(selected.ByteValues) == 0 {
		return selected.Values, nil
	}
	values := make([]string, len(selected.ByteValues))
	for i, value := range selected.ByteValues {
		values[i] = string(value)
	}
	return values, nil
}

func membershipAttribute(entry *ldap.Entry, attribute string) (*ldap.EntryAttribute, error) {
	if err := ldapattr.RejectRangedAttributes(entry, attribute); err != nil {
		return nil, err
	}
	var selected *ldap.EntryAttribute
	for _, attr := range entry.Attributes {
		if attr == nil || !strings.EqualFold(attr.Name, attribute) {
			continue
		}
		if selected != nil {
			return nil, &ldapattr.MappingError{Attribute: attribute, Kind: ldapattr.ErrInvalidMapping}
		}
		selected = attr
	}
	return selected, nil
}

// GetUserAliasSIDsBySID returns only alias SID memberships for a user SID.
// Alias memberships are domain-local security groups (groupType 0x80000004).
// Replies with continuation references or ranged or ambiguous groupType values
// cannot establish the complete alias set.
// Qualifying groups must have an unranged objectSid; a SID returned for
// different group DNs is ambiguous.
func (l *Lookup) GetUserAliasSIDsBySID(sid string) ([]string, error) {
	targetSID, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return nil, err
	}
	allSIDs, err := l.GetUserSIDsBySID(targetSID)
	if err != nil {
		return nil, err
	}

	candidates := make([]string, 0, len(allSIDs))
	allowed := make(map[string]bool, len(allSIDs))
	for _, candidate := range allSIDs {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" || strings.EqualFold(candidate, targetSID) {
			continue
		}
		candidates = append(candidates, candidate)
		allowed[candidate] = true
	}
	if len(candidates) == 0 {
		return []string{}, nil
	}

	filterParts := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		filterParts = append(filterParts, fmt.Sprintf("(objectSid=%s)", ldap.EscapeFilter(candidate)))
	}
	filter := fmt.Sprintf("(&(objectClass=group)(|%s))", strings.Join(filterParts, ""))

	searchRequest := ldap.NewSearchRequest(
		l.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{"objectSid", "groupType"},
		nil,
	)

	result, err := l.searcher.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("alias SID expansion failed: %w", err)
	}
	if result == nil || len(result.Referrals) != 0 {
		return nil, &ldapattr.MappingError{Attribute: "objectSid", Kind: ldapattr.ErrInvalidMapping}
	}

	const (
		groupTypeSecurityEnabled = uint32(0x80000000)
		groupTypeDomainLocal     = uint32(0x00000004)
		objectSID                = "objectSid"
	)

	seen := make(map[string]*ldap.Entry, len(result.Entries))
	aliases := make([]string, 0, len(result.Entries))
	for _, entry := range result.Entries {
		if entry == nil {
			return nil, &ldapattr.MappingError{Attribute: "objectSid", Kind: ldapattr.ErrInvalidMapping}
		}
		if err := ldapattr.RejectRangedAttributes(entry, "groupType"); err != nil {
			return nil, err
		}
		groupTypeRaw, err := ldapattr.SingleAttribute(entry, "groupType")
		if errors.Is(err, ldapattr.ErrMissingMapping) {
			continue
		}
		if err != nil {
			return nil, err
		}
		groupTypeRaw = strings.TrimSpace(groupTypeRaw)
		if groupTypeRaw == "" {
			continue
		}
		v, parseErr := strconv.ParseInt(groupTypeRaw, 10, 64)
		if parseErr != nil || v < math.MinInt32 || v > math.MaxUint32 {
			continue
		}
		groupType := uint32(int32(v))
		if (groupType&groupTypeSecurityEnabled) == 0 || (groupType&groupTypeDomainLocal) == 0 {
			continue
		}

		aliasSID, err := membershipEntrySID(entry)
		if err != nil {
			return nil, err
		}
		if !allowed[aliasSID] {
			return nil, &ldapattr.MappingError{Attribute: objectSID, Kind: ldapattr.ErrInvalidMapping}
		}
		if previous, ok := seen[aliasSID]; ok {
			if err := ldapattr.SameIdentity(previous, entry, objectSID); err != nil {
				return nil, err
			}
			continue
		}
		seen[aliasSID] = entry
		aliases = append(aliases, aliasSID)
	}

	return aliases, nil
}

func membershipEntrySID(entry *ldap.Entry) (string, error) {
	if err := ldapattr.RejectRangedAttributes(entry, "objectSid"); err != nil {
		return "", err
	}
	return ldapattr.EntrySID(entry)
}

// LookupSID converts a Windows SID to an account name and type.
// Returns the account name and type (1=user, 2=group).
func (l *Lookup) LookupSID(sid string) (name string, accountType int, err error) {
	sid, err = ldapattr.CanonicalSID(sid)
	if err != nil {
		return "", 0, err
	}
	filter := fmt.Sprintf("(objectSid=%s)", ldap.EscapeFilter(sid))
	searchRequest := ldap.NewSearchRequest(
		l.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{"sAMAccountName", "objectClass"},
		nil,
	)

	result, err := l.searcher.Search(searchRequest)
	if err != nil {
		return "", 0, fmt.Errorf("SID lookup failed: %w", err)
	}
	entry, err := ldapattr.EntryFromResult(result, "objectSid")
	if err != nil {
		return "", 0, err
	}
	name, err = ldapattr.SingleAttribute(entry, "sAMAccountName")
	if err != nil {
		return "", 0, err
	}

	// Determine type based on objectClass
	objectClasses := entry.GetEqualFoldAttributeValues("objectClass")
	accountType = 0
	for _, class := range objectClasses {
		if strings.EqualFold(class, "user") {
			accountType = 1
			break
		} else if strings.EqualFold(class, "group") {
			accountType = 2
			break
		}
	}

	return name, accountType, nil
}

// LookupName converts an account name to a Windows SID and type.
// Searches for both users and groups.
func (l *Lookup) LookupName(name string) (sid string, accountType int, err error) {
	filter := fmt.Sprintf("(sAMAccountName=%s)", ldap.EscapeFilter(name))
	searchRequest := ldap.NewSearchRequest(
		l.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{"objectSid", "objectClass"},
		nil,
	)

	result, err := l.searcher.Search(searchRequest)
	if err != nil {
		return "", 0, fmt.Errorf("name lookup failed: %w", err)
	}
	entry, err := ldapattr.EntryFromResult(result, "sAMAccountName")
	if err != nil {
		return "", 0, err
	}
	sid, err = ldapattr.EntrySID(entry)
	if err != nil {
		return "", 0, err
	}

	// Determine type based on objectClass
	objectClasses := entry.GetEqualFoldAttributeValues("objectClass")
	accountType = 0
	for _, class := range objectClasses {
		if strings.EqualFold(class, "user") {
			accountType = 1
			break
		} else if strings.EqualFold(class, "group") {
			accountType = 2
			break
		}
	}

	return sid, accountType, nil
}

// GetUserGroups retrieves the GID list for all groups a user is a member of.
// Only includes groups with POSIX gidNumber attributes.
// Repeated or ranged memberOf attributes cannot establish a complete result.
func (l *Lookup) GetUserGroups(username string) ([]uint32, error) {
	const memberOf = "memberOf"

	filter := fmt.Sprintf("(&(objectClass=user)(sAMAccountName=%s))", ldap.EscapeFilter(username))
	searchRequest := ldap.NewSearchRequest(
		l.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{memberOf},
		nil,
	)

	result, err := l.searcher.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("group search failed: %w", err)
	}

	user, err := ldapattr.EntryFromResult(result, "sAMAccountName")
	if err != nil {
		return nil, err
	}

	membership, err := membershipAttribute(user, memberOf)
	if err != nil {
		return nil, err
	}
	if membership == nil || len(membership.Values) == 0 {
		return []uint32{}, nil
	}
	memberOfDNs := membership.Values

	var gids []uint32
	seenGIDs := make(map[uint32]*ldap.DN, len(memberOfDNs))
	for _, groupDN := range memberOfDNs {
		memberDN, err := ldap.ParseDN(groupDN)
		if err != nil || len(memberDN.RDNs) == 0 {
			return nil, &ldapattr.MappingError{Attribute: memberOf, Kind: ldapattr.ErrInvalidMapping}
		}

		// Look up each group to get its GID (only POSIX groups with gidNumber)
		groupFilter := fmt.Sprintf("(distinguishedName=%s)", ldap.EscapeFilter(groupDN))
		groupSearchRequest := ldap.NewSearchRequest(
			l.baseDN,
			ldap.ScopeWholeSubtree,
			ldap.NeverDerefAliases,
			0,
			0,
			false,
			groupFilter,
			[]string{"gidNumber", "groupType"},
			nil,
		)

		groupResult, err := l.searcher.Search(groupSearchRequest)
		if err != nil {
			return nil, fmt.Errorf("membership mapping search: %w", err)
		}

		entry, err := ldapattr.EntryFromResult(groupResult, "memberOf")
		if err != nil {
			return nil, err
		}
		replyDN, err := ldap.ParseDN(entry.DN)
		if err != nil || !memberDN.EqualFold(replyDN) {
			return nil, &ldapattr.MappingError{Attribute: "memberOf", Kind: ldapattr.ErrInvalidMapping}
		}
		if err := ldapattr.RejectRangedAttributes(entry, "groupType", "gidNumber"); err != nil {
			return nil, err
		}
		groupType, err := ldapattr.SingleAttribute(entry, "groupType")
		if errors.Is(err, ldapattr.ErrMissingMapping) {
			continue
		}
		if err != nil {
			return nil, err
		}
		securityEnabled, err := ldapattr.GroupTypeSecurityEnabled(groupType)
		if err != nil {
			return nil, err
		}
		if !securityEnabled {
			continue
		}
		gid, err := ldapattr.POSIXID(entry, "gidNumber")
		if errors.Is(err, ldapattr.ErrMissingMapping) {
			logging.Debugf("[LDAP] Excluding non-POSIX membership: %v", err)
			continue
		}
		if err != nil {
			return nil, err
		}
		if other, exists := seenGIDs[gid]; exists {
			if !other.EqualFold(memberDN) {
				return nil, &ldapattr.MappingError{Attribute: "gidNumber", Kind: ldapattr.ErrAmbiguousMapping}
			}
			continue
		}
		if err := sidmapper.NewMapper(l.searcher, l.baseDN).ValidateID(entry, "group", "gidNumber"); err != nil {
			return nil, err
		}
		seenGIDs[gid] = memberDN
		gids = append(gids, gid)
	}

	return gids, nil
}
