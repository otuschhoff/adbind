// Package sidlookup resolves directory names, SIDs, and POSIX identities.
package sidlookup

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/sidmapper"
	"github.com/otuschhoff/ldap/v3"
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

// UserFromEntry converts an LDAP user entry with the converter's configured home path.
func (d *DefaultEntryConverter) UserFromEntry(entry *ldap.Entry) (*ldapattr.UserInfo, error) {
	homeDirBasePath := ""
	if d != nil {
		homeDirBasePath = d.homeDirBasePath
	}
	user, err := ldapattr.EntryToUserInfoWithHomeDirBase(entry, homeDirBasePath)
	if err != nil {
		return nil, fmt.Errorf("map directory user: %w", err)
	}
	return user, nil
}

const (
	initialTokenSIDCap = 32
	accountTypeUnknown = 0
	accountTypeUser    = 1
	accountTypeGroup   = 2
)

// Lookup provides SID/name resolution operations.
type Lookup struct {
	logger *logging.Logger

	searcher  Searcher
	baseDN    string
	converter EntryConverter
}

// NewLookup creates a Lookup handler with the given LDAP searcher.
func NewLookup(appLogger *logging.Logger, searcher Searcher, baseDN string, homeDirBasePath string) *Lookup {
	return &Lookup{
		logger:    appLogger,
		searcher:  searcher,
		baseDN:    baseDN,
		converter: &DefaultEntryConverter{homeDirBasePath: homeDirBasePath},
	}
}

// GetUserBySID retrieves user information by Windows SID.
func (l *Lookup) GetUserBySID(sid string) (*ldapattr.UserInfo, error) {
	if l == nil || l.searcher == nil || l.converter == nil {
		return nil, errors.New("SID lookup handler is not configured")
	}
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return nil, fmt.Errorf("validate lookup SID: %w", err)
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
		[]string{schema.AttrSAMAccountName, "uidNumber", "gidNumber", "gecos", "homeDirectory", "unixHomeDirectory", "loginShell", schema.AttrObjectSID, "cn", "displayName"},
		nil,
	)

	result, err := l.searcher.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("user SID search failed: %w", err)
	}

	entry, err := ldapattr.EntryFromResult(result, schema.AttrObjectSID)
	if err != nil {
		return nil, fmt.Errorf("select user by SID: %w", err)
	}
	user, err := l.converter.UserFromEntry(entry)
	if err != nil {
		return nil, fmt.Errorf("convert account selected by SID: %w", err)
	}
	if user.SID != canonical {
		return nil, &ldapattr.MappingError{Attribute: schema.AttrObjectSID, Kind: ldapattr.ErrInvalidMapping}
	}
	if err := sidmapper.NewMapper(l.searcher, l.baseDN).ValidateID(entry, "user", "uidNumber"); err != nil {
		return nil, fmt.Errorf("verify UID for SID lookup: %w", err)
	}
	return user, nil
}

func (l *Lookup) resolveUserDNBySID(sid string) (string, *ldap.DN, error) {
	const dnAttr = "distinguishedName"
	filter := fmt.Sprintf("(&(objectClass=user)(objectSid=%s))", ldap.EscapeFilter(sid))
	searchRequest := ldap.NewSearchRequest(
		l.baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		filter, []string{schema.AttrObjectSID, dnAttr}, nil,
	)
	result, err := l.searcher.Search(searchRequest)
	if err != nil {
		return "", nil, fmt.Errorf("user SID expansion failed: %w", err)
	}
	entry, err := ldapattr.EntryFromResult(result, schema.AttrObjectSID)
	if err != nil {
		return "", nil, fmt.Errorf("select user for membership expansion: %w", err)
	}
	foundSID, err := membershipEntrySID(entry)
	if err != nil {
		return "", nil, err
	}
	if foundSID != sid {
		return "", nil, &ldapattr.MappingError{Attribute: schema.AttrObjectSID, Kind: ldapattr.ErrInvalidMapping}
	}
	userDN, err := membershipTargetDN(entry, dnAttr)
	if err != nil {
		return "", nil, err
	}
	if userDN == "" {
		return "", nil, fmt.Errorf("user SID expansion failed: missing DN for SID: %s", sid)
	}
	parsedDN, err := ldap.ParseDN(userDN)
	if err != nil {
		return "", nil, fmt.Errorf("user SID expansion DN: %w", err)
	}
	return userDN, parsedDN, nil
}

// GetUserSIDsBySID returns full SID membership for a user SID using tokenGroups.
// Both identity replies must contain an unranged objectSid.
// If the initial entry has no DN, its distinguishedName must be unranged.
// Repeated or ranged tokenGroups attributes cannot establish a complete result.
func (l *Lookup) GetUserSIDsBySID(sid string) ([]string, error) {
	if l == nil || l.searcher == nil {
		return nil, errors.New("SID lookup handler is not configured")
	}
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return nil, fmt.Errorf("validate membership SID: %w", err)
	}
	sid = canonical
	userDN, parsedDN, err := l.resolveUserDNBySID(sid)
	if err != nil {
		return nil, err
	}

	tokenRequest := ldap.NewSearchRequest(
		userDN,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		1,
		0,
		false,
		"(objectClass=*)",
		[]string{schema.AttrObjectSID, "tokenGroups"},
		nil,
	)

	tokenResult, err := l.searcher.Search(tokenRequest)
	if err != nil {
		return nil, fmt.Errorf("user SID expansion failed: %w", err)
	}
	entry, err := ldapattr.EntryFromResult(tokenResult, "tokenGroups")
	if err != nil {
		return nil, fmt.Errorf("select token group entry: %w", err)
	}
	tokenDN, dnErr := ldap.ParseDN(entry.DN)
	if dnErr != nil || !parsedDN.EqualFold(tokenDN) {
		return nil, &ldapattr.MappingError{Attribute: "distinguishedName", Kind: ldapattr.ErrInvalidMapping}
	}
	objectSID, err := membershipEntrySID(entry)
	if err != nil {
		return nil, err
	}
	if objectSID != sid {
		return nil, &ldapattr.MappingError{Attribute: schema.AttrObjectSID, Kind: ldapattr.ErrInvalidMapping}
	}
	return expandedTokenSIDs(entry, objectSID)
}

func membershipTargetDN(entry *ldap.Entry, attribute string) (string, error) {
	if dn := strings.TrimSpace(entry.DN); dn != "" {
		return dn, nil
	}
	if err := ldapattr.RejectRangedAttributes(entry, attribute); err != nil {
		return "", fmt.Errorf("validate membership target DN attribute: %w", err)
	}
	value, err := ldapattr.SingleAttribute(entry, attribute)
	if err != nil {
		return "", fmt.Errorf("read membership target DN: %w", err)
	}
	return strings.TrimSpace(value), nil
}

func expandedTokenSIDs(entry *ldap.Entry, objectSID string) ([]string, error) {
	sids := make([]string, 0, initialTokenSIDCap)
	seen := make(map[string]struct{}, initialTokenSIDCap)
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
		return nil, fmt.Errorf("validate complete membership attribute %s: %w", attribute, err)
	}
	value, err := ldapattr.UniqueAttributeDescription(entry, attribute)
	if err != nil {
		return nil, fmt.Errorf("select membership attribute %s: %w", attribute, err)
	}
	return value, nil
}

// GetUserAliasSIDsBySID returns only alias SID memberships for a user SID.
// Alias memberships are domain-local security groups (groupType 0x80000004).
// Replies with continuation references or ranged or ambiguous groupType values
// cannot establish the complete alias set.
// Qualifying groups must have an unranged objectSid; a SID returned for
// different group DNs is ambiguous.
func (l *Lookup) GetUserAliasSIDsBySID(sid string) ([]string, error) {
	if l == nil || l.searcher == nil {
		return nil, errors.New("SID lookup handler is not configured")
	}
	targetSID, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return nil, fmt.Errorf("validate alias target SID: %w", err)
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

	var filterBuilder strings.Builder
	filterBuilder.WriteString("(&(objectClass=group)(|")
	for _, candidate := range candidates {
		filterBuilder.WriteString("(objectSid=")
		filterBuilder.WriteString(ldap.EscapeFilter(candidate))
		filterBuilder.WriteByte(')')
	}
	filterBuilder.WriteString("))")
	filter := filterBuilder.String()

	searchRequest := ldap.NewSearchRequest(
		l.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{schema.AttrObjectSID, "groupType"},
		nil,
	)

	result, err := l.searcher.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("alias SID expansion failed: %w", err)
	}
	if result == nil || len(result.Referrals) != 0 {
		return nil, &ldapattr.MappingError{Attribute: schema.AttrObjectSID, Kind: ldapattr.ErrInvalidMapping}
	}

	return collectAliasSIDs(result.Entries, allowed)
}

func collectAliasSIDs(entries []*ldap.Entry, allowed map[string]bool) ([]string, error) {
	const objectSID = schema.AttrObjectSID
	seen := make(map[string]*ldap.Entry, len(entries))
	aliases := make([]string, 0, len(entries))
	for _, entry := range entries {
		isAlias, err := isDomainLocalSecurityGroup(entry)
		if err != nil {
			return nil, err
		}
		if !isAlias {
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
				return nil, fmt.Errorf("verify repeated alias SID: %w", err)
			}
			continue
		}
		seen[aliasSID] = entry
		aliases = append(aliases, aliasSID)
	}

	return aliases, nil
}

func isDomainLocalSecurityGroup(entry *ldap.Entry) (bool, error) {
	const (
		groupTypeSecurityEnabled = 0x80000000
		groupTypeDomainLocal     = 0x00000004
	)
	if entry == nil {
		return false, &ldapattr.MappingError{Attribute: schema.AttrObjectSID, Kind: ldapattr.ErrInvalidMapping}
	}
	if err := ldapattr.RejectRangedAttributes(entry, "groupType"); err != nil {
		return false, fmt.Errorf("validate complete alias group type: %w", err)
	}
	groupTypeRaw, err := ldapattr.SingleAttribute(entry, "groupType")
	switch {
	case errors.Is(err, ldapattr.ErrMissingMapping):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("read alias group type: %w", err)
	}
	v, parseErr := strconv.ParseInt(strings.TrimSpace(groupTypeRaw), 10, 64)
	validGroupType := parseErr == nil && v >= math.MinInt32 && v <= math.MaxUint32
	// These low 32 bits have the same meaning in either decimal representation.
	return validGroupType && v&groupTypeSecurityEnabled != 0 && v&groupTypeDomainLocal != 0, nil
}

func membershipEntrySID(entry *ldap.Entry) (string, error) {
	if err := ldapattr.RejectRangedAttributes(entry, schema.AttrObjectSID); err != nil {
		return "", fmt.Errorf("validate complete membership object SID: %w", err)
	}
	sid, err := ldapattr.EntrySID(entry)
	if err != nil {
		return "", fmt.Errorf("read membership object SID: %w", err)
	}
	return sid, nil
}

// LookupSID converts a Windows SID to an account name and type.
// Returns the account name and type (1=user, 2=group).
func (l *Lookup) LookupSID(sid string) (string, int, error) {
	if l == nil || l.searcher == nil {
		return "", 0, errors.New("SID lookup handler is not configured")
	}
	sid, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return "", 0, fmt.Errorf("validate account lookup SID: %w", err)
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
		[]string{schema.AttrSAMAccountName, "objectClass"},
		nil,
	)

	result, err := l.searcher.Search(searchRequest)
	if err != nil {
		return "", 0, fmt.Errorf("SID lookup failed: %w", err)
	}
	entry, err := ldapattr.EntryFromResult(result, schema.AttrObjectSID)
	if err != nil {
		return "", 0, fmt.Errorf("select account by SID: %w", err)
	}
	name, err := ldapattr.SingleAttribute(entry, schema.AttrSAMAccountName)
	if err != nil {
		return "", 0, fmt.Errorf("read account name for SID: %w", err)
	}
	return name, accountKind(entry), nil
}

// LookupName converts an account name to a Windows SID and type.
// Searches for both users and groups.
func (l *Lookup) LookupName(name string) (string, int, error) {
	if l == nil || l.searcher == nil {
		return "", 0, errors.New("SID lookup handler is not configured")
	}
	filter := fmt.Sprintf("(sAMAccountName=%s)", ldap.EscapeFilter(name))
	searchRequest := ldap.NewSearchRequest(
		l.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{schema.AttrObjectSID, "objectClass"},
		nil,
	)

	result, err := l.searcher.Search(searchRequest)
	if err != nil {
		return "", 0, fmt.Errorf("name lookup failed: %w", err)
	}
	entry, err := ldapattr.EntryFromResult(result, schema.AttrSAMAccountName)
	if err != nil {
		return "", 0, fmt.Errorf("select account by name: %w", err)
	}
	sid, err := ldapattr.EntrySID(entry)
	if err != nil {
		return "", 0, fmt.Errorf("read SID for account name: %w", err)
	}
	return sid, accountKind(entry), nil
}

func accountKind(entry *ldap.Entry) int {
	if entry == nil {
		return accountTypeUnknown
	}
	for _, class := range entry.GetEqualFoldAttributeValues("objectClass") {
		if strings.EqualFold(class, "user") {
			return accountTypeUser
		}
		if strings.EqualFold(class, "group") {
			return accountTypeGroup
		}
	}
	return accountTypeUnknown
}

// GetUserGroups retrieves the GID list for all groups a user is a member of.
// Only includes groups with POSIX gidNumber attributes.
// Repeated or ranged memberOf attributes cannot establish a complete result.
func (l *Lookup) GetUserGroups(username string) ([]uint32, error) {
	if l == nil || l.searcher == nil {
		return nil, errors.New("SID lookup handler is not configured")
	}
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

	user, err := ldapattr.EntryFromResult(result, schema.AttrSAMAccountName)
	if err != nil {
		return nil, fmt.Errorf("select user for POSIX group lookup: %w", err)
	}

	membership, err := membershipAttribute(user, memberOf)
	if err != nil {
		return nil, err
	}
	if membership == nil || len(membership.Values) == 0 {
		return []uint32{}, nil
	}
	return l.collectPOSIXGroupIDs(membership.Values)
}

func (l *Lookup) collectPOSIXGroupIDs(memberNames []string) ([]uint32, error) {
	gids := make([]uint32, 0, len(memberNames))
	seenGIDs := make(map[uint32]*ldap.DN, len(memberNames))
	mapper := sidmapper.NewMapper(l.searcher, l.baseDN)
	for _, groupDN := range memberNames {
		entry, memberDN, err := l.lookupMembershipEntry(groupDN)
		if err != nil {
			return nil, err
		}
		gid, eligible, err := posixMembershipID(l.logger, entry)
		if err != nil {
			return nil, err
		}
		if !eligible {
			continue
		}
		if other, exists := seenGIDs[gid]; exists {
			if !other.EqualFold(memberDN) {
				return nil, &ldapattr.MappingError{Attribute: "gidNumber", Kind: ldapattr.ErrAmbiguousMapping}
			}
			continue
		}
		if err := mapper.ValidateID(entry, "group", "gidNumber"); err != nil {
			return nil, fmt.Errorf("verify POSIX membership GID: %w", err)
		}
		seenGIDs[gid] = memberDN
		gids = append(gids, gid)
	}

	return gids, nil
}

func (l *Lookup) lookupMembershipEntry(groupDN string) (*ldap.Entry, *ldap.DN, error) {
	memberDN, err := ldap.ParseDN(groupDN)
	if err != nil || len(memberDN.RDNs) == 0 {
		return nil, nil, &ldapattr.MappingError{Attribute: "memberOf", Kind: ldapattr.ErrInvalidMapping}
	}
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
		return nil, nil, fmt.Errorf("membership mapping search: %w", err)
	}
	entry, err := ldapattr.EntryFromResult(groupResult, "memberOf")
	if err != nil {
		return nil, nil, fmt.Errorf("select POSIX membership entry: %w", err)
	}
	replyDN, err := ldap.ParseDN(entry.DN)
	if err != nil || !memberDN.EqualFold(replyDN) {
		return nil, nil, &ldapattr.MappingError{Attribute: "memberOf", Kind: ldapattr.ErrInvalidMapping}
	}
	return entry, memberDN, nil
}

func posixMembershipID(appLogger *logging.Logger, entry *ldap.Entry) (uint32, bool, error) {
	if err := ldapattr.RejectRangedAttributes(entry, "groupType", "gidNumber"); err != nil {
		return 0, false, fmt.Errorf("validate complete POSIX membership attributes: %w", err)
	}
	groupType, err := ldapattr.SingleAttribute(entry, "groupType")
	switch {
	case errors.Is(err, ldapattr.ErrMissingMapping):
		return 0, false, nil
	case err != nil:
		return 0, false, fmt.Errorf("read POSIX membership group type: %w", err)
	}
	securityEnabled, err := ldapattr.GroupTypeSecurityEnabled(groupType)
	if err != nil {
		return 0, false, fmt.Errorf("decode POSIX membership group type: %w", err)
	}
	if !securityEnabled {
		return 0, false, nil
	}
	gid, err := ldapattr.POSIXID(entry, "gidNumber")
	switch {
	case errors.Is(err, ldapattr.ErrMissingMapping):
		appLogger.Debugf("[LDAP] Excluding non-POSIX membership: %v", err)
		return 0, false, nil
	case err != nil:
		return 0, false, fmt.Errorf("read POSIX membership GID: %w", err)
	}
	return gid, true, nil
}
