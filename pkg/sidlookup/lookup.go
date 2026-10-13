package sidlookup

import (
	"errors"
	"fmt"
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
func (l *Lookup) GetUserSIDsBySID(sid string) ([]string, error) {
	filter := fmt.Sprintf("(&(objectClass=user)(objectSid=%s))", ldap.EscapeFilter(sid))
	searchRequest := ldap.NewSearchRequest(
		l.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{"objectSid", "distinguishedName"},
		nil,
	)

	result, err := l.searcher.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("user SID expansion failed: %v", err)
	}
	if len(result.Entries) == 0 {
		return nil, fmt.Errorf("user not found with SID: %s", sid)
	}

	entry := result.Entries[0]
	userDN := strings.TrimSpace(entry.DN)
	if userDN == "" {
		userDN = strings.TrimSpace(entry.GetAttributeValue("distinguishedName"))
	}
	if userDN == "" {
		return nil, fmt.Errorf("user SID expansion failed: missing DN for SID: %s", sid)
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
		return nil, fmt.Errorf("user SID expansion failed: %v", err)
	}
	if len(tokenResult.Entries) == 0 {
		return nil, fmt.Errorf("user SID expansion failed: no tokenGroups entry for SID: %s", sid)
	}

	entry = tokenResult.Entries[0]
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

	objectSID := strings.TrimSpace(entry.GetAttributeValue("objectSid"))
	if !strings.HasPrefix(objectSID, "S-") {
		objectSID = strings.TrimSpace(ldapattr.ExtractSID(objectSID))
	}
	appendSID(objectSID)

	for _, raw := range entry.GetRawAttributeValues("tokenGroups") {
		appendSID(ldapattr.ExtractSID(string(raw)))
	}

	// Some LDAP servers expose tokenGroups as already-formatted strings.
	if len(sids) <= 1 {
		for _, value := range entry.GetAttributeValues("tokenGroups") {
			tokenSID := strings.TrimSpace(value)
			if !strings.HasPrefix(tokenSID, "S-") {
				tokenSID = strings.TrimSpace(ldapattr.ExtractSID(tokenSID))
			}
			appendSID(tokenSID)
		}
	}

	if len(sids) == 0 {
		return nil, fmt.Errorf("no SID memberships found for SID: %s", sid)
	}

	return sids, nil
}

// GetUserAliasSIDsBySID returns only alias SID memberships for a user SID.
// Alias memberships are domain-local security groups (groupType 0x80000004).
func (l *Lookup) GetUserAliasSIDsBySID(sid string) ([]string, error) {
	allSIDs, err := l.GetUserSIDsBySID(sid)
	if err != nil {
		return nil, err
	}

	targetSID := strings.TrimSpace(sid)
	candidates := make([]string, 0, len(allSIDs))
	for _, candidate := range allSIDs {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" || strings.EqualFold(candidate, targetSID) {
			continue
		}
		candidates = append(candidates, candidate)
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
		return nil, fmt.Errorf("alias SID expansion failed: %v", err)
	}

	const (
		groupTypeSecurityEnabled = uint32(0x80000000)
		groupTypeDomainLocal     = uint32(0x00000004)
	)

	seen := make(map[string]struct{}, len(result.Entries))
	aliases := make([]string, 0, len(result.Entries))
	for _, entry := range result.Entries {
		if entry == nil {
			continue
		}
		groupTypeRaw := strings.TrimSpace(entry.GetAttributeValue("groupType"))
		if groupTypeRaw == "" {
			continue
		}
		v, parseErr := strconv.ParseInt(groupTypeRaw, 10, 32)
		if parseErr != nil {
			continue
		}
		groupType := uint32(int32(v))
		if (groupType&groupTypeSecurityEnabled) == 0 || (groupType&groupTypeDomainLocal) == 0 {
			continue
		}

		aliasSID := strings.TrimSpace(entry.GetAttributeValue("objectSid"))
		if !strings.HasPrefix(aliasSID, "S-") {
			aliasSID = strings.TrimSpace(ldapattr.ExtractSID(aliasSID))
		}
		if aliasSID == "" || strings.EqualFold(aliasSID, targetSID) {
			continue
		}
		if _, ok := seen[aliasSID]; ok {
			continue
		}
		seen[aliasSID] = struct{}{}
		aliases = append(aliases, aliasSID)
	}

	return aliases, nil
}

// LookupSID converts a Windows SID to an account name and type.
// Returns the account name and type (1=user, 2=group).
func (l *Lookup) LookupSID(sid string) (name string, accountType int, err error) {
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
		return "", 0, fmt.Errorf("SID lookup failed: %v", err)
	}

	if len(result.Entries) == 0 {
		return "", 0, fmt.Errorf("SID not found: %s", sid)
	}

	entry := result.Entries[0]
	name = entry.GetAttributeValue("sAMAccountName")

	// Determine type based on objectClass
	objectClasses := entry.GetAttributeValues("objectClass")
	accountType = 0
	for _, class := range objectClasses {
		if class == "user" {
			accountType = 1
			break
		} else if class == "group" {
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
		return "", 0, fmt.Errorf("name lookup failed: %v", err)
	}

	if len(result.Entries) == 0 {
		return "", 0, fmt.Errorf("name not found: %s", name)
	}

	entry := result.Entries[0]
	sid = ldapattr.ExtractSID(entry.GetAttributeValue("objectSid"))

	// Determine type based on objectClass
	objectClasses := entry.GetAttributeValues("objectClass")
	accountType = 0
	for _, class := range objectClasses {
		if class == "user" {
			accountType = 1
			break
		} else if class == "group" {
			accountType = 2
			break
		}
	}

	return sid, accountType, nil
}

// GetUserGroups retrieves the GID list for all groups a user is a member of.
// Only includes groups with POSIX gidNumber attributes.
func (l *Lookup) GetUserGroups(username string) ([]uint32, error) {
	filter := fmt.Sprintf("(&(objectClass=user)(sAMAccountName=%s))", ldap.EscapeFilter(username))
	searchRequest := ldap.NewSearchRequest(
		l.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{"memberOf"},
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

	memberOfDNs := user.GetEqualFoldAttributeValues("memberOf")
	if len(memberOfDNs) == 0 {
		// User is not a member of any groups
		return []uint32{}, nil
	}

	var gids []uint32
	seenGIDs := make(map[uint32]string, len(memberOfDNs))
	for _, groupDN := range memberOfDNs {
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
		if !isSecurityEnabledGroupType(entry.GetEqualFoldAttributeValue("groupType")) {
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
			if !strings.EqualFold(other, groupDN) {
				return nil, &ldapattr.MappingError{Attribute: "gidNumber", Kind: ldapattr.ErrAmbiguousMapping}
			}
			continue
		}
		if err := sidmapper.NewMapper(l.searcher, l.baseDN).ValidateID(entry, "group", "gidNumber"); err != nil {
			return nil, err
		}
		seenGIDs[gid] = groupDN
		gids = append(gids, gid)
	}

	return gids, nil
}

func isSecurityEnabledGroupType(groupTypeRaw string) bool {
	return ldapattr.IsSecurityEnabledGroupType(groupTypeRaw)
}
