package sidlookup

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

// Searcher defines the interface for LDAP search operations.
type Searcher interface {
	Search(searchRequest *ldap.SearchRequest) (*ldap.SearchResult, error)
}

// EntryConverter defines how LDAP entries are converted to application types.
type EntryConverter interface {
	UserFromEntry(entry *ldap.Entry) *ldapattr.UserInfo
}

// DefaultEntryConverter uses ldapattr package for conversions.
type DefaultEntryConverter struct{}

func (d *DefaultEntryConverter) UserFromEntry(entry *ldap.Entry) *ldapattr.UserInfo {
	return ldapattr.EntryToUserInfo(entry)
}

// Lookup provides SID/name resolution operations.
type Lookup struct {
	searcher  Searcher
	baseDN    string
	converter EntryConverter
}

// NewLookup creates a Lookup handler with the given LDAP searcher.
func NewLookup(searcher Searcher, baseDN string) *Lookup {
	return &Lookup{
		searcher:  searcher,
		baseDN:    baseDN,
		converter: &DefaultEntryConverter{},
	}
}

// GetUserBySID retrieves user information by Windows SID.
func (l *Lookup) GetUserBySID(sid string) (*ldapattr.UserInfo, error) {
	filter := fmt.Sprintf("(&(objectClass=user)(objectSid=%s))", ldap.EscapeFilter(sid))
	searchRequest := ldap.NewSearchRequest(
		l.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{"sAMAccountName", "uidNumber", "gidNumber", "gecos", "unixHomeDirectory", "loginShell", "objectSid", "cn", "displayName"},
		nil,
	)

	result, err := l.searcher.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("user SID search failed: %v", err)
	}

	if len(result.Entries) == 0 {
		return nil, fmt.Errorf("user not found with SID: %s", sid)
	}

	return l.converter.UserFromEntry(result.Entries[0]), nil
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
		return nil, fmt.Errorf("group search failed: %v", err)
	}

	if len(result.Entries) == 0 {
		return nil, fmt.Errorf("user not found: %s", username)
	}

	memberOfDNs := result.Entries[0].GetAttributeValues("memberOf")
	if len(memberOfDNs) == 0 {
		// User is not a member of any groups
		return []uint32{}, nil
	}

	var gids []uint32
	seenGIDs := make(map[uint32]struct{}, len(memberOfDNs))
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
			continue
		}

		if len(groupResult.Entries) > 0 {
			entry := groupResult.Entries[0]
			if !isSecurityEnabledGroupType(entry.GetAttributeValue("groupType")) {
				continue
			}
			// Only include groups that have gidNumber set (POSIX groups)
			if gidStr := entry.GetAttributeValue("gidNumber"); gidStr != "" {
				var gid uint32
				fmt.Sscanf(gidStr, "%d", &gid)
				if gid == 0 {
					continue
				}
				if _, exists := seenGIDs[gid]; exists {
					continue
				}
				seenGIDs[gid] = struct{}{}
				gids = append(gids, gid)
			}
		}
	}

	return gids, nil
}

func isSecurityEnabledGroupType(groupTypeRaw string) bool {
	groupTypeRaw = strings.TrimSpace(groupTypeRaw)
	if groupTypeRaw == "" {
		return false
	}
	v, err := strconv.ParseInt(groupTypeRaw, 10, 32)
	if err != nil {
		return false
	}
	groupType := uint32(int32(v))
	return (groupType & 0x80000000) != 0
}
