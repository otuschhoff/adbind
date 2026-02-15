package sidmapper

import (
	"fmt"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

// Searcher defines the interface for LDAP search operations.
type Searcher interface {
	Search(searchRequest *ldap.SearchRequest) (*ldap.SearchResult, error)
}

// Mapper provides bidirectional conversion between SID and UID/GID.
// It performs AD lookups to find the corresponding IDs.
type Mapper struct {
	searcher Searcher
	baseDN   string
}

// NewMapper creates a Mapper with the given LDAP searcher and base DN.
func NewMapper(searcher Searcher, baseDN string) *Mapper {
	return &Mapper{
		searcher: searcher,
		baseDN:   baseDN,
	}
}

// SIDToUID converts a Windows SID to a Unix UID.
// This looks up the user's uidNumber attribute or derives it from the SID RID.
func (m *Mapper) SIDToUID(sid string) (uint32, error) {
	filter := fmt.Sprintf("(&(objectClass=user)(objectSid=%s))", ldap.EscapeFilter(sid))
	searchRequest := ldap.NewSearchRequest(
		m.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{"uidNumber", "objectSid"},
		nil,
	)

	result, err := m.searcher.Search(searchRequest)
	if err != nil {
		return 0, fmt.Errorf("SID to UID conversion failed: %v", err)
	}

	if len(result.Entries) == 0 {
		return 0, fmt.Errorf("user SID not found: %s", sid)
	}

	entry := result.Entries[0]
	if uidStr := entry.GetAttributeValue("uidNumber"); uidStr != "" {
		var uid uint32
		fmt.Sscanf(uidStr, "%d", &uid)
		return uid, nil
	}

	// Fall back to RID-based conversion
	return ldapattr.RIDToUID(entry.GetAttributeValue("objectSid")), nil
}

// SIDToGID converts a Windows SID to a Unix GID.
// This looks up the group's gidNumber attribute or derives it from the SID RID.
func (m *Mapper) SIDToGID(sid string) (uint32, error) {
	filter := fmt.Sprintf("(&(objectClass=group)(objectSid=%s))", ldap.EscapeFilter(sid))
	searchRequest := ldap.NewSearchRequest(
		m.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{"gidNumber", "objectSid"},
		nil,
	)

	result, err := m.searcher.Search(searchRequest)
	if err != nil {
		return 0, fmt.Errorf("SID to GID conversion failed: %v", err)
	}

	if len(result.Entries) == 0 {
		return 0, fmt.Errorf("group SID not found: %s", sid)
	}

	entry := result.Entries[0]
	if gidStr := entry.GetAttributeValue("gidNumber"); gidStr != "" {
		var gid uint32
		fmt.Sscanf(gidStr, "%d", &gid)
		return gid, nil
	}

	// Fall back to RID-based conversion
	return ldapattr.RIDToGID(entry.GetAttributeValue("objectSid")), nil
}

// UIDToSID converts a Unix UID to a Windows SID.
// This looks up the user by uidNumber and returns their objectSid.
func (m *Mapper) UIDToSID(uid uint32) (string, error) {
	filter := fmt.Sprintf("(&(objectClass=user)(uidNumber=%d))", uid)
	searchRequest := ldap.NewSearchRequest(
		m.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{"objectSid"},
		nil,
	)

	result, err := m.searcher.Search(searchRequest)
	if err != nil {
		return "", fmt.Errorf("UID to SID conversion failed: %v", err)
	}

	if len(result.Entries) == 0 {
		return "", fmt.Errorf("user with UID %d not found", uid)
	}

	return ldapattr.ExtractSID(result.Entries[0].GetAttributeValue("objectSid")), nil
}

// GIDToSID converts a Unix GID to a Windows SID.
// This looks up the group by gidNumber and returns their objectSid.
func (m *Mapper) GIDToSID(gid uint32) (string, error) {
	filter := fmt.Sprintf("(&(objectClass=group)(gidNumber=%d))", gid)
	searchRequest := ldap.NewSearchRequest(
		m.baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		[]string{"objectSid"},
		nil,
	)

	result, err := m.searcher.Search(searchRequest)
	if err != nil {
		return "", fmt.Errorf("GID to SID conversion failed: %v", err)
	}

	if len(result.Entries) == 0 {
		return "", fmt.Errorf("group with GID %d not found", gid)
	}

	return ldapattr.ExtractSID(result.Entries[0].GetAttributeValue("objectSid")), nil
}
