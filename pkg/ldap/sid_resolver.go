package ldap

import (
	"fmt"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/sidmapper"
)

// sidResolver implements SIDResolver interface.
type sidResolver struct {
	conn     ConnProvider
	searcher Searcher
	debug    bool
}

// NewSIDResolver creates a new SID resolver.
func NewSIDResolver(conn ConnProvider, searcher Searcher) SIDResolver {
	return &sidResolver{
		conn:     conn,
		searcher: searcher,
	}
}

// LookupSID finds the name and type of a SID.
func (s *sidResolver) LookupSID(sid string) (string, int, error) {
	if s.debug {
		logging.Infof("[LDAP-SID] Looking up SID: %s", sid)
	}

	searchRequest := ldap.NewSearchRequest(
		s.conn.GetBaseDN(),
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(objectSid=%s)", ldap.EscapeFilter(sid)),
		[]string{"sAMAccountName", "objectClass"},
		nil,
	)

	entries, err := s.searcher.Search(searchRequest)
	if err != nil {
		return "", 0, fmt.Errorf("search failed: %w", err)
	}

	if len(entries) == 0 {
		return "", 0, fmt.Errorf("SID not found: %s", sid)
	}

	entry := entries[0]
	name := entry.GetAttributeValue("sAMAccountName")
	objClasses := entry.GetAttributeValues("objectClass")

	// Determine account type (1=user, 2=group, 3=domain)
	accountType := 0
	for _, objClass := range objClasses {
		if objClass == "user" {
			accountType = 1
			break
		} else if objClass == "group" {
			accountType = 2
			break
		}
	}

	if s.debug {
		logging.Infof("[LDAP-SID] Found: %s (type=%d)", name, accountType)
	}

	return name, accountType, nil
}

// LookupName finds the SID and type of an object by name.
func (s *sidResolver) LookupName(name string) (string, int, error) {
	if s.debug {
		logging.Infof("[LDAP-SID] Looking up name: %s", name)
	}

	searchRequest := ldap.NewSearchRequest(
		s.conn.GetBaseDN(),
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(sAMAccountName=%s)", ldap.EscapeFilter(name)),
		[]string{"objectSid", "objectClass"},
		nil,
	)

	entries, err := s.searcher.Search(searchRequest)
	if err != nil {
		return "", 0, fmt.Errorf("search failed: %w", err)
	}

	if len(entries) == 0 {
		return "", 0, fmt.Errorf("name not found: %s", name)
	}

	entry := entries[0]
	sid := entry.GetAttributeValue("objectSid")
	objClasses := entry.GetAttributeValues("objectClass")

	// Determine account type (1=user, 2=group, 3=domain)
	accountType := 0
	for _, objClass := range objClasses {
		if objClass == "user" {
			accountType = 1
			break
		} else if objClass == "group" {
			accountType = 2
			break
		}
	}

	if s.debug {
		logging.Infof("[LDAP-SID] Found: %s (type=%d)", sid, accountType)
	}

	return sid, accountType, nil
}

// SIDToUID converts a SID to a Unix UID.
func (s *sidResolver) SIDToUID(sid string) (uint32, error) {
	if s.debug {
		logging.Infof("[LDAP-SID] Converting SID to UID: %s", sid)
	}
	return sidmapper.NewMapper(mappingSearcher{s.searcher}, s.conn.GetBaseDN()).SIDToUID(sid)
}

// SIDToGID converts a SID to a Unix GID.
func (s *sidResolver) SIDToGID(sid string) (uint32, error) {
	if s.debug {
		logging.Infof("[LDAP-SID] Converting SID to GID: %s", sid)
	}
	return sidmapper.NewMapper(mappingSearcher{s.searcher}, s.conn.GetBaseDN()).SIDToGID(sid)
}

// UIDToSID converts a Unix UID to a SID.
func (s *sidResolver) UIDToSID(uid uint32) (string, error) {
	if s.debug {
		logging.Infof("[LDAP-SID] Converting UID to SID: %d", uid)
	}
	return sidmapper.NewMapper(mappingSearcher{s.searcher}, s.conn.GetBaseDN()).UIDToSID(uid)
}

// GIDToSID converts a Unix GID to a SID.
func (s *sidResolver) GIDToSID(gid uint32) (string, error) {
	if s.debug {
		logging.Infof("[LDAP-SID] Converting GID to SID: %d", gid)
	}
	return sidmapper.NewMapper(mappingSearcher{s.searcher}, s.conn.GetBaseDN()).GIDToSID(gid)
}

// SetDebug enables or disables debug logging.
func (s *sidResolver) SetDebug(enabled bool) {
	s.debug = enabled
}

// Helper: extractSID converts binary SID bytes to string representation.
func extractSID(sidBytes string) string {
	return ldapattr.ExtractSID(sidBytes)
}
