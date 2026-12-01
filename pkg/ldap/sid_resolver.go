package ldap

import (
	"fmt"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/sidmapper"
)

// DirectorySIDResolver implements SIDResolver interface.
type DirectorySIDResolver struct {
	logger *logging.Logger

	conn     ConnProvider
	searcher Searcher
	debug    bool
}

// NewSIDResolver creates a new SID resolver.
func NewSIDResolver(appLogger *logging.Logger, conn ConnProvider, searcher Searcher) *DirectorySIDResolver {
	return &DirectorySIDResolver{
		logger:   appLogger,
		conn:     conn,
		searcher: searcher,
	}
}

// LookupSID finds the name and type of a SID.
func (s *DirectorySIDResolver) LookupSID(sid string) (string, int, error) {
	if s.debug {
		s.logger.Infof("[LDAP-SID] Looking up SID: %s", sid)
	}

	searchRequest := ldap.NewSearchRequest(
		s.conn.GetBaseDN(),
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(objectSid=%s)", ldap.EscapeFilter(sid)),
		[]string{schema.AttrSAMAccountName, "objectClass"},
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
	name := entry.GetAttributeValue(schema.AttrSAMAccountName)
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
		s.logger.Infof("[LDAP-SID] Found: %s (type=%d)", name, accountType)
	}

	return name, accountType, nil
}

// LookupName finds the SID and type of an object by name.
func (s *DirectorySIDResolver) LookupName(name string) (string, int, error) {
	if s.debug {
		s.logger.Infof("[LDAP-SID] Looking up name: %s", name)
	}

	searchRequest := ldap.NewSearchRequest(
		s.conn.GetBaseDN(),
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(sAMAccountName=%s)", ldap.EscapeFilter(name)),
		[]string{schema.AttrObjectSID, "objectClass"},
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
	sid := entry.GetAttributeValue(schema.AttrObjectSID)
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
		s.logger.Infof("[LDAP-SID] Found: %s (type=%d)", sid, accountType)
	}

	return sid, accountType, nil
}

// SIDToUID converts a SID to a Unix UID.
func (s *DirectorySIDResolver) SIDToUID(sid string) (uint32, error) {
	if s.debug {
		s.logger.Infof("[LDAP-SID] Converting SID to UID: %s", sid)
	}
	uid, err := sidmapper.NewMapper(mappingSearcher{s.searcher}, s.conn.GetBaseDN()).SIDToUID(sid)
	if err != nil {
		return uid, fmt.Errorf("map ldap user sid to uid: %w", err)
	}
	return uid, nil
}

// SIDToGID converts a SID to a Unix GID.
func (s *DirectorySIDResolver) SIDToGID(sid string) (uint32, error) {
	if s.debug {
		s.logger.Infof("[LDAP-SID] Converting SID to GID: %s", sid)
	}
	gid, err := sidmapper.NewMapper(mappingSearcher{s.searcher}, s.conn.GetBaseDN()).SIDToGID(sid)
	if err != nil {
		return gid, fmt.Errorf("map ldap group sid to gid: %w", err)
	}
	return gid, nil
}

// UIDToSID converts a Unix UID to a SID.
func (s *DirectorySIDResolver) UIDToSID(uid uint32) (string, error) {
	if s.debug {
		s.logger.Infof("[LDAP-SID] Converting UID to SID: %d", uid)
	}
	sid, err := sidmapper.NewMapper(mappingSearcher{s.searcher}, s.conn.GetBaseDN()).UIDToSID(uid)
	if err != nil {
		return sid, fmt.Errorf("map ldap uid to sid: %w", err)
	}
	return sid, nil
}

// GIDToSID converts a Unix GID to a SID.
func (s *DirectorySIDResolver) GIDToSID(gid uint32) (string, error) {
	if s.debug {
		s.logger.Infof("[LDAP-SID] Converting GID to SID: %d", gid)
	}
	sid, err := sidmapper.NewMapper(mappingSearcher{s.searcher}, s.conn.GetBaseDN()).GIDToSID(gid)
	if err != nil {
		return sid, fmt.Errorf("map ldap gid to sid: %w", err)
	}
	return sid, nil
}

// SetDebug enables or disables debug logging.
func (s *DirectorySIDResolver) SetDebug(enabled bool) {
	s.debug = enabled
}

// Helper: extractSID converts binary SID bytes to string representation.
func extractSID(sidBytes string) string {
	return ldapattr.ExtractSID(sidBytes)
}
