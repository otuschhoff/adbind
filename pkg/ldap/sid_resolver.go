package ldap

import (
	"encoding/binary"
	"fmt"
	"github.com/otuschhoff/adbind/pkg/logging"

	"github.com/go-ldap/ldap/v3"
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
		return "", 0, fmt.Errorf("search failed: %v", err)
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
		return "", 0, fmt.Errorf("search failed: %v", err)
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

	searchRequest := ldap.NewSearchRequest(
		s.conn.GetBaseDN(),
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=user)(objectSid=%s))", ldap.EscapeFilter(sid)),
		[]string{"uidNumber"},
		nil,
	)

	entries, err := s.searcher.Search(searchRequest)
	if err != nil {
		return 0, fmt.Errorf("search failed: %v", err)
	}

	if len(entries) == 0 {
		return 0, fmt.Errorf("user not found with SID: %s", sid)
	}

	uidStr := entries[0].GetAttributeValue("uidNumber")
	if uidStr == "" {
		return 0, fmt.Errorf("no UID mapping for SID: %s", sid)
	}

	var uid uint32
	fmt.Sscanf(uidStr, "%d", &uid)

	if s.debug {
		logging.Infof("[LDAP-SID] SID->UID: %s -> %d", sid, uid)
	}

	return uid, nil
}

// SIDToGID converts a SID to a Unix GID.
func (s *sidResolver) SIDToGID(sid string) (uint32, error) {
	if s.debug {
		logging.Infof("[LDAP-SID] Converting SID to GID: %s", sid)
	}

	searchRequest := ldap.NewSearchRequest(
		s.conn.GetBaseDN(),
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=group)(objectSid=%s))", ldap.EscapeFilter(sid)),
		[]string{"gidNumber"},
		nil,
	)

	entries, err := s.searcher.Search(searchRequest)
	if err != nil {
		return 0, fmt.Errorf("search failed: %v", err)
	}

	if len(entries) == 0 {
		return 0, fmt.Errorf("group not found with SID: %s", sid)
	}

	gidStr := entries[0].GetAttributeValue("gidNumber")
	if gidStr == "" {
		return 0, fmt.Errorf("no GID mapping for SID: %s", sid)
	}

	var gid uint32
	fmt.Sscanf(gidStr, "%d", &gid)

	if s.debug {
		logging.Infof("[LDAP-SID] SID->GID: %s -> %d", sid, gid)
	}

	return gid, nil
}

// UIDToSID converts a Unix UID to a SID.
func (s *sidResolver) UIDToSID(uid uint32) (string, error) {
	if s.debug {
		logging.Infof("[LDAP-SID] Converting UID to SID: %d", uid)
	}

	searchRequest := ldap.NewSearchRequest(
		s.conn.GetBaseDN(),
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=user)(uidNumber=%d))", uid),
		[]string{"objectSid"},
		nil,
	)

	entries, err := s.searcher.Search(searchRequest)
	if err != nil {
		return "", fmt.Errorf("search failed: %v", err)
	}

	if len(entries) == 0 {
		return "", fmt.Errorf("user not found with UID: %d", uid)
	}

	sid := entries[0].GetAttributeValue("objectSid")
	if sid == "" {
		return "", fmt.Errorf("no SID mapping for UID: %d", uid)
	}

	if s.debug {
		logging.Infof("[LDAP-SID] UID->SID: %d -> %s", uid, sid)
	}

	return sid, nil
}

// GIDToSID converts a Unix GID to a SID.
func (s *sidResolver) GIDToSID(gid uint32) (string, error) {
	if s.debug {
		logging.Infof("[LDAP-SID] Converting GID to SID: %d", gid)
	}

	searchRequest := ldap.NewSearchRequest(
		s.conn.GetBaseDN(),
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=group)(gidNumber=%d))", gid),
		[]string{"objectSid"},
		nil,
	)

	entries, err := s.searcher.Search(searchRequest)
	if err != nil {
		return "", fmt.Errorf("search failed: %v", err)
	}

	if len(entries) == 0 {
		return "", fmt.Errorf("group not found with GID: %d", gid)
	}

	sid := entries[0].GetAttributeValue("objectSid")
	if sid == "" {
		return "", fmt.Errorf("no SID mapping for GID: %d", gid)
	}

	if s.debug {
		logging.Infof("[LDAP-SID] GID->SID: %d -> %s", gid, sid)
	}

	return sid, nil
}

// SetDebug enables or disables debug logging.
func (s *sidResolver) SetDebug(enabled bool) {
	s.debug = enabled
}

// Helper: extractSID converts binary SID bytes to string representation.
func extractSID(sidBytes string) string {
	if sidBytes == "" {
		return ""
	}

	// Parse the binary SID format
	// Format: RID (4 bytes) at the end
	if len(sidBytes) >= 4 {
		rid := binary.LittleEndian.Uint32([]byte(sidBytes[len(sidBytes)-4:]))
		return fmt.Sprintf("RID-%d", rid)
	}

	return ""
}

// Helper: ridToUID extracts RID and converts to UID.
func ridToUID(sidBytes string) uint32 {
	if len(sidBytes) >= 4 {
		return binary.LittleEndian.Uint32([]byte(sidBytes[len(sidBytes)-4:]))
	}
	return 0
}

// Helper: ridToGID extracts RID and converts to GID.
func ridToGID(sidBytes string) uint32 {
	if len(sidBytes) >= 4 {
		return binary.LittleEndian.Uint32([]byte(sidBytes[len(sidBytes)-4:]))
	}
	return 0
}
