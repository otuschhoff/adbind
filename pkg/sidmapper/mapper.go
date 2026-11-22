// Package sidmapper verifies reversible SID and POSIX ID mappings in LDAP.
package sidmapper

import (
	"errors"
	"fmt"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

// Searcher executes LDAP requests used to verify identity mappings.
type Searcher interface {
	Search(*ldap.SearchRequest) (*ldap.SearchResult, error)
}

// Mapper resolves explicit POSIX mappings within one directory search scope.
type Mapper struct {
	searcher Searcher
	baseDN   string
}

// NewMapper creates a mapper constrained to baseDN.
func NewMapper(searcher Searcher, baseDN string) *Mapper {
	return &Mapper{searcher: searcher, baseDN: baseDN}
}

func (m *Mapper) search(filter, attribute string) (*ldap.Entry, error) {
	result, err := m.searcher.Search(ldap.NewSearchRequest(
		m.baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		filter, []string{attribute, "objectSid"}, nil,
	))
	if err != nil {
		return nil, fmt.Errorf("identity mapping search: %w", err)
	}
	return ldapattr.EntryFromResult(result, attribute)
}

func (m *Mapper) byID(id uint32, class, attribute string) (*ldap.Entry, error) {
	if err := ldapattr.ValidatePOSIXID(id, attribute); err != nil {
		return nil, err
	}
	entry, err := m.search(fmt.Sprintf("(&(objectClass=%s)(%s=%d))", class, attribute, id), attribute)
	if err != nil {
		return nil, err
	}
	actual, err := ldapattr.POSIXID(entry, attribute)
	if err != nil {
		return nil, err
	}
	if actual != id {
		return nil, &ldapattr.MappingError{Attribute: attribute, Kind: ldapattr.ErrInvalidMapping}
	}
	return entry, nil
}

// ValidateID verifies that an entry's Unix ID resolves uniquely back to its DN.
func (m *Mapper) ValidateID(entry *ldap.Entry, class, attribute string) error {
	id, err := ldapattr.POSIXID(entry, attribute)
	if err != nil {
		return err
	}
	reverse, err := m.byID(id, class, attribute)
	if err != nil {
		return err
	}
	if err := ldapattr.SameIdentity(entry, reverse, attribute); err != nil {
		return err
	}
	return m.ValidateSID(entry, class, attribute)
}

// ValidateSID checks the inverse when a POSIX entry also carries a SID.
func (m *Mapper) ValidateSID(entry *ldap.Entry, class, attribute string) error {
	sid, err := ldapattr.EntrySID(entry)
	if errors.Is(err, ldapattr.ErrMissingMapping) {
		return nil
	}
	if err != nil {
		return err
	}
	id, err := ldapattr.POSIXID(entry, attribute)
	if err != nil {
		return err
	}
	forward, err := m.search(fmt.Sprintf("(&(objectClass=%s)(objectSid=%s))", class, ldap.EscapeFilter(sid)), attribute)
	if err != nil {
		return err
	}
	actual, err := ldapattr.POSIXID(forward, attribute)
	if err != nil {
		return err
	}
	if actual != id {
		return &ldapattr.MappingError{Attribute: attribute, Kind: ldapattr.ErrAmbiguousMapping}
	}
	actualSID, err := ldapattr.EntrySID(forward)
	if err != nil {
		return err
	}
	if actualSID != sid {
		return &ldapattr.MappingError{Attribute: "objectSid", Kind: ldapattr.ErrAmbiguousMapping}
	}
	return ldapattr.SameIdentity(entry, forward, attribute)
}

func (m *Mapper) fromSID(sid, class, attribute string) (uint32, error) {
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return 0, err
	}
	entry, err := m.search(fmt.Sprintf("(&(objectClass=%s)(objectSid=%s))", class, ldap.EscapeFilter(canonical)), attribute)
	if err != nil {
		return 0, err
	}
	actual, err := ldapattr.EntrySID(entry)
	if err != nil {
		return 0, err
	}
	if actual != canonical {
		return 0, &ldapattr.MappingError{Attribute: "objectSid", Kind: ldapattr.ErrInvalidMapping}
	}
	if err := m.ValidateID(entry, class, attribute); err != nil {
		return 0, err
	}
	return ldapattr.POSIXID(entry, attribute)
}

// SIDToUID resolves and verifies a user SID to its POSIX UID.
func (m *Mapper) SIDToUID(sid string) (uint32, error) {
	return m.fromSID(sid, "user", "uidNumber")
}

// SIDToGID resolves and verifies a group SID to its POSIX GID.
func (m *Mapper) SIDToGID(sid string) (uint32, error) {
	return m.fromSID(sid, "group", "gidNumber")
}

// UIDToSID verifies a user UID and returns its canonical SID.
func (m *Mapper) UIDToSID(uid uint32) (string, error) {
	return m.toSID(uid, "user", "uidNumber")
}

// GIDToSID verifies a group GID and returns its canonical SID.
func (m *Mapper) GIDToSID(gid uint32) (string, error) {
	return m.toSID(gid, "group", "gidNumber")
}

func (m *Mapper) toSID(id uint32, class, attribute string) (string, error) {
	entry, err := m.byID(id, class, attribute)
	if err != nil {
		return "", err
	}
	sid, err := ldapattr.EntrySID(entry)
	if err != nil {
		return "", err
	}
	if err := m.ValidateSID(entry, class, attribute); err != nil {
		return "", err
	}
	return sid, nil
}
