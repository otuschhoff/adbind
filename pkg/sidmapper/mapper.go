// Package sidmapper verifies reversible SID and POSIX ID mappings in LDAP.
package sidmapper

import (
	"errors"
	"fmt"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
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
	if m == nil || m.searcher == nil {
		return nil, errors.New("identity mapper searcher is not configured")
	}
	result, err := m.searcher.Search(ldap.NewSearchRequest(
		m.baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		filter, []string{attribute, schema.AttrObjectSID}, nil,
	))
	if err != nil {
		return nil, fmt.Errorf("identity mapping search: %w", err)
	}
	entry, err := ldapattr.EntryFromResult(result, attribute)
	if err != nil {
		return nil, fmt.Errorf("select unique identity mapping: %w", err)
	}
	return entry, nil
}

func (m *Mapper) byID(id uint32, class, attribute string) (*ldap.Entry, error) {
	if err := ldapattr.ValidatePOSIXID(id, attribute); err != nil {
		return nil, fmt.Errorf("validate mapping lookup id: %w", err)
	}
	entry, err := m.search(fmt.Sprintf("(&(objectClass=%s)(%s=%d))", ldap.EscapeFilter(class), ldap.EscapeFilter(attribute), id), attribute)
	if err != nil {
		return nil, err
	}
	actual, err := ldapattr.POSIXID(entry, attribute)
	if err != nil {
		return nil, fmt.Errorf("read id from reverse lookup: %w", err)
	}
	if actual != id {
		return nil, &ldapattr.MappingError{Attribute: attribute, Kind: ldapattr.ErrInvalidMapping}
	}
	return entry, nil
}

func (m *Mapper) validateReverseID(entry *ldap.Entry, class, attribute string) (uint32, error) {
	id, err := ldapattr.POSIXID(entry, attribute)
	if err != nil {
		return 0, fmt.Errorf("read id to verify reverse mapping: %w", err)
	}
	reverse, err := m.byID(id, class, attribute)
	if err != nil {
		return 0, err
	}
	if err := ldapattr.SameIdentity(entry, reverse, attribute); err != nil {
		return 0, fmt.Errorf("verify reverse lookup identity: %w", err)
	}
	return id, nil
}

// ValidateID verifies that an entry's Unix ID resolves uniquely back to its DN
// and, if the entry carries a SID, that the SID resolves back to the same entry.
func (m *Mapper) ValidateID(entry *ldap.Entry, class, attribute string) error {
	if _, err := m.validateReverseID(entry, class, attribute); err != nil {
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
		return fmt.Errorf("read sid to verify inverse mapping: %w", err)
	}
	id, err := ldapattr.POSIXID(entry, attribute)
	if err != nil {
		return fmt.Errorf("read id paired with sid: %w", err)
	}
	forward, err := m.search(fmt.Sprintf("(&(objectClass=%s)(objectSid=%s))", ldap.EscapeFilter(class), ldap.EscapeFilter(sid)), attribute)
	if err != nil {
		return err
	}
	actual, err := ldapattr.POSIXID(forward, attribute)
	if err != nil {
		return fmt.Errorf("read id from sid lookup: %w", err)
	}
	if actual != id {
		return &ldapattr.MappingError{Attribute: attribute, Kind: ldapattr.ErrAmbiguousMapping}
	}
	actualSID, err := ldapattr.EntrySID(forward)
	if err != nil {
		return fmt.Errorf("read sid from inverse lookup: %w", err)
	}
	if actualSID != sid {
		return &ldapattr.MappingError{Attribute: schema.AttrObjectSID, Kind: ldapattr.ErrAmbiguousMapping}
	}
	if err := ldapattr.SameIdentity(entry, forward, attribute); err != nil {
		return fmt.Errorf("verify inverse sid lookup identity: %w", err)
	}
	return nil
}

func (m *Mapper) fromSID(sid, class, attribute string) (uint32, error) {
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return 0, fmt.Errorf("normalize sid for mapping lookup: %w", err)
	}
	entry, err := m.search(fmt.Sprintf("(&(objectClass=%s)(objectSid=%s))", ldap.EscapeFilter(class), ldap.EscapeFilter(canonical)), attribute)
	if err != nil {
		return 0, err
	}
	actual, err := ldapattr.EntrySID(entry)
	if err != nil {
		return 0, fmt.Errorf("read sid from mapped entry: %w", err)
	}
	if actual != canonical {
		return 0, &ldapattr.MappingError{Attribute: schema.AttrObjectSID, Kind: ldapattr.ErrInvalidMapping}
	}
	// The forward SID lookup already proved uniqueness for canonical; only the
	// reverse POSIX ID lookup is needed to verify bijection.
	return m.validateReverseID(entry, class, attribute)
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
		return "", fmt.Errorf("read sid for posix id: %w", err)
	}
	if err := m.ValidateSID(entry, class, attribute); err != nil {
		return "", err
	}
	return sid, nil
}
