// Package ldapattr validates LDAP attributes and converts directory entries
// into application identity records.
package ldapattr

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/ldap/v3"
)

// MaxPOSIXID excludes the reserved all-ones UID or GID.
const (
	MaxPOSIXID               uint32 = 1<<32 - 2
	groupTypeSecurityBitMask uint64 = 0x80000000
	minSIDTextComponents            = 3
	maxSIDTextComponents            = 18
	sidAuthorityBits                = 48
	sidSubAuthBits                  = 32
)

// IsSecurityEnabledGroupType reports whether a valid groupType has the security bit set.
// Invalid values return false.
func IsSecurityEnabledGroupType(raw string) bool {
	enabled, err := GroupTypeSecurityEnabled(raw)
	return err == nil && enabled
}

// GroupTypeSecurityEnabled checks the security bit in a signed or unsigned
// decimal AD groupType. Invalid or out-of-range values return ErrInvalidMapping.
func GroupTypeSecurityEnabled(raw string) (bool, error) {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "-") {
		value, err := strconv.ParseInt(raw, 10, 32)
		if err != nil {
			return false, &MappingError{Attribute: "groupType", Kind: ErrInvalidMapping}
		}
		return value < 0, nil
	}
	value, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		return false, &MappingError{Attribute: "groupType", Kind: ErrInvalidMapping}
	}
	return value&groupTypeSecurityBitMask != 0, nil
}

// These errors classify mapping and identity lookup failures without including LDAP values.
var (
	ErrMissingMapping   = errors.New("missing POSIX mapping")
	ErrInvalidMapping   = errors.New("invalid identity mapping")
	ErrAmbiguousMapping = errors.New("ambiguous identity mapping")
	ErrIdentityNotFound = errors.New("identity not found")
	ErrIdentityChanged  = errors.New("identity changed during query")
)

// MappingError reports the field and failure category without directory values.
type MappingError struct {
	Attribute string
	Kind      error
}

func (e *MappingError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("%s: %s", e.Attribute, e.Kind)
}

func (e *MappingError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Kind
}

// RejectRangedAttributes refuses ranged values regardless of option order.
func RejectRangedAttributes(entry *ldap.Entry, attributes ...string) error {
	if entry == nil {
		return &MappingError{Attribute: "membership", Kind: ErrInvalidMapping}
	}
	for _, attribute := range attributes {
		for _, candidate := range entry.Attributes {
			if candidate == nil {
				continue
			}
			if name, ranged := RangedAttributeBase(candidate.Name); ranged && strings.EqualFold(name, attribute) {
				return &MappingError{Attribute: attribute, Kind: ErrInvalidMapping}
			}
		}
	}
	return nil
}

// RangedAttributeBase reports the base name when a description contains an AD range option.
// It identifies fragments without validating the range bounds.
func RangedAttributeBase(description string) (string, bool) {
	name, options, hasOptions := strings.Cut(description, ";")
	if hasOptions {
		for option := range strings.SplitSeq(options, ";") {
			key, _, hasValue := strings.Cut(option, "=")
			if hasValue && strings.EqualFold(key, "range") {
				return name, true
			}
		}
	}
	return name, false
}

// ValidatePOSIXID rejects root and out-of-range IDs with an attribute-specific MappingError.
func ValidatePOSIXID(id uint32, attribute string) error {
	if id == 0 || id > MaxPOSIXID {
		return &MappingError{attribute, ErrInvalidMapping}
	}
	return nil
}

// ParsePOSIXID accepts only a complete decimal value in the non-root Unix range.
func ParsePOSIXID(raw, attribute string) (uint32, error) {
	if raw == "" {
		return 0, &MappingError{attribute, ErrMissingMapping}
	}
	for _, c := range raw {
		if c < '0' || c > '9' {
			return 0, &MappingError{attribute, ErrInvalidMapping}
		}
	}
	id, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		return 0, &MappingError{attribute, ErrInvalidMapping}
	}
	if err := ValidatePOSIXID(uint32(id), attribute); err != nil {
		return 0, err
	}
	return uint32(id), nil
}

// UniqueAttributeDescription selects at most one case-insensitive exact match.
// It allows multiple values in one description, but rejects repeated descriptions.
func UniqueAttributeDescription(entry *ldap.Entry, attribute string) (*ldap.EntryAttribute, error) {
	if entry == nil {
		return nil, &MappingError{Attribute: attribute, Kind: ErrInvalidMapping}
	}
	var selected *ldap.EntryAttribute
	for _, attr := range entry.Attributes {
		if attr == nil || !strings.EqualFold(attr.Name, attribute) {
			continue
		}
		if selected != nil {
			return nil, &MappingError{Attribute: attribute, Kind: ErrInvalidMapping}
		}
		selected = attr
	}
	return selected, nil
}

// SingleAttribute requires one nonempty value across case-insensitive exact
// descriptions. It uses raw bytes as a string when decoded values are absent.
func SingleAttribute(entry *ldap.Entry, attribute string) (string, error) {
	if entry == nil {
		return "", &MappingError{attribute, ErrInvalidMapping}
	}
	var selected *ldap.EntryAttribute
	for _, attr := range entry.Attributes {
		if attr == nil || !strings.EqualFold(attr.Name, attribute) {
			continue
		}
		count := len(attr.Values)
		if count == 0 {
			count = len(attr.ByteValues)
		}
		if count == 0 {
			continue
		}
		if selected != nil || count > 1 {
			return "", &MappingError{attribute, ErrAmbiguousMapping}
		}
		selected = attr
	}
	value := singleSelectedValue(selected)
	if value == "" {
		return "", &MappingError{attribute, ErrMissingMapping}
	}
	return value, nil
}

func singleSelectedValue(selected *ldap.EntryAttribute) string {
	if selected == nil {
		return ""
	}
	if len(selected.Values) != 0 {
		return selected.Values[0]
	}
	return string(selected.ByteValues[0])
}

// POSIXID reads a single decimal attribute and validates it as a non-root Unix ID.
func POSIXID(entry *ldap.Entry, attribute string) (uint32, error) {
	raw, err := SingleAttribute(entry, attribute)
	if err != nil {
		return 0, err
	}
	return ParsePOSIXID(raw, attribute)
}

// SingleEntry distinguishes an empty result from ambiguity and rejects a nil entry.
func SingleEntry(entries []*ldap.Entry, attribute string) (*ldap.Entry, error) {
	if len(entries) == 0 {
		return nil, &MappingError{attribute, ErrIdentityNotFound}
	}

	if len(entries) != 1 {
		return nil, &MappingError{attribute, ErrAmbiguousMapping}
	}
	if entries[0] == nil {
		return nil, &MappingError{attribute, ErrInvalidMapping}
	}
	return entries[0], nil
}

// EntryFromResult requires one entry from a search with no continuation references.
func EntryFromResult(result *ldap.SearchResult, attribute string) (*ldap.Entry, error) {
	if result == nil {
		return nil, &MappingError{attribute, ErrInvalidMapping}
	}
	if len(result.Referrals) != 0 {
		return nil, fmt.Errorf("identity mapping search returned a referral: %w",
			&MappingError{Attribute: attribute, Kind: ErrInvalidMapping})
	}
	return SingleEntry(result.Entries, attribute)
}

// SameIdentity requires matching parsed DNs and, when both SIDs are
// present, matching SIDs. A malformed SID is an error even if the other is absent.
func SameIdentity(entry, other *ldap.Entry, attribute string) error {
	if entry == nil || other == nil {
		return &MappingError{attribute, ErrInvalidMapping}
	}
	if entry.DN == "" || other.DN == "" {
		return &MappingError{attribute, ErrAmbiguousMapping}
	}
	dn, err := adldap.ParseDN(entry.DN)
	if err != nil {
		return &MappingError{attribute, ErrAmbiguousMapping}
	}
	// Identical DN strings need only one parse, but must still be valid.
	if entry.DN != other.DN {
		reverse, err := adldap.ParseDN(other.DN)
		if err != nil || !dn.EqualFold(reverse) {
			return &MappingError{attribute, ErrAmbiguousMapping}
		}
	}
	sid, sidErr := EntrySID(entry)
	otherSID, otherSIDErr := EntrySID(other)
	if sidErr != nil && !errors.Is(sidErr, ErrMissingMapping) {
		return sidErr
	}
	if otherSIDErr != nil && !errors.Is(otherSIDErr, ErrMissingMapping) {
		return otherSIDErr
	}
	if sidErr == nil && otherSIDErr == nil && sid != otherSID {
		return &MappingError{attribute, ErrAmbiguousMapping}
	}
	return nil
}

// CanonicalSID accepts directory binary SIDs and canonical cached textual SIDs.
func CanonicalSID(raw string) (string, error) {
	if sid := ExtractSID(raw); sid != "" {
		return sid, nil
	}
	parts := strings.Split(raw, "-")
	if len(parts) < minSIDTextComponents || len(parts) > maxSIDTextComponents || parts[0] != "S" || parts[1] != "1" {
		return "", &MappingError{schema.AttrObjectSID, ErrInvalidMapping}
	}
	if !canonicalSIDComponent(parts[2], sidAuthorityBits) {
		return "", &MappingError{schema.AttrObjectSID, ErrInvalidMapping}
	}
	for _, part := range parts[3:] {
		if !canonicalSIDComponent(part, sidSubAuthBits) {
			return "", &MappingError{schema.AttrObjectSID, ErrInvalidMapping}
		}
	}
	return raw, nil
}

func canonicalSIDComponent(part string, bits int) bool {
	value, err := strconv.ParseUint(part, 10, bits)
	return err == nil && strconv.FormatUint(value, 10) == part
}

// EntrySID reads exactly one objectSid and returns its canonical text form.
func EntrySID(entry *ldap.Entry) (string, error) {
	raw, err := SingleAttribute(entry, schema.AttrObjectSID)
	if err != nil {
		return "", err
	}
	return CanonicalSID(raw)
}
