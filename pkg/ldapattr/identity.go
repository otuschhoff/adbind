package ldapattr

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

const MaxPOSIXID uint32 = 1<<32 - 2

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
	var bits uint32
	if strings.HasPrefix(raw, "-") {
		value, err := strconv.ParseInt(raw, 10, 32)
		if err != nil {
			return false, &MappingError{Attribute: "groupType", Kind: ErrInvalidMapping}
		}
		bits = uint32(int32(value))
	} else {
		value, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return false, &MappingError{Attribute: "groupType", Kind: ErrInvalidMapping}
		}
		bits = uint32(value)
	}
	return bits&0x80000000 != 0, nil
}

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

func (e *MappingError) Error() string { return fmt.Sprintf("%s: %s", e.Attribute, e.Kind) }
func (e *MappingError) Unwrap() error { return e.Kind }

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

func SingleAttribute(entry *ldap.Entry, attribute string) (string, error) {
	if entry == nil {
		return "", &MappingError{attribute, ErrInvalidMapping}
	}
	var values []string
	for _, attr := range entry.Attributes {
		if attr != nil && strings.EqualFold(attr.Name, attribute) {
			if len(attr.Values) != 0 {
				values = append(values, attr.Values...)
			} else {
				for _, raw := range attr.ByteValues {
					values = append(values, string(raw))
				}
			}
		}
	}
	if len(values) == 0 || (len(values) == 1 && values[0] == "") {
		return "", &MappingError{attribute, ErrMissingMapping}
	}
	if len(values) != 1 {
		return "", &MappingError{attribute, ErrAmbiguousMapping}
	}
	return values[0], nil
}

func POSIXID(entry *ldap.Entry, attribute string) (uint32, error) {
	raw, err := SingleAttribute(entry, attribute)
	if err != nil {
		return 0, err
	}
	return ParsePOSIXID(raw, attribute)
}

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

func SameIdentity(entry, other *ldap.Entry, attribute string) error {
	if entry == nil || other == nil {
		return &MappingError{attribute, ErrInvalidMapping}
	}
	dn, err := ldap.ParseDN(entry.DN)
	reverse, otherErr := ldap.ParseDN(other.DN)
	if err != nil || otherErr != nil || entry.DN == "" || other.DN == "" || !dn.EqualFold(reverse) {
		return &MappingError{attribute, ErrAmbiguousMapping}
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
	if len(parts) < 3 || len(parts) > 18 || parts[0] != "S" || parts[1] != "1" {
		return "", &MappingError{"objectSid", ErrInvalidMapping}
	}
	for index, part := range parts[2:] {
		if part == "" {
			return "", &MappingError{"objectSid", ErrInvalidMapping}
		}
		for _, c := range part {
			if c < '0' || c > '9' {
				return "", &MappingError{"objectSid", ErrInvalidMapping}
			}
		}
		bits := 32
		if index == 0 {
			bits = 48
		}
		value, err := strconv.ParseUint(part, 10, bits)
		if err != nil || strconv.FormatUint(value, 10) != part {
			return "", &MappingError{"objectSid", ErrInvalidMapping}
		}
	}
	return raw, nil
}

func EntrySID(entry *ldap.Entry) (string, error) {
	raw, err := SingleAttribute(entry, "objectSid")
	if err != nil {
		return "", err
	}
	return CanonicalSID(raw)
}
