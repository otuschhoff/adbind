package ldap

import (
	"bytes"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/otuschhoff/adbind/ad/secdesc"
)

const (
	attrObjectGUID     = "objectGUID"
	attrObjectSID      = "objectSid"
	attrSAMAccountName = "sAMAccountName"
	attrCN             = "cn"
	rangeOptionPrefix  = "range="
	decimalBase        = 10
	int64BitSize       = 64
	uint32BitSize      = 32
)

// Text returns the single valid UTF-8 string value for attr (matched
// case-insensitively). It returns "" when e is nil, attr is absent, ranged,
// multivalued, duplicated, or not valid UTF-8.
func (e *Entry) Text(attr string) string {
	raw, ok := e.rawSingleValue(attr)
	if !ok || !utf8.Valid(raw) {
		return ""
	}
	return string(raw)
}

// AccountOrCN returns the entry's sAMAccountName attribute when present,
// falling back to cn, or "" when neither is available.
func (e *Entry) AccountOrCN() string {
	if acct := e.Text(attrSAMAccountName); acct != "" {
		return acct
	}
	return e.Text(attrCN)
}

// Texts returns all valid UTF-8 string values for attr (matched
// case-insensitively), skipping invalid UTF-8 values. Returns nil if e is nil
// or attr has no valid UTF-8 values.
func (e *Entry) Texts(attr string) []string {
	if e == nil || attr == "" {
		return nil
	}
	total := 0
	for i := range e.Attributes {
		if !strings.EqualFold(e.Attributes[i].Name, attr) {
			continue
		}
		for _, raw := range e.Attributes[i].Values {
			if utf8.Valid(raw) {
				total++
			}
		}
	}
	if total == 0 {
		return nil
	}
	out := make([]string, 0, total)
	for i := range e.Attributes {
		if !strings.EqualFold(e.Attributes[i].Name, attr) {
			continue
		}
		for _, raw := range e.Attributes[i].Values {
			if utf8.Valid(raw) {
				out = append(out, string(raw))
			}
		}
	}
	return out
}

// Bytes returns a caller-owned copy of the exact single raw value for attr
// (matched case-insensitively). It returns (nil, false) when e is nil, attr is
// empty, absent, multivalued, duplicated across attribute blocks, or present
// with an attribute option/range (such as attr;range=0-1499).
func (e *Entry) Bytes(attr string) ([]byte, bool) {
	raw, ok := e.rawSingleValue(attr)
	if !ok {
		return nil, false
	}
	return slices.Clone(raw), true
}

// rawSingleValue returns the borrowed single raw value slice for attr without
// cloning so scalar/string accessors (Text, Int64, Uint32, GUID, SID) avoid
// transient []byte heap allocations. Callers returning []byte externally must
// clone the slice.
func (e *Entry) rawSingleValue(attr string) ([]byte, bool) {
	if e == nil || attr == "" {
		return nil, false
	}
	var found []byte
	matched := false
	for i := range e.Attributes {
		a := &e.Attributes[i]
		base, _, hasOpt := strings.Cut(a.Name, ";")
		if !strings.EqualFold(base, attr) {
			continue
		}
		if hasOpt || matched || len(a.Values) != 1 {
			return nil, false
		}
		found = a.Values[0]
		matched = true
	}
	if !matched {
		return nil, false
	}
	return found, true
}

// AllBytes returns caller-owned copies of all raw values for attr (matched
// case-insensitively on exact attribute name without options).
func (e *Entry) AllBytes(attr string) [][]byte {
	if e == nil || attr == "" {
		return nil
	}
	var out [][]byte
	for i := range e.Attributes {
		if !strings.EqualFold(e.Attributes[i].Name, attr) {
			continue
		}
		for _, v := range e.Attributes[i].Values {
			out = append(out, slices.Clone(v))
		}
	}
	return out
}

// Int64 parses the single text value of attr as a base-10 int64.
func (e *Entry) Int64(attr string) (int64, bool) {
	raw, ok := e.rawSingleValue(attr)
	if !ok || !utf8.Valid(raw) {
		return 0, false
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return 0, false
	}
	v, err := strconv.ParseInt(string(trimmed), decimalBase, int64BitSize)
	if err != nil {
		return 0, false
	}
	return v, true
}

// Uint32 parses the single text value of attr as a base-10 uint32, also
// accepting AD's signed 32-bit decimal encoding (e.g. groupType/systemFlags
// with bit 31 set).
func (e *Entry) Uint32(attr string) (uint32, bool) {
	raw, ok := e.rawSingleValue(attr)
	if !ok || !utf8.Valid(raw) {
		return 0, false
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return 0, false
	}
	if v, err := strconv.ParseUint(string(trimmed), decimalBase, uint32BitSize); err == nil {
		return uint32(v), true
	}
	if signed, err := strconv.ParseInt(string(trimmed), decimalBase, uint32BitSize); err == nil {
		return uint32(signed), true //nolint:gosec // Intentional two's-complement bitmask reinterpretation for AD uint32 flags.
	}
	return 0, false
}

// GUID decodes the entry's 16-byte objectGUID attribute, rejecting all-zero
// GUIDs.
func (e *Entry) GUID() (secdesc.GUID, bool) {
	raw, ok := e.rawSingleValue(attrObjectGUID)
	if !ok {
		return secdesc.GUID{}, false
	}
	g, err := secdesc.DecodeGUID(raw)
	if err != nil || g == (secdesc.GUID{}) {
		return secdesc.GUID{}, false
	}
	return g, true
}

// SID decodes the entry's binary objectSid attribute.
func (e *Entry) SID() (secdesc.SID, bool) {
	raw, ok := e.rawSingleValue(attrObjectSID)
	if !ok {
		return secdesc.SID{}, false
	}
	sid, consumed, err := secdesc.DecodeSID(raw)
	if err != nil || consumed != len(raw) {
		return secdesc.SID{}, false
	}
	return sid, true
}

// SplitAttributeOption splits an LDAP attribute description such as
// "member;range=0-1499" into its base attribute name ("member"), option
// ("range=0-1499"), and whether the option indicates a truncated AD range
// (a "range=" option that does not end with "-*").
func SplitAttributeOption(name string) (string, string, bool) {
	base, opt, hasOpt := strings.Cut(name, ";")
	if !hasOpt {
		return name, "", false
	}
	truncatedRange := len(opt) >= len(rangeOptionPrefix) &&
		strings.EqualFold(opt[:len(rangeOptionPrefix)], rangeOptionPrefix) &&
		!strings.HasSuffix(opt, "-*")
	return base, opt, truncatedRange
}
