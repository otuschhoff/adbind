package ldap

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	ldapwire "github.com/otuschhoff/ldap/v3"
)

// DN is a parsed LDAP distinguished name. Its zero value is the empty DN.
type DN struct{ parsed ldapwire.DN }

// RelativeDN contains the attribute/value pairs in one DN component.
type RelativeDN struct{ Attributes []DNAttribute }

// DNAttribute is one decoded attribute type and value in an RDN.
type DNAttribute struct {
	Type  string
	Value string
}

// ParseDN parses an LDAP distinguished name, including the empty root DN.
func ParseDN(raw string) (*DN, error) {
	parsed, err := ldapwire.ParseDN(raw)
	if err != nil {
		return nil, fmt.Errorf("parse ldap dn: %w", err)
	}
	return &DN{parsed: *parsed}, nil
}

// String returns the normalized, escaped representation of the DN, or "" when
// dn is nil.
func (dn *DN) String() string {
	if dn == nil {
		return ""
	}
	return dn.parsed.String()
}

// CanonicalString formats dn directly into an RFC 4514 string with lowercased
// attribute types (matching FormatRDNs(dn.RDNs())) without allocating
// intermediate RelativeDN/DNAttribute slices. Returns "" when dn is nil.
func (dn *DN) CanonicalString() string {
	if dn == nil || len(dn.parsed.RDNs) == 0 {
		return ""
	}
	size := 0
	for _, rdn := range dn.parsed.RDNs {
		for _, attr := range rdn.Attributes {
			size += len(attr.Type) + len(attr.Value) + len("=,")
		}
	}
	var b strings.Builder
	b.Grow(size)
	for i, rdn := range dn.parsed.RDNs {
		if i > 0 {
			b.WriteByte(',')
		}
		for j, attr := range rdn.Attributes {
			if j > 0 {
				b.WriteByte('+')
			}
			writeASCIIFold(&b, attr.Type)
			b.WriteByte('=')
			b.WriteString(EscapeDNValue(attr.Value))
		}
	}
	return b.String()
}

// EqualFold compares parsed components, ignoring case in types and values.
// It does not consult the directory schema for attribute matching rules.
func (dn *DN) EqualFold(other *DN) bool {
	return dn != nil && other != nil && dn.parsed.EqualFold(&other.parsed)
}

// AncestorOf reports strict ancestry using the same case folding as EqualFold.
func (dn *DN) AncestorOf(other *DN) bool {
	return dn != nil && other != nil && dn.parsed.AncestorOfFold(&other.parsed)
}

// EqualOrAncestorOf includes the base itself in the containment check.
func (dn *DN) EqualOrAncestorOf(other *DN) bool {
	return dn.EqualFold(other) || dn.AncestorOf(other)
}

// RDNs returns detached components in leaf-to-root order, or an empty slice when dn is nil.
func (dn *DN) RDNs() []RelativeDN {
	if dn == nil {
		return []RelativeDN{}
	}
	result := make([]RelativeDN, len(dn.parsed.RDNs))
	for i, rdn := range dn.parsed.RDNs {
		attrs := make([]DNAttribute, len(rdn.Attributes))
		for j, attr := range rdn.Attributes {
			attrs[j] = DNAttribute{Type: attr.Type, Value: attr.Value}
		}
		result[i] = RelativeDN{Attributes: attrs}
	}
	return result
}

// EqualDN reports whether left and right both parse as valid LDAP DNs and
// match case-insensitively.
func EqualDN(left, right string) bool {
	a, errA := ParseDN(left)
	b, errB := ParseDN(right)
	return errA == nil && errB == nil && a.EqualFold(b)
}

// Parent returns a detached parent DN with the leaf RDN removed, or (nil, false)
// when dn is nil or has at most one RDN.
func (dn *DN) Parent() (*DN, bool) {
	if dn == nil || len(dn.parsed.RDNs) <= 1 {
		return nil, false
	}
	parentRDNs := make([]*ldapwire.RelativeDN, len(dn.parsed.RDNs)-1)
	for i, rdn := range dn.parsed.RDNs[1:] {
		attrs := make([]*ldapwire.AttributeTypeAndValue, len(rdn.Attributes))
		for j, attr := range rdn.Attributes {
			attrs[j] = &ldapwire.AttributeTypeAndValue{Type: attr.Type, Value: attr.Value}
		}
		parentRDNs[i] = &ldapwire.RelativeDN{Attributes: attrs}
	}
	return &DN{parsed: ldapwire.DN{RDNs: parentRDNs}}, true
}

// LeafValue returns the first attribute value of the leaf RDN, or "" when dn
// is nil or empty.
func (dn *DN) LeafValue() string {
	if dn == nil || len(dn.parsed.RDNs) == 0 || len(dn.parsed.RDNs[0].Attributes) == 0 {
		return ""
	}
	return dn.parsed.RDNs[0].Attributes[0].Value
}

// OUPath returns the parent container/OU path of dn in root-to-leaf order
// separated by " / " (excluding the leaf RDN and any DC= domain components),
// e.g. "CN=Alice,OU=Engineering,OU=Users,DC=example,DC=com" -> "Users / Engineering".
// Returns "" when dn is nil or has no non-DC parent containers.
func (dn *DN) OUPath() string {
	if dn == nil || len(dn.parsed.RDNs) <= 1 {
		return ""
	}
	parts := make([]string, 0, len(dn.parsed.RDNs)-1)
	for _, rdn := range dn.parsed.RDNs[1:] {
		if len(rdn.Attributes) == 0 || strings.EqualFold(rdn.Attributes[0].Type, "dc") {
			continue
		}
		parts = append(parts, rdn.Attributes[0].Value)
	}
	if len(parts) == 0 {
		return ""
	}
	slices.Reverse(parts)
	return strings.Join(parts, " / ")
}

// InSameDomain reports whether dn lies strictly under domainBase without
// crossing into a child domain or DNS application partition (i.e. no
// intermediate RDN between dn's leaf and domainBase has attribute type "dc").
func (dn *DN) InSameDomain(domainBase *DN) bool {
	if dn == nil || domainBase == nil || !domainBase.AncestorOf(dn) {
		return false
	}
	extra := len(dn.parsed.RDNs) - len(domainBase.parsed.RDNs)
	for _, rdn := range dn.parsed.RDNs[:extra] {
		for _, attr := range rdn.Attributes {
			if strings.EqualFold(attr.Type, "dc") {
				return false
			}
		}
	}
	return true
}

// IsDeletedObject reports whether dn represents an Active Directory tombstone
// or deleted object (under "CN=Deleted Objects" or containing a "\nDEL:" RDN
// marker).
func (dn *DN) IsDeletedObject() bool {
	if dn == nil {
		return false
	}
	for _, rdn := range dn.parsed.RDNs {
		for _, attr := range rdn.Attributes {
			if strings.EqualFold(attr.Type, "cn") && strings.EqualFold(attr.Value, "Deleted Objects") {
				return true
			}
			if strings.Contains(attr.Value, "\nDEL:") {
				return true
			}
		}
	}
	return false
}

// SplitDomainTail splits dn's formatted string into its relative non-DC prefix
// and its trailing ",DC=..." domain suffix. When dn is nil, has no trailing
// DC= components, or consists solely of DC= components, domainTail is "".
func (dn *DN) SplitDomainTail() (string, string) {
	if dn == nil || len(dn.parsed.RDNs) == 0 {
		return "", ""
	}
	full := dn.CanonicalString()
	rdns := dn.parsed.RDNs
	dcCount := 0
	for i := len(rdns) - 1; i >= 0; i-- {
		if len(rdns[i].Attributes) == 0 || !strings.EqualFold(rdns[i].Attributes[0].Type, "dc") {
			break
		}
		dcCount++
	}
	if dcCount == 0 || dcCount == len(rdns) {
		return full, ""
	}
	split := nthUnescapedComma(full, len(rdns)-dcCount)
	if split < 0 {
		return full, ""
	}
	return full[:split], full[split:]
}

func nthUnescapedComma(s string, target int) int {
	count := 0
	escaped := false
	for i := range len(s) {
		if escaped {
			escaped = false
			continue
		}
		if s[i] == '\\' {
			escaped = true
			continue
		}
		if s[i] == ',' {
			count++
			if count == target {
				return i
			}
		}
	}
	return -1
}

// DomainBaseDNString converts a non-empty DNS domain name (such as
// "example.com") into an LDAP base DN string ("DC=example,DC=com"), escaping
// each RDN value via [EscapeDNValue]. It rejects empty strings, whitespace,
// control characters, invalid UTF-8, and leading, trailing, or consecutive
// dots (empty labels).
func DomainBaseDNString(dnsDomain string) (string, error) {
	if dnsDomain == "" || !utf8.ValidString(dnsDomain) {
		return "", errors.New("non-empty valid UTF-8 DNS domain required")
	}
	if strings.ContainsFunc(dnsDomain, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		return "", fmt.Errorf("invalid DNS domain %q: whitespace and control characters are not allowed", dnsDomain)
	}
	if strings.HasPrefix(dnsDomain, ".") || strings.HasSuffix(dnsDomain, ".") {
		return "", fmt.Errorf("invalid DNS domain %q: leading or trailing dot not allowed", dnsDomain)
	}
	labelCount := strings.Count(dnsDomain, ".") + 1
	var b strings.Builder
	b.Grow(len(dnsDomain) + labelCount*len("DC=,"))
	first := true
	for label := range strings.SplitSeq(dnsDomain, ".") {
		if label == "" {
			return "", fmt.Errorf("invalid DNS domain %q: empty label not allowed", dnsDomain)
		}
		if !first {
			b.WriteByte(',')
		}
		first = false
		b.WriteString("DC=")
		b.WriteString(EscapeDNValue(label))
	}
	return b.String(), nil
}

// ParseDomainBaseDN converts dnsDomain via [DomainBaseDNString] and parses the
// resulting base DN via [ParseDN].
func ParseDomainBaseDN(dnsDomain string) (*DN, error) {
	raw, err := DomainBaseDNString(dnsDomain)
	if err != nil {
		return nil, err
	}
	return ParseDN(raw)
}

// ResolveSearchBase parses dnsDomain into its domain base DN and validates an
// optional configuredBaseDN within that domain. When configuredBaseDN is empty,
// base equals domainBase. Returns an error if dnsDomain is invalid or
// configuredBaseDN fails to parse or lies outside domainBase.
func ResolveSearchBase(dnsDomain, configuredBaseDN string) (*DN, *DN, error) {
	domainBase, err := ParseDomainBaseDN(dnsDomain)
	if err != nil {
		return nil, nil, err
	}
	trimmed := strings.TrimSpace(configuredBaseDN)
	if trimmed == "" {
		return domainBase, domainBase, nil
	}
	base, err := ParseDN(trimmed)
	if err != nil {
		return nil, nil, err
	}
	if !domainBase.EqualOrAncestorOf(base) {
		return nil, nil, fmt.Errorf("search base %q is outside domain %q", trimmed, domainBase.String())
	}
	return domainBase, base, nil
}

// ParentDN parses dn and returns its parent DN string, or ("", nil) when dn
// has at most one RDN.
func ParentDN(dn string) (string, error) {
	parsed, err := ParseDN(dn)
	if err != nil {
		return "", err
	}
	parent, ok := parsed.Parent()
	if !ok {
		return "", nil
	}
	return parent.String(), nil
}

type dnEscapeKind uint8

const (
	dnEscapeNone dnEscapeKind = iota
	dnEscapeChar
	dnEscapeHex

	dnEscapeGrowSlack = 4
)

// EscapeDNValue escapes an attribute value according to RFC 4514 §2.4:
// '\', '"', '+', ',', ';', '<', '>' are backslash-escaped; a leading space or
// '#' and a trailing space are backslash-escaped; control characters (< 0x20
// and 0x7f) are encoded as lowercase two-digit hex escapes (\xx).
func EscapeDNValue(value string) string {
	first := firstDNByteNeedingEscape(value)
	if first < 0 {
		return value
	}
	var b strings.Builder
	b.Grow(len(value) + dnEscapeGrowSlack)
	b.WriteString(value[:first])
	for i := first; i < len(value); i++ {
		writeEscapedDNByte(&b, value[i], i, len(value))
	}
	return b.String()
}

func firstDNByteNeedingEscape(value string) int {
	for i := range len(value) {
		if dnByteEscapeKind(value[i], i, len(value)) != dnEscapeNone {
			return i
		}
	}
	return -1
}

func dnByteEscapeKind(ch byte, index, length int) dnEscapeKind {
	if ch < 0x20 || ch == 0x7f {
		return dnEscapeHex
	}
	switch ch {
	case '\\', '"', '+', ',', ';', '<', '>':
		return dnEscapeChar
	case ' ':
		if index == 0 || index == length-1 {
			return dnEscapeChar
		}
	case '#':
		if index == 0 {
			return dnEscapeChar
		}
	}
	return dnEscapeNone
}

func writeEscapedDNByte(b *strings.Builder, ch byte, index, length int) {
	const hexDigits = "0123456789abcdef"
	switch dnByteEscapeKind(ch, index, length) {
	case dnEscapeHex:
		b.WriteByte('\\')
		b.WriteByte(hexDigits[ch>>4])
		b.WriteByte(hexDigits[ch&0x0f])
	case dnEscapeChar:
		b.WriteByte('\\')
		b.WriteByte(ch)
	case dnEscapeNone:
		b.WriteByte(ch)
	}
}

// FormatRDNs formats a slice of RDNs as an RFC 4514 DN string with lowercased
// attribute types, '+'-joined multi-valued RDNs, and ','-joined RDNs.
func FormatRDNs(rdns []RelativeDN) string {
	if len(rdns) == 0 {
		return ""
	}
	size := 0
	for _, rdn := range rdns {
		for _, attr := range rdn.Attributes {
			// Reserve space for type, '=', value, and ','/'+' separator.
			size += len(attr.Type) + len(attr.Value) + len("=,")
		}
	}
	var b strings.Builder
	b.Grow(size)
	for i, rdn := range rdns {
		if i > 0 {
			b.WriteByte(',')
		}
		for j, attr := range rdn.Attributes {
			if j > 0 {
				b.WriteByte('+')
			}
			writeASCIIFold(&b, attr.Type)
			b.WriteByte('=')
			b.WriteString(EscapeDNValue(attr.Value))
		}
	}
	return b.String()
}

func writeASCIIFold(b *strings.Builder, s string) {
	for i := range len(s) {
		ch := s[i]
		if ch >= 'A' && ch <= 'Z' {
			ch += 'a' - 'A'
		}
		b.WriteByte(ch)
	}
}

// Active Directory extensible LDAP matching rule OIDs ([MS-ADTS] §3.1.1.3.4.4).
const (
	// MatchingRuleBitAnd is LDAP_MATCHING_RULE_BIT_AND.
	MatchingRuleBitAnd = "1.2.840.113556.1.4.803"
	// MatchingRuleBitOr is LDAP_MATCHING_RULE_BIT_OR.
	MatchingRuleBitOr = "1.2.840.113556.1.4.804"
	// MatchingRuleInChain is LDAP_MATCHING_RULE_IN_CHAIN.
	MatchingRuleInChain = "1.2.840.113556.1.4.1941"
)

// EscapeFilter escapes an assertion value for use in an RFC 4515 filter.
// It is not for escaping attribute names, DNs, or complete filters.
func EscapeFilter(value string) string { return ldapwire.EscapeFilter(value) }

// EscapeBinaryFilter hex-escapes every byte of raw as "\xx" for binary LDAP
// filter assertions (such as objectGUID and objectSid) in a single allocation.
func EscapeBinaryFilter(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	const (
		hexDigits        = "0123456789abcdef"
		escapedByteLen   = 3
		highNibbleShift  = 4
		lowNibbleBitMask = 0x0f
	)
	out := make([]byte, len(raw)*escapedByteLen)
	for i, b := range raw {
		dst := i * escapedByteLen
		out[dst] = '\\'
		out[dst+1] = hexDigits[b>>highNibbleShift]
		out[dst+2] = hexDigits[b&lowNibbleBitMask]
	}
	return string(out)
}

// ValidateFilter checks filter syntax using the search filter compiler.
// It does not check server schema, matching rules, or access permissions.
func ValidateFilter(filter string) error {
	if _, err := ldapwire.CompileFilter(filter); err != nil {
		return fmt.Errorf("validate ldap filter: %w", err)
	}
	return nil
}

// Common LDAP protocol result codes.
const (
	ResultTimeLimitExceeded            = ldapwire.LDAPResultTimeLimitExceeded
	ResultSizeLimitExceeded            = ldapwire.LDAPResultSizeLimitExceeded
	ResultReferral                     = ldapwire.LDAPResultReferral
	ResultUnavailableCriticalExtension = ldapwire.LDAPResultUnavailableCriticalExtension
	ResultNoSuchAttribute              = ldapwire.LDAPResultNoSuchAttribute
	ResultAttributeOrValueExists       = ldapwire.LDAPResultAttributeOrValueExists
	ResultNoSuchObject                 = ldapwire.LDAPResultNoSuchObject
	ResultInvalidDNSyntax              = ldapwire.LDAPResultInvalidDNSyntax
	ResultInvalidCredentials           = ldapwire.LDAPResultInvalidCredentials
	ResultInsufficientAccessRights     = ldapwire.LDAPResultInsufficientAccessRights
	ResultBusy                         = ldapwire.LDAPResultBusy
	ResultUnavailable                  = ldapwire.LDAPResultUnavailable
	ResultUnwillingToPerform           = ldapwire.LDAPResultUnwillingToPerform
	ResultEntryAlreadyExists           = ldapwire.LDAPResultEntryAlreadyExists
	ResultAssertionFailed              = ldapwire.LDAPResultAssertionFailed
)

// NewResultError constructs an LDAP protocol result error for testing or
// synthetic error paths without importing go-ldap directly. The returned error
// matches [ResultCode] and [IsResultCode] for protocol result codes.
func NewResultError(code uint16, err error) error {
	if err == nil {
		if msg, ok := ldapwire.LDAPResultCodeMap[code]; ok {
			err = errors.New(msg)
		} else {
			err = fmt.Errorf("ldap result code %d", code)
		}
	}
	return ldapwire.NewError(code, err) //nolint:wrapcheck // Preserve the LDAP result error identity.
}

// ResultCode returns the first LDAP result code in a wrapped or joined error,
// excluding local transport and filter-compiler errors.
func ResultCode(err error) (uint16, bool) { return findResultCode(err, nil) }

// IsResultCode reports whether any LDAP result code in err matches code.
func IsResultCode(err error, code uint16) bool {
	_, found := findResultCode(err, &code)
	return found
}

func findResultCode(err error, match *uint16) (uint16, bool) {
	for err != nil {
		switch cause := err.(type) { //nolint:errorlint // Walk the chain explicitly to match across all joined branches.
		case *ldapwire.Error:
			if cause == nil {
				return 0, false
			}
			code := cause.ResultCode
			if isProtocolResult(code) && (match == nil || *match == code) {
				return code, true
			}
		case interface{ Unwrap() []error }:
			return findJoinedResultCode(cause.Unwrap(), match)
		}
		err = errors.Unwrap(err)
	}
	return 0, false
}

func findJoinedResultCode(causes []error, match *uint16) (uint16, bool) {
	for _, cause := range causes {
		if code, found := findResultCode(cause, match); found {
			return code, true
		}
	}
	return 0, false
}

func isProtocolResult(code uint16) bool {
	return code > 0 && code <= ldapwire.LDAPResultOther ||
		code >= ldapwire.LDAPResultCanceled && code <= ldapwire.LDAPResultAuthorizationDenied ||
		code == ldapwire.LDAPResultSyncRefreshRequired
}
