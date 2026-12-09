package ldapcache

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/persist"
)

// domainForDNFast extracts the lowercase dot-joined DC labels from simple,
// unescaped ASCII RFC 4514 DNs without allocating intermediate DN structures.
// It returns ("", false) whenever dn contains escapes, quotes, multi-valued
// RDNs, hex values, non-ASCII bytes, or syntax that requires full parsing.
func domainForDNFast(dn string) (string, bool) {
	if dn == "" {
		return "", true
	}
	var stack [128]byte
	out := stack[:0]
	for rest := dn; ; {
		seg := rest
		comma := strings.IndexByte(rest, ',')
		if comma >= 0 {
			seg = rest[:comma]
		}
		dcValue, isDC, ok := parseSimpleRDN(seg)
		if !ok {
			return "", false
		}
		if isDC {
			out = appendLowerDCLabel(out, dcValue)
		}
		if comma < 0 {
			break
		}
		rest = rest[comma+1:]
	}
	if len(out) == 0 {
		return "", true
	}
	return string(out), true
}

func appendLowerDCLabel(dst []byte, label string) []byte {
	if len(dst) > 0 {
		dst = append(dst, '.')
	}
	for i := 0; i < len(label); i++ {
		dst = append(dst, lowerASCII(label[i]))
	}
	return dst
}

func parseSimpleRDN(seg string) (string, bool, bool) {
	seg = trimASCIISpace(seg)
	eq := strings.IndexByte(seg, '=')
	if eq <= 0 {
		return "", false, false
	}
	attrType := trimRightASCIISpace(seg[:eq])
	if !isSimpleAttrType(attrType) {
		return "", false, false
	}
	val := trimLeftASCIISpace(seg[eq+1:])
	if !isSimpleAttrValue(val) {
		return "", false, false
	}
	isDC := len(attrType) == 2 && lowerASCII(attrType[0]) == 'd' && lowerASCII(attrType[1]) == 'c'
	return val, isDC, true
}

func isSimpleAttrType(s string) bool {
	if s == "" {
		return false
	}
	first := s[0]
	if isASCIIAlpha(first) {
		for i := 1; i < len(s); i++ {
			c := s[i]
			if !isASCIIAlpha(c) && !isASCIIDigit(c) && c != '-' {
				return false
			}
		}
		return true
	}
	if !isASCIIDigit(first) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !isASCIIDigit(c) && c != '.' {
			return false
		}
	}
	return s[len(s)-1] != '.'
}

func isSimpleAttrValue(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c >= 0x7f {
			return false
		}
		switch c {
		case '\\', '"', '+', ';', '#', '<', '>', '=':
			return false
		}
	}
	return true
}

func trimASCIISpace(s string) string {
	return trimRightASCIISpace(trimLeftASCIISpace(s))
}

func trimLeftASCIISpace(s string) string {
	i := 0
	for i < len(s) && s[i] == ' ' {
		i++
	}
	return s[i:]
}

func trimRightASCIISpace(s string) string {
	end := len(s)
	for end > 0 && s[end-1] == ' ' {
		end--
	}
	return s[:end]
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isASCIIDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func lowerASCII(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

func domainForDNSlow(dn string) string {
	parsed, err := ldap.ParseDN(dn)
	if err != nil {
		return ""
	}
	var labels []string
	for _, rdn := range parsed.RDNs {
		for _, attr := range rdn.Attributes {
			if strings.EqualFold(attr.Type, "dc") {
				labels = append(labels, strings.ToLower(attr.Value))
			}
		}
	}
	return strings.Join(labels, ".")
}

func equalKeyForDN(key, domain, trimmedDN string) bool {
	if trimmedDN == "" {
		return false
	}
	prefixLen := len(ldapObjectPrefix) + len(domain) + 1
	if len(key) < prefixLen || !strings.HasPrefix(key, ldapObjectPrefix) {
		return false
	}
	rest := key[len(ldapObjectPrefix):]
	if !strings.HasPrefix(rest, domain) || rest[len(domain)] != ':' {
		return false
	}
	dnPart := rest[len(domain)+1:]
	if len(dnPart) == len(trimmedDN) && isASCII(trimmedDN) {
		for i := 0; i < len(trimmedDN); i++ {
			if dnPart[i] != lowerASCII(trimmedDN[i]) {
				return false
			}
		}
		return true
	}
	return dnPart == strings.ToLower(trimmedDN)
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// IdentityRecord is a narrow typed projection of ObjectRecord decoded during
// cold identity-candidate rebuilds to avoid materializing per-DC variants and
// DC-observation maps.
type IdentityRecord struct {
	Version         int                  `cbor:"1,keyasint"`
	DN              string               `cbor:"2,keyasint"`
	UpdatedAt       time.Time            `cbor:"3,keyasint"`
	ExpiresAt       time.Time            `cbor:"4,keyasint"`
	AttributeExpiry map[string]time.Time `cbor:"5,keyasint,omitempty"`
	Attributes      map[string][]string  `cbor:"6,keyasint,omitempty"`
}

// IterateDomainIdentityRecordsContext scans the domain key prefix and decodes
// only the fields required for identity candidate indexing.
func (s *State) IterateDomainIdentityRecordsContext(
	ctx context.Context,
	store *persist.Store,
	domain string,
	onRecord func(IdentityRecord) error,
) error {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" {
		return errors.New("LDAP cache domain is empty")
	}
	if contextErr := ctx.Err(); contextErr != nil {
		return fmt.Errorf("scan LDAP identity objects: %w", contextErr)
	}
	if store == nil {
		s.debugf("iterate identity skipped reason=no-store")
		return nil
	}
	prefix := ldapObjectPrefix + domain + ":"
	policy := s.CurrentPolicy()
	var callbackErr error
	var scratch IdentityRecord
	newRecord := func() any {
		scratch = IdentityRecord{}
		return &scratch
	}
	err := store.IterateCBORPrefixContext(ctx, prefix, newRecord, func(key string, value any) error {
		rec, ok := value.(*IdentityRecord)
		if !ok || rec == nil {
			return persist.ErrCorrupt
		}
		visit, err := s.prepareIdentityRecord(rec, key, domain, policy)
		if err != nil || !visit {
			return err
		}
		callbackErr = onRecord(*rec)
		return callbackErr
	})
	store.ReportFailure(persist.LDAPObject, persist.Iterate, err)
	if callbackErr != nil {
		return callbackErr
	}
	if err != nil {
		return fmt.Errorf("iterate LDAP identity cache: %w", err)
	}
	return nil
}

func (s *State) prepareIdentityRecord(rec *IdentityRecord, key, domain string, policy Policy) (bool, error) {
	now := time.Now()
	trimmedDN := strings.TrimSpace(rec.DN)
	recordDomain := DomainForDN(trimmedDN)
	if !equalKeyForDN(key, recordDomain, trimmedDN) || !validIdentityRecordMetadata(*rec, now, policy.TTL) {
		return false, persist.ErrCorrupt
	}
	if !freshIdentityRecord(*rec, now, policy.TTL) {
		return false, nil
	}
	pruneIdentityAttributes(rec, now)
	if trimmedDN != rec.DN {
		recordDomain = DomainForDN(rec.DN)
	}
	return strings.EqualFold(recordDomain, domain), nil
}

func validIdentityRecordMetadata(record IdentityRecord, now time.Time, ttl time.Duration) bool {
	if record.Version == 2 && (record.UpdatedAt.IsZero() || record.UpdatedAt.After(now) ||
		record.ExpiresAt.IsZero() || !record.ExpiresAt.After(record.UpdatedAt) ||
		record.ExpiresAt.After(record.UpdatedAt.Add(ttl))) {
		return false
	}
	for _, expiry := range record.AttributeExpiry {
		if expiry.After(record.ExpiresAt) {
			return false
		}
	}
	return true
}

func freshIdentityRecord(record IdentityRecord, now time.Time, ttl time.Duration) bool {
	return record.Version == 2 && !record.UpdatedAt.IsZero() && !record.UpdatedAt.After(now) &&
		record.ExpiresAt.After(now) && record.ExpiresAt.After(record.UpdatedAt) &&
		!record.ExpiresAt.After(record.UpdatedAt.Add(ttl))
}

func pruneIdentityAttributes(record *IdentityRecord, now time.Time) {
	for name := range record.Attributes {
		expiry := record.AttributeExpiry[name]
		if expiry.IsZero() || expiry.After(record.ExpiresAt) || !now.Before(expiry) {
			delete(record.Attributes, name)
			delete(record.AttributeExpiry, name)
		}
	}
}
