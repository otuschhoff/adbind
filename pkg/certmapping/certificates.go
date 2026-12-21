// Package certmapping validates explicit, read-only certificate ownership maps.
package certmapping

import (
	"bytes"
	"crypto/x509"
	"errors"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
)

// Limits bound certificate values, ownership records, and lookup results.
const (
	MaxDER          = 7680
	MaxCertificates = 16
	MaxRecords      = directoryquery.MaxRecords
	MaxBytes        = directoryquery.MaxBytes
	MaxName         = 1024
	MaxMatches      = 256

	recordOverheadBytes      = 80
	certificateOverheadBytes = 24
)

// Validation distinguishes malformed mappings from projections that exceed a bound.
var (
	ErrInvalid  = errors.New("invalid explicit certificate mapping")
	ErrTooLarge = errors.New("certificate mapping exceeds bound")
)

// ValidateDER checks representation only, not trust or authentication validity.
func ValidateDER(der []byte) error {
	if len(der) > MaxDER {
		return ErrTooLarge
	}
	if len(der) == 0 {
		return ErrInvalid
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil || !bytes.Equal(certificate.Raw, der) {
		return ErrInvalid
	}
	return nil
}

// Record associates an account and its directory DN with explicit DER certificates.
type Record struct {
	Name         string
	OwnerDN      string
	Certificates [][]byte
}

// AccountedBytes includes the name, DN, certificate payloads, and fixed overhead.
func (r Record) AccountedBytes() int {
	size := len(r.Name) + len(r.OwnerDN) + recordOverheadBytes
	for _, der := range r.Certificates {
		size += len(der) + certificateOverheadBytes
	}
	return size
}

// Validate rejects malformed or duplicate ownership records and returns a
// detached projection sorted by DN. It does not establish certificate trust.
func Validate(records []Record) ([]Record, error) {
	if len(records) > MaxRecords {
		return nil, ErrTooLarge
	}
	size := 0
	for _, record := range records {
		if len(record.Certificates) > MaxCertificates {
			return nil, ErrTooLarge
		}
		accounted := record.AccountedBytes()
		if accounted > MaxBytes-size {
			return nil, ErrTooLarge
		}
		size += accounted
	}
	result := make([]Record, 0, len(records))
	owners := make(map[string]bool, len(records))
	names := make(map[string]bool, len(records))
	size = 0
	for _, record := range records {
		projected, err := projectRecord(record, owners, names)
		if err != nil {
			return nil, err
		}
		accounted := projected.AccountedBytes()
		if accounted > MaxBytes-size {
			return nil, ErrTooLarge
		}
		size += accounted
		slices.SortFunc(projected.Certificates, bytes.Compare)
		result = append(result, projected)
	}
	slices.SortFunc(result, func(a, b Record) int { return strings.Compare(a.OwnerDN, b.OwnerDN) })
	return result, nil
}

func projectRecord(record Record, owners, names map[string]bool) (Record, error) {
	if record.Name == "" || len(record.Name) > MaxName || !utf8.ValidString(record.Name) ||
		strings.TrimSpace(record.Name) != record.Name || strings.ContainsAny(record.Name, "\\/@,") || strings.ContainsFunc(record.Name, unicode.IsControl) ||
		len(record.OwnerDN) > directoryquery.MaxDNBytes || !utf8.ValidString(record.OwnerDN) || strings.ContainsAny(record.OwnerDN, "\x00\r\n") || len(record.Certificates) == 0 {
		return Record{}, ErrInvalid
	}
	dn, err := adldap.ParseDN(record.OwnerDN)
	if err != nil || len(dn.RDNs()) == 0 {
		return Record{}, ErrInvalid
	}
	key := ldapcache.CanonicalSDKDNKey(dn)
	name := ldapcache.EqualFoldKey(ldapcache.DomainForDN(record.OwnerDN)) + "\x00" + ldapcache.EqualFoldKey(record.Name)
	if owners[key] || names[name] {
		return Record{}, ErrInvalid
	}
	owners[key], names[name] = true, true
	projected := Record{
		Name:         strings.Clone(record.Name),
		OwnerDN:      strings.Clone(dn.String()),
		Certificates: make([][]byte, 0, len(record.Certificates)),
	}
	if len(projected.OwnerDN) > directoryquery.MaxDNBytes {
		return Record{}, ErrInvalid
	}
	for _, der := range record.Certificates {
		if err := ValidateDER(der); err != nil {
			return Record{}, err
		}
		if slices.ContainsFunc(projected.Certificates, func(existing []byte) bool { return bytes.Equal(existing, der) }) {
			return Record{}, ErrInvalid
		}
		projected.Certificates = append(projected.Certificates, bytes.Clone(der))
	}
	return projected, nil
}
