// Package subidranges validates detached, operator-provisioned subordinate IDs.
package subidranges

import (
	"cmp"
	"errors"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
)

// MaxRecords is the maximum number of subordinate ID records accepted.
const (
	MaxRecords          = directoryquery.MaxRecords
	MaxBytes            = directoryquery.MaxBytes
	MaxName             = 256
	recordOverheadBytes = 80
)

var (
	// ErrInvalid reports a malformed or overlapping subordinate ID inventory.
	ErrInvalid = errors.New("invalid provisioned subordinate ID inventory")
	// ErrTooLarge reports an inventory that exceeds the record or byte bound.
	ErrTooLarge = errors.New("subordinate ID inventory exceeds bound")
)

// ValidOwnerName reports whether name is a bounded, nonblank owner identifier.
func ValidOwnerName(name string) bool {
	return name != "" && len(name) <= MaxName && utf8.ValidString(name) &&
		!strings.ContainsFunc(name, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

// Range is a nonzero subordinate ID interval with an exclusive end.
type Range struct {
	Start uint32
	Count uint32
}

// Valid reports whether the range fits the frozen unsigned 32-bit containment policy.
func (r Range) Valid() bool {
	// Exclude root and the all-ones POSIX sentinel. The exclusive end must
	// also fit the genuine ILP32 plugin's unsigned-long containment check.
	return r.Start != 0 && r.Count != 0 && uint64(r.Start)+uint64(r.Count) <= uint64(^uint32(0))
}

// Record associates an LDAP owner with its UID and GID subordinate ranges.
type Record struct {
	OwnerDN string
	UID     Range
	GID     Range
}

// AccountedBytes estimates the bounded-memory cost of a record.
func (r Record) AccountedBytes() int { return len(r.OwnerDN) + recordOverheadBytes }

// Validate canonicalizes a complete nonoverlapping subordinate ID inventory.
func Validate(records []Record) ([]Record, error) {
	if len(records) > MaxRecords {
		return nil, ErrTooLarge
	}
	size := 0
	for _, record := range records {
		accounted := record.AccountedBytes()
		if accounted > MaxBytes-size {
			return nil, ErrTooLarge
		}
		size += accounted
	}
	result := make([]Record, 0, len(records))
	owners := make(map[string]bool, len(records))
	size = 0
	for _, record := range records {
		owner, err := canonicalOwner(record, owners)
		if err != nil {
			return nil, err
		}
		record.OwnerDN = owner
		accounted := record.AccountedBytes()
		if accounted > MaxBytes-size {
			return nil, ErrTooLarge
		}
		size += accounted
		result = append(result, record)
	}
	scratch := make([]Range, len(result))
	if rangesOverlap(result, true, scratch) || rangesOverlap(result, false, scratch) {
		return nil, ErrInvalid
	}
	slices.SortFunc(result, func(a, b Record) int { return strings.Compare(a.OwnerDN, b.OwnerDN) })
	return result, nil
}

func canonicalOwner(record Record, owners map[string]bool) (string, error) {
	if len(record.OwnerDN) > directoryquery.MaxDNBytes || !utf8.ValidString(record.OwnerDN) || strings.ContainsAny(record.OwnerDN, "\x00\r\n") || !record.UID.Valid() || !record.GID.Valid() {
		return "", ErrInvalid
	}
	dn, err := adldap.ParseDN(record.OwnerDN)
	if err != nil || len(dn.RDNs()) == 0 {
		return "", ErrInvalid
	}
	key := ldapcache.CanonicalSDKDNKey(dn)
	if owners[key] {
		return "", ErrInvalid
	}
	owners[key] = true
	owner := strings.Clone(dn.String())
	if len(owner) > directoryquery.MaxDNBytes {
		return "", ErrInvalid
	}
	return owner, nil
}

func rangesOverlap(records []Record, uid bool, ranges []Range) bool {
	for i, record := range records {
		ranges[i] = record.GID
		if uid {
			ranges[i] = record.UID
		}
	}
	slices.SortFunc(ranges, func(a, b Range) int { return cmp.Compare(a.Start, b.Start) })
	for i := 1; i < len(ranges); i++ {
		if uint64(ranges[i-1].Start)+uint64(ranges[i-1].Count) > uint64(ranges[i].Start) {
			return true
		}
	}
	return false
}
