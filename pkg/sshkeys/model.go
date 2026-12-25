// Package sshkeys owns bounded, public-only SSH key projections.
package sshkeys

import (
	"bytes"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
)

// Limits bound key projections, names and aliases, and individual key encodings.
const (
	MaxRecords      = 4096
	MaxBytes        = 512 << 10
	MaxName         = 1024
	MaxKeys         = 64
	MaxAliases      = 64
	MaxKeyBytes     = 16 << 10
	MaxTextBytes    = 24 << 10
	recordOverhead  = 64
	valueOverhead   = 32
	maxHostNameLen  = 253
	maxHostLabelLen = 63
)

// Validation distinguishes malformed projections from those that exceed a bound.
var (
	ErrInvalid  = errors.New("invalid SSH public key projection")
	ErrTooLarge = errors.New("SSH public key projection exceeds bounds")
)

// Record holds a user or host name, its aliases, and SSH wire-format public keys.
type Record struct {
	Name    string
	Aliases []string
	Keys    [][]byte
}

// AccountedBytes includes name, alias, and key lengths plus fixed overhead.
func (r Record) AccountedBytes() int {
	size := len(r.Name) + recordOverhead + valueOverhead
	for _, alias := range r.Aliases {
		size += len(alias) + valueOverhead
	}
	for _, key := range r.Keys {
		size += len(key) + valueOverhead
	}
	return size
}

// ValidName checks that a projection identifier is bounded UTF-8 without
// whitespace, control characters, or reserved separators.
func ValidName(name string) bool {
	return name != "" && len(name) <= MaxName && utf8.ValidString(name) && strings.TrimSpace(name) == name &&
		!strings.ContainsAny(name, "\\/@,") && !strings.ContainsFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) })
}

// ValidHost accepts unscoped IP addresses and host names whose labels meet
// the projection's length and character rules.
func ValidHost(name string) bool {
	if !ValidName(name) {
		return false
	}
	trimmed := strings.TrimSuffix(name, ".")
	if len(trimmed) == 0 || len(trimmed) > maxHostNameLen {
		return false
	}
	validLabels := true
	for rest := trimmed; ; {
		label, after, more := strings.Cut(rest, ".")
		if !validHostLabel(label) {
			validLabels = false
			break
		}
		if !more {
			break
		}
		rest = after
	}
	if validLabels {
		return true
	}
	address, err := netip.ParseAddr(name)
	return err == nil && address.Zone() == ""
}

func validHostLabel(label string) bool {
	if len(label) == 0 || len(label) > maxHostLabelLen || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := range len(label) {
		c := label[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// ValidateHosts applies Validate and requires host syntax for names and aliases.
func ValidateHosts(records []Record) ([]Record, error) {
	result, err := Validate(records)
	if err != nil {
		return nil, err
	}
	for _, record := range result {
		if !ValidHost(record.Name) {
			return nil, ErrInvalid
		}
		for _, alias := range record.Aliases {
			if !ValidHost(alias) {
				return nil, ErrInvalid
			}
		}
	}
	return result, nil
}

// Parse accepts one authorized-key public record without options. Stripping
// restrictions such as from= or command= would change authorization semantics.
func Parse(text string) ([]byte, error) {
	if len(text) > MaxTextBytes {
		return nil, ErrTooLarge
	}
	if text == "" || !utf8.ValidString(text) || strings.ContainsFunc(text, unicode.IsControl) {
		return nil, ErrInvalid
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(text))
	if err != nil || len(options) != 0 || len(rest) != 0 {
		return nil, ErrInvalid
	}
	data := key.Marshal()
	if len(data) > MaxKeyBytes {
		return nil, ErrTooLarge
	}
	return data, nil
}

// Validate returns a sorted projection with independent alias and key slices.
// It rejects overlapping names and aliases, duplicate keys within a record,
// and projections that exceed any limit.
func Validate(records []Record) ([]Record, error) {
	if len(records) > MaxRecords {
		return nil, ErrTooLarge
	}
	size := 0
	names := make(map[string]bool, len(records))
	result := make([]Record, 0, len(records))
	for _, record := range records {
		if len(record.Aliases) > MaxAliases || len(record.Keys) > MaxKeys {
			return nil, ErrTooLarge
		}
		if err := accountNames(record, names, &size); err != nil {
			return nil, err
		}
		item := Record{Name: record.Name, Aliases: slices.Clone(record.Aliases)}
		slices.SortFunc(item.Aliases, func(a, b string) int { return strings.Compare(ldapcache.EqualFoldKey(a), ldapcache.EqualFoldKey(b)) })
		keys, err := validatedKeys(record.Keys, &size)
		if err != nil {
			return nil, err
		}
		item.Keys = keys
		size += recordOverhead
		if size > MaxBytes {
			return nil, ErrTooLarge
		}
		slices.SortFunc(item.Keys, bytes.Compare)
		result = append(result, item)
	}
	slices.SortFunc(result, func(a, b Record) int {
		return strings.Compare(ldapcache.EqualFoldKey(a.Name), ldapcache.EqualFoldKey(b.Name))
	})
	return result, nil
}

func accountName(name string, names map[string]bool, size *int) error {
	key := ldapcache.EqualFoldKey(name)
	if !ValidName(name) || names[key] {
		return ErrInvalid
	}
	names[key] = true
	*size += len(name) + valueOverhead
	if *size > MaxBytes {
		return ErrTooLarge
	}
	return nil
}

func accountNames(record Record, names map[string]bool, size *int) error {
	if err := accountName(record.Name, names, size); err != nil {
		return err
	}
	for _, alias := range record.Aliases {
		if err := accountName(alias, names, size); err != nil {
			return err
		}
	}
	return nil
}

func validatedKeys(input [][]byte, size *int) ([][]byte, error) {
	keys := make([][]byte, 0, len(input))
	seen := make(map[string]bool, len(input))
	for _, data := range input {
		if len(data) > MaxKeyBytes {
			return nil, ErrTooLarge
		}
		key, err := ssh.ParsePublicKey(data)
		if err != nil || !bytes.Equal(key.Marshal(), data) || seen[string(data)] {
			return nil, ErrInvalid
		}
		seen[string(data)] = true
		*size += len(data) + valueOverhead
		if *size > MaxBytes {
			return nil, ErrTooLarge
		}
		keys = append(keys, bytes.Clone(data))
	}
	return keys, nil
}
