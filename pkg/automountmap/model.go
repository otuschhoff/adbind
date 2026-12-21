// Package automountmap owns detached read-only Sun map projections.
package automountmap

import (
	"errors"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxObjects bounds the combined number of maps and entries in a projection.
	MaxObjects = 4096
	// MaxBytes bounds the text bytes plus 64 accounting bytes per map and entry.
	MaxBytes = 512 << 10
	// MaxName is the maximum map name length in bytes.
	MaxName = 255
	// MaxKey is the maximum entry key length in bytes.
	MaxKey = 4096
	// MaxValue is the maximum entry information length in bytes.
	MaxValue = 64 << 10

	accountingOverheadBytes = 64
)

var (
	// ErrInvalid indicates malformed map data or disallowed duplicate keys.
	ErrInvalid = errors.New("invalid automount map projection")
	// ErrTooLarge indicates a projection exceeded its object or byte budget,
	// or an entry exceeded its information length limit.
	ErrTooLarge = errors.New("automount map exceeds query snapshot bounds")
)

type (
	// Entry holds a lookup key and its raw Sun automount information.
	Entry struct{ Key, Information string }
	// Map groups raw entries under an automount map name.
	Map struct {
		Name    string
		Entries []Entry
	}
)

// ValidText accepts nonblank UTF-8 within the byte limit. Control characters
// are rejected, except horizontal tabs when tabs is true.
func ValidText(value string, limit int, tabs bool) bool {
	return value != "" && len(value) <= limit && utf8.ValidString(value) &&
		strings.TrimSpace(value) != "" && !strings.ContainsFunc(value, func(r rune) bool {
		return unicode.IsControl(r) && (!tabs || r != '\t')
	})
}

// ValidateInformation checks a single raw Sun record, not a shell command or
// a compiled mount. Includes, wildcards and substitutions remain client-owned.
func ValidateInformation(value string) error {
	if len(value) > MaxValue {
		return ErrTooLarge
	}
	if !ValidText(value, MaxValue, true) {
		return ErrInvalid
	}
	var quote byte
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case '\\':
			i++
			if i == len(value) {
				return ErrInvalid
			}
		case '\'', '"':
			switch quote {
			case 0:
				quote = value[i]
			case value[i]:
				quote = 0
			}
		}
	}
	if quote != 0 || strings.HasPrefix(strings.TrimSpace(value), "#") {
		return ErrInvalid
	}
	return nil
}

// Validate detaches, sorts and rejects ambiguous keys. Repeated /- master-map
// records remain distinct for iteration; exact lookup must reject ambiguity.
func Validate(maps []Map) ([]Map, error) {
	if len(maps) > MaxObjects {
		return nil, ErrTooLarge
	}
	size, objects := 0, len(maps)
	seen := make(map[string]bool, len(maps))
	result := make([]Map, 0, len(maps))
	for _, m := range maps {
		if !validMapName(m.Name) || seen[m.Name] {
			return nil, ErrInvalid
		}
		seen[m.Name] = true
		if len(m.Entries) > MaxObjects-objects {
			return nil, ErrTooLarge
		}
		objects += len(m.Entries)
		entries, nextSize, err := validateEntries(m.Entries, size+len(m.Name)+accountingOverheadBytes)
		if err != nil {
			return nil, err
		}
		size = nextSize
		result = append(result, Map{Name: strings.Clone(m.Name), Entries: entries})
	}
	slices.SortFunc(result, func(a, b Map) int { return strings.Compare(a.Name, b.Name) })
	return result, nil
}

func validMapName(name string) bool {
	return ValidText(name, MaxName, false) && strings.TrimSpace(name) == name && !strings.ContainsAny(name, "/\\@,")
}

func validateEntries(entries []Entry, size int) ([]Entry, int, error) {
	result := make([]Entry, 0, len(entries))
	keys := make(map[string]bool, len(entries))
	for _, entry := range entries {
		if !ValidText(entry.Key, MaxKey, false) || keys[entry.Key] && entry.Key != "/-" {
			return nil, 0, ErrInvalid
		}
		if err := ValidateInformation(entry.Information); err != nil {
			return nil, 0, err
		}
		size += len(entry.Key) + len(entry.Information) + accountingOverheadBytes
		if size > MaxBytes {
			return nil, 0, ErrTooLarge
		}
		keys[entry.Key] = true
		result = append(result, Entry{Key: strings.Clone(entry.Key), Information: strings.Clone(entry.Information)})
	}
	// Empty maps still consume budget through their names and overhead.
	if size > MaxBytes {
		return nil, 0, ErrTooLarge
	}
	slices.SortFunc(result, func(a, b Entry) int {
		if n := strings.Compare(a.Key, b.Key); n != 0 {
			return n
		}
		return strings.Compare(a.Information, b.Information)
	})
	return result, size, nil
}
