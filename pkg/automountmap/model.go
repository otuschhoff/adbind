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
	MaxObjects = 4096
	MaxBytes   = 512 << 10
	MaxName    = 255
	MaxKey     = 4096
	MaxValue   = 64 << 10
)

var (
	ErrInvalid  = errors.New("invalid automount map projection")
	ErrTooLarge = errors.New("automount map exceeds query snapshot bounds")
)

type (
	Entry struct{ Key, Information string }
	Map   struct {
		Name    string
		Entries []Entry
	}
)

func ValidText(value string, limit int, tabs bool) bool {
	return value != "" && len(value) <= limit && utf8.ValidString(value) &&
		strings.TrimSpace(value) != "" && !strings.ContainsFunc(value, func(r rune) bool {
		return unicode.IsControl(r) && !(tabs && r == '\t')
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
			if quote == 0 {
				quote = value[i]
			} else if quote == value[i] {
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
		if !ValidText(m.Name, MaxName, false) || strings.TrimSpace(m.Name) != m.Name || strings.ContainsAny(m.Name, "/\\@,") || seen[m.Name] {
			return nil, ErrInvalid
		}
		seen[m.Name] = true
		if len(m.Entries) > MaxObjects-objects {
			return nil, ErrTooLarge
		}
		objects += len(m.Entries)
		size += len(m.Name) + 64
		copyMap := Map{Name: strings.Clone(m.Name), Entries: make([]Entry, 0, len(m.Entries))}
		keys := make(map[string]bool, len(m.Entries))
		for _, entry := range m.Entries {
			if !ValidText(entry.Key, MaxKey, false) || keys[entry.Key] && entry.Key != "/-" {
				return nil, ErrInvalid
			}
			if err := ValidateInformation(entry.Information); err != nil {
				return nil, err
			}
			size += len(entry.Key) + len(entry.Information) + 64
			if size > MaxBytes {
				return nil, ErrTooLarge
			}
			keys[entry.Key] = true
			copyMap.Entries = append(copyMap.Entries, Entry{strings.Clone(entry.Key), strings.Clone(entry.Information)})
		}
		if size > MaxBytes {
			return nil, ErrTooLarge
		}
		slices.SortFunc(copyMap.Entries, func(a, b Entry) int {
			if n := strings.Compare(a.Key, b.Key); n != 0 {
				return n
			}
			return strings.Compare(a.Information, b.Information)
		})
		result = append(result, copyMap)
	}
	slices.SortFunc(result, func(a, b Map) int { return strings.Compare(a.Name, b.Name) })
	return result, nil
}
