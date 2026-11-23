// Package sudorules owns bounded sudo candidate policies, not authorization.
package sudorules

import (
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
)

// MaxRecords is the maximum number of sudo candidate rules accepted.
const (
	MaxRecords     = 4096
	MaxBytes       = 512 << 10
	MaxName        = 1024
	MaxValue       = 16 << 10
	MaxValues      = 256
	recordOverhead = 64
	valueOverhead  = 32
)

var (
	// ErrInvalid reports a malformed, conflicting, or unsupported sudo rule projection.
	ErrInvalid = errors.New("invalid sudo rule projection")
	// ErrTooLarge reports a sudo rule projection that exceeds its record or byte bound.
	ErrTooLarge = errors.New("sudo rule projection exceeds bounds")
	timeShape   = regexp.MustCompile(`^[0-9]{10}([0-9]{2}){0,2}([.,]0)?(Z|[+-][0-9]{4})$`)
)

// Attribute is one canonical sudo attribute and its ordered values.
type Attribute struct {
	Name   string
	Values []string
}

// Rule is a validated sudo candidate policy and its canonical attributes.
type Rule struct {
	Name       string
	Attributes []Attribute
}

// Values returns the values of the case-insensitively matched attribute.
func (r Rule) Values(name string) []string {
	for _, attr := range r.Attributes {
		if strings.EqualFold(attr.Name, name) {
			return attr.Values
		}
	}
	return nil
}

// AccountedBytes estimates the bounded-memory cost of a rule.
func (r Rule) AccountedBytes() int {
	size := recordOverhead + len(r.Name)
	for _, attr := range r.Attributes {
		size += len(attr.Name) + valueOverhead
		for _, value := range attr.Values {
			size += len(value) + valueOverhead
		}
	}
	return size
}

// ValidText reports whether text is nonblank, bounded, trimmed UTF-8 without controls.
func ValidText(text string, limit int) bool {
	return text != "" && len(text) <= limit && utf8.ValidString(text) && strings.TrimSpace(text) == text && !strings.ContainsFunc(text, unicode.IsControl)
}

const attributeCount = 11

func attributeNames() [attributeCount]string {
	return [...]string{"cn", "sudoUser", "sudoHost", "sudoCommand", "sudoRunAs", "sudoOption", "sudoRunAsUser", "sudoRunAsGroup", "sudoNotBefore", "sudoNotAfter", "sudoOrder"}
}

func canonicalAttribute(name string) string {
	for _, candidate := range attributeNames() {
		if strings.EqualFold(name, candidate) {
			return candidate
		}
	}
	return ""
}

func parseTime(text string) (time.Time, error) {
	if !timeShape.MatchString(text) {
		return time.Time{}, ErrInvalid
	}
	text = strings.ReplaceAll(strings.ReplaceAll(text, ".0", ""), ",0", "")
	if text[len(text)-1] != 'Z' {
		zone := text[len(text)-4:]
		hour, _ := strconv.Atoi(zone[:2])
		minute, _ := strconv.Atoi(zone[2:])
		if hour > 23 || minute > 59 {
			return time.Time{}, ErrInvalid
		}
	}
	for _, layout := range []string{"20060102150405Z0700", "200601021504Z0700", "2006010215Z0700"} {
		if value, err := time.Parse(layout, text); err == nil && value.UTC().Year() > 0 && value.UTC().Year() <= 9999 {
			return value.UTC(), nil
		}
	}
	return time.Time{}, ErrInvalid
}

func bound(values []string, earliest bool) (string, error) {
	var selected time.Time
	for i, value := range values {
		stamp, err := parseTime(value)
		if err != nil {
			return "", err
		}
		if i == 0 || earliest && stamp.Before(selected) || !earliest && stamp.After(selected) {
			selected = stamp
		}
	}
	return selected.Format("20060102150405Z"), nil
}

// Validate canonicalizes and bounds a complete sudo candidate projection.
func Validate(records []Rule) ([]Rule, error) {
	if len(records) > MaxRecords {
		return nil, ErrTooLarge
	}
	result := make([]Rule, 0, len(records))
	names := make(map[string]bool)
	total := 0
	for _, record := range records {
		if !ValidText(record.Name, MaxName) || names[ldapcache.EqualFoldKey(record.Name)] {
			return nil, ErrInvalid
		}
		names[ldapcache.EqualFoldKey(record.Name)] = true
		if len(record.Attributes) > attributeCount {
			return nil, ErrTooLarge
		}
		item := Rule{Name: strings.Clone(record.Name)}
		seen := make(map[string]bool)
		size := recordOverhead + len(record.Name)
		for _, attr := range record.Attributes {
			name := canonicalAttribute(attr.Name)
			if name == "" || seen[name] || len(attr.Values) == 0 {
				return nil, ErrInvalid
			}
			if len(attr.Values) > MaxValues {
				return nil, ErrTooLarge
			}
			seen[name] = true
			values := make([]string, 0, len(attr.Values))
			distinct := make(map[string]bool)
			size += len(name) + valueOverhead
			for _, value := range attr.Values {
				if len(value) > MaxValue {
					return nil, ErrTooLarge
				}
				if !ValidText(value, MaxValue) || distinct[value] {
					return nil, ErrInvalid
				}
				distinct[value] = true
				size += len(value) + valueOverhead
				if size > MaxBytes-total {
					return nil, ErrTooLarge
				}
				values = append(values, strings.Clone(value))
			}
			switch name {
			case "cn":
				if len(values) != 1 || values[0] != record.Name {
					return nil, ErrInvalid
				}
			case "sudoOrder":
				if len(values) != 1 {
					return nil, ErrInvalid
				}
				if _, err := strconv.ParseUint(values[0], 10, 32); err != nil || strings.HasPrefix(values[0], "+") {
					return nil, ErrInvalid
				}
			case "sudoNotBefore", "sudoNotAfter":
				value, err := bound(values, name == "sudoNotBefore")
				if err != nil {
					return nil, err
				}
				values = []string{value}
			}
			item.Attributes = append(item.Attributes, Attribute{Name: name, Values: values})
		}
		if !seen["cn"] {
			item.Attributes = append(item.Attributes, Attribute{Name: "cn", Values: []string{item.Name}})
		}
		if strings.EqualFold(item.Name, "defaults") {
			if len(item.Values("sudoOption")) == 0 || seen["sudoUser"] || seen["sudoHost"] || seen["sudoCommand"] || seen["sudoRunAs"] || seen["sudoRunAsUser"] || seen["sudoRunAsGroup"] {
				return nil, ErrInvalid
			}
		} else if len(item.Values("sudoUser")) == 0 || len(item.Values("sudoHost")) == 0 || len(item.Values("sudoCommand")) == 0 {
			return nil, ErrInvalid
		}
		before, after := item.Values("sudoNotBefore"), item.Values("sudoNotAfter")
		if len(before) > 0 && len(after) > 0 && before[0] > after[0] {
			return nil, ErrInvalid
		}
		total += item.AccountedBytes()
		if total > MaxBytes {
			return nil, ErrTooLarge
		}
		slices.SortFunc(item.Attributes, func(a, b Attribute) int { return strings.Compare(a.Name, b.Name) })
		result = append(result, item)
	}
	slices.SortFunc(result, func(a, b Rule) int {
		order := func(r Rule) uint64 {
			v := r.Values("sudoOrder")
			if len(v) == 0 {
				return 0
			}
			n, _ := strconv.ParseUint(v[0], 10, 32)
			return n
		}
		x, y := order(a), order(b)
		if x > y {
			return -1
		}
		if x < y {
			return 1
		}
		return strings.Compare(ldapcache.EqualFoldKey(a.Name), ldapcache.EqualFoldKey(b.Name))
	})
	return result, nil
}

// Candidates deliberately leaves group, netgroup, wildcard and negation
// decisions to sudo, whose SSSD consumer rechecks the complete sudoUser list.
func Candidates(records []Rule, names []string, uid uint32, defaults bool, now time.Time) []Rule {
	var result []Rule
	numeric := "#" + strconv.FormatUint(uint64(uid), 10)
	stamp := now.UTC().Format("20060102150405Z")
	for _, record := range records {
		if strings.EqualFold(record.Name, "defaults") != defaults {
			continue
		}
		before, after := record.Values("sudoNotBefore"), record.Values("sudoNotAfter")
		if len(before) > 0 && stamp < before[0] || len(after) > 0 && stamp > after[0] {
			continue
		}
		if defaults || slices.ContainsFunc(record.Values("sudoUser"), func(value string) bool {
			if value == "ALL" || value == numeric || strings.ContainsAny(value, "%+!*?[") {
				return true
			}
			return slices.ContainsFunc(names, func(name string) bool { return strings.EqualFold(value, name) })
		}) {
			result = append(result, record)
		}
	}
	return result
}
