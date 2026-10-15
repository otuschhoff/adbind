// Package netgroup implements an opt-in RFC2307 read model on a protected AD
// source. It never interprets triples as an authentication decision.
package netgroup

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
)

const (
	MaxDefinitions = 4096
	MaxTriples     = 4096
	MaxBytes       = 512 << 10
	MaxDepth       = 32
	MaxNameBytes   = 1024
	PageSize       = 128
)

var (
	ErrNotFound = errors.New("netgroup is authoritatively absent")
	ErrTooLarge = errors.New("netgroup exceeds its capacity policy")
	ErrUnstable = errors.New("netgroup directory changed during consecutive scans")
)

type Triple struct {
	Host, User, Domain string
}

type Definition struct {
	Name    string
	Triples []Triple
	Members []string
}

func ValidName(name string) bool {
	if name == "" || len(name) > MaxNameBytes {
		return false
	}
	for _, c := range []byte(name) {
		if c <= ' ' || c >= 127 || strings.ContainsRune(",()\\/@", rune(c)) {
			return false
		}
	}
	return true
}

func invalid(attribute string) error {
	return &ldapattr.MappingError{Attribute: attribute, Kind: ldapattr.ErrInvalidMapping}
}

func validField(field string) bool {
	if len(field) > MaxNameBytes {
		return false
	}
	for _, c := range []byte(field) {
		if c <= ' ' || c >= 127 || strings.ContainsRune(",()", rune(c)) {
			return false
		}
	}
	return true
}

// ParseTriple preserves empty wildcard fields and literal "-" and "*" fields.
func ParseTriple(value string) (Triple, error) {
	if len(value) < 4 || len(value) > 3*MaxNameBytes+4 || value[0] != '(' || value[len(value)-1] != ')' {
		return Triple{}, invalid("nisNetgroupTriple")
	}
	fields := strings.Split(value[1:len(value)-1], ",")
	if len(fields) != 3 {
		return Triple{}, invalid("nisNetgroupTriple")
	}
	for index, field := range fields {
		fields[index] = strings.Trim(field, " \t")
		if !validField(fields[index]) {
			return Triple{}, invalid("nisNetgroupTriple")
		}
	}
	return Triple{fields[0], fields[1], fields[2]}, nil
}

func ValidateBase(baseDN, domain string) error {
	base, err := ldap.ParseDN(baseDN)
	if err != nil || len(base.RDNs) == 0 || len(baseDN) > 4096 || strings.ContainsAny(baseDN, "\x00\r\n") {
		return errors.New("netgroup base_dn must be an explicit bounded LDAP DN")
	}
	var parts []string
	for _, label := range strings.Split(strings.TrimSuffix(strings.TrimSpace(domain), "."), ".") {
		if label == "" {
			return errors.New("netgroup provider requires a DNS domain")
		}
		parts = append(parts, "DC="+ldap.EscapeDN(label))
	}
	root, err := ldap.ParseDN(strings.Join(parts, ","))
	if err != nil || !root.EqualFold(base) && !root.AncestorOfFold(base) ||
		!strings.EqualFold(ldapcache.DomainForDN(baseDN), strings.TrimSuffix(strings.TrimSpace(domain), ".")) {
		return errors.New("netgroup base_dn must belong to the configured AD domain")
	}
	return nil
}

// Resolve validates the complete graph, then flattens the requested closure.
// A missing nested reference or cycle cannot become a successful partial set.
func Resolve(definitions []Definition, name string) ([]Triple, error) {
	if !ValidName(name) {
		return nil, invalid("netgroup name")
	}
	if len(definitions) > MaxDefinitions {
		return nil, ErrTooLarge
	}
	index := make(map[string]Definition, len(definitions))
	bytes := 0
	for _, definition := range definitions {
		if !ValidName(definition.Name) {
			return nil, invalid("cn")
		}
		key := strings.ToLower(definition.Name)
		if _, duplicate := index[key]; duplicate {
			return nil, invalid("duplicate netgroup cn")
		}
		bytes += len(definition.Name) + 128
		for _, triple := range definition.Triples {
			for _, field := range []string{triple.Host, triple.User, triple.Domain} {
				if !validField(field) {
					return nil, invalid("nisNetgroupTriple")
				}
				bytes += len(field)
			}
			bytes += 64
			if bytes > MaxBytes {
				return nil, ErrTooLarge
			}
		}
		for _, member := range definition.Members {
			if !ValidName(member) {
				return nil, invalid("memberNisNetgroup")
			}
			bytes += len(member) + 32
			if bytes > MaxBytes {
				return nil, ErrTooLarge
			}
		}
		if bytes > MaxBytes {
			return nil, ErrTooLarge
		}
		index[key] = definition
	}
	states := make(map[string]uint8, len(index))
	depths := make(map[string]int, len(index))
	var validate func(string, int) (int, error)
	validate = func(key string, level int) (int, error) {
		if level >= MaxDepth {
			return 0, ErrTooLarge
		}
		definition, ok := index[key]
		if !ok {
			return 0, invalid("missing memberNisNetgroup")
		}
		if states[key] == 1 {
			return 0, invalid("cyclic memberNisNetgroup")
		}
		if states[key] == 2 {
			return depths[key], nil
		}
		states[key] = 1
		depth := 1
		for _, member := range definition.Members {
			nested, err := validate(strings.ToLower(member), level+1)
			if err != nil {
				return 0, err
			}
			if nested >= MaxDepth {
				return 0, ErrTooLarge
			}
			depth = max(depth, nested+1)
		}
		states[key], depths[key] = 2, depth
		return depth, nil
	}
	for key := range index {
		if _, err := validate(key, 0); err != nil {
			return nil, err
		}
	}
	key := strings.ToLower(name)
	if _, exists := index[key]; !exists {
		return nil, ErrNotFound
	}
	seenGroups, seenTriples := map[string]bool{}, map[Triple]bool{}
	var result []Triple
	var flatten func(string) error
	flatten = func(key string) error {
		if seenGroups[key] {
			return nil
		}
		seenGroups[key] = true
		definition := index[key]
		for _, triple := range definition.Triples {
			if !seenTriples[triple] {
				if len(result) >= MaxTriples {
					return ErrTooLarge
				}
				seenTriples[triple] = true
				result = append(result, triple)
			}
		}
		for _, member := range definition.Members {
			if err := flatten(strings.ToLower(member)); err != nil {
				return err
			}
		}
		return nil
	}
	if err := flatten(key); err != nil {
		return nil, err
	}
	slices.SortFunc(result, func(a, b Triple) int {
		if n := strings.Compare(a.Host, b.Host); n != 0 {
			return n
		}
		if n := strings.Compare(a.User, b.User); n != 0 {
			return n
		}
		return strings.Compare(a.Domain, b.Domain)
	})
	return result, nil
}

func sourceError(err error) error {
	return fmt.Errorf("complete RFC2307 netgroup source: %w", err)
}
