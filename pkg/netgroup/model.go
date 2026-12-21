// Package netgroup implements an opt-in RFC2307 read model on a protected AD
// source. It never interprets triples as an authentication decision.
package netgroup

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

// MaxDefinitions is the maximum complete definition census accepted by the resolver.
const (
	MaxDefinitions = directoryquery.MaxRecords
	MaxTriples     = 4096
	MaxBytes       = directoryquery.MaxBytes
	MaxDepth       = 32
	MaxNameBytes   = 1024
	PageSize       = directoryquery.PageSize

	definitionOverheadBytes       = 128
	tripleOverheadBytes           = 64
	memberOverheadBytes           = 32
	visitInProgress         uint8 = 1
	visitDone               uint8 = 2
)

var (
	// ErrNotFound reports authoritative absence of the requested definition.
	ErrNotFound = errors.New("netgroup is authoritatively absent")
	// ErrTooLarge reports a netgroup projection or closure that exceeds capacity.
	ErrTooLarge = errors.New("netgroup exceeds its capacity policy")
	// ErrUnstable reports that the protected netgroup source changed during its census.
	ErrUnstable = directoryquery.ErrUnstable
)

// Triple represents one RFC 2307 host, user, and domain tuple.
type Triple struct {
	Host, User, Domain string
}

func compareTriple(a, b Triple) int {
	if n := strings.Compare(a.Host, b.Host); n != 0 {
		return n
	}
	if n := strings.Compare(a.User, b.User); n != 0 {
		return n
	}
	return strings.Compare(a.Domain, b.Domain)
}

// Definition contains a netgroup's direct triples and nested member names.
type Definition struct {
	Name    string
	Triples []Triple
	Members []string
}

// ValidName reports whether name fits the netgroup wire and capacity policy.
func ValidName(name string) bool {
	if name == "" || len(name) > MaxNameBytes {
		return false
	}
	for i := range len(name) {
		c := name[i]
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
	for i := range len(field) {
		c := field[i]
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
	inner := value[1 : len(value)-1]
	host, rest, ok := strings.Cut(inner, ",")
	if !ok {
		return Triple{}, invalid("nisNetgroupTriple")
	}
	user, domain, ok := strings.Cut(rest, ",")
	if !ok || strings.ContainsRune(domain, ',') {
		return Triple{}, invalid("nisNetgroupTriple")
	}
	host = strings.Trim(host, " \t")
	user = strings.Trim(user, " \t")
	domain = strings.Trim(domain, " \t")
	if !validField(host) || !validField(user) || !validField(domain) {
		return Triple{}, invalid("nisNetgroupTriple")
	}
	return Triple{Host: host, User: user, Domain: domain}, nil
}

// ValidateBase verifies that baseDN belongs to the explicit domain search authority.
func ValidateBase(baseDN, domain string) error {
	if err := directoryquery.ValidateBase(baseDN, domain); err != nil {
		return fmt.Errorf("validate netgroup search base: %w", err)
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
	index, err := indexDefinitions(definitions)
	if err != nil {
		return nil, err
	}
	if err := validateGraph(index); err != nil {
		return nil, err
	}
	key := strings.ToLower(name)
	if _, exists := index[key]; !exists {
		return nil, ErrNotFound
	}
	closure := groupClosure{
		index: index, seenGroups: make(map[string]bool), seenTriples: make(map[Triple]bool),
	}
	if err := closure.flatten(key); err != nil {
		return nil, err
	}
	slices.SortFunc(closure.triples, compareTriple)
	return closure.triples, nil
}

func indexDefinitions(definitions []Definition) (map[string]Definition, error) {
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
		if err := accountDefinition(definition, &bytes); err != nil {
			return nil, err
		}
		index[key] = definition
	}
	return index, nil
}

func accountDefinition(definition Definition, bytes *int) error {
	*bytes += len(definition.Name) + definitionOverheadBytes
	for _, triple := range definition.Triples {
		if !validField(triple.Host) || !validField(triple.User) || !validField(triple.Domain) {
			return invalid("nisNetgroupTriple")
		}
		*bytes += len(triple.Host) + len(triple.User) + len(triple.Domain) + tripleOverheadBytes
		if *bytes > MaxBytes {
			return ErrTooLarge
		}
	}
	for _, member := range definition.Members {
		if !ValidName(member) {
			return invalid("memberNisNetgroup")
		}
		*bytes += len(member) + memberOverheadBytes
		if *bytes > MaxBytes {
			return ErrTooLarge
		}
	}
	if *bytes > MaxBytes {
		return ErrTooLarge
	}
	return nil
}

type graphValidation struct {
	index  map[string]Definition
	states map[string]uint8
	depths map[string]int
}

func validateGraph(index map[string]Definition) error {
	graph := graphValidation{
		index: index, states: make(map[string]uint8, len(index)), depths: make(map[string]int, len(index)),
	}
	for key := range index {
		if _, err := graph.validate(key, 0); err != nil {
			return err
		}
	}
	return nil
}

func (g *graphValidation) validate(key string, level int) (int, error) {
	if level >= MaxDepth {
		return 0, ErrTooLarge
	}
	definition, ok := g.index[key]
	if !ok {
		return 0, invalid("missing memberNisNetgroup")
	}
	switch g.states[key] {
	case visitInProgress:
		return 0, invalid("cyclic memberNisNetgroup")
	case visitDone:
		return g.depths[key], nil
	}
	g.states[key] = visitInProgress
	depth := 1
	for _, member := range definition.Members {
		nested, err := g.validate(strings.ToLower(member), level+1)
		if err != nil {
			return 0, err
		}
		if nested >= MaxDepth {
			return 0, ErrTooLarge
		}
		depth = max(depth, nested+1)
	}
	g.states[key], g.depths[key] = visitDone, depth
	return depth, nil
}

type groupClosure struct {
	index       map[string]Definition
	seenGroups  map[string]bool
	seenTriples map[Triple]bool
	triples     []Triple
}

func (c *groupClosure) flatten(key string) error {
	if c.seenGroups[key] {
		return nil
	}
	c.seenGroups[key] = true
	definition := c.index[key]
	for _, triple := range definition.Triples {
		if c.seenTriples[triple] {
			continue
		}
		if len(c.triples) >= MaxTriples {
			return ErrTooLarge
		}
		c.seenTriples[triple] = true
		c.triples = append(c.triples, triple)
	}
	for _, member := range definition.Members {
		if err := c.flatten(strings.ToLower(member)); err != nil {
			return err
		}
	}
	return nil
}

func sourceError(err error) error {
	return fmt.Errorf("complete RFC2307 netgroup source: %w", err)
}
