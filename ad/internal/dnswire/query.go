package dnswire

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

var (
	// ErrInvalidOptions identifies invalid DNS query options.
	ErrInvalidOptions = errors.New("invalid DNS options")

	// ErrNamespaceScope reports a question or alias outside the configured AD namespace.
	ErrNamespaceScope = errors.New("DNS question or alias is outside the configured AD namespace")
)

// Question validates the query type and builds a lowercase, fully qualified IN question.
func Question(name string, kind dnsmessage.Type) (dnsmessage.Question, error) {
	if !supportedQueryType(kind) {
		return dnsmessage.Question{}, fmt.Errorf("%w: unsupported query type", ErrInvalidOptions)
	}
	if name == "" {
		return dnsmessage.Question{}, fmt.Errorf("%w: empty query name", ErrInvalidOptions)
	}
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	const maxDNSQueryNameLen = 254
	if len(name) > maxDNSQueryNameLen {
		return dnsmessage.Question{}, fmt.Errorf("%w: oversized query name", ErrInvalidOptions)
	}
	if err := validateQueryLabels(name); err != nil {
		return dnsmessage.Question{}, err
	}
	normalized, err := dnsmessage.NewName(strings.ToLower(name))
	if err != nil {
		return dnsmessage.Question{}, errors.Join(ErrInvalidOptions, err)
	}
	return dnsmessage.Question{Name: normalized, Type: kind, Class: dnsmessage.ClassINET}, nil
}

func supportedQueryType(kind dnsmessage.Type) bool {
	switch kind {
	case dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeSRV, dnsmessage.TypeMX,
		dnsmessage.TypeTXT, dnsmessage.TypeNS, dnsmessage.TypeSOA, dnsmessage.TypePTR, dnsmessage.TypeCNAME:
		return true
	case dnsmessage.TypeOPT, dnsmessage.TypeSVCB, dnsmessage.TypeHTTPS, dnsmessage.TypeWKS,
		dnsmessage.TypeHINFO, dnsmessage.TypeMINFO, dnsmessage.TypeAXFR, dnsmessage.TypeALL:
		return false
	}
	// Unassigned and private-use types are not supported either.
	return false
}

func validateQueryLabels(name string) error {
	if name == "." {
		return nil
	}
	for label := range strings.SplitSeq(strings.TrimSuffix(name, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("%w: invalid query label", ErrInvalidOptions)
		}
		for _, value := range label {
			switch {
			case value >= 'a' && value <= 'z', value >= 'A' && value <= 'Z',
				value >= '0' && value <= '9', value == '_', value == '-':
			default:
				return fmt.Errorf("%w: non-ASCII or invalid query label", ErrInvalidOptions)
			}
		}
	}
	return nil
}

type queryKey struct{}

// ServerIdentity pairs an endpoint address with its inventory token.
type ServerIdentity struct {
	Address netip.AddrPort
	Token   uint64
}

// QueryPolicy is an immutable private per-operation plan. Validate is called
// for actual contributors, including negative proof, not unrelated additions.
type QueryPolicy struct {
	Servers             []ServerIdentity
	Inventory           []ServerIdentity
	InventoryGeneration uint64
	Generation          uint64
	Domain              string
	Validate            func([]netip.AddrPort) error
	Failed              func(netip.AddrPort, error)
	Contributors        func([]netip.AddrPort)
	NamespaceOnly       bool
	Optimistic          bool
}

// WithQueryPolicy attaches an operation's query plan to ctx.
func WithQueryPolicy(ctx context.Context, policy QueryPolicy) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, queryKey{}, policy)
}

// Policy retrieves the query plan, if one was attached to ctx.
func Policy(ctx context.Context) (QueryPolicy, bool) {
	if ctx == nil {
		return QueryPolicy{}, false
	}
	policy, ok := ctx.Value(queryKey{}).(QueryPolicy)
	return policy, ok
}

// Check validates the endpoints that contributed to an answer or negative proof.
func (policy QueryPolicy) Check(addresses []netip.AddrPort) error {
	if policy.Validate == nil {
		return nil
	}
	return policy.Validate(addresses)
}

func matchesDomainFold(rawName, domain string) bool {
	name := strings.TrimSuffix(rawName, ".")
	if strings.EqualFold(name, domain) {
		return true
	}
	if len(name) <= len(domain) || domain == "" {
		return false
	}
	prefixLen := len(name) - len(domain)
	return name[prefixLen-1] == '.' && strings.EqualFold(name[prefixLen:], domain)
}

func matchesQuestionDomainFold(name *dnsmessage.Name, domain string) bool {
	raw := name.Data[:name.Length]
	if len(raw) > 0 && raw[len(raw)-1] == '.' {
		raw = raw[:len(raw)-1]
	}
	if len(raw) == len(domain) {
		return equalBytesFold(raw, domain)
	}
	if len(raw) <= len(domain) || domain == "" {
		return false
	}
	prefixLen := len(raw) - len(domain)
	return raw[prefixLen-1] == '.' && equalBytesFold(raw[prefixLen:], domain)
}

// Recursive reports whether the response flags satisfy the operation's data policy.
func (policy QueryPolicy) Recursive(message *dnsmessage.Message, question dnsmessage.Question) bool {
	if message == nil {
		return false
	}
	inDomain := matchesQuestionDomainFold(&question.Name, policy.Domain)
	if policy.NamespaceOnly && !inDomain {
		return false
	}
	if policy.Optimistic || inDomain {
		return message.Authoritative || message.RecursionAvailable
	}
	// A qualified recursive server can also host another authoritative zone.
	// Only the deliberately external qualification probe requires AA to be clear.
	return message.RecursionAvailable
}

// CheckQuestion confines namespace-only data work before network dispatch.
// Bootstrap control lookups deliberately have no data QueryPolicy.
func (policy QueryPolicy) CheckQuestion(question dnsmessage.Question) error {
	if policy.NamespaceOnly && !matchesQuestionDomainFold(&question.Name, policy.Domain) {
		return ErrNamespaceScope
	}
	return nil
}
