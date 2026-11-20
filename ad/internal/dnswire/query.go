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
	ErrInvalidOptions = errors.New("invalid DNS options")
	ErrNamespaceScope = errors.New("DNS question or alias is outside the configured AD namespace")
)

func Question(name string, kind dnsmessage.Type) (dnsmessage.Question, error) {
	switch kind {
	case dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeSRV, dnsmessage.TypeMX,
		dnsmessage.TypeTXT, dnsmessage.TypeNS, dnsmessage.TypeSOA, dnsmessage.TypePTR, dnsmessage.TypeCNAME:
	default:
		return dnsmessage.Question{}, fmt.Errorf("%w: unsupported query type", ErrInvalidOptions)
	}
	if name == "" {
		return dnsmessage.Question{}, fmt.Errorf("%w: empty query name", ErrInvalidOptions)
	}
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	if len(name) > 254 {
		return dnsmessage.Question{}, fmt.Errorf("%w: oversized query name", ErrInvalidOptions)
	}
	if name != "." {
		for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
			if len(label) == 0 || len(label) > 63 {
				return dnsmessage.Question{}, fmt.Errorf("%w: invalid query label", ErrInvalidOptions)
			}
			for _, value := range label {
				switch {
				case value >= 'a' && value <= 'z', value >= 'A' && value <= 'Z',
					value >= '0' && value <= '9', value == '_', value == '-':
				default:
					return dnsmessage.Question{}, fmt.Errorf("%w: non-ASCII or invalid query label", ErrInvalidOptions)
				}
			}
		}
	}
	normalized, err := dnsmessage.NewName(strings.ToLower(name))
	if err != nil {
		return dnsmessage.Question{}, errors.Join(ErrInvalidOptions, err)
	}
	return dnsmessage.Question{Name: normalized, Type: kind, Class: dnsmessage.ClassINET}, nil
}

type queryKey struct{}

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

func WithQueryPolicy(ctx context.Context, policy QueryPolicy) context.Context {
	return context.WithValue(ctx, queryKey{}, policy)
}

func Policy(ctx context.Context) (QueryPolicy, bool) {
	policy, ok := ctx.Value(queryKey{}).(QueryPolicy)
	return policy, ok
}

func (policy QueryPolicy) Check(addresses []netip.AddrPort) error {
	if policy.Validate == nil {
		return nil
	}
	return policy.Validate(addresses)
}

func (policy QueryPolicy) Recursive(message *dnsmessage.Message, question dnsmessage.Question) bool {
	if policy.CheckQuestion(question) != nil {
		return false
	}
	name := strings.TrimSuffix(strings.ToLower(question.Name.String()), ".")
	if policy.Optimistic || name == policy.Domain || strings.HasSuffix(name, "."+policy.Domain) {
		return message.Authoritative || message.RecursionAvailable
	}
	// A qualified recursive server can also host another authoritative zone.
	// Only the deliberately external qualification probe requires AA to be clear.
	return message.RecursionAvailable
}

// CheckQuestion confines namespace-only data work before network dispatch.
// Bootstrap control lookups deliberately have no data QueryPolicy.
func (policy QueryPolicy) CheckQuestion(question dnsmessage.Question) error {
	name := strings.TrimSuffix(strings.ToLower(question.Name.String()), ".")
	if policy.NamespaceOnly && name != policy.Domain && !strings.HasSuffix(name, "."+policy.Domain) {
		return ErrNamespaceScope
	}
	return nil
}
