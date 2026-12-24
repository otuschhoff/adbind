package dnswire

import (
	"fmt"
	"net"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

const maxAliases = 8

// Endpoint applies the default port when the endpoint has no explicit port.
func Endpoint(server, port string) string {
	server = strings.TrimSpace(server)
	if host, actual, err := net.SplitHostPort(server); err == nil {
		if actual != "" {
			port = actual
		}
		return net.JoinHostPort(strings.Trim(host, "[]"), port)
	}
	return net.JoinHostPort(strings.Trim(server, "[]"), port)
}

type aliasChain struct {
	visited map[string]bool
	records []dnsmessage.Resource
}

// WalkAliases assembles a bounded answer using the supplied single-question exchange.
func WalkAliases(question dnsmessage.Question, query func(dnsmessage.Question) (*dnsmessage.Message, error)) (*dnsmessage.Message, error) {
	if query == nil {
		return nil, fmt.Errorf("%w: missing DNS alias query callback", ErrInvalidOptions)
	}
	original := question
	chain := aliasChain{visited: make(map[string]bool)}
	authoritative := true
	for range maxAliases {
		owner := strings.ToLower(question.Name.String())
		if err := chain.visit(owner); err != nil {
			return nil, err
		}
		message, err := query(question)
		if err != nil {
			return nil, err
		}
		if message == nil {
			return nil, &net.DNSError{Err: "empty DNS response", IsTemporary: true}
		}
		authoritative = authoritative && message.Authoritative
		message.Authoritative = authoritative
		message.AuthenticData = false
		next, err := chain.readResponse(message, owner, original)
		if err != nil {
			return nil, err
		}
		if next == "" {
			return message, nil
		}
		question.Name, err = dnsmessage.NewName(next)
		if err != nil {
			return nil, fmt.Errorf("name CNAME target: %w", err)
		}
		// The alias target is already visited; allow the next query for it.
		delete(chain.visited, next)
	}
	return nil, &net.DNSError{Err: "CNAME chain too long", IsTemporary: true}
}

func (chain *aliasChain) readResponse(message *dnsmessage.Message, owner string, original dnsmessage.Question) (string, error) {
	current := owner
	for {
		records, aliases := Answers(message, current, original.Type)
		if len(aliases) > 1 {
			return "", &net.DNSError{Err: "ambiguous CNAME", IsTemporary: true}
		}
		if len(records) > 0 || len(aliases) == 0 {
			assembled := chain.records
			assembled = append(assembled, records...)
			message.Answers = assembled
			message.Questions = []dnsmessage.Question{original}
			message.Additionals = nil
			if len(records) == 0 && len(chain.records) > 0 && message.RCode == dnsmessage.RCodeSuccess && current != owner {
				return current, nil
			}
			return "", nil
		}
		target, err := chain.follow(aliases[0])
		if err != nil {
			return "", err
		}
		current = target
	}
}

func (chain *aliasChain) follow(alias dnsmessage.Resource) (string, error) {
	cname, ok := alias.Body.(*dnsmessage.CNAMEResource)
	if !ok || cname == nil {
		return "", &net.DNSError{Err: "invalid CNAME data", IsTemporary: true}
	}
	chain.records = append(chain.records, alias)
	target := strings.ToLower(cname.CNAME.String())
	if err := chain.visit(target); err != nil {
		return "", err
	}
	if len(chain.records) >= maxAliases {
		return "", &net.DNSError{Err: "CNAME chain too long", IsTemporary: true}
	}
	return target, nil
}

func (chain *aliasChain) visit(owner string) error {
	if chain.visited[owner] {
		return &net.DNSError{Err: "CNAME loop", IsTemporary: true}
	}
	chain.visited[owner] = true
	return nil
}
