package dnswire

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestSharedQuestionValidationAndPrivateRecursionPolicy(t *testing.T) {
	for _, name := range []string{"_ldap._tcp.ad.example", ".", "host.example."} {
		if _, err := Question(name, dnsmessage.TypeSRV); err != nil {
			t.Fatal(name, err)
		}
	}
	for _, name := range []string{"", "x..example", "non ascii.example", "\u00f6.example"} {
		if _, err := Question(name, dnsmessage.TypeA); !errors.Is(err, ErrInvalidOptions) {
			t.Fatal(name, err)
		}
	}
	for _, kind := range []dnsmessage.Type{dnsmessage.TypeALL, dnsmessage.Type(65280)} {
		if _, err := Question("host.example", kind); !errors.Is(err, ErrInvalidOptions) {
			t.Fatal(kind, err)
		}
	}
	policy := QueryPolicy{Domain: "ad.example"}
	for _, test := range []struct {
		name          string
		aa, ra, valid bool
	}{
		{"host.ad.example", true, false, true},
		{"host.ad.example", false, true, true},
		{"host.ad.example", false, false, false},
		{"elsewhere.example", true, false, false},
		{"elsewhere.example", true, true, true},
		{"elsewhere.example", false, true, true},
	} {
		query, err := Question(test.name, dnsmessage.TypeA)
		if err != nil {
			t.Fatal(err)
		}
		if policy.Recursive(&dnsmessage.Message{Header: dnsmessage.Header{Authoritative: test.aa, RecursionAvailable: test.ra}}, query) != test.valid {
			t.Fatal("recursive data policy changed", test)
		}
	}
}

func TestPrivateQueryPolicyIsOperationScoped(t *testing.T) {
	server := netip.MustParseAddrPort("192.0.2.53:53")
	expected := errors.New("retired contributor")
	policy := QueryPolicy{
		Generation: 9, Servers: []ServerIdentity{{Address: server, Token: 3}},
		Validate: func(addresses []netip.AddrPort) error {
			if len(addresses) != 1 || addresses[0] != server {
				t.Fatal(addresses)
			}
			return expected
		},
	}
	ctx := WithQueryPolicy(t.Context(), policy)
	if stored, ok := Policy(ctx); !ok || stored.Generation != 9 || stored.Servers[0].Token != 3 ||
		!errors.Is(stored.Check([]netip.AddrPort{server}), expected) {
		t.Fatal("private policy lost")
	}
	if _, ok := Policy(context.Background()); ok {
		t.Fatal("policy leaked between operations")
	}
}

func TestNamespaceOnlyQuestionBoundariesAndDataCapability(t *testing.T) {
	policy := QueryPolicy{Domain: "corp.example.test", NamespaceOnly: true}
	for _, test := range []struct {
		name  string
		valid bool
	}{
		{"CORP.EXAMPLE.TEST.", true},
		{"mailgw.corp.example.test", true},
		{"nested.mailgw.corp.example.test", true},
		{"evilcorp.example.test", false},
		{"mailgw.corp.example.test.attacker.test", false},
		{".", false},
	} {
		query, err := Question(test.name, dnsmessage.TypeA)
		if err != nil {
			t.Fatal(err)
		}
		err = policy.CheckQuestion(query)
		if test.valid && err != nil || !test.valid && !errors.Is(err, ErrNamespaceScope) {
			t.Fatal("namespace boundary check", test, err)
		}
		for _, flags := range []struct{ aa, ra bool }{{true, false}, {false, true}, {false, false}, {true, true}} {
			message := &dnsmessage.Message{Header: dnsmessage.Header{Authoritative: flags.aa, RecursionAvailable: flags.ra}}
			if got := policy.Recursive(message, query); got != (test.valid && (flags.aa || flags.ra)) {
				t.Fatal("namespace-only data capability changed", test, flags, got)
			}
		}
	}
}
