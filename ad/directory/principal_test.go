package directory

import (
	"strings"
	"testing"

	"github.com/otuschhoff/ldap/v3"
)

func TestUserByPrincipalExactFiltersAndEscaping(t *testing.T) {
	for _, test := range []struct {
		principal, realm, filter string
	}{
		{"Alice@Example.TEST", "EXAMPLE.test", "(&(objectClass=user)(|(userPrincipalName=Alice@Example.TEST)(sAMAccountName=Alice)))"},
		{"smtp/Relay.Example.test@Example.TEST", "example.test", "(&(objectClass=user)(|(userPrincipalName=smtp/Relay.Example.test@Example.TEST)(servicePrincipalName=smtp/Relay.Example.test)))"},
		{"svc/host/instance@EXAMPLE.TEST", "EXAMPLE.TEST", "(&(objectClass=user)(|(userPrincipalName=svc/host/instance@EXAMPLE.TEST)(servicePrincipalName=svc/host/instance)))"},
		{"a*)(objectClass=*)@Example.TEST", "example.test", `(&(objectClass=user)(|(userPrincipalName=a\2a\29\28objectClass=\2a\29@Example.TEST)(sAMAccountName=a\2a\29\28objectClass=\2a\29)))`},
		{"smtp/a*)(uid=*)@EXAMPLE.TEST", "EXAMPLE.TEST", `(&(objectClass=user)(|(userPrincipalName=smtp/a\2a\29\28uid=\2a\29@EXAMPLE.TEST)(servicePrincipalName=smtp/a\2a\29\28uid=\2a\29)))`},
		{"alice@EXAMPLE(*)", "example(*)", `(&(objectClass=user)(|(userPrincipalName=alice@EXAMPLE\28\2a\29)(sAMAccountName=alice)))`},
	} {
		t.Run(test.principal, func(t *testing.T) {
			selector, err := UserByPrincipal(test.principal, test.realm)
			if err != nil || selector.filter != test.filter {
				t.Fatal(selector.filter, err, test.filter)
			}
			if _, err := ldap.CompileFilter(selector.filter); err != nil {
				t.Fatal("invalid escaped LDAP filter", err)
			}
		})
	}
}

func TestUserByPrincipalRejectsMalformedAndUnboundedIdentities(t *testing.T) {
	for _, test := range []struct{ principal, realm string }{
		{"", "EXAMPLE.TEST"},
		{"alice", "EXAMPLE.TEST"},
		{"alice@", "EXAMPLE.TEST"},
		{"@EXAMPLE.TEST", "EXAMPLE.TEST"},
		{"alice@EXAMPLE.TEST", ""},
		{"alice@OTHER.TEST", "EXAMPLE.TEST"},
		{"alice@EXAMPLE.TEST@EXAMPLE.TEST", "EXAMPLE.TEST"},
		{"alice @EXAMPLE.TEST", "EXAMPLE.TEST"},
		{`alice\name@EXAMPLE.TEST`, "EXAMPLE.TEST"},
		{"/host@EXAMPLE.TEST", "EXAMPLE.TEST"},
		{"svc/@EXAMPLE.TEST", "EXAMPLE.TEST"},
		{"svc//host@EXAMPLE.TEST", "EXAMPLE.TEST"},
		{"alice@\x00", "\x00"},
		{"alice@BAD:REALM", "BAD:REALM"},
		{"alice@BAD/REALM", "BAD/REALM"},
		{"alice@BAD\\REALM", "BAD\\REALM"},
		{"alice@BAD REALM", "BAD REALM"},
		{"alice@EXAMPLE.TEST", "EXAMPLE.TEST@"},
		{"a\xff@EXAMPLE.TEST", "EXAMPLE.TEST"},
		{"alice@\xff", "\xff"},
		{strings.Repeat("a", 1025-len("@EXAMPLE.TEST")) + "@EXAMPLE.TEST", "EXAMPLE.TEST"},
		{"a@" + strings.Repeat("R", 255), strings.Repeat("R", 255)},
	} {
		if selector, err := UserByPrincipal(test.principal, test.realm); err == nil || selector.filter != "" {
			t.Fatalf("invalid identity accepted: %q, %q: %q, %v", test.principal, test.realm, selector.filter, err)
		}
	}
	for _, control := range append([]rune{127, 128, 133, 159}, controlRunes()...) {
		principal := "alice" + string(control) + "@EXAMPLE.TEST"
		if _, err := UserByPrincipal(principal, "EXAMPLE.TEST"); err == nil {
			t.Fatalf("control U+%04X accepted", control)
		}
	}
}

func controlRunes() []rune {
	result := make([]rune, 32)
	for i := range result {
		result[i] = rune(i)
	}
	return result
}

func TestUserByPrincipalInclusiveBounds(t *testing.T) {
	for _, test := range []struct{ principal, realm string }{
		{strings.Repeat("a", 1024-len("@EXAMPLE.TEST")) + "@EXAMPLE.TEST", "EXAMPLE.TEST"},
		{"a@" + strings.Repeat("R", 254), strings.Repeat("R", 254)},
	} {
		if _, err := UserByPrincipal(test.principal, test.realm); err != nil {
			t.Fatal("inclusive identity bound rejected", err)
		}
	}
}
