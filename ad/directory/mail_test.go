package directory

import (
	"errors"
	"strings"
	"testing"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

func TestCanonicalMailPolicy(t *testing.T) {
	for _, test := range []struct {
		name          string
		proxies, mail []string
		want          string
		err           error
	}{
		{"primary precedes mail", []string{"smtp:alias@example.test", "SMTP:Primary@example.test", "X500:/o=example"}, []string{"fallback@example.test"}, "Primary@example.test", nil},
		{"primary without mail", []string{"SMTP:primary@example.test"}, nil, "primary@example.test", nil},
		{"primary with empty mail", []string{"SMTP:primary@example.test"}, []string{""}, "primary@example.test", nil},
		{"mail fallback", []string{"smtp:alias@example.test"}, []string{"a+b@example.test"}, "a+b@example.test", nil},
		{"mail only", nil, []string{"alice@example.test"}, "alice@example.test", nil},
		{"alias is not primary", []string{"smtp:alias@example.test"}, nil, "", ErrMissingAttribute},
		{"absent", nil, nil, "", ErrMissingAttribute},
		{"empty mail", nil, []string{""}, "", ErrMissingAttribute},
		{"two primary", []string{"SMTP:a@example.test", "SMTP:b@example.test"}, nil, "", ErrAmbiguousAttribute},
		{"identical primary still ambiguous", []string{"SMTP:a@example.test", "SMTP:a@example.test"}, nil, "", ErrAmbiguousAttribute},
		{"two mail", nil, []string{"a@example.test", "b@example.test"}, "", ErrAmbiguousAttribute},
		{"primary does not mask ambiguous mail", []string{"SMTP:a@example.test"}, []string{"a@example.test", "b@example.test"}, "", ErrAmbiguousAttribute},
		{"mixed prefix", []string{"Smtp:a@example.test"}, []string{"fallback@example.test"}, "", ErrInvalidMail},
		{"bad alias", []string{"smtp:bad", "SMTP:a@example.test"}, nil, "", ErrInvalidMail},
		{"bad alias after primary", []string{"SMTP:a@example.test", "smtp:bad"}, nil, "", ErrInvalidMail},
		{"invalid second primary is not ambiguous", []string{"SMTP:a@example.test", "SMTP:bad"}, nil, "", ErrInvalidMail},
		{"empty proxy", []string{""}, nil, "", ErrInvalidMail},
		{"bad other proxy", []string{"X500:/o=example\nbad"}, nil, "", ErrInvalidMail},
		{"primary does not mask bad mail", []string{"SMTP:a@example.test"}, []string{"bad"}, "", ErrInvalidMail},
	} {
		t.Run(test.name, func(t *testing.T) {
			entry := &adldap.Entry{}
			for name, values := range map[string][]string{"proxyAddresses": test.proxies, "MAIL": test.mail} {
				attribute := adldap.Attribute{Name: name}
				for _, value := range values {
					attribute.Values = append(attribute.Values, []byte(value))
				}
				entry.Attributes = append(entry.Attributes, attribute)
			}
			actual, err := CanonicalMail(entry)
			if actual != test.want || !errors.Is(err, test.err) {
				t.Fatal(actual, err)
			}
		})
	}
	for _, name := range []string{"mail", "proxyAddresses"} {
		entry := &adldap.Entry{Attributes: []adldap.Attribute{{Name: name}, {Name: strings.ToUpper(name)}}}
		if value, err := CanonicalMail(entry); value != "" || !errors.Is(err, ErrAmbiguousAttribute) {
			t.Fatal("duplicate blocks accepted", value, err)
		}
	}
	if _, err := CanonicalMail(nil); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	for _, name := range []string{"proxyAddresses;range=0-1499", "PROXYADDRESSES;range=1500-*", "proxyAddresses;range=0-*", "proxyAddresses;binary", "mail;range=0-*"} {
		entry := &adldap.Entry{Attributes: []adldap.Attribute{
			{Name: name, Values: [][]byte{[]byte("SMTP:primary@example.test")}},
			{Name: "mail", Values: [][]byte{[]byte("fallback@example.test")}},
		}}
		if output, err := CanonicalMail(entry); output != "" || !errors.Is(err, ErrIncompleteAttribute) || !errors.Is(err, ErrMalformed) {
			t.Fatal("incomplete projection became fallback recipient", name, output, err)
		}
	}
}

func TestCanonicalMailQuotedLocalParts(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		`"john doe"@example.test`,
		`"a@b"@example.test`,
		`"a\"b"@example.test`,
		`"a\\b"@example.test`,
		`"lead space "@example.test`,
	} {
		for _, attr := range []string{"mail", "proxyAddresses"} {
			wire := value
			if attr == "proxyAddresses" {
				wire = "SMTP:" + value
			}
			entry := &adldap.Entry{Attributes: []adldap.Attribute{{Name: attr, Values: [][]byte{[]byte(wire)}}}}
			got, err := CanonicalMail(entry)
			if err != nil || got != value {
				t.Fatalf("CanonicalMail(%s=%q) = (%q, %v), want (%q, nil)", attr, wire, got, err, value)
			}
		}
	}
}

func TestCanonicalMailRejectsUnsafeOrUnsupportedAddresses(t *testing.T) {
	for _, value := range []string{
		"alice", " Alice@example.test", "Name <alice@example.test>", "<alice@example.test>", "a@example.test,b@example.test",
		"a@example.test\r\nBcc: other@example.test", "a@example.test\x00", "ü@example.test",
		`"unterminated@example.test`, `""@example.test`, `"a"b"@example.test`, `"a\"@example.test`, `"a b"@example.test `, ` "a b"@example.test`,
		`<"a b"@example.test>`, `Name <"a b"@example.test>`, `"a b"@bad..example`, `"a b"@exa mple.test`,
		strings.Repeat("a", 250) + "@example.test", "a@bad..example", "a@exa mple.test",
	} {
		for _, name := range []string{"mail", "proxyAddresses"} {
			wire := value
			if name == "proxyAddresses" {
				wire = "SMTP:" + value
			}
			entry := &adldap.Entry{Attributes: []adldap.Attribute{{Name: name, Values: [][]byte{[]byte(wire)}}}}
			if output, err := CanonicalMail(entry); output != "" || !errors.Is(err, ErrInvalidMail) || !errors.Is(err, ErrMalformed) {
				t.Fatal("unsafe/unsupported address accepted", value, output, err)
			}
		}
	}
}
