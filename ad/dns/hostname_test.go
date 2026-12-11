package dns_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/dns"
)

func TestNormalizeHostname(t *testing.T) {
	t.Parallel()

	valid := []struct {
		in   string
		want string
	}{
		{"Example.COM", "example.com"},
		{"DC01.Example.Test.", "dc01.example.test"},
		{"a-b.c-1.example", "a-b.c-1.example"},
		{strings.Repeat("a", 63) + ".test", strings.Repeat("a", 63) + ".test"},
	}
	for _, tc := range valid {
		got, err := dns.NormalizeHostname(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("NormalizeHostname(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}

	invalid := []string{
		"",
		".",
		"..",
		"example.com..",
		"127.0.0.1",
		"192.0.2.1.",
		"::1",
		"2001:db8::1",
		"-bad.example.com",
		"bad-.example.com",
		"a..b.example.com",
		"has_underscore.example.com",
		"has space.example.com",
		" example.com",
		strings.Repeat("a", 64) + ".test",
		strings.Repeat("a.", 128) + "com", // > 253
	}
	for _, raw := range invalid {
		if got, err := dns.NormalizeHostname(raw); !errors.Is(err, dns.ErrInvalidOptions) {
			t.Fatalf("NormalizeHostname(%q) = (%q, %v), want ErrInvalidOptions", raw, got, err)
		}
	}
}
