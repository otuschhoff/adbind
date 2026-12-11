package keytab_test

import (
	"testing"

	"github.com/otuschhoff/adbind/ad/kerberos/keytab"
)

func TestNormalizePrincipal(t *testing.T) {
	t.Parallel()

	valid := []struct {
		raw, realm, want string
	}{
		{"alice", "example.test", "alice@EXAMPLE.TEST"},
		{"alice@example.test", "EXAMPLE.TEST", "alice@EXAMPLE.TEST"},
		{"host/dc01.example.test", "example.test", "host/dc01.example.test@EXAMPLE.TEST"},
	}
	for _, tc := range valid {
		got, err := keytab.NormalizePrincipal(tc.raw, tc.realm)
		if err != nil || got != tc.want {
			t.Fatalf("NormalizePrincipal(%q, %q) = (%q, %v), want (%q, nil)", tc.raw, tc.realm, got, err, tc.want)
		}
	}

	for _, tc := range []struct{ raw, realm string }{
		{"", "EXAMPLE.TEST"},
		{"alice", ""},
		{"alice@OTHER.TEST", "EXAMPLE.TEST"},
		{"alice@a@b", "EXAMPLE.TEST"},
	} {
		if _, err := keytab.NormalizePrincipal(tc.raw, tc.realm); err == nil {
			t.Fatalf("expected NormalizePrincipal(%q, %q) to fail", tc.raw, tc.realm)
		}
	}
}
