package credentialbackend

import (
	"errors"
	"testing"
)

func TestSelectorAndAvailability(t *testing.T) {
	for _, raw := range []string{"", "keytab"} {
		kind, err := Parse(raw)
		if err != nil || kind != Keytab || RequireAvailable(kind) != nil {
			t.Fatal("legacy keytab default changed", raw, err)
		}
	}
	if kind, err := Parse("sspi"); err != nil || kind != SSPI || !errors.Is(RequireAvailable(kind), ErrUnavailable) {
		t.Fatal("SSPI planning must not imply runtime support")
	}
	for _, raw := range []string{"SSPI", " keytab", "ntlm", "unknown"} {
		if _, err := Parse(raw); err == nil || RequireAvailable(Kind(raw)) == nil {
			t.Fatal("accepted unknown backend", raw)
		}
	}
}

func TestIdentityScopeSeparatesBackendAndAccount(t *testing.T) {
	keytab := Identity{Backend: Keytab, Principal: "HOST$@EXAMPLE.TEST"}
	sspi, other := keytab, keytab
	sspi.Backend, other.Principal = SSPI, "OTHER$@EXAMPLE.TEST"
	if keytab.Scope() == sspi.Scope() || keytab.Scope() == other.Scope() || len(keytab.Scope()) != 64 {
		t.Fatal("credential scope omitted backend or identity")
	}
}
