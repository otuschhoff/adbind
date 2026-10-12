package credentialbackend

import (
	"crypto/sha256"
	"errors"
	"fmt"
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

func TestIdentityScopePreservesLegacyKeytabAndSeparatesDirectoryObjects(t *testing.T) {
	identity := Identity{Backend: Keytab, Principal: "HOST$@EXAMPLE.TEST"}
	old := sha256.Sum256([]byte("6:keytab18:HOST$@EXAMPLE.TEST"))
	if identity.Scope() != fmt.Sprintf("%x", old) {
		t.Fatal("legacy keytab scope format changed")
	}
	identity.Backend = SSPI
	identity.ObjectSID, identity.ObjectGUID = "S-1-5-21-5-7-6-1001", "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a"
	first := identity.Scope()
	identity.ObjectSID = "S-1-5-21-5-7-6-1002"
	if first == identity.Scope() {
		t.Fatal("machine object SID change retained authority scope")
	}
	identity.ObjectSID, identity.ObjectGUID = "S-1-5-21-5-7-6-1001", "2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b"
	if first == identity.Scope() {
		t.Fatal("machine object GUID change retained authority scope")
	}
}
