package ldapclient

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldaptransport"
)

func TestLDAPSPNIdentifiesConnectedDCAndRealm(t *testing.T) {
	for _, config := range []Config{
		{DNSDomain: "example.test"},
		{DNSDomain: "EXAMPLE.TEST.", KerberosServiceSPN: "LDAP/DC.EXAMPLE.TEST@EXAMPLE.TEST"},
		{KerberosPrincipal: "MACHINE$@EXAMPLE.TEST"},
		{DNSDomain: "example.test", KerberosServiceSPN: "ldap/dc.example.test"},
	} {
		spn, err := validatedLDAPSPN(config, "DC.EXAMPLE.TEST.")
		if err != nil || spn != "ldap/dc.example.test@EXAMPLE.TEST" {
			t.Fatalf("expected exact DC/realm SPN, got %q: %v", spn, err)
		}

	}
	for _, spn := range []string{"host/dc.example.test", "ldap/other.example.test", "ldap/dc.example.test@FOREIGN.TEST"} {
		if _, err := validatedLDAPSPN(Config{DNSDomain: "example.test", KerberosServiceSPN: spn}, "dc.example.test"); !errors.Is(err, ldaptransport.ErrProtection) {
			t.Fatalf("unsafe SPN %q did not produce a protection failure: %v", spn, err)
		}
	}
	if _, err := validatedLDAPSPN(Config{}, "dc.example.test"); err == nil {
		t.Fatal("GSSAPI target without realm accepted")
	}
}

func TestGSSSealingCannotDowngradeToAnonymousOrMissingCredentials(t *testing.T) {
	for _, anonymous := range []bool{false, true} {
		_, err := NewADClientContext(context.Background(), nil, Config{Server: "ldap://dc.example.test", DNSDomain: "example.test", Protection: "gss_seal", AllowAnonymousRootBind: anonymous})
		expected := "machine keytab"
		if anonymous {
			expected = "anonymous root bind is incompatible"
		}
		if err == nil || !strings.Contains(err.Error(), expected) {
			t.Fatalf("sealed credentials policy was not enforced: %v", err)
		}
	}
}
