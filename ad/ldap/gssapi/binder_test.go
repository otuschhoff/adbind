package gssapi

import (
	"testing"
)

func TestBinderRequiresExplicitBorrowedCredentials(t *testing.T) {
	for _, realm := range []string{"", "EXAMPLE.TEST", " EXAMPLE.TEST", "EXAMPLE/TEST", "EXAMPLE@TEST"} {
		if binder, err := New(nil, realm); binder != nil || err == nil {
			t.Fatal("missing credential owner accepted", realm)
		}
	}
}

func TestLDAPSPNIsExactAndNotAmbient(t *testing.T) {
	binder := &Binder{realm: "EXAMPLE.TEST"}
	if spn, err := binder.SPN("dc.example.test."); err != nil || spn != "ldap/dc.example.test@EXAMPLE.TEST" {
		t.Fatal(spn, err)
	}
	for _, host := range []string{"", "dc/host", "dc@REALM", "host\n", "a b"} {
		if _, err := binder.SPN(host); err == nil {
			t.Fatal("unsafe SPN host accepted", host)
		}
	}
}
