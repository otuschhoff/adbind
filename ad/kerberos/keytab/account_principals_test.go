package keytab_test

import (
	"reflect"
	"testing"

	"github.com/otuschhoff/adbind/ad/kerberos/keytab"
)

func TestAccountPrincipals(t *testing.T) {
	t.Parallel()

	entries := []keytab.EntryMetadata{
		{Realm: "EXAMPLE.TEST", Components: []string{"HTTP", "app.example.test"}},
		{Realm: "example.test", Components: []string{"HOST01$"}},
		{Realm: "EXAMPLE.TEST", Components: []string{"host01$"}}, // duplicate differing only in case
		{Realm: "OTHER.TEST", Components: []string{"otheruser"}},
		{Realm: "EXAMPLE.TEST", Components: []string{"svc-mail"}},
		{Realm: "EXAMPLE.TEST", Components: []string{"host", "host01.example.test"}},
		{Realm: "EXAMPLE.TEST", Components: []string{"svc-mail"}}, // exact duplicate
	}

	got, err := keytab.AccountPrincipals(entries, "example.test")
	want := []string{"HOST01$@EXAMPLE.TEST", "svc-mail@EXAMPLE.TEST"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("AccountPrincipals = (%v, %v), want (%v, nil)", got, err, want)
	}

	// Only SPNs in realm -> error.
	spnOnly := []keytab.EntryMetadata{
		{Realm: "EXAMPLE.TEST", Components: []string{"HTTP", "app.example.test"}},
	}
	if _, err := keytab.AccountPrincipals(spnOnly, "EXAMPLE.TEST"); err == nil {
		t.Fatal("expected error when no single-component principals match")
	}

	// Invalid realm -> error.
	for _, badRealm := range []string{"", " ", "BAD/REALM", "BAD@REALM"} {
		if _, err := keytab.AccountPrincipals(entries, badRealm); err == nil {
			t.Fatalf("AccountPrincipals(%q) succeeded", badRealm)
		}
	}
}
