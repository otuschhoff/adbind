package domain

import (
	"path/filepath"
	"testing"

	goLDAP "github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestGetSAMAccountNameByDNSelfHealsStaleIndex(t *testing.T) {
	_ = persist.CloseGlobal()
	defer persist.CloseGlobal()
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	dn := "CN=alice,DC=testdomain,DC=local"
	userEntry := &goLDAP.Entry{DN: dn}
	userEntry.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "person", "user"}},
		{Name: "sAMAccountName", Values: []string{"alice_new"}},
	}
	ldapcache.SaveEntry("dc1.testdomain.local", userEntry)

	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	d.idx.setDNSAM(dn, "alice_old")

	got := d.GetSAMAccountNameByDN(dn)
	if got != "alice_old" {
		t.Fatalf("GetSAMAccountNameByDN initial = %q, want %q (fast path)", got, "alice_old")
	}

	d.verifyDNIndexMappings(dn)

	if got = d.GetSAMAccountNameByDN(dn); got != "alice_new" {
		t.Fatalf("GetSAMAccountNameByDN after verify = %q, want %q", got, "alice_new")
	}

	if healed := d.idx.GetSAMByDN(dn); healed != "alice_new" {
		t.Fatalf("GetSAMByDN after self-heal = %q, want %q", healed, "alice_new")
	}
}

func TestGetSAMAccountNameByDNIgnoresStaleIndexOnMissingRecord(t *testing.T) {
	_ = persist.CloseGlobal()
	defer persist.CloseGlobal()
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	dn := "CN=ghost,DC=testdomain,DC=local"
	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	d.idx.setDNSAM(dn, "ghost_old")

	got := d.GetSAMAccountNameByDN(dn)
	if got != "ghost_old" {
		t.Fatalf("GetSAMAccountNameByDN fast path = %q, want %q", got, "ghost_old")
	}

	d.verifyDNIndexMappings(dn)
	if got = d.GetSAMAccountNameByDN(dn); got != "ghost_old" {
		t.Fatalf("GetSAMAccountNameByDN after verify = %q, want unchanged %q", got, "ghost_old")
	}
}
