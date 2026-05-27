package domain

import (
	"path/filepath"
	"testing"

	goLDAP "github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestLookupSIDCacheFirstNoClient(t *testing.T) {
	_ = persist.CloseGlobal()
	defer persist.CloseGlobal()
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	userEntry := &goLDAP.Entry{DN: "CN=alice,DC=testdomain,DC=local"}
	userEntry.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "person", "user"}},
		{Name: "sAMAccountName", Values: []string{"alice"}},
		{Name: "objectSid", Values: []string{"S-1-5-21-5-7-6-1001"}},
	}
	ldapcache.SaveEntry("dc1.testdomain.local", userEntry)

	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	name, accountType, err := d.LookupSID("S-1-5-21-5-7-6-1001")
	if err != nil {
		t.Fatalf("LookupSID returned error: %v", err)
	}
	if name != "alice" {
		t.Fatalf("LookupSID name = %q, want %q", name, "alice")
	}
	if accountType != 1 {
		t.Fatalf("LookupSID accountType = %d, want %d", accountType, 1)
	}
}

func TestLookupNameCacheFirstNoClient(t *testing.T) {
	_ = persist.CloseGlobal()
	defer persist.CloseGlobal()
	storeDir := t.TempDir()
	if _, err := persist.InitializeGlobal(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("persist.InitializeGlobal() error = %v", err)
	}

	groupEntry := &goLDAP.Entry{DN: "CN=devs,DC=testdomain,DC=local"}
	groupEntry.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "group"}},
		{Name: "sAMAccountName", Values: []string{"devs"}},
		{Name: "objectSid", Values: []string{"S-1-5-21-5-7-6-2001"}},
	}
	ldapcache.SaveEntry("dc1.testdomain.local", groupEntry)

	d, err := New(Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	sid, accountType, err := d.LookupName("devs")
	if err != nil {
		t.Fatalf("LookupName returned error: %v", err)
	}
	if sid != "S-1-5-21-5-7-6-2001" {
		t.Fatalf("LookupName sid = %q, want %q", sid, "S-1-5-21-5-7-6-2001")
	}
	if accountType != 2 {
		t.Fatalf("LookupName accountType = %d, want %d", accountType, 2)
	}
}
