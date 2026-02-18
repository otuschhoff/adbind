package ldapcache

import (
	"path/filepath"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestLDAPCache_PersistsVariantAttrsPerDC(t *testing.T) {
	defer persist.CloseGlobal()

	tempDir := t.TempDir()
	_, err := persist.InitializeGlobal(filepath.Join(tempDir, "badger"))
	if err != nil {
		t.Fatalf("init persist: %v", err)
	}

	entry := &ldap.Entry{DN: "CN=User1,DC=example,DC=com"}
	entry.Attributes = []*ldap.EntryAttribute{
		{Name: "cn", Values: []string{"User1"}},
		{Name: "whenChanged", Values: []string{"20260101010101.0Z"}},
	}
	SaveEntry("dc1.example.com", entry)

	entry2 := &ldap.Entry{DN: entry.DN}
	entry2.Attributes = []*ldap.EntryAttribute{
		{Name: "cn", Values: []string{"User1"}},
		{Name: "whenChanged", Values: []string{"20260202020202.0Z"}},
	}
	SaveEntry("dc2.example.com", entry2)

	store := persist.Global()
	if store == nil {
		t.Fatalf("expected global store")
	}

	var rec ObjectRecord
	found, err := store.GetJSON(ldapObjectPrefix+"cn=user1,dc=example,dc=com", &rec)
	if err != nil {
		t.Fatalf("get record: %v", err)
	}
	if !found {
		t.Fatalf("expected record")
	}
	if rec.Attributes["cn"][0] != "User1" {
		t.Fatalf("expected stable cn attribute")
	}
	if rec.PerDCVariant["dc1.example.com"]["whenchanged"][0] != "20260101010101.0Z" {
		t.Fatalf("expected dc1 whenchanged value")
	}
	if rec.PerDCVariant["dc2.example.com"]["whenchanged"][0] != "20260202020202.0Z" {
		t.Fatalf("expected dc2 whenchanged value")
	}
}
