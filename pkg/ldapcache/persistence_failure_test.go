package ldapcache

import (
	"errors"
	"testing"

	"github.com/go-ldap/ldap/v3"
	bolterrors "go.etcd.io/bbolt/errors"

	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestClosedLDAPPersistenceCannotLookComplete(t *testing.T) {
	if err := persist.CloseGlobal(); err != nil {
		t.Fatal(err)
	}
	store, err := persist.InitializeGlobal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := persist.CloseGlobal(); err != nil {
			t.Error(err)
		}
	})
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	dn := "CN=private,DC=example,DC=test"
	for name, action := range map[string]func() error{
		"read": func() error {
			record, found, err := LoadObjectRecordByDN(dn)
			if found || record.DN != "" {
				t.Fatal("read returned a success-shaped record")
			}
			return err
		},
		"index-read": func() error {
			result, err := FindDNWithError("example.test", "samaccountname", "private")
			if result != "" {
				t.Fatal("failed index read returned a DN")
			}
			return err
		},
		"write":  func() error { return SaveProjectedEntry("private-dc", ldap.NewEntry(dn, nil), nil) },
		"delete": func() error { return DeleteRecord(dn) },
		"clear":  FlushAll,
		"iterate": func() error {
			return IterateObjectRecords(func(ObjectRecord) error { t.Fatal("closed store invoked callback"); return nil })
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := action(); !errors.Is(err, bolterrors.ErrDatabaseNotOpen) {
				t.Fatalf("store failure lost: %v", err)
			}
		})
	}
}

func TestLDAPCorruptionAndCallbackErrorsAreExplicit(t *testing.T) {
	if err := persist.CloseGlobal(); err != nil {
		t.Fatal(err)
	}
	store, err := persist.InitializeGlobal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := persist.CloseGlobal(); err != nil {
			t.Error(err)
		}
	})
	dn := "CN=private,DC=example,DC=test"
	for _, value := range []any{"invalid record shape", nil, ObjectRecord{DN: "CN=other,DC=example,DC=test"}} {
		if err := store.SetJSON(keyForDN(dn), value); err != nil {
			t.Fatal(err)
		}
		if record, found, err := LoadObjectRecordByDN(dn); found || record.DN != "" || !errors.Is(err, persist.ErrCorrupt) {
			t.Fatalf("corrupt read: %+v %t %v", record, found, err)
		}
		if err := IterateObjectRecords(func(ObjectRecord) error { t.Fatal("corrupt record escaped validation"); return nil }); !errors.Is(err, persist.ErrCorrupt) {
			t.Fatal("corrupt iteration appeared complete", err)
		}
		if err := store.Delete(keyForDN(dn)); err != nil {
			t.Fatal(err)
		}
	}
	if err := SaveProjectedEntry("dc.example.test", ldap.NewEntry(dn, map[string][]string{"objectClass": {"user"}, "sAMAccountName": {"private"}}), nil); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("incomplete callback")
	if err := IterateObjectRecords(func(ObjectRecord) error { return failure }); !errors.Is(err, failure) {
		t.Fatal("callback failure lost", err)
	}
}
