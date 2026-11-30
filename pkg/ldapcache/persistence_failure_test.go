package ldapcache

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
	bolterrors "go.etcd.io/bbolt/errors"

	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestWriterReportsUnavailableWithoutAStore(t *testing.T) {
	if persist.Global() != nil {
		t.Fatal("expected no active store")
	}
	var health, other persist.HealthTracker
	writer := Writer{Health: &health}
	err := writer.SaveProjectedEntry("dc.example.test", ldap.NewEntry("CN=user,DC=example,DC=test", nil), nil)
	if !errors.Is(err, persist.ErrUnavailable) {
		t.Fatalf("got %v, want unavailable persistence", err)
	}
	want := []persist.FailureSnapshot{
		{Area: "ldap_object", Operation: "write", ErrorCode: "unavailable", Failures: 1},
	}
	if got := health.Snapshot(false); got.Enabled || !reflect.DeepEqual(got.Failures, want) {
		t.Fatalf("unexpected owner health: %+v", got)
	}
	if got := other.Snapshot(false); len(got.Failures) != 0 {
		t.Fatalf("another owner received the failure: %+v", got)
	}
}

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
			record, found, err := new(State).LoadObjectRecordByDN(dn)
			if found || record.DN != "" {
				t.Fatal("read returned a success-shaped record")
			}
			return err
		},
		"index-read": func() error {
			result, err := new(State).FindDNWithError("example.test", "samaccountname", "private")
			if result != "" {
				t.Fatal("failed index read returned a DN")
			}
			return err
		},
		"write":  func() error { return (Writer{}).SaveProjectedEntry("private-dc", ldap.NewEntry(dn, nil), nil) },
		"delete": func() error { return (Writer{}).DeleteRecord(dn) },
		"clear":  (Writer{}).FlushAll,
		"iterate": func() error {
			return new(State).IterateObjectRecords(func(ObjectRecord) error { t.Fatal("closed store invoked callback"); return nil })
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := action()
			if !errors.Is(err, bolterrors.ErrDatabaseNotOpen) {
				t.Fatalf("store failure lost: %v", err)
			}
			if name != "iterate" && !strings.Contains(err.Error(), "LDAP") {
				t.Errorf("missing LDAP operation context: %v", err)
			}
			for _, private := range []string{"private", "example.test", "samaccountname", "ldap:obj:", "ldap:idx:"} {
				if strings.Contains(err.Error(), private) {
					t.Errorf("cache input leaked into error: %v", err)
				}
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
		if record, found, err := new(State).LoadObjectRecordByDN(dn); found || record.DN != "" || !errors.Is(err, persist.ErrCorrupt) {
			t.Fatalf("corrupt read: %+v %t %v", record, found, err)
		}
		if err := new(State).IterateObjectRecords(func(ObjectRecord) error { t.Fatal("corrupt record escaped validation"); return nil }); !errors.Is(err, persist.ErrCorrupt) {
			t.Fatal("corrupt iteration appeared complete", err)
		}
		if err := store.Delete(keyForDN(dn)); err != nil {
			t.Fatal(err)
		}
	}
	if err := (Writer{}).SaveProjectedEntry("dc.example.test", ldap.NewEntry(dn, map[string][]string{"objectClass": {"user"}, "sAMAccountName": {"private"}}), nil); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("incomplete callback")
	scanErr := new(State).IterateObjectRecords(func(ObjectRecord) error { return failure })
	// Compare the actual pointers: finding failure in the chain is not enough.
	if !reflect.ValueOf(scanErr).Equal(reflect.ValueOf(failure)) {
		t.Fatal("callback failure lost", scanErr)
	}
}
