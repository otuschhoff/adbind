package domain

import (
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
)

func TestIndexDNUIDGIDFromMaybeIndexRecord(t *testing.T) {
	idx := newIndex("testdomain.local", nil)
	rec := ldapcache.ObjectRecord{
		DN: "CN=alice,DC=testdomain,DC=local",
		Attributes: map[string][]string{
			"objectclass":    {"top", "person", "user"},
			"samaccountname": {"alice"},
			"uidnumber":      {"1001"},
			"gidnumber":      {"1002"},
		},
	}

	idx.MaybeIndexRecord(rec)

	if got := idx.GetUIDByDN(rec.DN); got != 1001 {
		t.Fatalf("GetUIDByDN = %d, want %d", got, 1001)
	}
	if got := idx.GetGIDByDN(rec.DN); got != 1002 {
		t.Fatalf("GetGIDByDN = %d, want %d", got, 1002)
	}
}

func TestIndexDNUIDGIDSettersAndGetters(t *testing.T) {
	idx := newIndex("testdomain.local", nil)
	dn := "CN=devs,DC=testdomain,DC=local"

	idx.setDNUID(dn, 22001)
	idx.setDNGID(dn, 33001)

	if got := idx.GetUIDByDN(dn); got != 22001 {
		t.Fatalf("GetUIDByDN = %d, want %d", got, 22001)
	}
	if got := idx.GetGIDByDN(dn); got != 33001 {
		t.Fatalf("GetGIDByDN = %d, want %d", got, 33001)
	}
}
