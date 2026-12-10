package ldapcache

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestDomainForDNFastMatchesSlowParser(t *testing.T) {
	cases := []string{
		"",
		"cn=alice,ou=users,dc=example,dc=test",
		"CN=Alice,OU=Users,DC=EXAMPLE,DC=TEST",
		"  cn = alice , ou = users , dc = Example , dc = Test  ",
		"cn=Doe\\, John,ou=users,dc=example,dc=test",
		"cn=a\\=b,ou=users,dc=example,dc=test",
		"cn=alice+uid=1001,dc=example,dc=test",
		"cn=#04024869,dc=example,dc=test",
		"cn=\"quoted,name\",dc=example,dc=test",
		"cn=alice;dc=example;dc=test",
		"0.9.2342.19200300.100.1.25=example,dc=test",
		"cn=üser,dc=exämple,dc=test",
		"cn=alice,ou=users",
		"not-a-dn",
		"dc=example,",
		",dc=example",
		"cn=,dc=example,dc=test",
		"123.=bad,dc=example,dc=test",
		"-bad=val,dc=example,dc=test",
	}
	for _, dn := range cases {
		got := DomainForDN(dn)
		want := domainForDNSlow(dn)
		if got != want {
			t.Errorf("DomainForDN(%q) = %q, want %q", dn, got, want)
		}
	}
}

func TestEqualFoldKeyFastMatchesUnicode(t *testing.T) {
	cases := []string{
		"",
		"S-1-5-21-921433537-112512025-969971156-1001",
		"user000001",
		"User000001",
		"USER000001",
		"collision",
		"COLLISION",
		"kelvin\u212a",
		"kelvink",
		"long\u017f",
		"longs",
		"Straße",
		"ÜBER",
		"über",
	}
	for _, value := range cases {
		got := EqualFoldKey(value)
		want := equalFoldKeyUnicode(value)
		if got != want {
			t.Errorf("EqualFoldKey(%q) = %q, want %q", value, got, want)
		}
		if !strings.EqualFold(got, value) {
			t.Errorf("EqualFoldKey(%q) = %q does not EqualFold original", value, got)
		}
	}
}

func TestIdentityRecordCBORRoundTripAndValidation(t *testing.T) {
	store, err := persist.Open(nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
	}()

	now := time.Now().UTC().Truncate(time.Millisecond)
	earlyExpiry := now.Add(2 * time.Minute)
	recordExpiry := now.Add(4 * time.Minute)
	attrs := map[string][]string{
		"objectclass":    {"top", "user"},
		"samaccountname": {"alice"},
		"uidnumber":      {"1001"},
		"gidnumber":      {"2001"},
		"objectsid":      {"S-1-5-21-1-2-3-1001"},
	}
	expiries := map[string]time.Time{
		"objectclass":    recordExpiry,
		"samaccountname": earlyExpiry,
		"uidnumber":      recordExpiry,
		"gidnumber":      recordExpiry,
		"objectsid":      recordExpiry,
	}
	// Add >16 unknown attributes to exercise the overflow duplicate-key path.
	for i := range 20 {
		name := fmt.Sprintf("extraattr%02d", i)
		attrs[name] = []string{"val"}
		expiries[name] = recordExpiry
	}
	dn := "CN=alice,DC=example,DC=test"
	rec := ObjectRecord{
		Version:         2,
		DN:              dn,
		UpdatedAt:       now.Add(-time.Second),
		ExpiresAt:       recordExpiry,
		AttributeExpiry: expiries,
		Attributes:      attrs,
	}
	key := keyForDN(dn)
	if setErr := store.SetCBORWithExpiry(key, rec, recordExpiry); setErr != nil {
		t.Fatal(setErr)
	}

	state := NewState(nil, nil)
	var seen []IdentityRecord
	if iterErr := state.IterateDomainIdentityRecordsContext(t.Context(), store, "example.test", func(r IdentityRecord) error {
		seen = append(seen, r)
		return nil
	}); iterErr != nil {
		t.Fatalf("IterateDomainIdentityRecordsContext: %v", iterErr)
	}
	if len(seen) != 1 {
		t.Fatalf("got %d records, want 1", len(seen))
	}
	got := seen[0]
	if !slices.Equal(got.ObjectClass(), []string{"top", "user"}) ||
		!slices.Equal(got.SAMAccountName(), []string{"alice"}) ||
		!slices.Equal(got.UIDNumber(), []string{"1001"}) ||
		!slices.Equal(got.GIDNumber(), []string{"2001"}) ||
		!slices.Equal(got.ObjectSID(), []string{"S-1-5-21-1-2-3-1001"}) {
		t.Fatalf("decoded identity attributes mismatch: %+v", got)
	}
	if !got.MinExpiry().Equal(earlyExpiry) {
		t.Fatalf("MinExpiry = %v, want %v", got.MinExpiry(), earlyExpiry)
	}

	// Non-identity attribute expiry exceeding record.ExpiresAt must fail with ErrCorrupt.
	rec.AttributeExpiry["extraattr00"] = recordExpiry.Add(time.Minute)
	if setErr := store.SetCBORWithExpiry(key, rec, recordExpiry); setErr != nil {
		t.Fatal(setErr)
	}
	err = state.IterateDomainIdentityRecordsContext(t.Context(), store, "example.test", func(IdentityRecord) error {
		return nil
	})
	if !errors.Is(err, persist.ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt for attribute expiry beyond record expiry, got %v", err)
	}
}

func TestIdentityRecordCBORRejectsMalformedAndDuplicateKeys(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{name: "empty", data: nil},
		{name: "indefinite map", data: []byte{0xbf, 0xff}},
		{name: "trailing bytes", data: []byte{0xa0, 0x00}},
		{name: "duplicate known key", data: []byte{
			0xa2,
			0x49, 'u', 'i', 'd', 'n', 'u', 'm', 'b', 'e', 'r', 0x80,
			0x49, 'u', 'i', 'd', 'n', 'u', 'm', 'b', 'e', 'r', 0x80,
		}},
		{name: "duplicate unknown key", data: []byte{
			0xa2,
			0x42, 'c', 'n', 0x80,
			0x42, 'c', 'n', 0x80,
		}},
		{name: "indefinite array value", data: []byte{
			0xa1,
			0x49, 'u', 'i', 'd', 'n', 'u', 'm', 'b', 'e', 'r', 0x9f, 0xff,
		}},
		{name: "invalid utf8 text key", data: []byte{
			0xa1,
			0x61, 0xff, 0x80,
		}},
	}
	for _, tc := range cases {
		t.Run("attrs/"+tc.name, func(t *testing.T) {
			var v identityAttrValues
			if err := v.UnmarshalCBOR(tc.data); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
	expiryCases := []struct {
		name string
		data []byte
	}{
		{name: "empty", data: nil},
		{name: "indefinite map", data: []byte{0xbf, 0xff}},
		{name: "trailing bytes", data: []byte{0xa0, 0x00}},
		{name: "duplicate known key", data: []byte{
			0xa2,
			0x49, 'u', 'i', 'd', 'n', 'u', 'm', 'b', 'e', 'r', 0xf6,
			0x49, 'u', 'i', 'd', 'n', 'u', 'm', 'b', 'e', 'r', 0xf6,
		}},
		{name: "duplicate unknown key", data: []byte{
			0xa2,
			0x42, 'c', 'n', 0xf6,
			0x42, 'c', 'n', 0xf6,
		}},
		{name: "bad timestamp", data: []byte{
			0xa1,
			0x42, 'c', 'n', 0x63, 'b', 'a', 'd',
		}},
	}
	for _, tc := range expiryCases {
		t.Run("expiry/"+tc.name, func(t *testing.T) {
			var e identityAttrExpiry
			if err := e.UnmarshalCBOR(tc.data); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
