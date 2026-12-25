package subidranges

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func allocation(owner string, uid, gid uint32) Record {
	return Record{OwnerDN: owner, UID: Range{uid, 65536}, GID: Range{gid, 32768}}
}

func TestOwnerNameExactByteAndEncodingBounds(t *testing.T) {
	for _, name := range []string{"alice", "EXAMPLE\\alice", "alice@example.test", strings.Repeat("x", MaxName), strings.Repeat("\u00e9", MaxName/2)} {
		if !ValidOwnerName(name) {
			t.Fatal("valid bounded owner refused", name)
		}
	}
	for _, name := range []string{"", "a b", "alice ", "\ta", "a\n", "a\x00", "\xff", strings.Repeat("x", MaxName+1), strings.Repeat("\u00e9", MaxName/2+1)} {
		if ValidOwnerName(name) {
			t.Fatal("invalid owner accepted", name)
		}
	}
}

func TestRangeBoundaries(t *testing.T) {
	for _, test := range []struct {
		value Range
		valid bool
	}{
		{Range{1, 1}, true},
		{Range{2147483648, 65536}, true},
		{Range{4294967294, 1}, true},
		{Range{4294901759, 65536}, true},
		{Range{0, 1}, false},
		{Range{1, 0}, false},
		{Range{4294967295, 1}, false},
		{Range{4294901760, 65536}, false},
		{Range{1, 4294967295}, false},
	} {
		if test.value.Valid() != test.valid {
			t.Fatal(test)
		}
	}
}

func TestCompleteInventoryValidation(t *testing.T) {
	first := allocation("CN=alice,DC=example,DC=test", 2147483648, 2147483648)
	second := allocation("CN=bob,DC=example,DC=test", 2147549184, 2147516416)
	for _, test := range []struct {
		name    string
		records []Record
		want    error
	}{
		{"empty", nil, nil},
		{"independent-adjacent", []Record{second, first}, nil},
		{"duplicate-owner", []Record{first, allocation("cn=ALICE,dc=EXAMPLE,dc=TEST", 3000000000, 3000000000)}, ErrInvalid},
		{"equivalent-owner-rdn", []Record{allocation("CN=alice+UID=7,DC=example,DC=test", 1, 1), allocation("uid=7+cn=ALICE,dc=EXAMPLE,dc=TEST", 100000, 100000)}, ErrInvalid},
		{"uid-overlap", []Record{first, allocation(second.OwnerDN, first.UID.Start+1, second.GID.Start)}, ErrInvalid},
		{"gid-overlap", []Record{first, allocation(second.OwnerDN, second.UID.Start, first.GID.Start+1)}, ErrInvalid},
		{"zero", []Record{{OwnerDN: first.OwnerDN}}, ErrInvalid},
		{"invalid-dn", []Record{allocation("not-a-dn", 1, 1)}, ErrInvalid},
		{"empty-dn", []Record{allocation("", 1, 1)}, ErrInvalid},
		{"newline", []Record{allocation("CN=a\n,DC=test", 1, 1)}, ErrInvalid},
		{"utf8", []Record{allocation("CN=\xff,DC=test", 1, 1)}, ErrInvalid},
		{"dn-limit", []Record{allocation("CN="+strings.Repeat("a", 4096)+",DC=test", 1, 1)}, ErrInvalid},
		{"count-limit", make([]Record, MaxRecords+1), ErrTooLarge},
		{"bytes-limit", []Record{allocation(strings.Repeat("a", MaxBytes), 1, 1)}, ErrTooLarge},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, err := Validate(test.records)
			if !errors.Is(err, test.want) || err != nil && result != nil {
				t.Fatal(result, err, test.want)
			}
		})
	}
	records := []Record{first}
	result, err := Validate(records)
	if err != nil {
		t.Fatal(err)
	}
	records[0].UID.Start = 1
	if result[0].UID != first.UID || result[0].GID != first.GID {
		t.Fatal("validation did not detach")
	}
}

func TestInventoryExactCountAndByteLimits(t *testing.T) {
	records := make([]Record, MaxRecords)
	for i := range records {
		records[i] = Record{OwnerDN: fmt.Sprintf("CN=%d,DC=test", i), UID: Range{uint32(i + 1), 1}, GID: Range{uint32(i + 1), 1}}
	}
	if result, err := Validate(records); err != nil || len(result) != MaxRecords {
		t.Fatal(len(result), err)
	}
	const count = 128
	records = make([]Record, count)
	for i := range records {
		owner := fmt.Sprintf("CN=%03d", i) + strings.Repeat("x", MaxBytes/count-80-len("CN=000,DC=test")) + ",DC=test"
		records[i] = Record{OwnerDN: owner, UID: Range{uint32(i + 1), 1}, GID: Range{uint32(i + 1), 1}}
	}
	if _, err := Validate(records); err != nil {
		t.Fatal("exact byte limit", err)
	}
	records[0].OwnerDN = "CN=x" + records[0].OwnerDN[3:]
	if _, err := Validate(records); !errors.Is(err, ErrTooLarge) {
		t.Fatal("byte limit plus one", err)
	}
}

func FuzzSubIDRangeValidation(f *testing.F) {
	f.Add("CN=alice,DC=example,DC=test", uint32(2147483648), uint32(65536))
	f.Add("", uint32(4294967295), uint32(1))
	f.Fuzz(func(t *testing.T, owner string, start, count uint32) {
		result, err := Validate([]Record{{OwnerDN: owner, UID: Range{start, count}, GID: Range{start, count}}})
		if err == nil {
			if len(result) != 1 || !result[0].UID.Valid() || !result[0].GID.Valid() {
				t.Fatal("invalid successful range", result)
			}
			if _, err := Validate(result); err != nil {
				t.Fatal("validation not idempotent", err)
			}
		} else if result != nil {
			t.Fatal("partial inventory on error")
		}
	})
}

func TestValidateRejectsControlCharsAndNilEntry(t *testing.T) {
	for _, dn := range []string{
		"CN=alice\t,DC=example,DC=test",
		"CN=alice\x1b,DC=example,DC=test",
		"CN=alice\x7f,DC=example,DC=test",
	} {
		if _, err := Validate([]Record{{OwnerDN: dn, UID: Range{100000, 65536}, GID: Range{100000, 65536}}}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Validate(OwnerDN=%q) = %v, want ErrInvalid", dn, err)
		}
	}
	if _, err := parseRecord(nil, "example.test"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("parseRecord(nil) = %v, want ErrInvalid", err)
	}
}
