package ldapattr

import (
	"errors"
	"strings"
	"testing"

	"github.com/otuschhoff/ldap/v3"
)

func TestIdentityResultAndComparisonContract(t *testing.T) {
	entry := ldap.NewEntry("CN=Alice,DC=example,DC=test", map[string][]string{"objectSid": {"S-1-5-21-5-7-6-1001"}})
	for _, result := range []*ldap.SearchResult{nil, {}, {Entries: []*ldap.Entry{nil}}, {Entries: []*ldap.Entry{entry, entry}}} {
		if actual, err := EntryFromResult(result, "uidNumber"); actual != nil || err == nil {
			t.Fatalf("unchecked result accepted: %+v %v", actual, err)
		}
	}
	if actual, err := EntryFromResult(&ldap.SearchResult{Entries: []*ldap.Entry{entry}}, "uidNumber"); actual != entry || err != nil {
		t.Fatalf("single result rejected: %+v %v", actual, err)
	}
	equivalent := ldap.NewEntry("cn=alice,dc=EXAMPLE,dc=TEST", map[string][]string{"objectSid": {"S-1-5-21-5-7-6-1001"}})
	if err := SameIdentity(entry, equivalent, "uidNumber"); err != nil {
		t.Fatal(err)
	}
	for _, other := range []*ldap.Entry{
		nil, ldap.NewEntry("", nil), ldap.NewEntry("malformed", nil),
		ldap.NewEntry("CN=Bob,DC=example,DC=test", nil),
		ldap.NewEntry(entry.DN, map[string][]string{"objectSid": {"invalid"}}),
		ldap.NewEntry(entry.DN, map[string][]string{"objectSid": {"S-1-5-21-5-7-6-1002"}}),
	} {
		if err := SameIdentity(entry, other, "uidNumber"); err == nil {
			t.Fatal("different or invalid identity accepted")
		}
	}
	if err := SameIdentity(nil, entry, "uidNumber"); err == nil {
		t.Fatal("nil identity accepted")
	}
	invalid := ldap.NewEntry(entry.DN, map[string][]string{"objectSid": {"invalid"}})
	if err := SameIdentity(invalid, entry, "uidNumber"); !errors.Is(err, ErrInvalidMapping) {
		t.Fatal("invalid source SID accepted")
	}
	_, err := ParsePOSIXID("private-directory-value", "uidNumber")
	if strings.Contains(err.Error(), "private-directory-value") {
		t.Fatal("mapping error exposes directory value")
	}
}

func TestSameIdentityWithIdenticalDNs(t *testing.T) {
	t.Parallel()

	const dn = `CN=Alice\, Example+UID=1001,DC=example,DC=test`
	const sid = "S-1-5-21-5-7-6-1001"
	for _, tt := range []struct {
		name        string
		dn          string
		left, right []string
		want        error
	}{
		{name: "both SIDs match", dn: dn, left: []string{sid}, right: []string{sid}},
		{name: "SID missing on one side", dn: dn, left: []string{sid}},
		{name: "SID mismatch", dn: dn, left: []string{sid}, right: []string{"S-1-5-21-5-7-6-1002"}, want: ErrAmbiguousMapping},
		{name: "malformed SID", dn: dn, right: []string{"invalid"}, want: ErrInvalidMapping},
		{name: "malformed DN", dn: "not-a-dn", want: ErrAmbiguousMapping},
		{name: "empty DN", want: ErrAmbiguousMapping},
	} {
		t.Run(tt.name, func(t *testing.T) {
			left := ldap.NewEntry(tt.dn, map[string][]string{"objectSid": tt.left})
			right := ldap.NewEntry(tt.dn, map[string][]string{"objectSid": tt.right})
			if err := SameIdentity(left, right, "uidNumber"); !errors.Is(err, tt.want) {
				t.Fatalf("SameIdentity error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestEntryFromResultDoesNotTreatReferenceAsAbsence(t *testing.T) {
	t.Parallel()
	result := &ldap.SearchResult{Entries: nil, Referrals: []string{"ldap://other.example.test"}, Controls: nil}
	entry, err := EntryFromResult(result, "uidNumber")
	if entry != nil || !errors.Is(err, ErrInvalidMapping) || errors.Is(err, ErrIdentityNotFound) {
		t.Fatalf("entry = %v, error = %v; want invalid mapping, not identity absence", entry, err)
	}
}

func TestSecurityGroupTypeRepresentations(t *testing.T) {
	for _, raw := range []string{"-2147483648", "-2147483646", "-1", "2147483648", "2147483650", " 2147483652 ", "4294967295"} {
		if !IsSecurityEnabledGroupType(raw) {
			t.Fatalf("valid security bitfield rejected: %q", raw)
		}
	}
	for _, raw := range []string{"", "2", "bad", "-2147483649", "4294967296"} {
		if IsSecurityEnabledGroupType(raw) {
			t.Fatalf("invalid or nonsecurity bitfield accepted: %q", raw)
		}
		for _, raw := range []string{"-0", "0", "2147483647"} {
			if enabled, err := GroupTypeSecurityEnabled(raw); enabled || err != nil {
				t.Fatalf("valid nonsecurity bitfield %q: enabled=%v err=%v", raw, enabled, err)
			}
		}
	}
}

func TestConverterRequiresUnambiguousNameAndAcceptsAttributeCase(t *testing.T) {
	entry := ldap.NewEntry("CN=alice", map[string][]string{
		"SAMACCOUNTNAME": {"alice"}, "UIDNUMBER": {"65536"}, "GIDNUMBER": {"65537"},
		"DISPLAYNAME": {"Alice Display"}, "LOGINshell": {"/bin/sh"},
	})
	user, err := EntryToUserInfo(entry)
	if err != nil || user.Username != "alice" || user.Gecos != "Alice Display" || user.Shell != "/bin/sh" {
		t.Fatalf("attribute case changed metadata: %+v %v", user, err)
	}
	entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "sAMAccountName", Values: []string{"alice"}})
	if user, err := EntryToUserInfo(entry); user != nil || !errors.Is(err, ErrAmbiguousMapping) {
		t.Fatalf("duplicate account name accepted: %+v %v", user, err)
	}
}

func TestPOSIXIDContract(t *testing.T) {
	tests := []struct {
		raw  string
		want uint32
		kind error
	}{
		{"1", 1, nil},
		{"65536", 65536, nil},
		{"000123", 123, nil},
		{"4294967294", MaxPOSIXID, nil},
		{"", 0, ErrMissingMapping},
		{"0", 0, ErrInvalidMapping},
		{"4294967295", 0, ErrInvalidMapping},
		{"4294967296", 0, ErrInvalidMapping},
		{"18446744073709551616", 0, ErrInvalidMapping},
		{"-1", 0, ErrInvalidMapping},
		{"+1", 0, ErrInvalidMapping},
		{"1tail", 0, ErrInvalidMapping},
		{" 1", 0, ErrInvalidMapping},
		{"1 ", 0, ErrInvalidMapping},
		{"1\n", 0, ErrInvalidMapping},
		{"0x12", 0, ErrInvalidMapping},
		{"1.0", 0, ErrInvalidMapping},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			id, err := ParsePOSIXID(tt.raw, "uidNumber")
			if id != tt.want || !errors.Is(err, tt.kind) {
				t.Fatalf("value=%q id=%d err=%v; want %d %v", tt.raw, id, err, tt.want, tt.kind)
			}
			if tt.kind != nil {
				var typed *MappingError
				if !errors.As(err, &typed) || typed.Attribute != "uidNumber" {
					t.Fatalf("untyped error: %v", err)
				}
			}
		})
	}
}

func TestPOSIXAttributeCardinalityAndCase(t *testing.T) {
	for _, attributes := range [][]*ldap.EntryAttribute{
		{{Name: "uidNumber", Values: []string{"1", "2"}}},
		{{Name: "uidNumber", Values: []string{"1"}}, {Name: "UIDNUMBER", Values: []string{"1"}}},
	} {
		if _, err := POSIXID(&ldap.Entry{Attributes: attributes}, "uidNumber"); !errors.Is(err, ErrAmbiguousMapping) {
			t.Fatalf("ambiguous attribute accepted: %v", err)
		}
	}
	for _, entry := range []*ldap.Entry{
		ldap.NewEntry("CN=user", map[string][]string{"UIDNUMBER": {"65536"}}),
		{Attributes: []*ldap.EntryAttribute{{Name: "uidNumber", ByteValues: [][]byte{[]byte("65536")}}}},
	} {
		if id, err := POSIXID(entry, "uidNumber"); err != nil || id != 65536 {
			t.Fatalf("valid attribute rejected: %d %v", id, err)
		}
	}
	if _, err := POSIXID(nil, "uidNumber"); !errors.Is(err, ErrInvalidMapping) {
		t.Fatalf("nil entry not rejected: %v", err)
	}
}

func TestSingleAttributeValueSources(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		attrs []*ldap.EntryAttribute
		want  string
		err   error
	}{
		{
			name: "decoded values take precedence",
			attrs: []*ldap.EntryAttribute{
				{Name: "OBJECTSID", Values: []string{"decoded"}, ByteValues: [][]byte{[]byte("ignored")}},
				{Name: "objectSid;binary", Values: []string{"optioned"}},
				nil,
			},
			want: "decoded",
		},
		{
			name: "empty description does not count",
			attrs: []*ldap.EntryAttribute{
				{Name: "objectSid"},
				{Name: "OBJECTSID", ByteValues: [][]byte{{0, 0xff}}},
			},
			want: "\x00\xff",
		},
		{
			name:  "single empty value is missing",
			attrs: []*ldap.EntryAttribute{{Name: "objectSid", Values: []string{""}}},
			err:   ErrMissingMapping,
		},
		{
			name: "empty value still counts toward ambiguity",
			attrs: []*ldap.EntryAttribute{
				{Name: "objectSid", Values: []string{""}},
				{Name: "OBJECTSID", ByteValues: [][]byte{{0, 0xff}}},
			},
			err: ErrAmbiguousMapping,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SingleAttribute(&ldap.Entry{Attributes: tc.attrs}, "objectSid")
			if got != tc.want || !errors.Is(err, tc.err) {
				t.Fatalf("SingleAttribute = %q, %v; want %q, %v", got, err, tc.want, tc.err)
			}
		})
	}
}

func TestIdentitySIDContract(t *testing.T) {
	for raw, want := range map[string]string{
		"S-1-5-21-5-7-6-1001":                              "S-1-5-21-5-7-6-1001",
		"S-1-281474976710655-4294967295":                   "S-1-281474976710655-4294967295",
		"\x01\x01\x00\x00\x00\x00\x00\x05\xe8\x03\x00\x00": "S-1-5-1000",
	} {
		if sid, err := CanonicalSID(raw); err != nil || sid != want {
			t.Fatalf("SID = %q %v, want %q", sid, err, want)
		}
	}
	for _, raw := range []string{
		"", "invalid", "S-2-5-1", "S-1-5-", "S-1-05-1", "S-1-5-+1", "S-1-5-4294967296",
		"S-1-281474976710656-1", "S-1-5-1 ", "S-1-5" + strings.Repeat("-1", 16), "\x01\x02\x00", "\x01\x00\x00\x00\x00\x00\x00\x05x",
	} {
		if sid, err := CanonicalSID(raw); sid != "" || !errors.Is(err, ErrInvalidMapping) {
			t.Fatalf("malformed SID %q accepted: %q %v", raw, sid, err)
		}
	}
}

func TestExtractSIDMaximumComponents(t *testing.T) {
	t.Parallel()
	raw := [8 + 15*4]byte{1, 15}
	for i := 2; i < len(raw); i++ {
		raw[i] = 0xff
	}
	want := "S-1-281474976710655" + strings.Repeat("-4294967295", 15)
	if got := ExtractSID(string(raw[:])); got != want {
		t.Fatalf("ExtractSID = %q, want %q", got, want)
	}
}

func TestEntryConversionRejectsInvalidMapping(t *testing.T) {
	for _, field := range []string{"uidNumber", "gidNumber"} {
		for _, values := range [][]string{nil, {""}, {"0"}, {"bad"}, {"4294967295"}, {"1001", "1002"}} {
			entry := ldap.NewEntry("CN=user", map[string][]string{
				"sAMAccountName": {"alice"}, "uidNumber": {"1001"}, "gidNumber": {"1002"},
			})
			for _, attr := range entry.Attributes {
				if attr.Name == field {
					attr.Values = values
					attr.ByteValues = nil
				}
			}
			if user, err := EntryToUserInfo(entry); err == nil || user != nil {
				t.Fatalf("invalid %s=%v returned user: %+v %v", field, values, user, err)
			}
			if field == "gidNumber" {
				if group, err := EntryToGroupInfo(entry); err == nil || group != nil {
					t.Fatalf("invalid GID returned group: %+v %v", group, err)
				}
			}
		}
	}
	entry := ldap.NewEntry("CN=user", map[string][]string{
		"sAMAccountName": {"Alice"}, "uidNumber": {"65536"}, "gidNumber": {"65537"},
	})
	user, err := EntryToUserInfoWithHomeDirBase(entry, "/srv/users")
	if err != nil || user.UID != 65536 || user.GID != 65537 || user.HomeDirectory != "/srv/users/alice" || user.Shell != "/bin/bash" {
		t.Fatalf("valid mapping/defaults changed: %+v %v", user, err)
	}
}

func FuzzPOSIXMapping(f *testing.F) {
	for _, raw := range []string{"", "0", "1", "65536", "4294967294", "4294967295", "1tail"} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		id, err := ParsePOSIXID(raw, "uidNumber")
		if err != nil {
			if id != 0 {
				t.Fatal("failed mapping returned nonzero ID")
			}
			return
		}
		if id == 0 || id > MaxPOSIXID || raw == "" {
			t.Fatal("invalid successful ID")
		}
		for _, c := range raw {
			if c < '0' || c > '9' {
				t.Fatal("partial/nondecimal success")
			}
		}
	})
}
