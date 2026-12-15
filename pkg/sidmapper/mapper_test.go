package sidmapper

import (
	"errors"
	"fmt"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
)

type mappingSearcher func(*ldap.SearchRequest) (*ldap.SearchResult, error)

func (s mappingSearcher) Search(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return s(req)
}

func mappingEntry(id, sid string) *ldap.Entry {
	return ldap.NewEntry("CN=alice,DC=example,DC=test", map[string][]string{
		"uidNumber": {id}, "gidNumber": {id}, "objectSid": {sid},
	})
}

func TestSIDMappingRejectsInvalidPOSIXValues(t *testing.T) {
	for _, value := range []string{"", "garbage", "-1", "+1", "1tail", " 1", "1 ", "0", "4294967295", "4294967296", "18446744073709551616"} {
		t.Run(fmt.Sprintf("%q", value), func(t *testing.T) {
			m := NewMapper(mappingSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
				return &ldap.SearchResult{Entries: []*ldap.Entry{mappingEntry(value, "S-1-5-21-5-7-6-1001")}}, nil
			}), "DC=example,DC=test")
			for _, convert := range []func(string) (uint32, error){m.SIDToUID, m.SIDToGID} {
				if id, err := convert("S-1-5-21-5-7-6-1001"); err == nil || id != 0 {
					t.Fatalf("invalid value %q mapped to %d without failure: %v", value, id, err)
				}
			}
		})
	}
}

func TestSIDMappingRejectsAmbiguity(t *testing.T) {
	m := NewMapper(mappingSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		return &ldap.SearchResult{Entries: []*ldap.Entry{
			mappingEntry("1001", "S-1-5-21-5-7-6-1001"),
			mappingEntry("1001", "S-1-5-21-5-7-6-1002"),
		}}, nil
	}), "DC=example,DC=test")
	if _, err := m.SIDToUID("S-1-5-21-5-7-6-1001"); err == nil {
		t.Fatal("ambiguous SID lookup succeeded")
	}
	if _, err := m.UIDToSID(1001); err == nil {
		t.Fatal("duplicate UID lookup succeeded")
	}
}

func TestReverseMappingRejectsMissingOrMalformedSID(t *testing.T) {
	for _, raw := range []string{"", "invalid", "S-1-5-", "\x01\x02\x00"} {
		m := NewMapper(mappingSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
			return &ldap.SearchResult{Entries: []*ldap.Entry{mappingEntry("1001", raw)}}, nil
		}), "DC=example,DC=test")
		if sid, err := m.UIDToSID(1001); err == nil || sid != "" {
			t.Fatalf("malformed SID %q succeeded: %q %v", raw, sid, err)
		}
	}
}

func TestMappingPreservesSearchError(t *testing.T) {
	want := errors.New("directory unavailable")
	m := NewMapper(mappingSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		return nil, want
	}), "DC=example,DC=test")
	_, err := m.SIDToUID("S-1-5-21-5-7-6-1001")
	if !errors.Is(err, want) {
		t.Fatalf("search error lost: %v", err)
	}
}

func TestValidateIDRejectsIncompleteSearch(t *testing.T) {
	const attribute = "uidNumber"
	const base = "DC=example,DC=test"
	entry := mappingEntry("1001", "S-1-5-21-5-7-6-1001")
	for _, tt := range []struct {
		name        string
		referralAt  int
		wantQueries int
		wantErr     error
	}{
		{name: "id lookup has a reference", referralAt: 1, wantQueries: 1, wantErr: ldapattr.ErrInvalidMapping},
		{name: "sid lookup has a reference", referralAt: 2, wantQueries: 2, wantErr: ldapattr.ErrInvalidMapping},
		{name: "both replies complete", referralAt: 0, wantQueries: 2, wantErr: nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			queries := 0
			m := NewMapper(mappingSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
				queries++
				result := ldap.SearchResult{Entries: []*ldap.Entry{entry}, Referrals: nil, Controls: nil}
				if queries == tt.referralAt {
					result.Referrals = []string{"ldap://other.example.test"}
				}
				return &result, nil
			}), base)
			if err := m.ValidateID(entry, "user", attribute); !errors.Is(err, tt.wantErr) {
				t.Errorf("ValidateID error = %v; want %v", err, tt.wantErr)
			}
			if queries != tt.wantQueries {
				t.Errorf("searches = %d; want %d", queries, tt.wantQueries)
			}
		})
	}
}

func TestDistinctSIDRoundTripsAndIDBounds(t *testing.T) {
	for _, id := range []uint32{1, 65536, ldapattr.MaxPOSIXID} {
		sid := fmt.Sprintf("S-1-5-21-5-7-6-%d", id)
		entry := mappingEntry(fmt.Sprint(id), sid)
		m := NewMapper(mappingSearcher(func(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
			if req.BaseDN != "DC=example,DC=test" || req.Scope != ldap.ScopeWholeSubtree {
				t.Fatal("mapping escaped its directory scope")
			}
			return &ldap.SearchResult{Entries: []*ldap.Entry{entry}}, nil
		}), "DC=example,DC=test")
		for _, from := range []func(string) (uint32, error){m.SIDToUID, m.SIDToGID} {
			if actual, err := from(sid); err != nil || actual != id {
				t.Fatalf("forward %s: %d %v", sid, actual, err)
			}
		}
		for _, reverse := range []func(uint32) (string, error){m.UIDToSID, m.GIDToSID} {
			if actual, err := reverse(id); err != nil || actual != sid {
				t.Fatalf("reverse %d: %q %v", id, actual, err)
			}
		}
	}
}

func TestForwardMappingDetectsDuplicateNumericIDs(t *testing.T) {
	entry := mappingEntry("1001", "S-1-5-21-5-7-6-1001")
	other := mappingEntry("1001", "S-1-5-21-3-6-5-1001")
	other.DN = "CN=bob,DC=example,DC=test"
	m := NewMapper(mappingSearcher(func(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
		if req.Filter == "(&(objectClass=user)(uidNumber=1001))" {
			return &ldap.SearchResult{Entries: []*ldap.Entry{entry, other}}, nil
		}
		return &ldap.SearchResult{Entries: []*ldap.Entry{entry}}, nil
	}), "DC=example,DC=test")
	if id, err := m.SIDToUID("S-1-5-21-5-7-6-1001"); id != 0 || !errors.Is(err, ldapattr.ErrAmbiguousMapping) {
		t.Fatalf("duplicate UID forward success: %d %v", id, err)
	}
}

func TestMappingNeverReturnsUncheckedSearchResults(t *testing.T) {
	for _, result := range []*ldap.SearchResult{nil, {}, {Entries: []*ldap.Entry{nil}}} {
		m := NewMapper(mappingSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) { return result, nil }), "")
		if id, err := m.SIDToUID("S-1-5-21-5-7-6-1001"); err == nil || id != 0 {
			t.Fatalf("invalid result succeeded: %d %v", id, err)
		}
	}
	m := NewMapper(mappingSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		t.Fatal("invalid numeric input reached LDAP")
		return nil, nil
	}), "")
	for _, id := range []uint32{0, ^uint32(0)} {
		for _, reverse := range []func(uint32) (string, error){m.UIDToSID, m.GIDToSID} {
			if _, err := reverse(id); !errors.Is(err, ldapattr.ErrInvalidMapping) {
				t.Fatalf("invalid input not rejected: %v", err)
			}
		}
	}
}

func TestReverseMappingRejectsDuplicateSIDAndChangedIdentity(t *testing.T) {
	entry := mappingEntry("1001", "S-1-5-21-5-7-6-1001")
	other := mappingEntry("1002", "S-1-5-21-5-7-6-1001")
	other.DN = "CN=bob,DC=example,DC=test"
	for _, reverseEntries := range [][]*ldap.Entry{{entry, other}, {other}} {
		m := NewMapper(mappingSearcher(func(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
			if req.Filter == "(&(objectClass=user)(uidNumber=1001))" {
				return &ldap.SearchResult{Entries: []*ldap.Entry{entry}}, nil
			}
			return &ldap.SearchResult{Entries: reverseEntries}, nil
		}), "DC=example,DC=test")
		if sid, err := m.UIDToSID(1001); sid != "" || !errors.Is(err, ldapattr.ErrAmbiguousMapping) {
			t.Fatalf("noninvertible mapping accepted: %q %v", sid, err)
		}
	}
}

func TestScalarUIDDoesNotRequirePrimaryGID(t *testing.T) {
	entry := ldap.NewEntry("CN=alice,DC=example,DC=test", map[string][]string{
		"sAMAccountName": {"alice"}, "uidNumber": {"65536"}, "objectSid": {"S-1-5-21-5-7-6-1001"},
	})
	m := NewMapper(mappingSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		return &ldap.SearchResult{Entries: []*ldap.Entry{entry}}, nil
	}), "DC=example,DC=test")
	if id, err := m.SIDToUID("S-1-5-21-5-7-6-1001"); id != 65536 || err != nil {
		t.Fatalf("scalar UID incorrectly requires GID: %d %v", id, err)
	}
	if user, err := ldapattr.EntryToUserInfo(entry); user != nil || !errors.Is(err, ldapattr.ErrMissingMapping) {
		t.Fatalf("full metadata accepted missing primary GID: %+v %v", user, err)
	}
}

func TestBinarySIDReverseRoundTrip(t *testing.T) {
	raw := "\x01\x05\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00\x05\x00\x00\x00\x07\x00\x00\x00\x06\x00\x00\x00\xe9\x03\x00\x00"
	m := NewMapper(mappingSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		return &ldap.SearchResult{Entries: []*ldap.Entry{mappingEntry("65536", raw)}}, nil
	}), "")
	if sid, err := m.UIDToSID(65536); err != nil || sid != "S-1-5-21-5-7-6-1001" {
		t.Fatalf("binary reverse SID rejected: %q %v", sid, err)
	}
}
