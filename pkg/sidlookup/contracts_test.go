package sidlookup

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
)

func TestSIDLookupErrorsAndMalformedResults(t *testing.T) {
	for _, test := range []struct {
		name string
		get  func(*Lookup) error
	}{
		{"name", func(l *Lookup) error { _, _, err := l.LookupName("alice"); return err }},
		{"sid", func(l *Lookup) error { _, _, err := l.LookupSID("S-1-5-42"); return err }},
		{"tokens", func(l *Lookup) error { _, err := l.GetUserSIDsBySID("S-1-5-42"); return err }},
		{"aliases", func(l *Lookup) error { _, err := l.GetUserAliasSIDsBySID("S-1-5-42"); return err }},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, cause := range []error{context.Canceled, errors.New("directory unavailable")} {
				l := NewLookup(nil, membershipSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) { return nil, cause }), "DC=test", "")
				if err := test.get(l); !errors.Is(err, cause) {
					t.Fatalf("cause lost: %v", err)
				}
			}
			for _, result := range []*ldap.SearchResult{
				nil,
				{},
				{Entries: []*ldap.Entry{nil}},
				{Entries: []*ldap.Entry{ldap.NewEntry("CN=a", nil), ldap.NewEntry("CN=b", nil)}},
				{Entries: []*ldap.Entry{ldap.NewEntry("CN=a", nil)}},
			} {
				l := NewLookup(nil, membershipSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) { return result, nil }), "DC=test", "")
				if err := test.get(l); err == nil {
					t.Fatalf("malformed or ambiguous identity accepted: %+v", result)
				}
			}
		})
	}
}

func TestTokenMembershipFailsClosedAtEveryStage(t *testing.T) {
	target := "S-1-5-42"
	for _, failure := range []string{"search", "nil", "empty", "duplicate", "nil-entry", "foreign-sid", "foreign-dn", "bad-token"} {
		t.Run(failure, func(t *testing.T) {
			cause := errors.New("token read unavailable")
			calls := 0
			l := NewLookup(nil, membershipSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
				calls++
				entry := ldap.NewEntry("CN=alice,DC=test", map[string][]string{"objectSid": {target}, "tokenGroups": {"S-1-5-43"}})
				result := &ldap.SearchResult{Entries: []*ldap.Entry{entry}}
				if calls == 1 {
					return result, nil
				}
				switch failure {
				case "search":
					return result, cause
				case "nil":
					return nil, nil
				case "empty":
					result.Entries = nil
				case "duplicate":
					result.Entries = append(result.Entries, entry)
				case "nil-entry":
					result.Entries[0] = nil
				case "foreign-sid":
					result.Entries[0] = ldap.NewEntry(entry.DN, map[string][]string{"objectSid": {"S-1-5-99"}})
				case "foreign-dn":
					entry.DN = "CN=bob,DC=test"
				case "bad-token":
					result.Entries[0] = ldap.NewEntry(entry.DN, map[string][]string{"objectSid": {target}, "tokenGroups": {"S-1-5-43", "S-not-valid"}})
				}
				return result, nil
			}), "DC=test", "")
			sids, err := l.GetUserSIDsBySID(target)
			if calls != 2 || sids != nil || err == nil || (failure == "search" && !errors.Is(err, cause)) {
				t.Fatalf("partial or foreign memberships selected: %v %v calls=%d", sids, err, calls)
			}
		})
	}
}

func TestSIDNameValidControlsAndEscaping(t *testing.T) {
	raw := string([]byte{1, 1, 0, 0, 0, 0, 0, 5, 42, 0, 0, 0})
	for _, class := range []string{"user", "group", "USER", "GROUP"} {
		l := NewLookup(nil, membershipSearcher(func(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
			if r.BaseDN != "DC=test" || r.Scope != ldap.ScopeWholeSubtree ||
				(r.Filter != "(objectSid=S-1-5-42)" && r.Filter != "(sAMAccountName=ali\\2ace)") {
				t.Errorf("lookup request: %+v", r)
			}
			return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=alice,DC=test",
				map[string][]string{"sAMAccountName": {"ali*ce"}, "objectSid": {raw}, "objectClass": {class}})}}, nil
		}), "DC=test", "")
		wantType := 1
		if strings.EqualFold(class, "group") {
			wantType = 2
		}
		if name, kind, err := l.LookupSID("S-1-5-42"); err != nil || name != "ali*ce" || kind != wantType {
			t.Fatalf("SID lookup = %q %d %v", name, kind, err)
		}
		if sid, kind, err := l.LookupName("ali*ce"); err != nil || sid != "S-1-5-42" || kind != wantType {
			t.Fatalf("name lookup = %q %d %v", sid, kind, err)
		}
	}
}

func TestTokenIdentityValidationAndDNFallback(t *testing.T) {
	for _, scenario := range []string{"foreign-sid", "invalid-dn", "missing-dn", "fallback-dn", "no-aliases", "invalid-input"} {
		calls := 0
		l := NewLookup(nil, membershipSearcher(func(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
			calls++
			dn, sid := "CN=alice,DC=test", "S-1-5-42"
			if calls == 1 {
				switch scenario {
				case "foreign-sid":
					sid = "S-1-5-99"
				case "invalid-dn":
					dn = "not a DN"
				case "missing-dn", "fallback-dn":
					dn = ""
				}
			}
			attrs := map[string][]string{"objectSid": {sid}}
			if scenario == "fallback-dn" {
				attrs["distinguishedName"] = []string{"CN=alice,DC=test"}
				if calls == 2 && r.BaseDN != "CN=alice,DC=test" {
					t.Error("DN fallback was not used as the base-object target")
				}
			}
			return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry(dn, attrs)}}, nil
		}), "DC=test", "")
		target := "S-1-5-42"
		if scenario == "invalid-input" {
			target = "S-not-valid"
		}
		values, err := l.GetUserAliasSIDsBySID(target)
		if scenario == "fallback-dn" || scenario == "no-aliases" {
			if err != nil || len(values) != 0 || calls != 2 {
				t.Fatalf("valid no-alias control: %v %v calls=%d", values, err, calls)
			}
		} else if values != nil || err == nil || calls > 1 || scenario == "invalid-input" && calls != 0 {
			t.Fatalf("invalid token target selected: %v %v calls=%d", values, err, calls)
		}
	}
}

func TestAliasExpansionFailureAndValidControls(t *testing.T) {
	const (
		transport     = "transport"
		validUnsigned = "valid-unsigned"
		equivalentDN  = "equivalent-dn"
		conflictingDN = "conflicting-dn"
		distribution  = "distribution"
		badType       = "bad-type"
		groupType     = "groupType"
	)
	for _, scenario := range []string{
		transport, "nil", "nil-entry", "missing-sid", "foreign-sid", "valid-signed", validUnsigned,
		"duplicate", equivalentDN, conflictingDN, distribution, badType,
	} {
		calls := 0
		cause := errors.New("alias read failed")
		l := NewLookup(nil, membershipSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
			calls++
			if calls < 3 {
				return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=alice,DC=test",
					map[string][]string{"objectSid": {"S-1-5-42"}, "tokenGroups": {"S-1-5-43"}})}}, nil
			}
			if scenario == transport {
				return nil, cause
			}
			if scenario == "nil" {
				return nil, nil
			}
			if scenario == "nil-entry" {
				return &ldap.SearchResult{Entries: []*ldap.Entry{nil}}, nil
			}
			sid, kind := "S-1-5-43", "-2147483644"
			switch scenario {
			case "missing-sid":
				sid = ""
			case "foreign-sid":
				sid = "S-1-5-99"
			case validUnsigned:
				kind = "2147483652"
			case distribution:
				kind = "4"
			case badType:
				kind = "invalid"
			}
			attrs := map[string][]string{"objectSid": {sid}, groupType: {kind}}
			entry := ldap.NewEntry(`CN=alias\, west,DC=test`, attrs)
			entries := []*ldap.Entry{entry}
			switch scenario {
			case "duplicate":
				entries = append(entries, entry)
			case equivalentDN:
				entries = append(entries, ldap.NewEntry(`cn=ALIAS\2c WEST,dc=TEST`, attrs))
			case conflictingDN:
				entries = append(entries, ldap.NewEntry("CN=another,DC=test", attrs))
			}
			return &ldap.SearchResult{Entries: entries}, nil
		}), "DC=test", "")
		values, err := l.GetUserAliasSIDsBySID("S-1-5-42")
		switch scenario {
		case "valid-signed", validUnsigned, "duplicate", equivalentDN:
			if err != nil || !reflect.DeepEqual(values, []string{"S-1-5-43"}) {
				t.Fatalf("valid aliases = %v %v", values, err)
			}
		case distribution, badType:
			if err != nil || len(values) != 0 {
				t.Fatalf("non-security alias was included: %v %v", values, err)
			}
		case conflictingDN:
			mapping, ok := errors.AsType[*ldapattr.MappingError](err)
			if values != nil || !errors.Is(err, ldapattr.ErrAmbiguousMapping) || !ok || mapping.Attribute != "objectSid" {
				t.Fatalf("aliases = %v, error = %v; want nil aliases and ambiguous objectSid", values, err)
			}
		default:
			if values != nil || err == nil || scenario == transport && !errors.Is(err, cause) {
				t.Fatalf("alias failure lost or partially selected: %v %v", values, err)
			}
		}
		if calls != 3 {
			t.Fatalf("alias target did not reach the expected stage: %d", calls)
		}
	}
}

func TestTokenMembershipBinaryTextAndDeduplication(t *testing.T) {
	target := "S-1-5-42"
	raw := string([]byte{1, 1, 0, 0, 0, 0, 0, 5, 43, 0, 0, 0})
	for _, tokens := range [][]string{nil, {raw, "S-1-5-43", target}} {
		l := NewLookup(nil, membershipSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
			return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=alice,DC=test",
				map[string][]string{"objectSid": {target}, "tokenGroups": tokens})}}, nil
		}), "DC=test", "")
		want := []string{target}
		if len(tokens) != 0 {
			want = append(want, "S-1-5-43")
		}
		if sids, err := l.GetUserSIDsBySID(target); err != nil || !reflect.DeepEqual(sids, want) {
			t.Fatalf("memberships = %v %v, want %v", sids, err, want)
		}
	}
}

func TestMembershipAndLookupAttributeNamesAreCaseInsensitive(t *testing.T) {
	l := NewLookup(nil, membershipSearcher(func(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
		if strings.Contains(r.Filter, "objectClass=group") {
			return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=devs,DC=test", map[string][]string{
				"OBJECTSID": {"S-1-5-43"}, "GROUPTYPE": {"-2147483644"},
			})}}, nil
		}
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=alice,DC=test", map[string][]string{
			"OBJECTSID": {"S-1-5-42"}, "TOKENGROUPS": {"S-1-5-43"}, "SAMACCOUNTNAME": {"alice"}, "OBJECTCLASS": {"USER"},
		})}}, nil
	}), "DC=test", "")
	if values, err := l.GetUserAliasSIDsBySID("S-1-5-42"); err != nil || !reflect.DeepEqual(values, []string{"S-1-5-43"}) {
		t.Fatalf("attribute casing lost alias membership: %v %v", values, err)
	}
	if value, kind, err := l.LookupSID("S-1-5-42"); err != nil || value != "alice" || kind != 1 {
		t.Fatalf("attribute casing lost SID identity: %q %d %v", value, kind, err)
	}
	if value, kind, err := l.LookupName("alice"); err != nil || value != "S-1-5-42" || kind != 1 {
		t.Fatalf("attribute casing lost name identity: %q %d %v", value, kind, err)
	}
}

func TestTokenDNFallbackRejectsAmbiguity(t *testing.T) {
	calls := 0
	l := NewLookup(nil, membershipSearcher(func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		calls++
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", map[string][]string{
			"objectSid": {"S-1-5-42"}, "distinguishedName": {"CN=alice,DC=test", "CN=bob,DC=test"},
		})}}, nil
	}), "DC=test", "")
	if values, err := l.GetUserSIDsBySID("S-1-5-42"); values != nil || err == nil || calls != 1 {
		t.Fatalf("ambiguous DN fallback selected: %v %v searches=%d", values, err, calls)
	}
}
