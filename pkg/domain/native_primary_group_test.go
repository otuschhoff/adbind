package domain

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/ldap/v3"
)

func nativeGraphMetadataPage(request *ldap.SearchRequest) *ldap.SearchResult {
	if request.Scope == ldap.ScopeBaseObject && request.BaseDN == nativeMemberBase {
		return &ldap.SearchResult{Entries: []*ldap.Entry{
			ldap.NewEntry(nativeMemberBase, map[string][]string{
				"objectClass": {"domainDNS"}, "objectSid": {"S-1-5-21-5-7-6"},
			}),
		}}
	}
	if strings.Contains(request.Filter, "(primaryGroupID=") {
		return &ldap.SearchResult{Controls: []ldap.Control{ldap.NewControlPaging(256)}}
	}
	return nil
}

func nativePrimaryUser(name, rid, primary, uid string) *ldap.Entry {
	entry := nativeGraphEntry(name, "user", rid)
	entry.Attributes = append(entry.Attributes,
		&ldap.EntryAttribute{Name: "primaryGroupID", Values: []string{primary}},
		&ldap.EntryAttribute{Name: "uidNumber", Values: []string{uid}})
	return entry
}

func TestNativeGroupPrimaryMembersIncludeNestedPrimaryOnlyUsersAndDeduplicatePages(t *testing.T) {
	alice := nativePrimaryUser("alice", "1001", "2001", "21001")
	bob := nativePrimaryUser("bob", "1002", "2002", "21002")
	carol := nativeGraphEntry("carol", "user", "1003")
	nested := nativeGraphEntry("nested", "group", "2002", carol.DN)
	root := nativeGraphEntry("root", "group", "2001", nested.DN, carol.DN)
	entries := map[string]*ldap.Entry{nested.DN: nested, carol.DN: carol}
	rootPages, nestedPages := 0, 0
	got, err := readNativeGroupMembers(t.Context(), nativeMemberBase, root.GetAttributeValue("objectSid"),
		func(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
			switch {
			case strings.Contains(request.Filter, "(primaryGroupID=2001)"):
				rootPages++
				control := ldap.NewControlPaging(256)
				incoming, ok := ldap.FindControl(request.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
				if !ok {
					return nil, errors.New("primary group fixture expected a paging control")
				}
				if rootPages == 1 {
					control.SetCookie([]byte("next-primary-page"))
				} else if string(incoming.Cookie) != "next-primary-page" {
					t.Fatalf("primary group paging cookie was lost: %q", incoming.Cookie)
				}
				return &ldap.SearchResult{Entries: []*ldap.Entry{alice}, Controls: []ldap.Control{control}}, nil
			case strings.Contains(request.Filter, "(primaryGroupID="):
				nestedPages++
				return &ldap.SearchResult{Entries: []*ldap.Entry{bob}, Controls: []ldap.Control{ldap.NewControlPaging(256)}}, nil
			}
			if result := nativeGraphMetadataPage(request); result != nil {
				return result, nil
			}
			entry := root
			if request.Scope == ldap.ScopeBaseObject {
				entry = entries[request.BaseDN]
			}
			return &ldap.SearchResult{Entries: []*ldap.Entry{entry}}, nil
		})
	want := []string{carol.GetAttributeValue("objectSid"), alice.GetAttributeValue("objectSid"), bob.GetAttributeValue("objectSid")}
	if err != nil || !slices.Equal(got, want) || rootPages != 2 || nestedPages != 1 {
		t.Fatalf("primary-only or duplicate nested membership lost: %v %v pages=%d/%d", got, err, rootPages, nestedPages)
	}
}

func TestNativeGroupPrimaryMembersNeverPublishPartialOrUnprovenResults(t *testing.T) {
	for _, failure := range []string{
		"source", "missing-control", "duplicate-control", "repeated-cookie", "oversized-cookie", "referral",
		"wrong-primary", "missing-primary", "wrong-domain", "foreign-DN", "computer", "wrong-class",
		"missing-uid", "bad-uid", "duplicate-uid", "too-large",
	} {
		t.Run(failure, func(t *testing.T) {
			root := nativeGraphEntry("root", "group", "2001")
			alice := nativePrimaryUser("alice", "1001", "2001", "21001")
			cause := errors.New("primary membership source failed")
			got, err := readNativeGroupMembers(t.Context(), nativeMemberBase, root.GetAttributeValue("objectSid"),
				func(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
					if strings.Contains(request.Filter, "(primaryGroupID=") {
						control := ldap.NewControlPaging(256)
						result := &ldap.SearchResult{Entries: []*ldap.Entry{alice}, Controls: []ldap.Control{control}}
						switch failure {
						case "source":
							return nil, cause
						case "missing-control":
							result.Controls = nil
						case "duplicate-control":
							result.Controls = append(result.Controls, ldap.NewControlPaging(256))
						case "repeated-cookie":
							control.SetCookie([]byte("repeat"))
						case "oversized-cookie":
							control.SetCookie(make([]byte, 4097))
						case "referral":
							result.Referrals = []string{"ldap://unproven.example.test"}
						case "wrong-primary":
							alice = nativePrimaryUser("alice", "1001", "2002", "21001")
						case "missing-primary":
							alice = nativePrimaryUser("alice", "1001", "", "21001")
						case "wrong-domain":
							alice = ldap.NewEntry(alice.DN, map[string][]string{
								"objectClass": {"user"}, "objectSid": {"S-1-5-21-7-7-9-1001"},
								"primaryGroupID": {"2001"}, "uidNumber": {"21001"},
							})
						case "foreign-DN":
							alice.DN = "CN=alice,DC=foreign,DC=test"
						case "computer":
							alice.Attributes = append(alice.Attributes, &ldap.EntryAttribute{Name: "objectClass", Values: []string{"computer"}})
						case "wrong-class":
							alice = nativeGraphEntry("alice", "group", "1001")
						case "missing-uid":
							alice = nativePrimaryUser("alice", "1001", "2001", "")
						case "bad-uid":
							alice = nativePrimaryUser("alice", "1001", "2001", "0")
						case "duplicate-uid":
							alice.Attributes = append(alice.Attributes, &ldap.EntryAttribute{Name: "uidNumber", Values: []string{"21002"}})
						case "too-large":
							result.Entries = make([]*ldap.Entry, maxNativeMembershipSIDs+1)
							for i := range result.Entries {
								result.Entries[i] = alice
							}
							return result, nil
						}
						result.Entries[0] = alice
						return result, nil
					}
					if result := nativeGraphMetadataPage(request); result != nil {
						return result, nil
					}
					return &ldap.SearchResult{Entries: []*ldap.Entry{root}}, nil
				})
			if got != nil || err == nil {
				t.Fatalf("partial primary membership was published: %v %v", got, err)
			}
			if failure == "source" && !errors.Is(err, cause) {
				t.Fatalf("primary source failure hidden: %v", err)
			}
		})
	}
}

func TestNativeGroupPrimaryRIDCannotCrossDomainAuthority(t *testing.T) {
	root := nativeGraphEntry("foreign-group", "group", "2001")
	for _, attribute := range root.Attributes {
		if attribute.Name == "objectSid" {
			attribute.Values = []string{"S-1-5-21-7-7-9-2001"}
		}
	}
	got, err := readNativeGroupMembers(t.Context(), nativeMemberBase, root.GetAttributeValue("objectSid"),
		func(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
			if strings.Contains(request.Filter, "(primaryGroupID=") {
				t.Fatal("foreign RID was used to search local primary membership")
			}
			if result := nativeGraphMetadataPage(request); result != nil {
				return result, nil
			}
			return &ldap.SearchResult{Entries: []*ldap.Entry{root}}, nil
		})
	if got != nil || !errors.Is(err, ldapattr.ErrInvalidMapping) {
		t.Fatalf("foreign group acquired local primary membership: %v %v", got, err)
	}
}

func TestNativeGroupBuiltinMembersDoNotReuseLocalDomainPrimaryRID(t *testing.T) {
	alice := nativeGraphEntry("alice", "user", "1001")
	root := aliasEntry("builtin-users", "545", "-2147483643", alice.DN)
	for _, attribute := range root.Attributes {
		if attribute.Name == "objectSid" {
			attribute.Values = []string{"S-1-5-32-545"}
		}
	}
	got, err := readNativeGroupMembers(t.Context(), nativeMemberBase, "S-1-5-32-545",
		func(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
			if strings.Contains(request.Filter, "(primaryGroupID=") {
				t.Fatal("BUILTIN RID was used as an AD domain primary RID")
			}
			if result := nativeGraphMetadataPage(request); result != nil {
				return result, nil
			}
			entry := root
			if request.BaseDN == alice.DN {
				entry = alice
			}
			return &ldap.SearchResult{Entries: []*ldap.Entry{entry}}, nil
		})
	if err != nil || !slices.Equal(got, []string{alice.GetAttributeValue("objectSid")}) {
		t.Fatalf("explicit AD BUILTIN membership was lost: %v %v", got, err)
	}
}

func TestNativeAliasProofSeparatesADDomainAndBuiltinNamespaces(t *testing.T) {
	directory := newAliasDirectory()
	domainSID := directory.root.GetAttributeValue("objectSid")
	alice := "S-1-5-21-5-7-6-1001"
	search := func(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
		if strings.Contains(request.Filter, "(groupType:") &&
			!strings.Contains(request.Filter, "(!(groupType:1.2.840.113556.1.4.803:=1))") {
			t.Fatal("AD-domain alias proof also searched the BUILTIN namespace")
		}
		return directory.search(request)
	}
	if got, err := readNativeAliases(t.Context(), nativeMemberBase, domainSID, []string{alice}, search); err != nil || len(got) != 1 {
		t.Fatalf("ordinary AD-domain alias proof failed: %v %v", got, err)
	}
	member := directory.objects[alice]
	if member == nil || len(directory.aliases) == 0 {
		t.Fatal("missing AD-domain alias fixture")
	}
	directory.aliases[0] = aliasEntry("mis-scoped-builtin", "3001", "-2147483643", member.DN)
	if got, err := readNativeAliases(t.Context(), nativeMemberBase, domainSID, []string{alice}, search); got != nil || err == nil {
		t.Fatalf("BUILTIN flag was accepted as an AD-domain alias: %v %v", got, err)
	}
}
