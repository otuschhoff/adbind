package domain

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

func nativeGraphEntry(name, class, rid string, members ...string) *ldap.Entry {
	return ldap.NewEntry("CN="+name+","+nativeMemberBase, map[string][]string{
		"objectClass": {class}, "objectSid": {"S-1-5-21-5-7-6-" + rid}, "member": members,
	})
}

func TestNativeGroupMembersFlattenNonPOSIXNestedGroupsCyclesAndDuplicates(t *testing.T) {
	alice := nativeGraphEntry("alice", "user", "1001")
	bob := nativeGraphEntry("bob", "user", "1002")
	root := nativeGraphEntry("root-group", "group", "2001")
	nested := nativeGraphEntry("nested", "group", "2002", bob.DN, alice.DN, root.DN)
	root = nativeGraphEntry("root-group", "group", "2001", alice.DN, nested.DN, alice.DN)
	entries := map[string]*ldap.Entry{alice.DN: alice, bob.DN: bob, nested.DN: nested, root.DN: root}
	got, err := readNativeGroupMembers(t.Context(), nativeMemberBase, root.GetAttributeValue("objectSid"),
		func(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
			if result := nativeGraphMetadataPage(request); result != nil {
				return result, nil
			}
			entry := root
			if request.Scope == ldap.ScopeBaseObject {
				entry = entries[request.BaseDN]
			}
			return &ldap.SearchResult{Entries: []*ldap.Entry{entry}}, nil
		})
	if err != nil || !slices.Equal(got, []string{alice.GetAttributeValue("objectSid"), bob.GetAttributeValue("objectSid")}) {
		t.Fatalf("nested/cyclic/non-POSIX group flattening: %v %v", got, err)
	}
}

func TestNativeGroupMembersNeverDropUnresolvedWrongClassOrPartialNestedEdges(t *testing.T) {
	for _, failure := range []string{"unavailable", "missing", "foreign", "wrong-DN", "wrong-SID", "computer", "ranged", "duplicate-SID", "too-large"} {
		t.Run(failure, func(t *testing.T) {
			alice := nativeGraphEntry("alice", "user", "1001")
			nested := nativeGraphEntry("nested", "group", "2002", alice.DN)
			root := nativeGraphEntry("root-group", "group", "2001", alice.DN, nested.DN)
			cause := errors.New("nested source failed")
			got, err := readNativeGroupMembers(t.Context(), nativeMemberBase, root.GetAttributeValue("objectSid"),
				func(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
					if result := nativeGraphMetadataPage(request); result != nil {
						return result, nil
					}
					entry := root
					if request.BaseDN == alice.DN {
						entry = alice
					}
					if request.BaseDN == nested.DN {
						entry = nested
						switch failure {
						case "unavailable":
							return nil, cause
						case "missing":
							return &ldap.SearchResult{}, nil
						case "foreign":
							entry.DN = "CN=nested,DC=foreign,DC=test"
						case "wrong-DN":
							entry.DN = alice.DN
						case "wrong-SID", "duplicate-SID":
							entry = nativeGraphEntry("nested", "group", "1001")
						case "computer":
							entry = nativeGraphEntry("nested", "computer", "2002")
						case "ranged":
							entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "member;range=0-1499", Values: []string{alice.DN}})
						case "too-large":
							entry = nativeGraphEntry("nested", "group", "2002", make([]string, maxNativeMembershipSIDs)...)
						}
					}
					return &ldap.SearchResult{Entries: []*ldap.Entry{entry}}, nil
				})
			if got != nil || err == nil {
				t.Fatalf("nested mandatory member silently disappeared: %v %v", got, err)
			}
			if failure == "unavailable" && !errors.Is(err, cause) {
				t.Fatalf("nested failure hidden: %v", err)
			}
			if failure == "too-large" && identityquery.CodeOf(err) != identityquery.TooLarge {
				t.Fatalf("nested expansion did not respect bound: %v", err)
			}
		})
	}
}

func aliasEntry(name, rid, groupType string, members ...string) *ldap.Entry {
	entry := nativeGraphEntry(name, "group", rid, members...)
	entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "groupType", Values: []string{groupType}})
	return entry
}

type aliasDirectory struct {
	root    *ldap.Entry
	objects map[string]*ldap.Entry
	aliases []*ldap.Entry
}

func newAliasDirectory() aliasDirectory {
	alice := nativeGraphEntry("alice", "user", "1001")
	group := nativeGraphEntry("nested", "group", "2000")
	foreign := ldap.NewEntry("CN=foreign,CN=ForeignSecurityPrincipals,"+nativeMemberBase, map[string][]string{
		"objectClass": {"foreignSecurityPrincipal"}, "objectSid": {"S-1-5-21-3-6-5-1001"},
	})
	return aliasDirectory{
		root: ldap.NewEntry(nativeMemberBase, map[string][]string{"objectClass": {"domainDNS"}, "objectSid": {"S-1-5-21-5-7-6"}}),
		objects: map[string]*ldap.Entry{
			alice.GetAttributeValue("objectSid"): alice, group.GetAttributeValue("objectSid"): group,
			foreign.GetAttributeValue("objectSid"): foreign,
		},
		aliases: []*ldap.Entry{
			aliasEntry("local-users", "3001", "-2147483644", alice.DN),
			aliasEntry("local-groups", "3002", "2147483652", group.DN),
			aliasEntry("local-foreign", "3003", "2147483652", foreign.DN),
		},
	}
}

func (d aliasDirectory) search(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	if request.Scope == ldap.ScopeBaseObject {
		return &ldap.SearchResult{Entries: []*ldap.Entry{d.root}}, nil
	}
	if strings.HasPrefix(request.Filter, "(objectSid=") {
		sid := strings.TrimSuffix(strings.TrimPrefix(request.Filter, "(objectSid="), ")")
		result := &ldap.SearchResult{}
		if entry := d.objects[sid]; entry != nil {
			result.Entries = []*ldap.Entry{entry}
		}
		return result, nil
	}
	var entries []*ldap.Entry
	for _, alias := range d.aliases {
		for _, dn := range alias.GetAttributeValues("member") {
			if strings.Contains(request.Filter, "(member="+ldap.EscapeFilter(dn)+")") {
				entries = append(entries, alias)
				break
			}
		}
	}
	offset := 0
	control, ok := ldap.FindControl(request.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
	if !ok {
		return nil, errors.New("alias fixture expected a request paging control")
	}
	if len(control.Cookie) != 0 {
		offset, _ = strconv.Atoi(string(control.Cookie))
	}
	response := ldap.NewControlPaging(1)
	result := &ldap.SearchResult{Controls: []ldap.Control{response}}
	if offset < len(entries) {
		result.Entries = entries[offset : offset+1]
		if offset+1 < len(entries) {
			response.SetCookie([]byte(strconv.Itoa(offset + 1)))
		}
	}
	return result, nil
}

func TestNativeAliasesProveArbitraryUserGroupAndForeignPrincipalSets(t *testing.T) {
	directory := newAliasDirectory()
	for _, test := range []struct {
		input, want []string
	}{
		{[]string{nativeMemberSID}, []string{"S-1-5-21-5-7-6-3001"}},
		{[]string{"S-1-5-21-5-7-6-2000"}, []string{"S-1-5-21-5-7-6-3002"}},
		{[]string{"S-1-5-21-3-6-5-1001"}, []string{"S-1-5-21-5-7-6-3003"}},
		{[]string{nativeMemberSID, nativeMemberSID, "S-1-5-21-5-7-6-2000", "S-1-5-21-3-6-5-1001"}, []string{"S-1-5-21-5-7-6-3001", "S-1-5-21-5-7-6-3002", "S-1-5-21-5-7-6-3003"}},
		{[]string{"S-1-5-21-5-7-6-9999"}, nil},
		{nil, nil},
	} {
		got, err := readNativeAliases(t.Context(), nativeMemberBase, "S-1-5-21-5-7-6", test.input, directory.search)
		if err != nil || !slices.Equal(got, test.want) {
			t.Fatalf("direct arbitrary alias-set membership: %v %v, want %v", got, err, test.want)
		}
	}
	// Direct SAMR membership is not a recursive user-token substitution.
	directory.aliases = append(directory.aliases, aliasEntry("alias-of-alias", "3004", "2147483652", directory.aliases[0].DN))
	got, err := readNativeAliases(t.Context(), nativeMemberBase, "S-1-5-21-5-7-6", []string{nativeMemberSID}, directory.search)
	if err != nil || !slices.Equal(got, []string{"S-1-5-21-5-7-6-3001"}) {
		t.Fatalf("alias set became recursive token expansion: %v %v", got, err)
	}
}

func TestNativeAliasesRejectPartialWrongScopeDistributionAndMissingProof(t *testing.T) {
	cause := errors.New("alias page failed")
	for _, failure := range []string{"page-error", "missing-control", "duplicate-control", "cookie-loop", "foreign-alias", "distribution", "global", "wrong-member", "ranged-member", "duplicate-member", "duplicate-SID", "referral"} {
		t.Run(failure, func(t *testing.T) {
			directory := newAliasDirectory()
			got, err := readNativeAliases(t.Context(), nativeMemberBase, "S-1-5-21-5-7-6",
				[]string{nativeMemberSID, "S-1-5-21-5-7-6-2000", "S-1-5-21-3-6-5-1001"},
				func(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
					result, err := directory.search(request)
					if len(request.Controls) == 0 {
						return result, err
					}
					if err != nil {
						return result, err
					}
					page, ok := ldap.FindControl(request.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
					if !ok {
						return nil, errors.New("alias fixture received an unexpected request control")
					}
					if len(page.Cookie) == 0 {
						return result, err
					}
					entry := result.Entries[0]
					switch failure {
					case "page-error":
						return result, cause
					case "missing-control":
						result.Controls = nil
					case "duplicate-control":
						result.Controls = append(result.Controls, ldap.NewControlPaging(256))
					case "cookie-loop":
						control, ok := ldap.FindControl(result.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
						if !ok {
							return nil, errors.New("alias fixture did not produce a response paging control")
						}
						control.SetCookie([]byte("1"))
					case "foreign-alias":
						entry.GetAttributeValues("objectSid")[0] = "S-1-5-21-3-6-5-3002"
					case "distribution":
						entry.GetAttributeValues("groupType")[0] = "4"
					case "global":
						entry.GetAttributeValues("groupType")[0] = "-2147483646"
					case "wrong-member":
						entry.GetAttributeValues("member")[0] = "CN=unknown," + nativeMemberBase
					case "ranged-member":
						entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "member;range=0-1499", Values: []string{nativeMemberBase}})
					case "duplicate-member":
						entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "MEMBER", Values: []string{nativeMemberBase}})
					case "duplicate-SID":
						entry.GetAttributeValues("objectSid")[0] = directory.aliases[0].GetAttributeValue("objectSid")
					case "referral":
						result.Referrals = []string{"ldap://foreign.invalid"}
					}
					return result, err
				})
			if got != nil || err == nil {
				t.Fatalf("partial/unproven aliases became fake success: %v %v", got, err)
			}
			if failure == "page-error" && !errors.Is(err, cause) {
				t.Fatalf("source failure hidden: %v", err)
			}
		})
	}
}

func TestNativeAliasesUnavailableProviderNeverInventsEmptySuccess(t *testing.T) {
	d := identityDomain(t, aliasEntry("cached-alias", "3001", "2147483652", "CN=alice,"+nativeMemberBase))
	if got, err := d.NativeAliasSIDs("S-1-5-21-5-7-6", []string{nativeMemberSID}); got != nil || err == nil {
		t.Fatalf("sparse cached aliases became complete success: %v %v", got, err)
	}
	if got, err := readNativeAliases(t.Context(), nativeMemberBase, "S-1-5-21-3-6-5", []string{nativeMemberSID}, newAliasDirectory().search); got != nil || !errors.Is(err, ldapattr.ErrInvalidMapping) {
		t.Fatalf("wrong domain source accepted: %v %v", got, err)
	}
}

func TestNativeUserMembershipDomainOnlyAndProvenAliasExpansionDiffer(t *testing.T) {
	directory := newAliasDirectory()
	search := func(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
		if strings.Contains(request.Filter, "(&(objectClass=user)") || request.BaseDN == "CN=alice,"+nativeMemberBase {
			return &ldap.SearchResult{Entries: []*ldap.Entry{
				nativeTokenEntry("513", "S-1-5-21-5-7-6-2000", "S-1-5-21-3-6-5-1001"),
			}}, nil
		}
		return directory.search(request)
	}
	base := []string{nativeMemberSID, "S-1-5-21-5-7-6-513", "S-1-5-21-5-7-6-2000", "S-1-5-21-3-6-5-1001"}
	for _, domainOnly := range []bool{true, false} {
		want := slices.Clone(base)
		if !domainOnly {
			want = append(want, "S-1-5-21-5-7-6-3001", "S-1-5-21-5-7-6-3002", "S-1-5-21-5-7-6-3003")
		}
		got, err := readNativeUserMembership(t.Context(), nativeMemberBase, nativeMemberSID, domainOnly, search)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("domain-only/native alias expansion conflated: %v %v want %v", got, err, want)
		}
	}
	cause := errors.New("alias expansion unavailable")
	if got, err := readNativeUserMembership(t.Context(), nativeMemberBase, nativeMemberSID, false,
		func(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
			if len(request.Controls) != 0 {
				return nil, cause
			}
			return search(request)
		}); got != nil || !errors.Is(err, cause) {
		t.Fatalf("full token silently fell back to unexpanded token: %v %v", got, err)
	}
}

func TestNativeSIDNameTypeSeparatesDomainLocalAliasesFromSemanticGroups(t *testing.T) {
	for _, test := range []struct {
		raw  string
		want uint32
	}{
		{"-2147483644", 4},
		{"2147483652", 4},
		{"4", 4},
		{"-2147483646", 2},
		{"2147483656", 2},
		{"", 0},
		{"0", 0},
		{"6", 0},
		{"bogus", 0},
		{"4294967296", 0},
	} {
		entry := aliasEntry("typed-group", "2001", test.raw)
		kind, err := readNativeSIDNameType(t.Context(), nativeMemberBase, entry.GetAttributeValue("objectSid"),
			func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
				return &ldap.SearchResult{Entries: []*ldap.Entry{entry}}, nil
			})
		if test.want == 0 {
			if kind != 0 || err == nil {
				t.Fatalf("invalid groupType acquired native type: %q %d %v", test.raw, kind, err)
			}
		} else if err != nil || kind != test.want {
			t.Fatalf("groupType native alias distinction: %q %d %v", test.raw, kind, err)
		}
	}
	user := nativeGraphEntry("typed-user", "user", "1001")
	sid := user.GetAttributeValue("objectSid")
	kind, err := readNativeSIDNameType(t.Context(), nativeMemberBase, sid,
		func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
			return &ldap.SearchResult{Entries: []*ldap.Entry{user}}, nil
		})
	if err != nil || kind != 1 {
		t.Fatalf("native user type unexpectedly requires groupType: %d %v", kind, err)
	}
	for _, entries := range [][]*ldap.Entry{
		nil,
		{user, user},
		{nativeGraphEntry("wrong-sid", "user", "1002")},
		{nativeGraphEntry("wrong-class", "contact", "1001")},
	} {
		if kind, err := readNativeSIDNameType(t.Context(), nativeMemberBase, sid,
			func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
				return &ldap.SearchResult{Entries: entries}, nil
			}); kind != 0 || err == nil {
			t.Fatalf("unproven native SID type accepted: %d %v", kind, err)
		}
	}
	unavailable := errors.New("native SID type source unavailable")
	if kind, err := readNativeSIDNameType(t.Context(), nativeMemberBase, sid,
		func(*ldap.SearchRequest) (*ldap.SearchResult, error) { return nil, unavailable }); kind != 0 || !errors.Is(err, unavailable) {
		t.Fatalf("native SID type source failure became metadata: %d %v", kind, err)
	}
}
