package directory_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

func TestResolveDNsBatchingDedupAndDomainFilter(t *testing.T) {
	t.Parallel()

	base := "DC=example,DC=test"
	dns := make([]string, 0, 38)
	for i := range 35 {
		dns = append(dns, fmt.Sprintf("CN=User%02d,OU=Users,%s", i, base))
	}
	// Duplicate with different spacing/casing and an out-of-domain DN.
	dns = append(dns,
		"cn=user00, ou=users, dc=example, dc=test",
		"CN=Foreign,OU=Users,DC=other,DC=test",
	)

	batches := 0
	q := &stubQuerier{
		fn: func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
			batches++
			if strings.Contains(req.Filter, "DC=other") {
				t.Fatalf("out-of-domain DN leaked into query filter: %s", req.Filter)
			}
			// Return one entry per distinguishedName= occurrence in the batch filter.
			lowerFilter := strings.ToLower(req.Filter)
			var entries []adldap.Entry
			for i := range 35 {
				dn := fmt.Sprintf("CN=User%02d,OU=Users,%s", i, base)
				if strings.Contains(lowerFilter, strings.ToLower(dn)) {
					entries = append(entries, adldap.Entry{
						DN: dn,
						Attributes: []adldap.Attribute{
							{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte(fmt.Sprintf("user%02d", i))}},
						},
					})
				}
			}
			return entries, nil
		},
	}

	got, err := directory.ResolveDNs(t.Context(), q, base, dns, []string{schema.AttrSAMAccountName})
	if err != nil {
		t.Fatalf("ResolveDNs: %v", err)
	}
	if batches != 2 {
		t.Fatalf("batches = %d, want 2 (35 deduplicated DNs in batches of 32)", batches)
	}
	if len(got) != 35 {
		t.Fatalf("len(got) = %d, want 35", len(got))
	}
	entry := got[strings.ToLower("CN=User00,OU=Users,"+base)]
	if entry == nil || entry.Text(schema.AttrSAMAccountName) != "user00" {
		t.Fatalf("unexpected entry for User00: %+v", entry)
	}
}

func TestSearchUsersAndSearchGroups(t *testing.T) {
	t.Parallel()

	base := "DC=example,DC=test"
	enabled := true
	q := &stubQuerier{
		fn: func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
			return []adldap.Entry{{DN: "CN=Hit," + base, Attributes: []adldap.Attribute{{Name: "filterSeen", Values: [][]byte{[]byte(req.Filter)}}}}}, nil
		},
	}

	users, err := directory.SearchUsers(t.Context(), q, base, directory.UserSearchOptions{
		Name:         "ali",
		Department:   "Eng",
		Enabled:      &enabled,
		MemberOfDN:   "CN=Devs," + base,
		ExtraFilters: []string{"(!(description=bot))"},
		MaxEntries:   50,
	})
	if err != nil || len(users) != 1 {
		t.Fatalf("SearchUsers = (%d, %v)", len(users), err)
	}
	uFilter := users[0].Text("filterSeen")
	for _, wantSub := range []string{"(cn=ali*)", "(department=Eng)", "(!(userAccountControl:1.2.840.113556.1.4.803:=2))", "(memberOf=CN=Devs,DC=example,DC=test)", "(!(description=bot))"} {
		if !strings.Contains(uFilter, wantSub) {
			t.Errorf("user filter %q missing %q", uFilter, wantSub)
		}
	}

	if got, userFilterErr := directory.BuildUserSearchFilter(directory.UserSearchOptions{Name: "ali", Substring: true}); userFilterErr != nil || !strings.Contains(got, "(cn=*ali*)") {
		t.Fatalf("BuildUserSearchFilter = (%q, %v)", got, userFilterErr)
	}
	if got, grpFilterErr := directory.BuildGroupSearchFilter(directory.GroupSearchOptions{Name: "ops", Scope: directory.GroupScopeGlobal}); grpFilterErr != nil || !strings.Contains(got, "(cn=ops*)") {
		t.Fatalf("BuildGroupSearchFilter = (%q, %v)", got, grpFilterErr)
	}
	if got := directory.FilterUserTerm("alice"); got != "(|(sAMAccountName=alice)(userPrincipalName=alice)(sAMAccountName=*alice*)(cn=*alice*)(displayName=*alice*)(mail=*alice*))" {
		t.Fatalf("FilterUserTerm = %q", got)
	}
	if got := directory.FilterGroupTerm("ops"); got != "(|(sAMAccountName=ops)(cn=*ops*)(displayName=*ops*))" {
		t.Fatalf("FilterGroupTerm = %q", got)
	}
	if got := directory.FilterAccountEnabled(true); got != "(!(userAccountControl:1.2.840.113556.1.4.803:=2))" {
		t.Fatalf("FilterAccountEnabled(true) = %q", got)
	}
	parsedBase, err := adldap.ParseDN(base)
	if err != nil {
		t.Fatal(err)
	}
	selBase, selClause, err := directory.BuildSelectorFilter(directory.ObjectKindGroup, "guid", "00112233-4455-6677-8899-aabbccddeeff", parsedBase)
	if err != nil || selBase != parsedBase.String() || !strings.HasPrefix(selClause, "(objectGUID=\\33\\22\\11\\00") {
		t.Fatalf("BuildSelectorFilter(guid) = (%q, %q, %v)", selBase, selClause, err)
	}
	if _, _, upnErr := directory.BuildSelectorFilter(directory.ObjectKindGroup, "upn", "alice@example.test", parsedBase); !errors.Is(upnErr, directory.ErrMalformed) {
		t.Fatalf("group upn selector err = %v, want ErrMalformed", upnErr)
	}
	if _, _, dnErr := directory.BuildSelectorFilter(directory.ObjectKindGroup, "dn", "CN=A,DC=other,DC=test", parsedBase); !errors.Is(dnErr, directory.ErrMalformed) {
		t.Fatalf("out-of-base dn selector err = %v, want ErrMalformed", dnErr)
	}

	groups, err := directory.SearchGroups(t.Context(), q, base, directory.GroupSearchOptions{
		Name:      "dev",
		Substring: true,
		Scope:     directory.GroupScopeGlobal,
		Category:  directory.GroupCategorySecurity,
		MemberDN:  "CN=Alice," + base,
	})
	if err != nil || len(groups) != 1 {
		t.Fatalf("SearchGroups = (%d, %v)", len(groups), err)
	}
	gFilter := groups[0].Text("filterSeen")
	for _, wantSub := range []string{"(objectClass=group)", "(cn=*dev*)", "(groupType:1.2.840.113556.1.4.803:=2)", "(groupType:1.2.840.113556.1.4.803:=2147483648)", "(member=CN=Alice,DC=example,DC=test)"} {
		if !strings.Contains(gFilter, wantSub) {
			t.Errorf("group filter %q missing %q", gFilter, wantSub)
		}
	}

	// Invalid extra filter is rejected.
	if _, err := directory.SearchUsers(t.Context(), q, base, directory.UserSearchOptions{ExtraFilters: []string{"(unclosed"}}); err == nil {
		t.Fatal("invalid extra filter was accepted")
	}
}

func TestResolveSelectorAndResolvePrincipal(t *testing.T) {
	t.Parallel()

	base := "DC=example,DC=test"
	aliceDN := "CN=Alice,OU=Users," + base
	aliceEntry := adldap.Entry{
		DN:         aliceDN,
		Attributes: []adldap.Attribute{{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("alice")}}},
	}

	q := &stubQuerier{
		fn: func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
			switch {
			case req.Scope == adldap.ScopeBaseObject && strings.EqualFold(req.BaseDN, aliceDN):
				return []adldap.Entry{aliceEntry}, nil
			case strings.Contains(req.Filter, "(objectGUID="):
				return []adldap.Entry{aliceEntry}, nil
			case strings.Contains(req.Filter, "(objectSid="):
				return []adldap.Entry{aliceEntry}, nil
			case strings.Contains(req.Filter, "(sAMAccountName=alice)"):
				return []adldap.Entry{aliceEntry}, nil
			case strings.Contains(req.Filter, "(userPrincipalName=alice@example.test)"):
				return []adldap.Entry{aliceEntry}, nil
			case strings.Contains(req.Filter, "(cn=ambig*)"):
				return []adldap.Entry{aliceEntry, {DN: "CN=Alice2,OU=Users," + base}}, nil
			default:
				return nil, nil
			}
		},
	}

	for _, sel := range []string{
		"guid:00299570-246d-11d0-a768-00aa006e0529",
		"dn:" + aliceDN,
		aliceDN,
		"sam:alice",
		"upn:alice@example.test",
		"alice",
	} {
		entries, err := directory.ResolveSelector(t.Context(), q, base, base, directory.ObjectKindUser, sel, nil)
		if err != nil || len(entries) != 1 || entries[0].DN != aliceDN {
			t.Fatalf("ResolveSelector(%q) = (%v, %v)", sel, entries, err)
		}
	}

	ambig, err := directory.ResolveSelector(t.Context(), q, base, base, directory.ObjectKindUser, "ambig", nil)
	if err != nil || len(ambig) != 2 {
		t.Fatalf("ambiguous ResolveSelector = (%d, %v), want 2 entries", len(ambig), err)
	}

	if _, err := directory.ResolveSelector(t.Context(), q, base, base, directory.ObjectKindUser, "missing", nil); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("missing ResolveSelector err = %v, want ErrNotFound", err)
	}

	// ResolvePrincipal by SID, DN, and SAM.
	for _, raw := range []string{"S-1-5-21-100-200-300-1001", aliceDN, "alice"} {
		e, pErr := directory.ResolvePrincipal(t.Context(), q, base, raw, nil)
		if pErr != nil || e.DN != aliceDN {
			t.Fatalf("ResolvePrincipal(%q) = (%v, %v)", raw, e, pErr)
		}
	}
}

func TestPlanAndApplyAttributeChanges(t *testing.T) {
	t.Parallel()

	// Set no-op when equal set (different order).
	if after, _, changed := directory.PlanAttributeChanges([]string{"b", "a"}, directory.AttributeOp{
		Action: directory.AttrSet, Attribute: "description", Values: []string{"a", "b"},
	}); changed || !reflect.DeepEqual(after, []string{"b", "a"}) {
		t.Fatalf("set no-op = (%v, %v)", after, changed)
	}

	// Set empty on non-empty -> delete-all.
	after, ch, changed := directory.PlanAttributeChanges([]string{"old"}, directory.AttributeOp{
		Action: directory.AttrSet, Attribute: "description", Values: nil,
	})
	if !changed || after != nil || ch.Operation != adldap.MutationDeleteValues || len(ch.Attribute.Values) != 0 {
		t.Fatalf("set empty = (%v, %+v, %v)", after, ch, changed)
	}

	// Set empty on empty -> no-op.
	if _, _, emptyChanged := directory.PlanAttributeChanges(nil, directory.AttributeOp{
		Action: directory.AttrSet, Attribute: "description",
	}); emptyChanged {
		t.Fatal("set empty on empty should be no-op")
	}

	// Add filters existing and duplicates.
	after, ch, changed = directory.PlanAttributeChanges([]string{"a"}, directory.AttributeOp{
		Action: directory.AttrAdd, Attribute: "mail", Values: []string{"a", "b", "b"},
	})
	if !changed || !reflect.DeepEqual(after, []string{"a", "b"}) || ch.Operation != adldap.MutationAddValues || len(ch.Attribute.Values) != 1 || string(ch.Attribute.Values[0]) != "b" {
		t.Fatalf("add = (%v, %+v, %v)", after, ch, changed)
	}

	// Remove missing value -> no-op.
	if _, _, missingChanged := directory.PlanAttributeChanges([]string{"a"}, directory.AttributeOp{
		Action: directory.AttrRemove, Attribute: "mail", Values: []string{"z"},
	}); missingChanged {
		t.Fatal("remove missing should be no-op")
	}

	// Remove specific present value.
	after, ch, changed = directory.PlanAttributeChanges([]string{"a", "b"}, directory.AttributeOp{
		Action: directory.AttrRemove, Attribute: "mail", Values: []string{"b", "z"},
	})
	if !changed || !reflect.DeepEqual(after, []string{"a"}) || ch.Operation != adldap.MutationDeleteValues || len(ch.Attribute.Values) != 1 || string(ch.Attribute.Values[0]) != "b" {
		t.Fatalf("remove specific = (%v, %+v, %v)", after, ch, changed)
	}

	// Remove empty Values -> delete-all.
	after, ch, changed = directory.PlanAttributeChanges([]string{"a", "b"}, directory.AttributeOp{
		Action: directory.AttrRemove, Attribute: "mail",
	})
	if !changed || after != nil || ch.Operation != adldap.MutationDeleteValues || len(ch.Attribute.Values) != 0 {
		t.Fatalf("remove all = (%v, %+v, %v)", after, ch, changed)
	}

	// ApplyAttributeChanges validates MutationApplied.
	mut := &mockMutator{result: adldap.MutationResult{Outcome: adldap.MutationApplied}}
	if _, err := directory.ApplyAttributeChanges(t.Context(), mut, "CN=Alice,DC=example,DC=test", []adldap.MutationChange{ch}); err != nil {
		t.Fatalf("ApplyAttributeChanges: %v", err)
	}
	mutRejected := &mockMutator{result: adldap.MutationResult{Outcome: adldap.MutationRejected, ResultCode: adldap.ResultInsufficientAccessRights}}
	if _, err := directory.ApplyAttributeChanges(t.Context(), mutRejected, "CN=Alice,DC=example,DC=test", []adldap.MutationChange{ch}); err == nil {
		t.Fatal("ApplyAttributeChanges accepted non-applied outcome")
	}
}

func TestQuerierFirstHelpers(t *testing.T) {
	t.Parallel()

	owner, _ := secdesc.ParseSID("S-1-5-32-544")
	sdWire, _ := secdesc.Encode(secdesc.SecurityDescriptor{Control: secdesc.ControlSelfRelative, Owner: &owner})

	q := &stubQuerier{
		fn: func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
			return []adldap.Entry{{
				DN: req.BaseDN,
				Attributes: []adldap.Attribute{
					{Name: "nTSecurityDescriptor", Values: [][]byte{sdWire}},
				},
			}}, nil
		},
	}
	sd, err := directory.ReadSecurityDescriptorQuery(t.Context(), q, "CN=Target,DC=example,DC=test", 0x07)
	if err != nil || sd.Owner == nil || sd.Owner.String() != "S-1-5-32-544" {
		t.Fatalf("ReadSecurityDescriptorQuery = (%+v, %v)", sd, err)
	}
}
