package directory_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

func TestFilterBuilders(t *testing.T) {
	t.Parallel()

	if f := directory.FilterInChain("memberOf", "CN=A (1),DC=example,DC=test"); !strings.Contains(f, `\281\29`) {
		t.Fatalf("FilterInChain did not escape parens: %q", f)
	}
	if f := directory.FilterPrefix("sAMAccountName", "a*b"); f != `(sAMAccountName=a\2ab*)` {
		t.Fatalf("FilterPrefix = %q", f)
	}
	if f := directory.FilterSubstring("cn", "a(b)"); f != `(cn=*a\28b\29*)` {
		t.Fatalf("FilterSubstring = %q", f)
	}
	if f := directory.FilterGroupScope(directory.GroupScopeUniversal); !strings.Contains(f, schema.MatchingRuleBitAnd) {
		t.Fatalf("FilterGroupScope = %q", f)
	}
	if f := directory.FilterGroupCategory(false); !strings.HasPrefix(f, "(!") {
		t.Fatalf("FilterGroupCategory(false) = %q", f)
	}
	for _, f := range []string{
		directory.FilterUsers(),
		directory.FilterGroups(),
		directory.FilterComputers(),
		directory.FilterAccounts(),
		directory.FilterDisabledAccounts(),
		directory.FilterAnd(directory.FilterUsers(), directory.FilterDisabledAccounts()),
		directory.FilterOr(directory.FilterGroups(), directory.FilterComputers()),
	} {
		if err := adldap.ValidateFilter(f); err != nil {
			t.Errorf("invalid filter %q: %v", f, err)
		}
	}
}

func TestResolvePrimaryGroupSIDAndBatchResolveSIDs(t *testing.T) {
	t.Parallel()

	userSID, _ := secdesc.ParseSID("S-1-5-21-100-200-300-1001")
	pgSID, err := directory.ResolvePrimaryGroupSID(userSID, 513)
	if err != nil || pgSID.String() != "S-1-5-21-100-200-300-513" {
		t.Fatalf("ResolvePrimaryGroupSID = (%v, %v)", pgSID, err)
	}
	if _, zeroErr := directory.ResolvePrimaryGroupSID(userSID, 0); !errors.Is(zeroErr, directory.ErrMalformed) {
		t.Fatalf("zero RID err = %v, want ErrMalformed", zeroErr)
	}

	// Build 35 SIDs to exercise > 32 batching (2 LDAP searches).
	sids := make([]secdesc.SID, 35)
	for i := range sids {
		s, _ := secdesc.ParseSID(fmt.Sprintf("S-1-5-21-100-200-300-%d", 1000+i))
		sids[i] = s
	}
	var calls int
	searcher := rootSearcher(func(_ context.Context, _ *ldap.SearchRequest) ([]adldap.Entry, error) {
		calls++
		start := (calls - 1) * 32
		end := min(start+32, len(sids))
		rows := make([]adldap.Entry, 0, end-start)
		for i := start; i < end; i++ {
			wire, _ := secdesc.EncodeSID(sids[i])
			rows = append(rows, adldap.Entry{
				DN:         fmt.Sprintf("CN=U%d,DC=example,DC=test", i),
				Attributes: []adldap.Attribute{enrollmentAttr(schema.AttrObjectSID, wire)},
			})
		}
		return rows, nil
	})
	resolved, err := directory.ResolveSIDs(t.Context(), searcher, "DC=example,DC=test", sids, []string{schema.AttrCN})
	if err != nil || calls != 2 || len(resolved) != 35 {
		t.Fatalf("ResolveSIDs = (len=%d, calls=%d, err=%v)", len(resolved), calls, err)
	}
}

func TestEffectiveMembershipAndTokenGroups(t *testing.T) {
	t.Parallel()

	groupSID, _ := secdesc.ParseSID("S-1-5-21-100-200-300-513")
	nestedSID, _ := secdesc.ParseSID("S-1-5-21-100-200-300-2001")
	nestedWire, _ := secdesc.EncodeSID(nestedSID)

	searcher := rootSearcher(func(_ context.Context, req *ldap.SearchRequest) ([]adldap.Entry, error) {
		if strings.Contains(req.Filter, "(objectClass=group)") {
			return []adldap.Entry{{
				DN:         "CN=Nested,DC=example,DC=test",
				Attributes: []adldap.Attribute{enrollmentAttr(schema.AttrObjectSID, nestedWire)},
			}}, nil
		}
		if !strings.Contains(req.Filter, "primaryGroupID=513") || !strings.Contains(req.Filter, "primaryGroupID=2001") {
			t.Fatalf("expected both root and nested primaryGroupID in filter: %s", req.Filter)
		}
		return []adldap.Entry{
			{DN: "CN=Alice,DC=example,DC=test"},
			{DN: "CN=Bob,DC=example,DC=test"},
			{DN: "CN=Charlie,DC=example,DC=test"},
		}, nil
	})

	users, complete, err := directory.EffectiveGroupUsers(
		t.Context(), searcher, "DC=example,DC=test", "CN=Domain Users,DC=example,DC=test", groupSID,
		directory.MembershipOptions{MaxEntries: 2},
	)
	if err != nil || complete || len(users) != 2 {
		t.Fatalf("EffectiveGroupUsers capped = (len=%d, complete=%v, err=%v)", len(users), complete, err)
	}

	// ReadTokenGroups
	s1Wire, _ := secdesc.EncodeSID(groupSID)
	s2Wire, _ := secdesc.EncodeSID(nestedSID)
	tgSearcher := rootSearcher(func(_ context.Context, req *ldap.SearchRequest) ([]adldap.Entry, error) {
		if req.Scope != ldap.ScopeBaseObject {
			t.Fatalf("ReadTokenGroups scope = %d, want BaseObject", req.Scope)
		}
		return []adldap.Entry{{
			DN:         "CN=Alice,DC=example,DC=test",
			Attributes: []adldap.Attribute{enrollmentAttr("tokenGroups", s1Wire, s2Wire)},
		}}, nil
	})
	tgs, err := directory.ReadTokenGroups(t.Context(), tgSearcher, "CN=Alice,DC=example,DC=test")
	if err != nil || len(tgs) != 2 || tgs[0].String() != groupSID.String() {
		t.Fatalf("ReadTokenGroups = (%v, %v)", tgs, err)
	}
}

func TestPOSIXFiltersAndPlanMemberChanges(t *testing.T) {
	t.Parallel()

	if got := directory.FilterPOSIXUsers(); got != "(&(uidNumber=*)(gidNumber=*))" {
		t.Fatalf("FilterPOSIXUsers = %q", got)
	}
	if got := directory.FilterPOSIXGroups(); got != "(gidNumber=*)" {
		t.Fatalf("FilterPOSIXGroups = %q", got)
	}

	plan, err := directory.PlanMemberChanges(
		[]string{"CN=Alice,DC=example,DC=test", "CN=Bob,DC=example,DC=test"},
		[]string{"cn=alice,dc=example,dc=test", "CN=Charlie,DC=example,DC=test"},
		[]string{"CN=Bob,DC=example,DC=test", "CN=Ghost,DC=example,DC=test"},
	)
	if err != nil {
		t.Fatalf("PlanMemberChanges: %v", err)
	}
	if len(plan.Added) != 1 || plan.Added[0] != "CN=Charlie,DC=example,DC=test" {
		t.Fatalf("Added = %v", plan.Added)
	}
	if len(plan.Removed) != 1 || plan.Removed[0] != "CN=Bob,DC=example,DC=test" {
		t.Fatalf("Removed = %v", plan.Removed)
	}
	if len(plan.Unchanged) != 2 || len(plan.Changes) != 2 {
		t.Fatalf("Unchanged=%v Changes=%+v", plan.Unchanged, plan.Changes)
	}

	if _, err := directory.PlanMemberChanges(
		nil,
		[]string{"CN=Alice,DC=example,DC=test"},
		[]string{"cn=alice,dc=example,dc=test"},
	); !errors.Is(err, directory.ErrMalformed) {
		t.Fatalf("conflict err = %v, want ErrMalformed", err)
	}

	groupSID, _ := secdesc.ParseSID("S-1-5-21-100-200-300-513")
	q := funcQuerier(func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
		if strings.Contains(req.Filter, "(objectClass=group)") {
			return nil, nil
		}
		if !strings.Contains(req.Filter, "(sAMAccountName=*ali*)") {
			t.Fatalf("expected ExtraFilter in query: %s", req.Filter)
		}
		return []adldap.Entry{{DN: "CN=Alice,DC=example,DC=test"}}, nil
	})
	rows, complete, err := directory.EffectiveGroupUsersQuery(
		t.Context(), q, "DC=example,DC=test", "CN=Domain Users,DC=example,DC=test", groupSID,
		directory.MembershipOptions{ExtraFilter: "(sAMAccountName=*ali*)"},
	)
	if err != nil || !complete || len(rows) != 1 {
		t.Fatalf("EffectiveGroupUsersQuery = (len=%d, complete=%v, err=%v)", len(rows), complete, err)
	}
}
