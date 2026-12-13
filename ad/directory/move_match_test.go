package directory_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

func TestParseContainerDNResolveAndPlanMove(t *testing.T) {
	t.Parallel()

	base := "DC=example,DC=test"

	// 1. Full DN, 2. Relative DN, 3. Slash-separated OU path (with escaping).
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{raw: "OU=Engineering,OU=Users,DC=example,DC=test", want: "OU=Engineering,OU=Users,DC=example,DC=test"},
		{raw: "OU=Engineering,OU=Users", want: "OU=Engineering,OU=Users,DC=example,DC=test"},
		{raw: "Users / Engineering", want: "OU=Engineering,OU=Users,DC=example,DC=test"},
		{raw: `Dept, A / Team+B`, want: `OU=Team\+B,OU=Dept\, A,DC=example,DC=test`},
	} {
		dn, err := directory.ParseContainerDN(tc.raw, base)
		wantDN, wErr := adldap.ParseDN(tc.want)
		if err != nil || wErr != nil || !dn.EqualFold(wantDN) {
			t.Fatalf("ParseContainerDN(%q) = (%v, %v), want %q", tc.raw, dn, err, tc.want)
		}
	}

	for _, bad := range []string{
		"",
		"   ",
		"OU=Eng,DC=other,DC=test",
		"Users//Engineering",
		"/Users",
		"Users/",
		"=bad",
	} {
		if _, err := directory.ParseContainerDN(bad, base); !errors.Is(err, directory.ErrMalformed) {
			t.Errorf("ParseContainerDN(%q) err = %v, want ErrMalformed", bad, err)
		}
	}

	// ResolveContainer + PlanMove (normal move, SameParent, missing container, descendant move).
	targetDN := "OU=Engineering,OU=Users," + base
	currentOU := "OU=Staff,OU=Users," + base
	objDN := `CN=Smith\, Alice,` + currentOU

	q := &stubQuerier{
		fn: func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
			if req.Scope != adldap.ScopeBaseObject {
				t.Fatalf("expected ScopeBaseObject, got %v", req.Scope)
			}
			if strings.EqualFold(req.BaseDN, targetDN) {
				return []adldap.Entry{{DN: targetDN}}, nil
			}
			if strings.EqualFold(req.BaseDN, currentOU) {
				return []adldap.Entry{{DN: currentOU}}, nil
			}
			return nil, adldap.NewResultError(adldap.ResultNoSuchObject, errors.New("not found"))
		},
	}

	resolved, err := directory.ResolveContainer(t.Context(), q, base, "Users / Engineering")
	wantTargetCanonical, errT := adldap.ParseDN(targetDN)
	wantCurrentCanonical, errC := adldap.ParseDN(currentOU)
	wantObjCanonical, errO := adldap.ParseDN(objDN)
	if errT != nil || errC != nil || errO != nil {
		t.Fatalf("parse test DNs: %v %v %v", errT, errC, errO)
	}
	if err != nil || resolved != wantTargetCanonical.String() {
		t.Fatalf("ResolveContainer = (%q, %v), want %q", resolved, err, wantTargetCanonical.String())
	}
	if _, notFoundErr := directory.ResolveContainer(t.Context(), q, base, "Users / Missing"); !errors.Is(notFoundErr, directory.ErrNotFound) {
		t.Fatalf("ResolveContainer missing err = %v, want ErrNotFound", notFoundErr)
	}

	plan, err := directory.PlanMove(t.Context(), q, base, objDN, "Users / Engineering")
	if err != nil {
		t.Fatalf("PlanMove: %v", err)
	}
	wantNewDN := `cn=Smith\, Alice,` + wantTargetCanonical.String()
	if plan.SameParent || plan.OldDN != wantObjCanonical.String() || plan.NewDN != wantNewDN || plan.TargetParentDN != wantTargetCanonical.String() {
		t.Fatalf("unexpected MovePlan: %+v (want OldDN=%q NewDN=%q Target=%q)", plan, wantObjCanonical.String(), wantNewDN, wantTargetCanonical.String())
	}

	samePlan, err := directory.PlanMove(t.Context(), q, base, objDN, "Users / Staff")
	if err != nil {
		t.Fatalf("PlanMove SameParent: %v", err)
	}
	if !samePlan.SameParent || samePlan.NewDN != samePlan.OldDN || samePlan.TargetParentDN != wantCurrentCanonical.String() {
		t.Fatalf("unexpected SameParent MovePlan: %+v", samePlan)
	}

	// Reject moving domain root itself.
	if _, rootErr := directory.PlanMove(t.Context(), q, base, base, "Users / Engineering"); !errors.Is(rootErr, directory.ErrMalformed) {
		t.Fatalf("PlanMove(domain root) err = %v, want ErrMalformed", rootErr)
	}
}

func TestMatchPrincipalsClassifyAndGroupKind(t *testing.T) {
	t.Parallel()

	base := "DC=example,DC=test"
	alice := adldap.Entry{
		DN: "CN=Alice,OU=Users," + base,
		Attributes: []adldap.Attribute{
			{Name: schema.AttrObjectClass, Values: [][]byte{[]byte("top"), []byte("person"), []byte("user")}},
			{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("alice")}},
		},
	}
	aliceAdmin := adldap.Entry{
		DN: "CN=Alice Admin,OU=Users," + base,
		Attributes: []adldap.Attribute{
			{Name: schema.AttrObjectClass, Values: [][]byte{[]byte("top"), []byte("person"), []byte("user")}},
			{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("alice-adm")}},
		},
	}
	bob := adldap.Entry{
		DN: "CN=Bob,OU=Users," + base,
		Attributes: []adldap.Attribute{
			{Name: schema.AttrObjectClass, Values: [][]byte{[]byte("top"), []byte("person"), []byte("user")}},
			{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("bob")}},
		},
	}

	q := &stubQuerier{
		fn: func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
			if strings.Contains(req.Filter, "alice") {
				return []adldap.Entry{alice, aliceAdmin}, nil
			}
			if strings.Contains(req.Filter, "many*") {
				return []adldap.Entry{alice, aliceAdmin, bob}, nil
			}
			return nil, nil
		},
	}

	// PreferExactSAM narrows 2 matches down to exact "alice".
	matched, err := directory.MatchPrincipals(t.Context(), q, base, "alice", directory.MatchOptions{
		Kinds:          []directory.PrincipalKind{directory.PrincipalUser},
		PreferExactSAM: true,
		MaxResults:     1,
	})
	if err != nil || len(matched) != 1 || matched[0].Text(schema.AttrSAMAccountName) != "alice" {
		t.Fatalf("MatchPrincipals PreferExactSAM = (%v, %v)", matched, err)
	}

	// Exceeding MaxResults returns *TooManyMatchesError matching ErrTooManyMatches.
	_, err = directory.MatchPrincipals(t.Context(), q, base, "many*", directory.MatchOptions{
		MaxResults: 2,
	})
	if !errors.Is(err, directory.ErrTooManyMatches) {
		t.Fatalf("MatchPrincipals overflow err = %v, want ErrTooManyMatches", err)
	}
	var tooMany *directory.TooManyMatchesError
	if !errors.As(err, &tooMany) || tooMany.Matched != 3 || tooMany.Limit != 2 || !reflect.DeepEqual(tooMany.Previews, []string{"alice", "alice-adm"}) {
		t.Fatalf("unexpected TooManyMatchesError: %+v", tooMany)
	}

	// Missing returns ErrNotFound.
	if _, nfErr := directory.MatchPrincipals(t.Context(), q, base, "nobody", directory.MatchOptions{}); !errors.Is(nfErr, directory.ErrNotFound) {
		t.Fatalf("MatchPrincipals missing err = %v, want ErrNotFound", nfErr)
	}

	// Wildcard-only patterns are rejected with ErrMalformed.
	for _, wild := range []string{"*", "***"} {
		if _, wErr := directory.MatchPrincipals(t.Context(), q, base, wild, directory.MatchOptions{}); !errors.Is(wErr, directory.ErrMalformed) {
			t.Errorf("MatchPrincipals(%q) err = %v, want ErrMalformed", wild, wErr)
		}
	}

	// PrincipalOther must not skip validating subsequent invalid kinds.
	if _, kErr := directory.MatchPrincipals(t.Context(), q, base, "alice", directory.MatchOptions{
		Kinds: []directory.PrincipalKind{directory.PrincipalOther, "bogus"},
	}); !errors.Is(kErr, directory.ErrMalformed) {
		t.Fatalf("MatchPrincipals(PrincipalOther + bogus) err = %v, want ErrMalformed", kErr)
	}

	// LDAP ResultSizeLimitExceeded is mapped to *TooManyMatchesError when MaxResults > 0.
	sizeLimitQ := &stubQuerier{
		fn: func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
			if strings.Contains(req.Filter, "***") {
				t.Fatalf("consecutive wildcards were not collapsed: %s", req.Filter)
			}
			return nil, adldap.NewResultError(adldap.ResultSizeLimitExceeded, errors.New("size limit"))
		},
	}
	if _, slErr := directory.MatchPrincipals(t.Context(), sizeLimitQ, base, "a***b", directory.MatchOptions{MaxResults: 5}); !errors.Is(slErr, directory.ErrTooManyMatches) {
		t.Fatalf("SizeLimitExceeded err = %v, want ErrTooManyMatches", slErr)
	}

	// ClassifyObjectClass (computer takes precedence over user).
	compEntry := &adldap.Entry{Attributes: []adldap.Attribute{{Name: schema.AttrObjectClass, Values: [][]byte{[]byte("top"), []byte("user"), []byte("computer")}}}}
	grpEntry := &adldap.Entry{Attributes: []adldap.Attribute{
		{Name: schema.AttrObjectClass, Values: [][]byte{[]byte("top"), []byte("group")}},
		{Name: "groupType", Values: [][]byte{[]byte("-2147483646")}}, // Global Security
	}}
	distGrpEntry := &adldap.Entry{Attributes: []adldap.Attribute{
		{Name: "groupType", Values: [][]byte{[]byte("8")}}, // Universal Distribution
	}}
	contactEntry := &adldap.Entry{Attributes: []adldap.Attribute{{Name: schema.AttrObjectClass, Values: [][]byte{[]byte("top"), []byte("contact")}}}}
	foreignEntry := &adldap.Entry{Attributes: []adldap.Attribute{{Name: schema.AttrObjectClass, Values: [][]byte{[]byte("foreignSecurityPrincipal")}}}}

	if got := directory.ClassifyObjectClass(compEntry); got != directory.PrincipalComputer {
		t.Fatalf("ClassifyObjectClass(computer) = %q", got)
	}
	if got := directory.ClassifyObjectClass(&alice); got != directory.PrincipalUser {
		t.Fatalf("ClassifyObjectClass(user) = %q", got)
	}
	if got := directory.ClassifyObjectClass(grpEntry); got != directory.PrincipalGroup {
		t.Fatalf("ClassifyObjectClass(group) = %q", got)
	}
	if got := directory.ClassifyObjectClass(contactEntry); got != directory.PrincipalContact {
		t.Fatalf("ClassifyObjectClass(contact) = %q", got)
	}
	if got := directory.ClassifyObjectClass(foreignEntry); got != directory.PrincipalForeign {
		t.Fatalf("ClassifyObjectClass(foreign) = %q", got)
	}
	if got := directory.ClassifyObjectClass(nil); got != directory.PrincipalOther {
		t.Fatalf("ClassifyObjectClass(nil) = %q", got)
	}

	// GroupKind.
	if scope, cat, ok := directory.GroupKind(grpEntry); !ok || scope != directory.GroupScopeGlobal || cat != directory.GroupCategorySecurity {
		t.Fatalf("GroupKind(global security) = (%q, %q, %v)", scope, cat, ok)
	}
	if scope, cat, ok := directory.GroupKind(distGrpEntry); !ok || scope != directory.GroupScopeUniversal || cat != directory.GroupCategoryDistribution {
		t.Fatalf("GroupKind(universal distribution) = (%q, %q, %v)", scope, cat, ok)
	}
	if _, _, ok := directory.GroupKind(&alice); ok {
		t.Fatal("GroupKind(user without groupType) returned ok=true")
	}
}

func TestPlanRenameAndAvailability(t *testing.T) {
	t.Parallel()

	const base = "DC=example,DC=test"
	q := &stubQuerier{
		fn: func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
			if strings.Contains(req.Filter, "taken_grp") {
				return []adldap.Entry{{DN: "CN=taken_grp,OU=Groups," + base}}, nil
			}
			return nil, nil
		},
	}

	// Same CN & sAMAccountName -> Same=true without querying availability.
	samePlan, err := directory.PlanRename(t.Context(), q, base, "CN=res_old,OU=Groups,"+base, "res_old", "res_old", "res_old")
	if err != nil || !samePlan.Same || samePlan.NewDN != samePlan.OldDN {
		t.Fatalf("PlanRename(same) = (%+v, %v)", samePlan, err)
	}

	// Collision -> ErrAccountExists.
	if _, collideErr := directory.PlanRename(t.Context(), q, base, "CN=res_old,OU=Groups,"+base, "res_old", "taken_grp", "taken_grp"); !errors.Is(collideErr, directory.ErrAccountExists) {
		t.Fatalf("PlanRename(collision) err = %v, want ErrAccountExists", collideErr)
	}

	// Available new name with special character -> properly escaped NewDN.
	plan, err := directory.PlanRename(t.Context(), q, base, "CN=res_old,OU=Groups,"+base, "res_old", "res_new,team", "res_new")
	if err != nil || plan.Same || !strings.EqualFold(plan.NewDN, `CN=res_new\,team,OU=Groups,`+base) || plan.NewAccount != "res_new" {
		t.Fatalf("PlanRename(valid) = (%+v, %v)", plan, err)
	}
}
