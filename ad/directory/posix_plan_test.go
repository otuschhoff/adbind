package directory_test

import (
	"context"
	"slices"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

type funcMutator func(context.Context, adldap.MutationRequest) (adldap.MutationResult, error)

func (f funcMutator) Mutate(ctx context.Context, req adldap.MutationRequest) (adldap.MutationResult, error) {
	return f(ctx, req)
}

func TestPlanPOSIXUserEnableAndDisable(t *testing.T) {
	t.Parallel()
	policy := directory.POSIXUserPolicy{
		MinUID:                5000,
		DefaultGID:            22100,
		HomeDirPrefix:         "/home/",
		HomeAttr:              "homeDirectory",
		DefaultShell:          "/bin/bash",
		RequiredObjectClasses: []string{"person", "user", "posixAccount"},
		ManageUIDAttr:         true,
	}
	user := directory.POSIXUser{
		Account:       "Alice",
		DisplayName:   "Alice Smith",
		DN:            "CN=Alice,DC=example,DC=test",
		ObjectClasses: []string{"top", "person", "user"},
	}

	plan := directory.PlanPOSIXUserEnable(user, policy, directory.POSIXUserEnableOptions{}, "5001")
	if !plan.HasWrites || !slices.Equal(plan.AddClasses, []string{"posixAccount"}) {
		t.Fatalf("plan = %+v", plan)
	}
	if plan.ReplaceAttrs["uidNumber"] != "5001" || plan.ReplaceAttrs["gidNumber"] != "22100" ||
		plan.ReplaceAttrs["homeDirectory"] != "/home/alice" || plan.ReplaceAttrs["loginShell"] != "/bin/bash" ||
		plan.ReplaceAttrs["gecos"] != "Alice Smith" || plan.ReplaceAttrs["uid"] != "alice" {
		t.Fatalf("ReplaceAttrs = %+v", plan.ReplaceAttrs)
	}

	var gotReq adldap.MutationRequest
	mut := funcMutator(func(_ context.Context, req adldap.MutationRequest) (adldap.MutationResult, error) {
		gotReq = req
		return adldap.MutationResult{Outcome: adldap.MutationApplied}, nil
	})
	if err := directory.ApplyPOSIXPlan(t.Context(), mut, plan); err != nil {
		t.Fatalf("ApplyPOSIXPlan: %v", err)
	}
	if gotReq.DN != user.DN || len(gotReq.Changes) != 7 {
		t.Fatalf("gotReq = %+v", gotReq)
	}

	user.UIDNumber = "5001"
	user.GIDNumber = "22100"
	user.HomeDirectory = "/home/alice"
	user.LoginShell = "/bin/bash"
	user.GECOS = "Alice Smith"
	user.UID = "alice"
	dis := directory.PlanPOSIXUserDisable(user, policy, directory.POSIXUserDisableOptions{})
	if !dis.HasWrites || slices.Contains(dis.DeleteAttrs, "uidNumber") || len(dis.DeleteAttrs) != 5 {
		t.Fatalf("disable preserve uid = %+v", dis)
	}
	disForce := directory.PlanPOSIXUserDisable(user, policy, directory.POSIXUserDisableOptions{ForceUnsetUID: true})
	if !slices.Contains(disForce.DeleteAttrs, "uidNumber") || len(disForce.DeleteAttrs) != 6 {
		t.Fatalf("disable force uid = %+v", disForce)
	}
}

func TestPlanPOSIXGroupEnableAndDisable(t *testing.T) {
	t.Parallel()
	grp := directory.POSIXGroup{DN: "CN=Dev,DC=example,DC=test", Account: "dev"}
	en := directory.PlanPOSIXGroupEnable(grp, "5010", false)
	if !en.HasWrites || en.ReplaceAttrs["gidNumber"] != "5010" {
		t.Fatalf("enable = %+v", en)
	}
	grp.GIDNumber = "5010"
	noop := directory.PlanPOSIXGroupEnable(grp, "5010", false)
	if noop.HasWrites {
		t.Fatalf("noop = %+v", noop)
	}
	dis := directory.PlanPOSIXGroupDisable(grp, false)
	if !dis.HasWrites || !slices.Equal(dis.DeleteAttrs, []string{"gidNumber"}) {
		t.Fatalf("disable = %+v", dis)
	}
}
