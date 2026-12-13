package multidc_test

import (
	"context"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/multidc"
)

type fakeDesiredStateTarget struct {
	apply  func(context.Context, multidc.Replica, multidc.DesiredStateGroupSpec, func(multidc.DesiredStateBaseline) ([]multidc.Action, error)) (multidc.WriteResult, error)
	verify func(context.Context, multidc.Replica, multidc.DesiredStateGroupSpec) (multidc.DesiredStateBaseline, error)
}

func (f fakeDesiredStateTarget) Apply(
	ctx context.Context,
	r multidc.Replica,
	s multidc.DesiredStateGroupSpec,
	approve func(multidc.DesiredStateBaseline) ([]multidc.Action, error),
) (multidc.WriteResult, error) {
	return f.apply(ctx, r, s, approve)
}

func (f fakeDesiredStateTarget) Verify(ctx context.Context, r multidc.Replica, s multidc.DesiredStateGroupSpec) (multidc.DesiredStateBaseline, error) {
	return f.verify(ctx, r, s)
}

func TestApplyDesiredStateEndToEnd(t *testing.T) {
	t.Parallel()
	alice := multidc.Identity{GUID: "0001", Account: "alice", DN: "CN=Alice,DC=example,DC=test"}
	grp := multidc.Identity{GUID: "1001", Account: "res_ops", DN: "CN=res_ops,DC=example,DC=test"}

	roster := []multidc.Replica{
		{Host: "dc1.example.test", Role: multidc.RoleWritable},
		{Host: "rodc1.example.test", Role: multidc.RoleRODC},
	}
	spec := multidc.DesiredStateGroupSpec{
		Group:   grp,
		Desired: []multidc.Identity{alice},
		Approved: map[string][]multidc.Action{
			"dc1.example.test": {{Action: multidc.ActionAdd, User: alice}},
		},
	}

	target := fakeDesiredStateTarget{
		apply: func(_ context.Context, _ multidc.Replica, _ multidc.DesiredStateGroupSpec, approve func(multidc.DesiredStateBaseline) ([]multidc.Action, error)) (multidc.WriteResult, error) {
			fresh, err := approve(multidc.DesiredStateBaseline{Group: grp})
			if err != nil {
				return multidc.WriteResult{Outcome: multidc.WriteNotSent}, err
			}
			if len(fresh) != 1 {
				t.Fatalf("fresh = %+v, want 1", fresh)
			}
			return multidc.WriteResult{Outcome: multidc.WriteApplied}, nil
		},
		verify: func(_ context.Context, _ multidc.Replica, _ multidc.DesiredStateGroupSpec) (multidc.DesiredStateBaseline, error) {
			return multidc.DesiredStateBaseline{Group: grp, Users: []multidc.Identity{alice}}, nil
		},
	}

	got, err := multidc.ApplyDesiredState(t.Context(), roster, []multidc.DesiredStateGroupSpec{spec}, target, multidc.DesiredStateOptions{
		Workers:  2,
		PerDC:    time.Second,
		Verify:   2 * time.Second,
		MaxLinks: 100,
		Gates:    multidc.NewKeyedLocks(),
	})
	if err != nil {
		t.Fatalf("ApplyDesiredState error = %v", err)
	}
	if len(got) != 1 || len(got[0]) != 2 || got[0][0].Write.Outcome != multidc.WriteApplied || got[0][1].Write.Outcome != multidc.WriteNotApplicable {
		t.Fatalf("got = %+v", got)
	}
}
