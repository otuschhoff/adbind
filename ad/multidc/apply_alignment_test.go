package multidc_test

import (
	"context"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/multidc"
)

type fakeAlignmentTarget struct {
	apply  func(context.Context, multidc.Replica, multidc.AlignmentGroupSpec, func(multidc.AlignmentBaseline) ([]multidc.Action, error)) (multidc.WriteResult, error)
	verify func(context.Context, multidc.Replica, multidc.AlignmentGroupSpec) (multidc.AlignmentBaseline, error)
}

func (f fakeAlignmentTarget) Apply(
	ctx context.Context,
	r multidc.Replica,
	s multidc.AlignmentGroupSpec,
	approve func(multidc.AlignmentBaseline) ([]multidc.Action, error),
) (multidc.WriteResult, error) {
	return f.apply(ctx, r, s, approve)
}

func (f fakeAlignmentTarget) Verify(ctx context.Context, r multidc.Replica, s multidc.AlignmentGroupSpec) (multidc.AlignmentBaseline, error) {
	return f.verify(ctx, r, s)
}

func TestApplyAlignmentEndToEnd(t *testing.T) {
	t.Parallel()
	alice := multidc.Identity{GUID: "0001", Account: "alice", DN: "CN=Alice,DC=example,DC=test"}
	grp := multidc.Identity{GUID: "1001", Account: "res_ops", DN: "CN=res_ops,DC=example,DC=test"}

	roster := []multidc.Replica{
		{Host: "dc1.example.test", Role: multidc.RoleWritable},
		{Host: "rodc1.example.test", Role: multidc.RoleRODC},
	}
	spec := multidc.AlignmentGroupSpec{
		Group:   grp,
		Desired: []multidc.Identity{alice},
		Approved: map[string][]multidc.Action{
			"dc1.example.test": {{Action: multidc.ActionAdd, User: alice}},
		},
	}

	target := fakeAlignmentTarget{
		apply: func(_ context.Context, _ multidc.Replica, _ multidc.AlignmentGroupSpec, approve func(multidc.AlignmentBaseline) ([]multidc.Action, error)) (multidc.WriteResult, error) {
			fresh, err := approve(multidc.AlignmentBaseline{Group: grp})
			if err != nil {
				return multidc.WriteResult{Outcome: multidc.WriteNotSent}, err
			}
			if len(fresh) != 1 {
				t.Fatalf("fresh = %+v, want 1", fresh)
			}
			return multidc.WriteResult{Outcome: multidc.WriteApplied}, nil
		},
		verify: func(_ context.Context, _ multidc.Replica, _ multidc.AlignmentGroupSpec) (multidc.AlignmentBaseline, error) {
			return multidc.AlignmentBaseline{Group: grp, Users: []multidc.Identity{alice}}, nil
		},
	}

	got, err := multidc.ApplyAlignment(t.Context(), roster, []multidc.AlignmentGroupSpec{spec}, target, multidc.AlignmentOptions{
		Workers:  2,
		PerDC:    time.Second,
		Verify:   2 * time.Second,
		MaxLinks: 100,
		Gates:    multidc.NewKeyedLocks(),
	})
	if err != nil {
		t.Fatalf("ApplyAlignment error = %v", err)
	}
	if len(got) != 1 || len(got[0]) != 2 || got[0][0].Write.Outcome != multidc.WriteApplied || got[0][1].Write.Outcome != multidc.WriteNotApplicable {
		t.Fatalf("got = %+v", got)
	}
}
