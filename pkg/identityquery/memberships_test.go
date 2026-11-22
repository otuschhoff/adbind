package identityquery_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

func TestMembershipPairsMatchNativeGroupRecordsNotPrimaryGIDs(t *testing.T) {
	service, backend := querytest.New(t)
	defer service.Retire()
	backend.Groups[1].Members = append(backend.Groups[1].Members, "alice")
	for _, test := range []struct {
		user, group string
		want        []identityquery.MembershipPair
	}{
		{"", "", []identityquery.MembershipPair{{"alice@example.test", "extra@example.test"}, {"alice@example.test", "primary@example.test"}, {"bob@example.test", "extra@example.test"}}},
		{"alice", "", []identityquery.MembershipPair{{"alice@example.test", "extra@example.test"}, {"alice@example.test", "primary@example.test"}}},
		{"bob", "primary", nil},
		{"", "extra", []identityquery.MembershipPair{{"alice@example.test", "extra@example.test"}, {"bob@example.test", "extra@example.test"}}},
		{"alice", "primary", []identityquery.MembershipPair{{"alice@example.test", "primary@example.test"}}},
	} {
		pairs, err := service.Memberships(t.Context(), test.user, test.group)
		if err != nil || !reflect.DeepEqual(pairs, test.want) {
			t.Fatal(test, pairs, err)
		}
	}
	if pairs, err := service.Memberships(t.Context(), "missing", ""); pairs != nil || identityquery.CodeOf(err) != identityquery.NotFound {
		t.Fatal(pairs, err)
	}
	backend.Fail = errors.New("inventory unavailable")
	if pairs, err := service.Memberships(t.Context(), "", ""); pairs != nil || identityquery.CodeOf(err) != identityquery.Unavailable {
		t.Fatal("provider failure became complete empty membership", pairs, err)
	}
	if usage := identityquery.EnumerationUsage(); usage.Leases != 0 || usage.Bytes != 0 {
		t.Fatal("membership snapshot leaked", usage)
	}
}

func TestMembershipPairsRequireCompleteInventoryAndDurableCheckpoint(t *testing.T) {
	for _, scenario := range []string{"no-checkpoint", "missing-checkpoint", "late-missing", "cancel", "retire"} {
		t.Run(scenario, func(t *testing.T) {
			base, backend := querytest.New(t)
			defer base.Retire()
			checks := 0
			scope := identityquery.Scope{
				DNSName: "example.test",
				Open: func(ctx context.Context) (identityquery.Backend, func() error) {
					backendCopy := *backend
					backendCopy.Context = ctx
					return &backendCopy, func() error { return nil }
				},
				Checkpoint: func(context.Context) (func(context.Context) error, error) {
					if scenario == "missing-checkpoint" {
						return nil, ldapattr.ErrIdentityNotFound
					}
					return func(ctx context.Context) error {
						checks++
						if scenario == "late-missing" && checks == 2 {
							return ldapattr.ErrIdentityNotFound
						}
						return ctx.Err()
					}, nil
				},
			}
			if scenario == "no-checkpoint" {
				scope.Checkpoint = nil
			}
			service, err := identityquery.New([]identityquery.Scope{scope})
			if err != nil {
				t.Fatal(err)
			}
			defer service.Retire()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := identityquery.Unavailable
			switch scenario {
			case "no-checkpoint":
				want = identityquery.Unsupported
			case "cancel":
				cancel()
				want = identityquery.Cancelled
			case "retire":
				service.Retire()
				want = identityquery.Busy
			}
			pairs, err := service.Memberships(ctx, "", "")
			if pairs != nil || identityquery.CodeOf(err) != want {
				t.Fatal("uncertified membership became empty success", pairs, err)
			}
		})
	}
}

func TestCompleteGroupProjectionIsBoundedBeforeMaterializingAllRecords(t *testing.T) {
	service, backend := querytest.New(t)
	defer service.Retire()
	backend.Users = nil
	backend.Groups = backend.Groups[:1]
	backend.Groups[0].Members = nil
	for i := range 600 {
		name := fmt.Sprintf("user%04d", i) + strings.Repeat("x", 900)
		backend.Users = append(backend.Users, &ldapattr.UserInfo{Username: name, UID: uint32(30000 + i), GID: 21001})
		backend.Groups[0].Members = append(backend.Groups[0].Members, name)
	}
	lease, err := service.Enumerate(t.Context(), identityquery.EnumerationEncoder{
		Group: func(context.Context, *ldapattr.GroupInfo) (identityquery.EnumerationRecord, error) {
			t.Fatal("oversized materialized group inventory reached encoder")
			return identityquery.EnumerationRecord{}, nil
		},
	})
	if lease != nil || identityquery.CodeOf(err) != identityquery.TooLarge {
		t.Fatal("unbounded group projection retained", lease, err)
	}
}
