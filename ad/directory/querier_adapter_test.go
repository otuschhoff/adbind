package directory_test

import (
	"context"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

type stubQuerier struct {
	fn       func(context.Context, adldap.SearchRequest) ([]adldap.Entry, error)
	requests []adldap.SearchRequest
}

func (s *stubQuerier) Query(ctx context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
	s.requests = append(s.requests, req)
	return s.fn(ctx, req)
}

type mockMutator struct {
	requests []adldap.MutationRequest
	result   adldap.MutationResult
	err      error
}

func (m *mockMutator) Mutate(_ context.Context, req adldap.MutationRequest) (adldap.MutationResult, error) {
	m.requests = append(m.requests, req)
	return m.result, m.err
}

func TestSearcherFromQuerierPreservesControlsAndSDFlags(t *testing.T) {
	t.Parallel()

	if directory.SearcherFromQuerier(nil) != nil {
		t.Fatal("SearcherFromQuerier(nil) != nil")
	}
	var typedNil *stubQuerier
	if directory.SearcherFromQuerier(typedNil) != nil {
		t.Fatal("SearcherFromQuerier(typedNil) != nil")
	}

	owner, _ := secdesc.ParseSID("S-1-5-32-544")
	sdWire, err := secdesc.Encode(secdesc.SecurityDescriptor{
		Control: secdesc.ControlSelfRelative,
		Owner:   &owner,
	})
	if err != nil {
		t.Fatal(err)
	}

	q := &stubQuerier{
		fn: func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
			if req.Scope != adldap.ScopeBaseObject || req.DerefAliases != adldap.NeverDerefAliases {
				t.Fatalf("unexpected scope/deref: %+v", req)
			}
			if len(req.Controls) != 1 {
				t.Fatalf("expected 1 control, got %+v", req.Controls)
			}
			flags, ok := adldap.DecodeSDFlagsControl(req.Controls[0])
			if !ok || flags != 0x07 || !req.Controls[0].Criticality {
				t.Fatalf("SDFlagsControl lost in conversion: %+v (flags=%d ok=%v)", req.Controls[0], flags, ok)
			}
			return []adldap.Entry{{
				DN: req.BaseDN,
				Attributes: []adldap.Attribute{
					{Name: "nTSecurityDescriptor", Values: [][]byte{sdWire}},
				},
			}}, nil
		},
	}

	sd, err := directory.ReadSecurityDescriptor(t.Context(), directory.SearcherFromQuerier(q), "CN=Target,DC=example,DC=test", 0x07)
	if err != nil {
		t.Fatalf("ReadSecurityDescriptor via SearcherFromQuerier: %v", err)
	}
	if sd.Owner == nil || sd.Owner.String() != "S-1-5-32-544" {
		t.Fatalf("unexpected decoded SD: %+v", sd)
	}
}

func TestModifyGroupMembers(t *testing.T) {
	t.Parallel()

	groupDN := "CN=Admins,OU=Groups,DC=example,DC=test"
	aliceDN := "CN=Alice,OU=Users,DC=example,DC=test"
	bobDN := "CN=Bob,OU=Users,DC=example,DC=test"

	t.Run("atomic add and remove deduplicated", func(t *testing.T) {
		t.Parallel()
		mut := &mockMutator{result: adldap.MutationResult{Outcome: adldap.MutationApplied}}
		res, err := directory.ModifyGroupMembers(t.Context(), mut, groupDN, []string{aliceDN, aliceDN}, []string{bobDN})
		if err != nil {
			t.Fatalf("ModifyGroupMembers: %v", err)
		}
		if res.Outcome != adldap.MutationApplied || len(mut.requests) != 1 {
			t.Fatalf("unexpected result/requests: %+v len=%d", res, len(mut.requests))
		}
		req := mut.requests[0]
		if req.Operation != adldap.MutationModify || len(req.Changes) != 2 {
			t.Fatalf("unexpected mutation request: %+v", req)
		}
		if req.Changes[0].Operation != adldap.MutationAddValues || req.Changes[0].Attribute.Name != schema.AttrMember || len(req.Changes[0].Attribute.Values) != 1 || string(req.Changes[0].Attribute.Values[0]) != aliceDN {
			t.Fatalf("unexpected add change: %+v", req.Changes[0])
		}
		if req.Changes[1].Operation != adldap.MutationDeleteValues || req.Changes[1].Attribute.Name != schema.AttrMember || len(req.Changes[1].Attribute.Values) != 1 || string(req.Changes[1].Attribute.Values[0]) != bobDN {
			t.Fatalf("unexpected remove change: %+v", req.Changes[1])
		}
	})

	t.Run("rejects empty no-op, overlap, and invalid DN", func(t *testing.T) {
		t.Parallel()
		mut := &mockMutator{}
		if _, err := directory.ModifyGroupMembers(t.Context(), mut, groupDN, nil, nil); !errors.Is(err, directory.ErrMalformed) {
			t.Fatalf("empty no-op err = %v, want ErrMalformed", err)
		}
		if _, err := directory.ModifyGroupMembers(t.Context(), mut, groupDN, []string{aliceDN}, []string{strings.ToLower(aliceDN)}); !errors.Is(err, directory.ErrMalformed) {
			t.Fatalf("overlap err = %v, want ErrMalformed", err)
		}
		// Semantically identical DN with different spacing must also be caught as overlap.
		if _, err := directory.ModifyGroupMembers(t.Context(), mut, groupDN, []string{"CN=Alice, OU=Users, DC=example, DC=test"}, []string{aliceDN}); !errors.Is(err, directory.ErrMalformed) {
			t.Fatalf("canonicalized DN overlap err = %v, want ErrMalformed", err)
		}
		if _, err := directory.ModifyGroupMembers(t.Context(), mut, "not-a-dn", []string{aliceDN}, nil); err == nil {
			t.Fatal("invalid group DN succeeded")
		}
		if _, err := directory.ModifyGroupMembers(t.Context(), mut, groupDN, []string{"bad-dn"}, nil); err == nil {
			t.Fatal("invalid member DN succeeded")
		}
		if len(mut.requests) != 0 {
			t.Fatalf("mutator called %d times on invalid requests", len(mut.requests))
		}
	})
}

func TestReadDirectMembersRangedAndDrift(t *testing.T) {
	t.Parallel()

	groupDN := "CN=BigGroup,OU=Groups,DC=example,DC=test"
	guid := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

	q := &stubQuerier{
		fn: func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
			if len(req.Attributes) == 2 && req.Attributes[1] == "member;range=2-*" {
				return []adldap.Entry{{
					DN: groupDN,
					Attributes: []adldap.Attribute{
						{Name: schema.AttrObjectGUID, Values: [][]byte{guid}},
						{Name: "member;range=2-*", Values: [][]byte{[]byte("CN=U3,DC=example,DC=test")}},
					},
				}}, nil
			}
			return []adldap.Entry{{
				DN: groupDN,
				Attributes: []adldap.Attribute{
					{Name: schema.AttrObjectGUID, Values: [][]byte{guid}},
					{Name: "member;range=0-1", Values: [][]byte{
						[]byte("CN=U1,DC=example,DC=test"),
						[]byte("CN=U2,DC=example,DC=test"),
					}},
				},
			}}, nil
		},
	}

	members, err := directory.ReadDirectMembers(t.Context(), q, groupDN, directory.RangedOptions{})
	if err != nil {
		t.Fatalf("ReadDirectMembers: %v", err)
	}
	want := []string{"CN=U1,DC=example,DC=test", "CN=U2,DC=example,DC=test", "CN=U3,DC=example,DC=test"}
	if !reflect.DeepEqual(members, want) {
		t.Fatalf("members = %v, want %v", members, want)
	}
}

func TestWalkMemberOfCyclesDomainFilterAndCaps(t *testing.T) {
	t.Parallel()

	domain := "DC=example,DC=test"
	user := "CN=Alice,OU=Users," + domain
	gA := "CN=GroupA,OU=Groups," + domain
	gB := "CN=GroupB,OU=Groups," + domain
	gForeign := "CN=Foreign,OU=Groups,DC=other,DC=test"
	guid := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

	graphData := map[string][]string{
		strings.ToLower(user): {gA, "CN=GroupA, OU=Groups, DC=example, DC=test", gForeign},
		strings.ToLower(gA):   {gB},
		strings.ToLower(gB):   {gA}, // cycle gA <-> gB
	}
	q := &stubQuerier{
		fn: func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
			parents := graphData[strings.ToLower(req.BaseDN)]
			vals := make([][]byte, len(parents))
			for i, p := range parents {
				vals[i] = []byte(p)
			}
			return []adldap.Entry{{
				DN: req.BaseDN,
				Attributes: []adldap.Attribute{
					{Name: schema.AttrObjectGUID, Values: [][]byte{guid}},
					{Name: schema.AttrMemberOf, Values: vals},
				},
			}}, nil
		},
	}

	graph, err := directory.WalkMemberOf(t.Context(), q, []string{user}, directory.WalkOptions{
		DomainBaseDN: domain,
	})
	if err != nil {
		t.Fatalf("WalkMemberOf: %v", err)
	}
	if !graph.HasCycles {
		t.Fatalf("expected HasCycles=true, got %+v", graph)
	}
	if len(graph.DirectEdges) != 1 || graph.DirectEdges[0].ToDN != gA {
		t.Fatalf("unexpected direct edges (foreign should be filtered): %+v", graph.DirectEdges)
	}
	if len(graph.IndirectEdges) != 2 {
		t.Fatalf("expected 2 indirect edges (gA->gB, gB->gA), got %+v", graph.IndirectEdges)
	}

	// Enforce MaxGroups cap.
	if _, err := directory.WalkMemberOf(t.Context(), q, []string{user}, directory.WalkOptions{
		DomainBaseDN: domain,
		MaxGroups:    2,
	}); !errors.Is(err, directory.ErrWalkLimitExceeded) {
		t.Fatalf("MaxGroups err = %v, want ErrWalkLimitExceeded", err)
	}

	// Enforce MaxLinks cap.
	if _, err := directory.WalkMemberOf(t.Context(), q, []string{user}, directory.WalkOptions{
		DomainBaseDN: domain,
		MaxLinks:     2,
	}); !errors.Is(err, directory.ErrWalkLimitExceeded) {
		t.Fatalf("MaxLinks err = %v, want ErrWalkLimitExceeded", err)
	}

	// Reject typed-nil Querier proactively without panicking.
	var typedNil *stubQuerier
	if _, err := directory.WalkMemberOf(t.Context(), typedNil, []string{user}, directory.WalkOptions{}); !errors.Is(err, directory.ErrMalformed) {
		t.Fatalf("typed-nil Querier err = %v, want ErrMalformed", err)
	}
}

func TestPOSIXHelpers(t *testing.T) {
	t.Parallel()

	base := "DC=example,DC=test"
	q := &stubQuerier{
		fn: func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
			switch req.Filter {
			case "(uidNumber=*)":
				return []adldap.Entry{
					{
						DN: "CN=Alice," + base,
						Attributes: []adldap.Attribute{
							{Name: schema.AttrUIDNumber, Values: [][]byte{[]byte("10001")}},
							{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("alice")}},
						},
					},
					{
						DN: "CN=Bob," + base,
						Attributes: []adldap.Attribute{
							{Name: schema.AttrUIDNumber, Values: [][]byte{[]byte("10002")}},
							{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("bob")}},
						},
					},
				}, nil
			case "(gidNumber=*)":
				return []adldap.Entry{
					{
						DN: "CN=Devs," + base,
						Attributes: []adldap.Attribute{
							{Name: schema.AttrGIDNumber, Values: [][]byte{[]byte("20001")}},
							{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("devs")}},
						},
					},
				}, nil
			default:
				t.Fatalf("unexpected filter %q", req.Filter)
				return nil, nil
			}
		},
	}

	uids, err := directory.ListUsedUIDNumbers(t.Context(), q, base)
	if err != nil || !reflect.DeepEqual(uids, map[int]string{10001: "alice", 10002: "bob"}) {
		t.Fatalf("ListUsedUIDNumbers = (%v, %v)", uids, err)
	}
	gids, err := directory.ListUsedGIDNumbers(t.Context(), q, base)
	if err != nil || !reflect.DeepEqual(gids, map[int]string{20001: "devs"}) {
		t.Fatalf("ListUsedGIDNumbers = (%v, %v)", gids, err)
	}

	// SetUserPOSIXAttributes: replace UID/GID/shell/home and delete GECOS.
	mut := &mockMutator{}
	uid, gid := 10003, 20001
	shell := "/bin/bash"
	home := "/home/carol"
	if setErr := directory.SetUserPOSIXAttributes(t.Context(), mut, "CN=Carol,"+base, directory.POSIXUserAttributes{
		UIDNumber:         &uid,
		GIDNumber:         &gid,
		LoginShell:        &shell,
		UnixHomeDirectory: &home,
		ClearGECOS:        true,
	}); setErr != nil {
		t.Fatalf("SetUserPOSIXAttributes: %v", setErr)
	}
	if len(mut.requests) != 1 || len(mut.requests[0].Changes) != 5 {
		t.Fatalf("unexpected POSIX user mutation: %+v", mut.requests)
	}
	if mut.requests[0].Changes[4].Operation != adldap.MutationDeleteValues || mut.requests[0].Changes[4].Attribute.Name != "gecos" {
		t.Fatalf("expected gecos delete, got %+v", mut.requests[0].Changes[4])
	}

	// Reject no-op and contradictory flags.
	if noopErr := directory.SetUserPOSIXAttributes(t.Context(), mut, "CN=Carol,"+base, directory.POSIXUserAttributes{}); !errors.Is(noopErr, directory.ErrMalformed) {
		t.Fatalf("no-op SetUserPOSIXAttributes err = %v, want ErrMalformed", noopErr)
	}
	if conflictErr := directory.SetUserPOSIXAttributes(t.Context(), mut, "CN=Carol,"+base, directory.POSIXUserAttributes{UIDNumber: &uid, ClearUIDNumber: true}); !errors.Is(conflictErr, directory.ErrMalformed) {
		t.Fatalf("contradictory SetUserPOSIXAttributes err = %v, want ErrMalformed", conflictErr)
	}

	// SetGroupGIDNumber: set, reject > MaxInt32, then delete.
	mut.requests = nil
	if setErr := directory.SetGroupGIDNumber(t.Context(), mut, "CN=Devs,"+base, &gid); setErr != nil {
		t.Fatalf("SetGroupGIDNumber set: %v", setErr)
	}
	tooBig := math.MaxInt32 + 1
	if bigErr := directory.SetGroupGIDNumber(t.Context(), mut, "CN=Devs,"+base, &tooBig); !errors.Is(bigErr, directory.ErrMalformed) {
		t.Fatalf("SetGroupGIDNumber(>MaxInt32) err = %v, want ErrMalformed", bigErr)
	}
	if bigErr := directory.SetUserPOSIXAttributes(t.Context(), mut, "CN=Carol,"+base, directory.POSIXUserAttributes{UIDNumber: &tooBig}); !errors.Is(bigErr, directory.ErrMalformed) {
		t.Fatalf("SetUserPOSIXAttributes(>MaxInt32) err = %v, want ErrMalformed", bigErr)
	}
	if delErr := directory.SetGroupGIDNumber(t.Context(), mut, "CN=Devs,"+base, nil); delErr != nil {
		t.Fatalf("SetGroupGIDNumber delete: %v", delErr)
	}
	if len(mut.requests) != 2 ||
		mut.requests[0].Changes[0].Operation != adldap.MutationReplaceValues ||
		mut.requests[1].Changes[0].Operation != adldap.MutationDeleteValues {
		t.Fatalf("unexpected SetGroupGIDNumber mutations: %+v", mut.requests)
	}

	// Deterministic collision resolution in ListUsedUIDNumbers regardless of entry order.
	collisionQ := &stubQuerier{
		fn: func(_ context.Context, _ adldap.SearchRequest) ([]adldap.Entry, error) {
			return []adldap.Entry{
				{
					DN: "CN=Zed," + base,
					Attributes: []adldap.Attribute{
						{Name: schema.AttrUIDNumber, Values: [][]byte{[]byte("10001")}},
						{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("zed")}},
					},
				},
				{
					DN: "CN=Alice," + base,
					Attributes: []adldap.Attribute{
						{Name: schema.AttrUIDNumber, Values: [][]byte{[]byte("10001")}},
						{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("alice")}},
					},
				},
			}, nil
		},
	}
	collided, err := directory.ListUsedUIDNumbers(t.Context(), collisionQ, base)
	if err != nil || collided[10001] != "alice" {
		t.Fatalf("deterministic collision resolution = (%v, %v), want 10001->alice", collided, err)
	}
}
