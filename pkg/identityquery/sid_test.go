package identityquery

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

func TestSIDBatchesPreserveTypedNamespacesDuplicatesAndAbsence(t *testing.T) {
	b := fixtureBackend()
	b.groups[0].GID = b.users[0].UID
	s := serviceFor(t, b)
	ids := []UnixID{{1001, User}, {1001, Group}, {9999, User}, {1001, User}}
	wantSIDs := []string{b.users[0].SID, b.groups[0].SID, "", b.users[0].SID}
	got, err := s.UnixIDsToSIDs(t.Context(), ids)
	if err != nil || !slices.Equal(got, wantSIDs) {
		t.Fatalf("typed positional batch: %v %v", got, err)
	}
	input := []string{got[0], got[1], "S-1-5-21-5-7-6-9999", got[3]}
	mapped, err := s.SIDsToUnixIDs(t.Context(), input)
	wantIDs := []UnixID{{1001, User}, {1001, Group}, {}, {1001, User}}
	if err != nil || !slices.Equal(mapped, wantIDs) {
		t.Fatalf("SID positional batch: %v %v", mapped, err)
	}
	got[0], mapped[0] = "private", UnixID{}
	if again, err := s.UnixIDsToSIDs(t.Context(), ids); err != nil || !slices.Equal(again, wantSIDs) {
		t.Fatalf("caller acquired batch storage: %v %v", again, err)
	}
	for _, call := range []func() (int, error){
		func() (int, error) { v, e := s.UnixIDsToSIDs(t.Context(), nil); return len(v), e },
		func() (int, error) { v, e := s.SIDsToUnixIDs(t.Context(), nil); return len(v), e },
	} {
		if count, err := call(); err != nil || count != 0 {
			t.Fatalf("empty batch: %d %v", count, err)
		}
	}
}

func TestSIDBatchesValidateWholeInputBeforeReads(t *testing.T) {
	b := fixtureBackend()
	s := serviceFor(t, b)
	for _, id := range []UnixID{{0, User}, {1, 0}, {1, 3}, {^uint32(0), User}} {
		if result, err := s.UnixIDsToSIDs(t.Context(), []UnixID{{1001, User}, id}); result != nil || CodeOf(err) != InvalidRequest {
			t.Fatalf("invalid ID produced partial batch: %v %v", result, err)
		}
	}
	if result, err := s.SIDsToUnixIDs(t.Context(), []string{b.users[0].SID, "not-a-sid"}); result != nil || CodeOf(err) != InvalidRequest {
		t.Fatalf("invalid SID produced partial batch: %v %v", result, err)
	}
	if b.calls.Load() != 0 {
		t.Fatal("malformed input reached a provider")
	}
}

func TestSIDBatchesRejectAmbiguityProviderFailureAndBrokenReverse(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*memoryBackend, *memoryBackend)
		code Code
	}{
		{"SID-collision", func(_, b *memoryBackend) { b.users[0].UID = 1002 }, Ambiguous},
		{"ID-collision", func(_, b *memoryBackend) { b.users[0].SID = "S-1-5-21-3-6-5-1001" }, Ambiguous},
		{"provider-failure", func(_, b *memoryBackend) { b.err = errors.New("provider failed") }, Unavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, b := fixtureBackend(), fixtureBackend()
			test.edit(a, b)
			s := serviceFor(t, a, b)
			if got, err := s.UnixIDsToSIDs(t.Context(), []UnixID{{9999, User}, {1001, User}}); got != nil || CodeOf(err) != test.code {
				t.Fatalf("ambiguous/failed source produced ID batch: %v %v", got, err)
			}
			if got, err := s.SIDsToUnixIDs(t.Context(), []string{"S-1-5-21-5-7-6-9999", a.users[0].SID}); got != nil || CodeOf(err) != test.code {
				t.Fatalf("ambiguous/failed source produced SID batch: %v %v", got, err)
			}
		})
	}
}

func TestSIDBatchesFencePositiveAndNegativeRows(t *testing.T) {
	for _, allAbsent := range []bool{false, true} {
		for _, unstable := range []bool{false, true} {
			t.Run(map[bool]string{true: "negative", false: "mixed"}[allAbsent]+map[bool]string{true: "-unstable", false: "-retry"}[unstable], func(t *testing.T) {
				b := fixtureBackend()
				s := serviceFor(t, b)
				opens := 0
				open := s.scopes[0].Open
				s.scopes[0].Open = func(ctx context.Context) (Backend, func() error) {
					opens++
					return open(ctx)
				}
				b.onRead = func() {
					if unstable || b.revision.Load() == 0 {
						b.revision.Add(1)
					}
				}
				ids := []UnixID{{9999, User}, {9999, Group}}
				sids := []string{"S-1-5-21-5-7-6-9998", "S-1-5-21-5-7-6-9999"}
				if !allAbsent {
					ids[0], sids[0] = UnixID{1001, User}, b.users[0].SID
				}
				got, err := s.UnixIDsToSIDs(t.Context(), ids)
				if unstable {
					if got != nil || CodeOf(err) != Busy {
						t.Fatalf("unfenced ID rows: %v %v", got, err)
					}
				} else if err != nil || len(got) != len(ids) {
					t.Fatalf("whole-batch retry failed: %v %v", got, err)
				}
				if opens != 2 {
					t.Fatalf("batch did not share one view per attempt: %d", opens)
				}
				b.revision.Store(0)
				opens = 0
				mapped, err := s.SIDsToUnixIDs(t.Context(), sids)
				if unstable {
					if mapped != nil || CodeOf(err) != Busy {
						t.Fatalf("unfenced SID rows: %v %v", mapped, err)
					}
				} else if err != nil || len(mapped) != len(sids) {
					t.Fatalf("SID whole-batch retry failed: %v %v", mapped, err)
				}
				if opens != 2 {
					t.Fatalf("SID batch opened independent row views: %d", opens)
				}
			})
		}
	}
}

func TestSIDBatchesRetryCreationAndDeletionWithoutStalePositions(t *testing.T) {
	for _, create := range []bool{false, true} {
		for _, sidInput := range []bool{false, true} {
			t.Run(map[bool]string{true: "create", false: "delete"}[create]+map[bool]string{true: "-SID", false: "-ID"}[sidInput], func(t *testing.T) {
				b := fixtureBackend()
				user := b.users[0]
				if create {
					b.users = nil
				}
				s := serviceFor(t, b)
				open, opens, changed := s.scopes[0].Open, 0, false
				s.scopes[0].Open = func(ctx context.Context) (Backend, func() error) {
					opens++
					backend, fence := open(ctx)
					return backend, func() error {
						if !changed {
							changed = true
							if create {
								b.users = []*ldapattr.UserInfo{user}
							} else {
								b.users = nil
							}
							b.revision.Add(1)
						}
						return fence()
					}
				}
				switch sidInput {
				case true:
					got, err := s.SIDsToUnixIDs(t.Context(), []string{user.SID, b.groups[0].SID, user.SID})
					want := []UnixID{{}, {2001, Group}, {}}
					if create {
						want[0], want[2] = UnixID{1001, User}, UnixID{1001, User}
					}
					if err != nil || !slices.Equal(got, want) {
						t.Fatalf("stale SID positions survived create/delete: %v %v", got, err)
					}
				case false:
					got, err := s.UnixIDsToSIDs(t.Context(), []UnixID{{1001, User}, {2001, Group}, {1001, User}})
					want := []string{"", b.groups[0].SID, ""}
					if create {
						want[0], want[2] = user.SID, user.SID
					}
					if err != nil || !slices.Equal(got, want) {
						t.Fatalf("stale ID positions survived create/delete: %v %v", got, err)
					}
				}
				if opens != 2 {
					t.Fatalf("row retries escaped atomic fence: %d", opens)
				}
			})
		}
	}
}

type nativeSIDBackend struct {
	Backend
	domain, full []string
	err          error
	modes        *[]bool
}

func (b nativeSIDBackend) NativeUserSIDs(_ string, domainOnly bool) ([]string, error) {
	*b.modes = append(*b.modes, domainOnly)
	if domainOnly {
		return b.domain, b.err
	}
	return b.full, b.err
}

func TestNativeUserSIDsUsesMembershipOperationNotSIDPrefix(t *testing.T) {
	b := fixtureBackend()
	s := serviceFor(t, b)
	foreign := "S-1-5-21-3-6-5-2001"
	primary := b.groups[0].SID
	domain := []string{b.users[0].SID, primary, foreign, primary}
	full := append(slices.Clone(domain), "S-1-5-32-544")
	var modes []bool
	open := s.scopes[0].Open
	s.scopes[0].Open = func(ctx context.Context) (Backend, func() error) {
		backend, fence := open(ctx)
		return nativeSIDBackend{Backend: backend, domain: domain, full: full, modes: &modes}, fence
	}
	for _, domainOnly := range []bool{true, false} {
		got, err := s.NativeUserSIDs(t.Context(), b.users[0].SID, domainOnly)
		want := []string{b.users[0].SID, primary, foreign}
		if !domainOnly {
			want = append(want, "S-1-5-32-544")
		}
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("primary/user/foreign/alias membership conflated: %v %v", got, err)
		}
		got[0] = "private"
	}
	if !reflect.DeepEqual(modes, []bool{true, false}) || domain[0] != b.users[0].SID {
		t.Fatalf("membership mode/ownership lost: %v %v", modes, domain)
	}
	legacy, err := s.SIDs(t.Context(), b.users[0].SID, DomainGroupSIDs)
	if err != nil || !slices.Equal(legacy, []string{b.groups[1].SID}) {
		t.Fatalf("native fix changed legacy SID projection: %v %v", legacy, err)
	}
}

func TestNativeUserSIDsFailClosedAndDoNotRequirePOSIX(t *testing.T) {
	b := fixtureBackend()
	b.users[0].UID, b.users[0].GID = 0, 0
	s := serviceFor(t, b)
	got, err := s.NativeUserSIDs(t.Context(), b.users[0].SID, true)
	if err != nil || !slices.Equal(got, b.tokens) {
		t.Fatalf("token unexpectedly required POSIX mapping: %v %v", got, err)
	}
	b.tokens = append(b.tokens, "bad-sid")
	if got, err := s.NativeUserSIDs(t.Context(), b.users[0].SID, true); got != nil || CodeOf(err) != InvalidMapping {
		t.Fatalf("malformed membership produced a partial token: %v %v", got, err)
	}
	if got, err := s.NativeUserSIDs(t.Context(), b.groups[0].SID, true); got != nil || CodeOf(err) != InvalidMapping {
		t.Fatalf("group treated as user: %v %v", got, err)
	}
	b.tokens = nil
	b.onRead = func() { b.revision.Add(1) }
	if got, err := s.NativeUserSIDs(t.Context(), b.users[0].SID, true); got != nil || CodeOf(err) != Busy {
		t.Fatalf("membership generation fence lost: %v %v", got, err)
	}
}

func TestSIDBatchesConcurrentOwnedResults(t *testing.T) {
	b := fixtureBackend()
	s := serviceFor(t, b)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 10 {
				ids := []UnixID{{1001, User}, {2001, Group}, {9999, User}}
				got, err := s.UnixIDsToSIDs(t.Context(), ids)
				if err != nil || len(got) != 3 {
					t.Errorf("concurrent batch: %v %v", got, err)
					return
				}
				got[0] = "private"
				if _, err := s.SIDsToUnixIDs(t.Context(), []string{b.users[0].SID, b.groups[0].SID}); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
}

type mappingErrorBackend struct {
	Backend
	sid string
	err error
}

func (b mappingErrorBackend) SIDToGID(sid string) (uint32, error) {
	if sid == b.sid {
		return 0, b.err
	}
	return b.Backend.SIDToGID(sid)
}

func TestSIDBatchOnlyExplicitMissingPOSIXMappingIsUnmapped(t *testing.T) {
	for _, test := range []struct {
		name      string
		cause     error
		unmapped  bool
		errorCode Code
	}{
		{"non-POSIX", &ldapattr.MappingError{Attribute: "gidNumber", Kind: ldapattr.ErrMissingMapping}, true, Found},
		{"malformed-POSIX", &ldapattr.MappingError{Attribute: "gidNumber", Kind: ldapattr.ErrInvalidMapping}, false, InvalidMapping},
		{"missing-SID", &ldapattr.MappingError{Attribute: "objectSid", Kind: ldapattr.ErrMissingMapping}, false, InvalidMapping},
		{"untyped-missing", ldapattr.ErrMissingMapping, false, InvalidMapping},
		{"provider", errors.New("provider unavailable"), false, Unavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			b := fixtureBackend()
			s := serviceFor(t, b)
			open := s.scopes[0].Open
			s.scopes[0].Open = func(ctx context.Context) (Backend, func() error) {
				backend, fence := open(ctx)
				return mappingErrorBackend{Backend: backend, sid: b.groups[1].SID, err: test.cause}, fence
			}
			got, err := s.SIDsToUnixIDs(t.Context(), []string{b.users[0].SID, b.groups[1].SID, b.users[0].SID})
			if test.unmapped {
				if err != nil || !slices.Equal(got, []UnixID{{1001, User}, {}, {1001, User}}) {
					t.Fatalf("explicit non-POSIX mapping lost position: %v %v", got, err)
				}
			} else if got != nil || CodeOf(err) != test.errorCode {
				t.Fatalf("bad mapping/provider became a negative row: %v %v", got, err)
			}
		})
	}
}

func TestNativeGroupsUsesNestedTokenWithIndependentPOSIXPrimary(t *testing.T) {
	b := fixtureBackend()
	nested := &ldapattr.GroupInfo{Name: "nested", GID: 2003, SID: "S-1-5-21-5-7-6-2003"}
	windowsPrimary := &ldapattr.GroupInfo{Name: "windows-primary", GID: 2004, SID: "S-1-5-21-5-7-6-513"}
	b.groups = append(b.groups, nested, windowsPrimary)
	b.tokens = []string{b.users[0].SID, windowsPrimary.SID, nested.SID, nested.SID, b.groups[1].SID}
	b.gids = nil // Direct memberOf must not decide native initgroups.
	s := serviceFor(t, b)
	got, err := s.NativeGroups(t.Context(), "alice")
	if err != nil || got.Primary != 2001 || !slices.Equal(got.Supplementary, []uint32{2004, 2003, 2002}) || got.User.Domain != "a.test" {
		t.Fatalf("nested token or primary independence lost: %+v %v", got, err)
	}

	legacy, err := s.Groups(t.Context(), "alice")
	if err != nil || len(legacy.Supplementary) != 0 {
		t.Fatalf("native memberships changed legacy direct projection: %+v %v", legacy, err)
	}
}

func TestNativeGroupsProjectsMappedAliasesWithoutPrefixFiltering(t *testing.T) {
	b := fixtureBackend()
	builtin := &ldapattr.GroupInfo{Name: "mapped-alias", GID: 2004, SID: "S-1-5-32-544"}
	b.groups = append(b.groups, builtin)
	s := serviceFor(t, b)
	var modes []bool
	open := s.scopes[0].Open
	s.scopes[0].Open = func(ctx context.Context) (Backend, func() error) {
		backend, fence := open(ctx)
		return nativeSIDBackend{
			Backend: backend, domain: []string{b.users[0].SID, b.groups[0].SID},
			full: []string{b.users[0].SID, b.groups[0].SID, builtin.SID}, modes: &modes,
		}, fence
	}
	if got, err := s.NativeGroups(t.Context(), "alice"); err != nil || !slices.Equal(got.Supplementary, []uint32{2004}) {
		t.Fatalf("mapped alias was filtered by prefix: %+v %v", got, err)
	}
	if !reflect.DeepEqual(modes, []bool{false}) {
		t.Fatalf("POSIX memberships did not request alias-expanded token: %v", modes)
	}
}

func TestNativeGroupsRefusesUnresolvedMalformedAndCrossDomainCollisions(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*memoryBackend)
		code Code
	}{
		{"unknown-group", func(b *memoryBackend) { b.tokens = []string{"S-1-5-21-3-6-5-9999"} }, InvalidMapping},
		{"user-as-group", func(b *memoryBackend) {
			b.users = append(b.users, &ldapattr.UserInfo{Username: "bob", UID: 1002, GID: 2001, SID: "S-1-5-21-5-7-6-1002"})
			b.tokens = []string{b.users[1].SID}
		}, InvalidMapping},
		{"malformed", func(b *memoryBackend) { b.tokens = []string{b.groups[1].SID, "bad"} }, InvalidMapping},
		{"generation", func(b *memoryBackend) {
			b.tokens = []string{b.groups[1].SID}
			b.onRead = func() { b.revision.Add(1) }
		}, Busy},
	} {
		t.Run(test.name, func(t *testing.T) {
			b := fixtureBackend()
			test.edit(b)
			if got, err := serviceFor(t, b).NativeGroups(t.Context(), "alice"); got != nil || CodeOf(err) != test.code {
				t.Fatalf("native groups produced partial membership: %+v %v", got, err)
			}
		})
	}
	a, b := fixtureBackend(), fixtureBackend()
	b.users = nil
	b.groups = []*ldapattr.GroupInfo{{Name: "collision", GID: 2002, SID: "S-1-5-21-3-6-5-2002"}}
	a.tokens = []string{a.groups[1].SID}
	if got, err := serviceFor(t, a, b).NativeGroups(t.Context(), "A\\alice"); got != nil || CodeOf(err) != Ambiguous {
		t.Fatalf("cross-domain GID collision admitted: %+v %v", got, err)
	}
}

func TestNativeGroupsOnlyExcludesExplicitNonPOSIXGroups(t *testing.T) {
	b := fixtureBackend()
	b.tokens = []string{b.groups[1].SID}
	s := serviceFor(t, b)
	open := s.scopes[0].Open
	s.scopes[0].Open = func(ctx context.Context) (Backend, func() error) {
		backend, fence := open(ctx)
		return mappingErrorBackend{
			Backend: backend, sid: b.groups[1].SID,
			err: &ldapattr.MappingError{Attribute: "gidNumber", Kind: ldapattr.ErrMissingMapping},
		}, fence
	}

	if got, err := s.NativeGroups(t.Context(), "alice"); err != nil || got.Primary != 2001 || len(got.Supplementary) != 0 {
		t.Fatalf("explicit non-POSIX group exclusion: %+v %v", got, err)
	}
}

type nativeExpandedBackend struct {
	Backend
	members, aliases []string
	err              error
	input            *[]string
}

func (b nativeExpandedBackend) NativeGroupMemberSIDs(string) ([]string, error) {
	return b.members, b.err
}

func (b nativeExpandedBackend) NativeAliasSIDs(_ string, input []string) ([]string, error) {
	if b.input != nil {
		*b.input = slices.Clone(input)
	}
	return b.aliases, b.err
}

func TestNativeGroupRecordsFlattenProviderSIDsWithoutChangingLegacyHandlers(t *testing.T) {
	b := fixtureBackend()
	b.groups[1].Members = []string{"CN=nested,DC=a,DC=test"}
	s := serviceFor(t, b)
	open := s.scopes[0].Open
	s.scopes[0].Open = func(ctx context.Context) (Backend, func() error) {
		backend, fence := open(ctx)
		return nativeExpandedBackend{Backend: backend, members: []string{b.users[0].SID, b.users[0].SID}}, fence
	}
	for _, lookup := range []func() (*ldapattr.GroupInfo, error){
		func() (*ldapattr.GroupInfo, error) { return s.NativeGroupByName(t.Context(), "extra") },
		func() (*ldapattr.GroupInfo, error) { return s.NativeGroupByGID(t.Context(), 2002) },
	} {
		got, err := lookup()
		if err != nil || !slices.Equal(got.Members, []string{"alice"}) || got.Domain != "a.test" {
			t.Fatalf("native nested group projection: %+v %v", got, err)
		}
		got.Members[0] = "private"
	}
	if got, err := s.GroupByName(t.Context(), "extra"); got != nil || err == nil {
		t.Fatalf("native flattening changed legacy mandatory-member handling: %+v %v", got, err)
	}
}

func TestNativeGroupRecordsRejectUnresolvedWrongClassAndStaleExpansions(t *testing.T) {
	for _, test := range []struct {
		members []string
		cause   error
		change  bool
		code    Code
	}{
		{[]string{"S-1-5-21-5-7-6-9999"}, nil, false, InvalidMapping},
		{[]string{"S-1-5-21-5-7-6-2001"}, nil, false, InvalidMapping},
		{[]string{"bad"}, nil, false, InvalidMapping},
		{nil, errors.New("nested provider failed"), false, Unavailable},
		{[]string{"S-1-5-21-5-7-6-1001"}, nil, true, Busy},
	} {
		b := fixtureBackend()
		s := serviceFor(t, b)
		if test.change {
			b.onRead = func() { b.revision.Add(1) }
		}
		open := s.scopes[0].Open
		s.scopes[0].Open = func(ctx context.Context) (Backend, func() error) {
			backend, fence := open(ctx)
			return nativeExpandedBackend{Backend: backend, members: test.members, err: test.cause}, fence
		}
		if got, err := s.NativeGroupByGID(t.Context(), 2002); got != nil || CodeOf(err) != test.code {
			t.Fatalf("native group silently omitted mandatory member: %+v %v", got, err)
		}
	}
}

func TestNativeAliasSetsRequireProviderAndFenceEveryResult(t *testing.T) {
	b := fixtureBackend()
	s := serviceFor(t, b)
	domainSID := "S-1-5-21-5-7-6"
	if got, err := s.NativeAliasSIDs(t.Context(), domainSID, []string{b.users[0].SID}); got != nil || CodeOf(err) != Unsupported {
		t.Fatalf("user alias token approximated arbitrary alias sets: %v %v", got, err)
	}
	var input []string
	open := s.scopes[0].Open
	output := []string{domainSID + "-3001", domainSID + "-3001"}
	s.scopes[0].Open = func(ctx context.Context) (Backend, func() error) {
		backend, fence := open(ctx)
		return nativeExpandedBackend{Backend: backend, aliases: output, input: &input}, fence
	}
	members := []string{b.users[0].SID, b.groups[0].SID, "S-1-5-21-3-6-5-1001"}
	got, err := s.NativeAliasSIDs(t.Context(), domainSID, members)
	if err != nil || !slices.Equal(got, []string{domainSID + "-3001"}) || !slices.Equal(input, members) {
		t.Fatalf("arbitrary alias set substituted a user token: %v %v input=%v", got, err, input)
	}
	output = []string{"S-1-5-21-3-6-5-3001"}
	if got, err := s.NativeAliasSIDs(t.Context(), domainSID, members); got != nil || CodeOf(err) != InvalidMapping {
		t.Fatalf("foreign alias escaped requested domain: %v %v", got, err)
	}
	output = nil
	b.onRead = func() { b.revision.Add(1) }
	if got, err := s.NativeAliasSIDs(t.Context(), domainSID, members); got != nil || CodeOf(err) != Busy {
		t.Fatalf("negative alias result escaped generation fence: %v %v", got, err)
	}
}

type nativeNameTypeBackend struct{ Backend }

func (b nativeNameTypeBackend) NativeSIDNameType(string) (uint32, error) { return 4, nil }

func TestNativeAliasNameTypeDoesNotChangeSemanticGroupOrPOSIXMapping(t *testing.T) {
	b := fixtureBackend()
	s := serviceFor(t, b)
	open := s.scopes[0].Open
	s.scopes[0].Open = func(ctx context.Context) (Backend, func() error) {
		backend, fence := open(ctx)
		return nativeNameTypeBackend{backend}, fence
	}
	account, err := s.LookupSID(t.Context(), b.groups[1].SID)
	if err != nil || account.Kind != Group {
		t.Fatalf("alias became semantic Kind 4: %+v %v", account, err)
	}
	if kind, err := s.NativeSIDNameType(t.Context(), account.SID); err != nil || kind != 4 {
		t.Fatalf("native alias type was lost: %d %v", kind, err)
	}
	if id, err := s.SIDToUnixID(t.Context(), account.SID, Group); err != nil || id.Kind != Group || id.Value != 2002 {
		t.Fatalf("native alias type broke POSIX mapping: %+v %v", id, err)
	}
	if kind, err := s.NativeSIDNameType(t.Context(), b.users[0].SID); kind != 0 || CodeOf(err) != InvalidMapping {
		t.Fatalf("native alias type accepted for semantic user: %d %v", kind, err)
	}
}
