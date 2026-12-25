package identityquery

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/ldap/v3"
)

type memoryBackend struct {
	ctx      context.Context
	users    []*ldapattr.UserInfo
	groups   []*ldapattr.GroupInfo
	err      error
	calls    *atomic.Int64
	revision *atomic.Uint64
	onRead   func()
	gids     []uint32
	tokens   []string
	aliases  []string
}

func fixtureBackend() *memoryBackend {
	return &memoryBackend{
		users: []*ldapattr.UserInfo{{Username: "alice", UID: 1001, GID: 2001, SID: "S-1-5-21-5-7-6-1001", DN: "CN=alice,DC=a,DC=test"}},
		groups: []*ldapattr.GroupInfo{
			{Name: "primary", GID: 2001, SID: "S-1-5-21-5-7-6-2001", DN: "CN=primary,DC=a,DC=test"},
			{Name: "extra", GID: 2002, SID: "S-1-5-21-5-7-6-2002", DN: "CN=extra,DC=a,DC=test", Members: []string{"alice"}},
		},
		calls: new(atomic.Int64), revision: new(atomic.Uint64),
		gids:    []uint32{2001, 2002, 2002},
		tokens:  []string{"S-1-5-21-5-7-6-1001", "S-1-5-21-5-7-6-2002", "S-1-5-32-544"},
		aliases: []string{"S-1-5-32-544"},
	}
}

func (b *memoryBackend) check() error {
	b.calls.Add(1)
	if b.onRead != nil {
		b.onRead()
	}
	if err := b.ctx.Err(); err != nil {
		return err
	}
	return b.err
}

func (b *memoryBackend) findUser(match func(*ldapattr.UserInfo) bool) (*ldapattr.UserInfo, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	for _, user := range b.users {
		if match(user) {
			result := *user
			return &result, nil
		}
	}
	return nil, ldapattr.ErrIdentityNotFound
}

func (b *memoryBackend) GetUserByName(name string) (*ldapattr.UserInfo, error) {
	return b.findUser(func(u *ldapattr.UserInfo) bool { return strings.EqualFold(u.Username, name) })
}

func (b *memoryBackend) GetUserByUID(id uint32) (*ldapattr.UserInfo, error) {
	return b.findUser(func(u *ldapattr.UserInfo) bool { return u.UID == id })
}

func (b *memoryBackend) GetUserBySID(sid string) (*ldapattr.UserInfo, error) {
	return b.findUser(func(u *ldapattr.UserInfo) bool { return u.SID == sid })
}

func (b *memoryBackend) findGroup(match func(*ldapattr.GroupInfo) bool) (*ldapattr.GroupInfo, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	for _, group := range b.groups {
		if match(group) {
			result := *group
			result.Members = slices.Clone(group.Members)
			return &result, nil
		}
	}
	return nil, ldapattr.ErrIdentityNotFound
}

func (b *memoryBackend) GetGroupByName(name string) (*ldapattr.GroupInfo, error) {
	return b.findGroup(func(g *ldapattr.GroupInfo) bool { return strings.EqualFold(g.Name, name) })
}

func (b *memoryBackend) GetGroupByGID(id uint32) (*ldapattr.GroupInfo, error) {
	return b.findGroup(func(g *ldapattr.GroupInfo) bool { return g.GID == id })
}

func (b *memoryBackend) GetUserGroups(string) ([]uint32, error) {
	return slices.Clone(b.gids), b.check()
}

func (b *memoryBackend) LookupName(name string) (string, int, error) {
	if err := b.check(); err != nil {
		return "", 0, err
	}
	for _, user := range b.users {
		if strings.EqualFold(user.Username, name) {
			return user.SID, 1, nil
		}
	}
	for _, group := range b.groups {
		if strings.EqualFold(group.Name, name) {
			return group.SID, 2, nil
		}
	}
	return "", 0, ldapattr.ErrIdentityNotFound
}

func (b *memoryBackend) LookupSID(sid string) (string, int, error) {
	if err := b.check(); err != nil {
		return "", 0, err
	}
	for _, user := range b.users {
		if user.SID == sid {
			return user.Username, 1, nil
		}
	}
	for _, group := range b.groups {
		if group.SID == sid {
			return group.Name, 2, nil
		}
	}
	return "", 0, ldapattr.ErrIdentityNotFound
}

func (b *memoryBackend) SIDToUID(sid string) (uint32, error) {
	user, err := b.GetUserBySID(sid)
	if err != nil {
		return 0, err
	}
	return user.UID, nil
}

func (b *memoryBackend) SIDToGID(sid string) (uint32, error) {
	group, err := b.findGroup(func(g *ldapattr.GroupInfo) bool { return g.SID == sid })
	if err != nil {
		return 0, err
	}
	return group.GID, nil
}

func (b *memoryBackend) UIDToSID(id uint32) (string, error) {
	user, err := b.GetUserByUID(id)
	if err != nil {
		return "", err
	}
	return user.SID, nil
}

func (b *memoryBackend) GIDToSID(id uint32) (string, error) {
	group, err := b.GetGroupByGID(id)
	if err != nil {
		return "", err
	}
	return group.SID, nil
}

func (b *memoryBackend) GetUserSIDsBySID(string) ([]string, error) {
	return slices.Clone(b.tokens), b.check()
}

func (b *memoryBackend) GetUserAliasSIDsBySID(string) ([]string, error) {
	return slices.Clone(b.aliases), b.check()
}

func (b *memoryBackend) ResolveMemberName(dn string) (string, error) {
	user, err := b.findUser(func(u *ldapattr.UserInfo) bool { return strings.EqualFold(u.DN, dn) })
	if err != nil {
		return "", err
	}
	return user.Username, nil
}
func (b *memoryBackend) GetNetbiosName() (string, error) { return "A", b.check() }
func (b *memoryBackend) GetDomainSID() (string, error)   { return "S-1-5-21-5-7-6", b.check() }
func (b *memoryBackend) GetComputerSID(string) (string, error) {
	return "S-1-5-21-5-7-6-3001", b.check()
}

func (b *memoryBackend) ListUsers() ([]*ldapattr.UserInfo, error) { return b.users, b.check() }

func (b *memoryBackend) ListGroups() ([]*ldapattr.GroupInfo, error)      { return b.groups, b.check() }
func (b *memoryBackend) ListPOSIXUsers() ([]*ldapattr.UserInfo, error)   { return b.ListUsers() }
func (b *memoryBackend) ListPOSIXGroups() ([]*ldapattr.GroupInfo, error) { return b.ListGroups() }

func serviceFor(t *testing.T, backends ...*memoryBackend) *Service {
	t.Helper()
	scopes := make([]Scope, len(backends))
	for i, backend := range backends {
		scopes[i] = Scope{
			DNSName: fmt.Sprintf("%c.test", 'a'+i), Aliases: []string{fmt.Sprintf("%c", 'A'+i)},
			Open: func(ctx context.Context) (Backend, func() error) {
				scoped := *backend
				scoped.ctx = ctx
				before := backend.revision.Load()
				return &scoped, func() error {
					if before != backend.revision.Load() {
						return ldapattr.ErrIdentityChanged
					}
					return nil
				}
			},
		}
	}
	service, err := New(scopes)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

type queryCase struct {
	name string
	call func(context.Context, *Service) (any, error)
}

func queryCases() []queryCase {
	return []queryCase{
		{"user-name", func(c context.Context, s *Service) (any, error) { return s.UserByName(c, "A\\alice") }},
		{"user-id", func(c context.Context, s *Service) (any, error) { return s.UserByUID(c, 1001) }},
		{"group-name", func(c context.Context, s *Service) (any, error) { return s.GroupByName(c, "extra@a.test") }},
		{"group-id", func(c context.Context, s *Service) (any, error) { return s.GroupByGID(c, 2002) }},
		{"memberships", func(c context.Context, s *Service) (any, error) { return s.Groups(c, "alice") }},
		{"user-sid", func(c context.Context, s *Service) (any, error) { return s.UserBySID(c, "S-1-5-21-5-7-6-1001") }},
		{"name-sid", func(c context.Context, s *Service) (any, error) { return s.LookupName(c, "alice@a.test") }},
		{"sid-name", func(c context.Context, s *Service) (any, error) { return s.LookupSID(c, "S-1-5-21-5-7-6-1001") }},
		{"sid-uid", func(c context.Context, s *Service) (any, error) { return s.SIDToUnixID(c, "S-1-5-21-5-7-6-1001", User) }},
		{"sid-gid", func(c context.Context, s *Service) (any, error) {
			return s.SIDToUnixID(c, "S-1-5-21-5-7-6-2002", Group)
		}},
		{"uid-sid", func(c context.Context, s *Service) (any, error) { return s.UnixIDToSID(c, UnixID{1001, User}) }},
		{"gid-sid", func(c context.Context, s *Service) (any, error) { return s.UnixIDToSID(c, UnixID{2002, Group}) }},
		{"tokens", func(c context.Context, s *Service) (any, error) { return s.SIDs(c, "S-1-5-21-5-7-6-1001", TokenSIDs) }},
		{"domain-groups", func(c context.Context, s *Service) (any, error) {
			return s.SIDs(c, "S-1-5-21-5-7-6-1001", DomainGroupSIDs)
		}},
		{"aliases", func(c context.Context, s *Service) (any, error) { return s.SIDs(c, "S-1-5-21-5-7-6-1001", AliasSIDs) }},
		{"netbios", func(c context.Context, s *Service) (any, error) { return s.NetbiosName(c, "A") }},
		{"domain-info", func(c context.Context, s *Service) (any, error) { return s.DomainInfo(c, "A") }},
		{"domain-sid", func(c context.Context, s *Service) (any, error) { return s.DomainSID(c, "a.test") }},
		{"computer-sid", func(c context.Context, s *Service) (any, error) { return s.ComputerSID(c, "A", "host") }},
		{"user-names", func(c context.Context, s *Service) (any, error) { return s.UserNames(c) }},
		{"group-names", func(c context.Context, s *Service) (any, error) { return s.GroupNames(c) }},
		{"passwd-batch", func(c context.Context, s *Service) (any, error) { return s.POSIXUsers(c) }},
		{"group-batch", func(c context.Context, s *Service) (any, error) { return s.POSIXGroups(c) }},
	}
}

func TestEveryQueryPreservesOutcomesAndNeverReturnsPartialResults(t *testing.T) {
	for _, query := range queryCases() {
		t.Run(query.name, func(t *testing.T) {
			for _, problem := range []struct {
				err  error
				code Code
			}{
				{nil, Found},
				{persist.ErrCorrupt, Unavailable},
				{ldapattr.ErrIdentityNotFound, NotFound},
				{ldapattr.ErrInvalidMapping, InvalidMapping},
				{ldapattr.ErrIdentityChanged, Busy},
				{errors.New("backend not found while opening storage"), Unavailable},
				{ldapattr.ErrAmbiguousMapping, Ambiguous},
				{ldapattr.ErrMissingMapping, InvalidMapping},
				{ldap.NewError(ldap.LDAPResultBusy, errors.New("busy")), Busy},
				{ldap.NewError(ldap.LDAPResultSizeLimitExceeded, errors.New("limit")), TooLarge},
				{context.Canceled, Cancelled},
				{context.DeadlineExceeded, Deadline},
			} {
				b := fixtureBackend()
				b.err = problem.err
				value, err := query.call(t.Context(), serviceFor(t, b))
				if CodeOf(err) != problem.code || problem.err != nil && !errors.Is(err, problem.err) {
					t.Fatalf("%s: value=%v err=%v want=%s", problem.code, value, err, problem.code)
				}
				if err != nil && value != nil && !reflect.ValueOf(value).IsZero() {
					t.Fatalf("partial result escaped with failure: %v %v", value, err)
				}
			}
			b := fixtureBackend()
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err := query.call(ctx, serviceFor(t, b)); CodeOf(err) != Cancelled || b.calls.Load() != 0 {
				t.Fatalf("cancelled query reached backend: %v calls=%d", err, b.calls.Load())
			}
			ctx, cancel = context.WithCancel(t.Context())
			defer cancel()
			b.onRead = cancel
			value, err := query.call(ctx, serviceFor(t, b))
			if CodeOf(err) != Cancelled || value != nil && !reflect.ValueOf(value).IsZero() {
				t.Fatalf("mid-query cancellation escaped: %v %v", value, err)
			}
		})
	}
}

func TestQualifiedRoutingAndGlobalIDUniqueness(t *testing.T) {
	first, second := fixtureBackend(), fixtureBackend()
	second.users[0] = &ldapattr.UserInfo{Username: "bob", UID: 1002, GID: 3001, SID: "S-1-5-21-3-6-5-1002", DN: "CN=bob,DC=b,DC=test"}
	second.groups = []*ldapattr.GroupInfo{{Name: "primary", GID: 3001, SID: "S-1-5-21-3-6-5-3001"}}
	service := serviceFor(t, first, second)
	for _, name := range []string{"B\\bob", "bob@b.test", "bob"} {
		user, err := service.UserByName(t.Context(), name)
		if err != nil || user.Username != "bob" {
			t.Fatalf("qualified name did not route: %s %+v %v", name, user, err)
		}
	}
	before := first.calls.Load() + second.calls.Load()
	for _, name := range []string{"UNKNOWN\\alice", "alice@untrusted.test", "A\\alice@b.test", "A\\", "@a.test", "alice@", "\\alice", "alice\x00", "A\\\\alice"} {
		if _, err := service.UserByName(t.Context(), name); CodeOf(err) != InvalidRequest {
			t.Fatalf("invalid qualifier accepted: %q %v", name, err)
		}
	}
	if first.calls.Load()+second.calls.Load() != before {
		t.Fatal("invalid qualifiers reached identity owners")
	}
	second.users[0].UID = 1001
	for _, call := range []func() error{
		func() error { _, e := service.UserByName(t.Context(), "A\\alice"); return e },
		func() error { _, e := service.UserByUID(t.Context(), 1001); return e },
		func() error { _, e := service.UnixIDToSID(t.Context(), UnixID{1001, User}); return e },
		func() error { _, e := service.SIDToUnixID(t.Context(), first.users[0].SID, User); return e },
	} {
		if err := call(); CodeOf(err) != Ambiguous {
			t.Fatalf("cross-domain UID collision hidden: %v", err)
		}
	}
	second.users[0].UID = 1002
	second.groups[0].GID = 2001
	if _, err := service.UserByName(t.Context(), "A\\alice"); CodeOf(err) != Ambiguous {
		t.Fatalf("primary GID collision hidden: %v", err)
	}
	second.groups[0].GID = 3001
	second.err = errors.New("offline second domain")
	if _, err := service.UserByName(t.Context(), "A\\alice"); CodeOf(err) != Unavailable || !errors.Is(err, second.err) {
		t.Fatalf("unavailable domain certified uniqueness: %v", err)
	}
}

func TestMembershipsAreOwnedCompleteAndTyped(t *testing.T) {
	b := fixtureBackend()
	s := serviceFor(t, b)
	membership, err := s.Groups(t.Context(), "alice")
	if err != nil || membership.Primary != 2001 || !slices.Equal(membership.Supplementary, []uint32{2002}) {
		t.Fatalf("primary/supplementary semantics: %+v %v", membership, err)
	}
	b.gids = nil
	membership, err = s.Groups(t.Context(), "alice")
	if err != nil || len(membership.Supplementary) != 0 {
		t.Fatalf("known empty groups lost: %+v %v", membership, err)
	}
	if _, err = s.Groups(t.Context(), "absent"); CodeOf(err) != NotFound {
		t.Fatalf("missing user became empty success: %v", err)
	}
	b.gids = []uint32{2002, 9999}
	if result, queryErr := s.Groups(t.Context(), "alice"); result != nil || CodeOf(queryErr) != InvalidMapping {
		t.Fatalf("partial memberships escaped: %+v %v", result, queryErr)
	}
	b.groups[1].Members = []string{b.users[0].DN, "alice", "alice"}
	group, err := s.GroupByGID(t.Context(), 2002)
	if err != nil || !slices.Equal(group.Members, []string{"alice"}) {
		t.Fatalf("DN/duplicate members: %+v %v", group, err)
	}
	group.Members[0] = "mutated"
	if b.groups[1].Members[0] != b.users[0].DN {
		t.Fatal("projection mutated provider record")
	}
	b.groups[1].Members = []string{"missing"}
	if group, err = s.GroupByGID(t.Context(), 2002); group != nil || CodeOf(err) != InvalidMapping {
		t.Fatalf("unresolved member dropped: %+v %v", group, err)
	}
	b.groups[1].Members = []string{"CN=alice,DC=unselected,DC=test"}
	if _, err = s.GroupByGID(t.Context(), 2002); CodeOf(err) != InvalidMapping {
		t.Fatalf("foreign member accepted: %v", err)
	}
}

func TestRevisionFencesRetryOnlyOnceAndCheckAbsence(t *testing.T) {
	for _, changing := range []bool{false, true} {
		b := fixtureBackend()
		var once sync.Once
		b.onRead = func() {
			if changing {
				b.revision.Add(1)
			} else {
				once.Do(func() { b.revision.Add(1) })
			}
		}
		s := serviceFor(t, b)
		user, err := s.UserByName(t.Context(), "alice")
		if changing {
			if user != nil || CodeOf(err) != Busy || b.calls.Load() > 4 {
				t.Fatalf("unbounded/mixed revision: %+v %v calls=%d", user, err, b.calls.Load())
			}
		} else if err != nil || user == nil {
			t.Fatalf("own read-through was not retried: %+v %v", user, err)
		}
		b.calls.Store(0)
		_, err = s.UserByName(t.Context(), "absent")
		if changing && (CodeOf(err) != Busy || b.calls.Load() != 2) {
			t.Fatalf("unstable absence certified: %v %d", err, b.calls.Load())
		}
	}
}

func TestQueryResultPublishesOnlyAcceptedAttempt(t *testing.T) {
	t.Parallel()

	backend := fixtureBackend()
	service := serviceFor(t, backend)
	type projection struct{ attempt int }
	var out queryResult[projection]
	attempts, fences := 0, 0
	service.scopes[0].Open = func(context.Context) (Backend, func() error) {
		return backend, func() error {
			fences++
			if out.value != (projection{}) {
				t.Fatalf("result published before fence %d: %+v", fences, out.value)
			}
			if fences == 1 {
				return ldapattr.ErrIdentityChanged
			}
			return nil
		}
	}
	err := out.execute(t.Context(), service, func(session) (projection, error) {
		attempts++
		return projection{attempt: attempts}, nil
	})
	if err != nil || out.value.attempt != 2 || attempts != 2 || fences != 2 {
		t.Fatalf("result = %+v, attempts = %d, fences = %d, err = %v; want second attempt", out.value, attempts, fences, err)
	}
}

func TestQueryResultRetryDoesNotPublishOnNotFound(t *testing.T) {
	t.Parallel()

	backend := fixtureBackend()
	service := serviceFor(t, backend)
	attempts, fences := 0, 0
	service.scopes[0].Open = func(context.Context) (Backend, func() error) {
		return backend, func() error {
			fences++
			return nil
		}
	}
	var out queryResult[[]string]
	err := out.execute(t.Context(), service, func(session) ([]string, error) {
		attempts++
		if attempts == 1 {
			return []string{"stale"}, ldapattr.ErrIdentityChanged
		}
		return []string{"partial"}, ldapattr.ErrIdentityNotFound
	})
	if out.value != nil || attempts != 2 || fences != 1 || !errors.Is(err, ldapattr.ErrIdentityNotFound) {
		t.Fatalf("result = %v, attempts = %d, fences = %d, err = %v; want fenced absence", out.value, attempts, fences, err)
	}
}

func TestMetadataDoesNotRequirePOSIX(t *testing.T) {
	b := fixtureBackend()
	s := serviceFor(t, b)
	b.users[0].UID = 0
	if _, err := s.LookupName(t.Context(), "alice"); err != nil {
		t.Fatalf("non-POSIX metadata rejected: %v", err)
	}
}

func TestInvalidRequestsNeverBecomeMappings(t *testing.T) {
	s := serviceFor(t, fixtureBackend())
	for _, id := range []uint32{0, ^uint32(0)} {
		for _, call := range []func() error{
			func() error { _, err := s.UserByUID(t.Context(), id); return err },
			func() error { _, err := s.GroupByGID(t.Context(), id); return err },
			func() error { _, err := s.UnixIDToSID(t.Context(), UnixID{id, User}); return err },
			func() error { _, err := s.UnixIDToSID(t.Context(), UnixID{id, Group}); return err },
		} {
			if err := call(); CodeOf(err) != InvalidRequest {
				t.Fatalf("invalid input ID accepted: %d %v", id, err)
			}
		}
	}
	for _, call := range []func() error{
		func() error { _, err := s.LookupSID(t.Context(), "bad"); return err },
		func() error { _, err := s.SIDToUnixID(t.Context(), "S-1-5-21-5-7-6-1001", Kind(9)); return err },
		func() error { _, err := s.UnixIDToSID(t.Context(), UnixID{1001, Kind(9)}); return err },
		func() error { _, err := s.SIDs(t.Context(), "S-1-5-21-5-7-6-1001", SIDSetKind(9)); return err },
		func() error { _, err := s.QualifiedName("UNKNOWN", "alice"); return err },
		//lint:ignore SA1012 Verify that missing context cannot authorize a query.
		func() error { _, err := s.UserByName(nil, "alice"); return err }, //nolint:staticcheck // SA1012: nil cannot authorize a query.
	} {
		if err := call(); CodeOf(err) != InvalidRequest {
			t.Fatalf("invalid request accepted: %v", err)
		}
	}
	if _, err := s.SIDToUnixID(t.Context(), "S-1-5-21-5-7-6-2002", User); CodeOf(err) != InvalidMapping {
		t.Fatalf("wrong SID class accepted: %v", err)
	}
	for _, scopes := range [][]Scope{
		nil,
		{{DNSName: "a.test"}},
		{{DNSName: "a/test", Open: s.scopes[0].Open}},
		{{DNSName: "a.test", Aliases: []string{"shared"}, Open: s.scopes[0].Open}, {DNSName: "b.test", Aliases: []string{"SHARED"}, Open: s.scopes[0].Open}},
	} {
		if service, err := New(scopes); service != nil || err == nil {
			t.Fatalf("invalid/ambiguous scopes accepted: %+v %v", service, err)
		}
	}
	for _, missingOwner := range []bool{false, true} {
		owner := s.scopes[0]
		owner.Open = func(context.Context) (Backend, func() error) {
			if missingOwner {
				return nil, func() error { return nil }
			}
			return fixtureBackend(), nil
		}
		service, err := New([]Scope{owner})
		if err != nil {
			t.Fatal(err)
		}
		if value, err := service.UserByName(t.Context(), "alice"); value != nil || CodeOf(err) != Unavailable {
			t.Fatalf("missing owner/fence accepted: %+v %v", value, err)
		}
	}
}

type inconsistentBackend struct {
	Backend
	absentUID bool
	absentGID bool
	absentSID bool
}

func (b inconsistentBackend) GetUserByUID(id uint32) (*ldapattr.UserInfo, error) {
	if b.absentUID {
		return nil, ldapattr.ErrIdentityNotFound
	}
	return b.Backend.GetUserByUID(id)
}

func (b inconsistentBackend) GetGroupByGID(id uint32) (*ldapattr.GroupInfo, error) {
	if b.absentGID {
		return nil, ldapattr.ErrIdentityNotFound
	}
	return b.Backend.GetGroupByGID(id)
}

func (b inconsistentBackend) LookupSID(sid string) (string, int, error) {
	if b.absentSID {
		return "", 0, ldapattr.ErrIdentityNotFound
	}
	return b.Backend.LookupSID(sid)
}

func TestMandatoryReverseAbsenceIsNotAuthoritativeObjectAbsence(t *testing.T) {
	for _, test := range []struct {
		name   string
		broken inconsistentBackend
		call   func(context.Context, *Service) (any, error)
	}{
		{"user-name", inconsistentBackend{absentUID: true}, func(c context.Context, s *Service) (any, error) { return s.UserByName(c, "alice") }},
		{"user-sid", inconsistentBackend{absentUID: true}, func(c context.Context, s *Service) (any, error) { return s.UserBySID(c, "S-1-5-21-5-7-6-1001") }},
		{"group-name", inconsistentBackend{absentGID: true}, func(c context.Context, s *Service) (any, error) { return s.GroupByName(c, "extra") }},
		{"passwd-batch", inconsistentBackend{absentUID: true}, func(c context.Context, s *Service) (any, error) { return s.POSIXUsers(c) }},
		{"group-batch", inconsistentBackend{absentGID: true}, func(c context.Context, s *Service) (any, error) { return s.POSIXGroups(c) }},
		{"uid-sid", inconsistentBackend{absentSID: true}, func(c context.Context, s *Service) (any, error) { return s.UnixIDToSID(c, UnixID{1001, User}) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := fixtureBackend()
			s, err := New([]Scope{{DNSName: "a.test", Open: func(ctx context.Context) (Backend, func() error) {
				scoped := *source
				scoped.ctx = ctx
				backend := test.broken
				backend.Backend = &scoped
				return backend, func() error { return nil }
			}}})
			if err != nil {
				t.Fatal(err)
			}
			value, err := test.call(t.Context(), s)
			if CodeOf(err) != InvalidMapping || !errors.Is(err, ldapattr.ErrIdentityNotFound) || value != nil && !reflect.ValueOf(value).IsZero() {
				t.Fatalf("missing mandatory inverse became authoritative absence/partial success: %v %v", value, err)
			}
		})
	}
}

func TestMixedDomainNamesSIDsMembershipAndInventoryOwnership(t *testing.T) {
	first, second := fixtureBackend(), fixtureBackend()
	second.users[0] = &ldapattr.UserInfo{Username: "alice", UID: 1002, GID: 3001, SID: "S-1-5-21-3-6-5-1002", DN: "CN=alice,DC=b,DC=test"}
	second.groups = []*ldapattr.GroupInfo{{Name: "other", GID: 3001, SID: "S-1-5-21-3-6-5-3001", DN: "CN=other,DC=b,DC=test"}}
	s := serviceFor(t, first, second)
	if _, err := s.UserByName(t.Context(), "alice"); CodeOf(err) != Ambiguous {
		t.Fatalf("same-name domains first-wins: %v", err)
	}
	if _, err := s.QualifiedName("A", "alice@b.test"); CodeOf(err) != InvalidRequest {
		t.Fatalf("conflicting separate domain ignored: %v", err)
	}
	first.groups[1].Members = []string{second.users[0].DN}
	if group, err := s.GroupByGID(t.Context(), 2002); err != nil || !slices.Equal(group.Members, []string{"alice@b.test"}) {
		t.Fatalf("cross-domain member: %+v %v", group, err)
	}
	users, err := s.POSIXUsers(t.Context())
	if err != nil || len(users) != 2 || users[0].Username != "alice@a.test" || users[1].Username != "alice@b.test" {
		t.Fatalf("inventory namespace: %+v %v", users, err)
	}
	users[0].Username = "mutated"
	if first.users[0].Username != "alice" {
		t.Fatal("inventory mutated backend")
	}
	second.users[0].SID = first.users[0].SID
	if value, err := s.UnixIDToSID(t.Context(), UnixID{1001, User}); value != "" || CodeOf(err) != Ambiguous {
		t.Fatalf("cross-domain duplicate SID certified: %q %v", value, err)
	}
	second.users[0].SID = "S-1-5-21-3-6-5-1002"
	second.groups[0].GID = 2001
	if value, err := s.UserBySID(t.Context(), first.users[0].SID); value != nil || CodeOf(err) != Ambiguous {
		t.Fatalf("passwd-by-SID emitted colliding primary GID: %+v %v", value, err)
	}
	first.aliases = []string{first.users[0].SID}
	if value, err := serviceFor(t, first).SIDs(t.Context(), first.users[0].SID, AliasSIDs); value != nil || CodeOf(err) != InvalidMapping {
		t.Fatalf("user SID accepted as alias: %v %v", value, err)
	}
}

func TestFinalFenceCancellationAndConcurrentReadOwnership(t *testing.T) {
	b := fixtureBackend()
	s := serviceFor(t, b)
	owner := s.scopes[0]
	ctx, cancel := context.WithCancel(t.Context())
	owner.Open = func(ctx context.Context) (Backend, func() error) {
		scoped := *b
		scoped.ctx = ctx
		return &scoped, func() error { cancel(); return ldapattr.ErrIdentityChanged }
	}
	fenced, err := New([]Scope{owner})
	if err != nil {
		t.Fatal(err)
	}
	if value, err := fenced.UserByName(ctx, "alice"); value != nil || CodeOf(err) != Cancelled {
		t.Fatalf("fence-time cancellation returned success: %+v %v", value, err)
	}
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			for _, query := range queryCases() {
				if _, err := query.call(t.Context(), s); err != nil {
					t.Errorf("concurrent %s: %v", query.name, err)
				}
			}
			user, err := s.UserByUID(t.Context(), 1001)
			if err != nil {
				t.Error(err)
				return
			}
			user.Username = "private"
		})
	}
	wg.Wait()
	if b.users[0].Username != "alice" {
		t.Fatal("returned user ownership leaked")
	}
}

func TestSIDFamiliesAndPOSIXWidth(t *testing.T) {
	b := fixtureBackend()
	s := serviceFor(t, b)
	b.users[0].UID = 0
	if _, err := s.UserByName(t.Context(), "alice"); CodeOf(err) != InvalidMapping {
		t.Fatalf("non-POSIX object acquired UID: %v", err)
	}
	domain, err := s.SIDs(t.Context(), b.users[0].SID, DomainGroupSIDs)
	if err != nil || !slices.Equal(domain, []string{"S-1-5-21-5-7-6-2002"}) {
		t.Fatalf("domain groups conflated with token/alias sets: %v %v", domain, err)
	}
	aliases, err := s.SIDs(t.Context(), b.users[0].SID, AliasSIDs)
	if err != nil || !slices.Equal(aliases, b.aliases) {
		t.Fatalf("aliases: %v %v", aliases, err)
	}
	b.tokens = append(b.tokens, "malformed")
	if value, err := s.SIDs(t.Context(), b.users[0].SID, TokenSIDs); value != nil || CodeOf(err) != InvalidMapping {
		t.Fatalf("partial token set: %v %v", value, err)
	}
	b.users[0].UID = ldapattr.MaxPOSIXID
	if id, err := s.SIDToUnixID(t.Context(), b.users[0].SID, User); err != nil || id.Value != ldapattr.MaxPOSIXID {
		t.Fatalf("full UID width lost: %+v %v", id, err)
	}
	b.groups[0].GID = b.users[0].UID
	if sid, err := s.UnixIDToSID(t.Context(), UnixID{b.users[0].UID, Group}); err != nil || sid != b.groups[0].SID {
		t.Fatalf("UID/GID namespaces conflated: %s %v", sid, err)
	}
}

func TestZeroValueServiceControlCharsAndParseNameAllocs(t *testing.T) {
	var zero Service
	if _, err := zero.UserByName(t.Context(), "alice"); CodeOf(err) != Unavailable {
		t.Fatalf("zero-value UserByName = %v, want Unavailable", err)
	}
	if _, err := zero.GroupByName(t.Context(), "primary"); CodeOf(err) != Unavailable {
		t.Fatalf("zero-value GroupByName = %v, want Unavailable", err)
	}
	if _, err := zero.DomainName(t.Context(), ""); CodeOf(err) != Unavailable {
		t.Fatalf("zero-value DomainName = %v, want Unavailable", err)
	}
	if _, err := zero.DomainNames(t.Context()); CodeOf(err) != Unavailable {
		t.Fatalf("zero-value DomainNames = %v, want Unavailable", err)
	}
	if err := zero.Atomic(t.Context(), func(context.Context) error { return nil }); CodeOf(err) != Unavailable {
		t.Fatalf("zero-value Atomic = %v, want Unavailable", err)
	}

	b := fixtureBackend()
	open := func(ctx context.Context) (Backend, func() error) {
		return &memoryBackend{ctx: ctx, users: b.users, groups: b.groups, calls: b.calls, revision: b.revision}, func() error { return nil }
	}
	for _, bad := range []string{"a\x1b.test", "a\x7f.test", "a\t.test", "a\u0085.test"} {
		if _, err := New([]Scope{{DNSName: bad, Open: open}}); CodeOf(err) != InvalidRequest {
			t.Fatalf("New(DNSName=%q) = %v, want InvalidRequest", bad, err)
		}
		if _, err := New([]Scope{{DNSName: "a.test", Aliases: []string{bad}, Open: open}}); CodeOf(err) != InvalidRequest {
			t.Fatalf("New(Alias=%q) = %v, want InvalidRequest", bad, err)
		}
	}

	s, err := New([]Scope{
		{DNSName: "a.test", Aliases: []string{"A"}, Primary: true, Open: open},
		{DNSName: "b.test", Aliases: []string{"B"}, Open: open},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Retire)

	for _, bad := range []string{"al\x1bice", "al\x7fice", "al\tice", "al\u0085ice", "a\x1b\\alice", "alice@a\x7f.test"} {
		if _, _, err := s.parseName(bad); CodeOf(err) != InvalidRequest {
			t.Fatalf("parseName(%q) = %v, want InvalidRequest", bad, err)
		}
	}
	if validName("al\x1bice") || validName("al\tice") || validName("al\u0085ice") {
		t.Fatal("validName accepted control character")
	}
	// Verify validUser still permits POSIX GECOS fields while rejecting NUL/CR/LF.
	if err := validUser(&ldapattr.UserInfo{Username: "alice", UID: 1001, GID: 2001, Gecos: "Alice\tUser"}); err != nil {
		t.Fatalf("validUser rejected valid GECOS tab: %v", err)
	}

	if allocs := testing.AllocsPerRun(50, func() {
		account, scopes, err := s.parseName("alice")
		if err != nil || account != "alice" || len(scopes) != 2 {
			t.Fatalf("unqualified parseName: %q %v %v", account, scopes, err)
		}
	}); allocs != 0 {
		t.Fatalf("unqualified parseName allocated %v times, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(50, func() {
		account, scopes, err := s.parseName("alice@b.test")
		if err != nil || account != "alice" || len(scopes) != 1 || scopes[0] != 1 {
			t.Fatalf("qualified parseName: %q %v %v", account, scopes, err)
		}
	}); allocs != 0 {
		t.Fatalf("qualified parseName allocated %v times, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(50, func() {
		if len(s.all()) != 2 {
			t.Fatal("unexpected scope count")
		}
	}); allocs != 0 {
		t.Fatalf("s.all() allocated %v times, want 0", allocs)
	}
}
