package winbindquery

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

const fixtureSID = "S-1-5-21-749-139-949"
const fixtureGUID = "12345678-1234-5678-9abc-123456789abc"

type fixtureBackend struct {
	ctx      context.Context
	users    []*ldapattr.UserInfo
	groups   []*ldapattr.GroupInfo
	calls    *atomic.Int64
	revision *atomic.Uint64
	fail     error
}

func newFixture(t *testing.T) (*identityquery.Service, *fixtureBackend) {
	t.Helper()
	backend := &fixtureBackend{
		calls: new(atomic.Int64), revision: new(atomic.Uint64),
		users: []*ldapattr.UserInfo{
			{Username: "alice", UID: 20001, GID: 21001, SID: fixtureSID + "-1000", DN: "CN=alice,DC=example,DC=test", Gecos: "Alice Example", HomeDirectory: "/home/alice", Shell: "/bin/bash"},
			{Username: "bob", UID: 20002, GID: 21001, SID: fixtureSID + "-1001", DN: "CN=bob,DC=example,DC=test", HomeDirectory: "/home/bob", Shell: "/bin/sh"},
		},
		groups: []*ldapattr.GroupInfo{
			{Name: "primary", GID: 21001, SID: fixtureSID + "-2000", DN: "CN=primary,DC=example,DC=test", Members: []string{"alice"}},
			{Name: "extra", GID: 21002, SID: fixtureSID + "-2001", DN: "CN=extra,DC=example,DC=test", Members: []string{"alice", "bob"}},
		},
	}
	service, err := identityquery.New([]identityquery.Scope{{
		DNSName: "example.test", Aliases: []string{"EXAMPLE"}, ComputerName: "LQHOST", Primary: true,
		Open: func(ctx context.Context) (identityquery.Backend, func() error) {
			view := *backend
			view.ctx = ctx
			revision := backend.revision.Load()
			return &view, func() error {
				if revision != backend.revision.Load() {
					return ldapattr.ErrIdentityChanged
				}
				return nil
			}
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return service, backend
}

func (b *fixtureBackend) check() error {
	b.calls.Add(1)
	return errors.Join(b.ctx.Err(), b.fail)
}

func (b *fixtureBackend) user(match func(*ldapattr.UserInfo) bool) (*ldapattr.UserInfo, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	for _, user := range b.users {
		if match(user) {
			copy := *user
			return &copy, nil
		}
	}
	return nil, ldapattr.ErrIdentityNotFound
}
func (b *fixtureBackend) group(match func(*ldapattr.GroupInfo) bool) (*ldapattr.GroupInfo, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	for _, group := range b.groups {
		if match(group) {
			copy := *group
			copy.Members = slices.Clone(group.Members)
			return &copy, nil
		}
	}
	return nil, ldapattr.ErrIdentityNotFound
}
func (b *fixtureBackend) GetUserByName(name string) (*ldapattr.UserInfo, error) {
	return b.user(func(u *ldapattr.UserInfo) bool { return strings.EqualFold(name, u.Username) })
}
func (b *fixtureBackend) GetUserByUID(id uint32) (*ldapattr.UserInfo, error) {
	return b.user(func(u *ldapattr.UserInfo) bool { return id == u.UID })
}
func (b *fixtureBackend) GetUserBySID(sid string) (*ldapattr.UserInfo, error) {
	return b.user(func(u *ldapattr.UserInfo) bool { return sid == u.SID })
}
func (b *fixtureBackend) GetGroupByName(name string) (*ldapattr.GroupInfo, error) {
	return b.group(func(g *ldapattr.GroupInfo) bool { return strings.EqualFold(name, g.Name) })
}
func (b *fixtureBackend) GetGroupByGID(id uint32) (*ldapattr.GroupInfo, error) {
	return b.group(func(g *ldapattr.GroupInfo) bool { return id == g.GID })
}
func (b *fixtureBackend) GetUserGroups(string) ([]uint32, error) {
	return []uint32{21001, 21002, 21002}, b.check()
}
func (b *fixtureBackend) LookupName(name string) (string, int, error) {
	if err := b.check(); err != nil {
		return "", 0, err
	}
	for _, u := range b.users {
		if strings.EqualFold(u.Username, name) {
			return u.SID, 1, nil
		}
	}
	for _, g := range b.groups {
		if strings.EqualFold(g.Name, name) {
			return g.SID, 2, nil
		}
	}
	return "", 0, ldapattr.ErrIdentityNotFound
}
func (b *fixtureBackend) LookupSID(sid string) (string, int, error) {
	if err := b.check(); err != nil {
		return "", 0, err
	}
	for _, u := range b.users {
		if u.SID == sid {
			return u.Username, 1, nil
		}
	}
	for _, g := range b.groups {
		if g.SID == sid {
			return g.Name, 2, nil
		}
	}
	return "", 0, ldapattr.ErrIdentityNotFound
}
func (b *fixtureBackend) GetUserSIDsBySID(string) ([]string, error) {
	return []string{fixtureSID + "-1000", fixtureSID + "-2000", fixtureSID + "-2001"}, b.check()
}
func (b *fixtureBackend) GetUserAliasSIDsBySID(string) ([]string, error) {
	return []string{fixtureSID + "-2001"}, b.check()
}
func (b *fixtureBackend) UIDToSID(id uint32) (string, error) {
	user, err := b.GetUserByUID(id)
	if err != nil {
		return "", err
	}
	return user.SID, nil
}
func (b *fixtureBackend) GIDToSID(id uint32) (string, error) {
	group, err := b.GetGroupByGID(id)
	if err != nil {
		return "", err
	}
	return group.SID, nil
}
func (b *fixtureBackend) SIDToUID(sid string) (uint32, error) {
	user, err := b.GetUserBySID(sid)
	if err != nil {
		return 0, err
	}
	return user.UID, nil
}
func (b *fixtureBackend) SIDToGID(sid string) (uint32, error) {
	group, err := b.group(func(g *ldapattr.GroupInfo) bool { return g.SID == sid })
	if err != nil {
		return 0, err
	}
	return group.GID, nil
}
func (b *fixtureBackend) ResolveMemberName(string) (string, error) {
	return "", &identityquery.Error{Code: identityquery.Unsupported, Cause: errors.New("fixture has no DN member lookup")}
}
func (b *fixtureBackend) GetNetbiosName() (string, error) { return "EXAMPLE", b.check() }
func (b *fixtureBackend) GetDomainProperties() (identityquery.DomainProperties, error) {
	return identityquery.DomainProperties{NativeMode: true, ActiveDirectory: true}, b.check()
}
func (b *fixtureBackend) GetDomainSID() (string, error) { return fixtureSID, b.check() }
func (b *fixtureBackend) GetQueryController() (identityquery.ControllerInfo, error) {
	return identityquery.ControllerInfo{Hostname: "dc.example.test", Domain: "example.test", Forest: "example.test",
		DomainGUID: fixtureGUID, Address: netip.MustParseAddr("192.0.2.10"), ServerSite: "Fixture-Site"}, b.check()
}
func (b *fixtureBackend) GetComputerSID(string) (string, error) {
	return fixtureSID + "-3000", b.check()
}
func (b *fixtureBackend) ListUsers() ([]*ldapattr.UserInfo, error) {
	return b.users, b.check()
}
func (b *fixtureBackend) ListGroups() ([]*ldapattr.GroupInfo, error) {
	return b.groups, b.check()
}
func (b *fixtureBackend) ListPOSIXUsers() ([]*ldapattr.UserInfo, error) {
	return b.ListUsers()
}
func (b *fixtureBackend) ListPOSIXGroups() ([]*ldapattr.GroupInfo, error) {
	return b.ListGroups()
}

func fixtureBorrow(service *identityquery.Service) identityquery.Borrow {
	return func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
		return read(ctx, service)
	}
}

func nativeBorrowCounter(responder *Responder) *atomic.Int64 {
	borrow := responder.borrow
	calls := new(atomic.Int64)
	responder.borrow = func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
		calls.Add(1)
		return borrow(ctx, read)
	}
	return calls
}
