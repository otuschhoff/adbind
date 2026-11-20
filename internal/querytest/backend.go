// Package querytest provides a synthetic identity backend for query tests.
package querytest

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

const (
	// SID is the synthetic domain SID used to build fixture account SIDs.
	SID = "S-1-5-21-749-139-949"
	// GUID is the synthetic domain identifier returned by the fixture.
	GUID = "12345678-1234-5678-9abc-123456789abc"
)

type Backend struct {
	Context  context.Context
	Users    []*ldapattr.UserInfo
	Groups   []*ldapattr.GroupInfo
	Calls    *atomic.Int64
	Revision *atomic.Uint64
	Fail     error
	Before   func(context.Context) error
}

func New(t testing.TB) (*identityquery.Service, *Backend) {
	t.Helper()
	backend := &Backend{
		Calls: new(atomic.Int64), Revision: new(atomic.Uint64),
		Users: []*ldapattr.UserInfo{
			{Username: "alice", UID: 20001, GID: 21001, SID: SID + "-1000", DN: "CN=alice,DC=example,DC=test", Gecos: "Alice Example", HomeDirectory: "/home/alice", Shell: "/bin/bash"},
			{Username: "bob", UID: 20002, GID: 21001, SID: SID + "-1001", DN: "CN=bob,DC=example,DC=test", HomeDirectory: "/home/bob", Shell: "/bin/sh"},
		},
		Groups: []*ldapattr.GroupInfo{
			{Name: "primary", GID: 21001, SID: SID + "-2000", DN: "CN=primary,DC=example,DC=test", Members: []string{"alice"}},
			{Name: "extra", GID: 21002, SID: SID + "-2001", DN: "CN=extra,DC=example,DC=test", Members: []string{"alice", "bob"}},
		},
	}
	service, err := identityquery.New([]identityquery.Scope{{
		DNSName: "example.test", Aliases: []string{"EXAMPLE"}, ComputerName: "LQHOST", Primary: true,
		Checkpoint: func(ctx context.Context) (func(context.Context) error, error) {
			revision := backend.Revision.Load()
			return func(ctx context.Context) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				if revision != backend.Revision.Load() {
					return ldapattr.ErrIdentityChanged
				}
				return nil
			}, ctx.Err()
		},
		Open: func(ctx context.Context) (identityquery.Backend, func() error) {
			view := *backend
			view.Context = ctx
			revision := backend.Revision.Load()
			return &view, func() error {
				if revision != backend.Revision.Load() {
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

func (b *Backend) check() error {
	b.Calls.Add(1)
	if err := errors.Join(b.Context.Err(), b.Fail); err != nil {
		return err
	}
	if b.Before != nil {
		return b.Before(b.Context)
	}
	return nil
}

func (b *Backend) user(match func(*ldapattr.UserInfo) bool) (*ldapattr.UserInfo, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	for _, user := range b.Users {
		if match(user) {
			copy := *user
			return &copy, nil
		}
	}
	return nil, ldapattr.ErrIdentityNotFound
}

func (b *Backend) group(match func(*ldapattr.GroupInfo) bool) (*ldapattr.GroupInfo, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	for _, group := range b.Groups {
		if match(group) {
			copy := *group
			copy.Members = slices.Clone(group.Members)
			return &copy, nil
		}
	}
	return nil, ldapattr.ErrIdentityNotFound
}

func (b *Backend) GetUserByName(name string) (*ldapattr.UserInfo, error) {
	return b.user(func(u *ldapattr.UserInfo) bool { return strings.EqualFold(name, u.Username) })
}

func (b *Backend) GetUserByUID(id uint32) (*ldapattr.UserInfo, error) {
	return b.user(func(u *ldapattr.UserInfo) bool { return id == u.UID })
}

func (b *Backend) GetUserBySID(sid string) (*ldapattr.UserInfo, error) {
	return b.user(func(u *ldapattr.UserInfo) bool { return sid == u.SID })
}

func (b *Backend) GetGroupByName(name string) (*ldapattr.GroupInfo, error) {
	return b.group(func(g *ldapattr.GroupInfo) bool { return strings.EqualFold(name, g.Name) })
}

func (b *Backend) GetGroupByGID(id uint32) (*ldapattr.GroupInfo, error) {
	return b.group(func(g *ldapattr.GroupInfo) bool { return id == g.GID })
}

func (b *Backend) GetUserGroups(string) ([]uint32, error) {
	return []uint32{21001, 21002, 21002}, b.check()
}

func (b *Backend) LookupName(name string) (string, int, error) {
	if err := b.check(); err != nil {
		return "", 0, err
	}
	for _, u := range b.Users {
		if strings.EqualFold(u.Username, name) {
			return u.SID, 1, nil
		}
	}
	for _, g := range b.Groups {
		if strings.EqualFold(g.Name, name) {
			return g.SID, 2, nil
		}
	}
	return "", 0, ldapattr.ErrIdentityNotFound
}

func (b *Backend) LookupSID(sid string) (string, int, error) {
	if err := b.check(); err != nil {
		return "", 0, err
	}
	for _, u := range b.Users {
		if u.SID == sid {
			return u.Username, 1, nil
		}
	}
	for _, g := range b.Groups {
		if g.SID == sid {
			return g.Name, 2, nil
		}
	}
	return "", 0, ldapattr.ErrIdentityNotFound
}

func (b *Backend) GetUserSIDsBySID(string) ([]string, error) {
	return []string{SID + "-1000", SID + "-2000", SID + "-2001"}, b.check()
}

func (b *Backend) GetUserAliasSIDsBySID(string) ([]string, error) {
	return []string{SID + "-2001"}, b.check()
}

func (b *Backend) NativeAliasSIDs(domainSID string, members []string) ([]string, error) {
	if err := b.check(); err != nil {
		return nil, err
	}
	if domainSID != SID {
		return nil, &identityquery.Error{Code: identityquery.Unsupported, Cause: errors.New("fixture does not own alias authority")}
	}
	if slices.Contains(members, SID+"-1000") {
		return []string{SID + "-2001"}, nil
	}
	return nil, nil
}

func (b *Backend) UIDToSID(id uint32) (string, error) {
	user, err := b.GetUserByUID(id)
	if err != nil {
		return "", err
	}
	return user.SID, nil
}

func (b *Backend) GIDToSID(id uint32) (string, error) {
	group, err := b.GetGroupByGID(id)
	if err != nil {
		return "", err
	}
	return group.SID, nil
}

func (b *Backend) SIDToUID(sid string) (uint32, error) {
	user, err := b.GetUserBySID(sid)
	if err != nil {
		return 0, err
	}
	return user.UID, nil
}

func (b *Backend) SIDToGID(sid string) (uint32, error) {
	group, err := b.group(func(g *ldapattr.GroupInfo) bool { return g.SID == sid })
	if err != nil {
		return 0, err
	}
	return group.GID, nil
}

func (b *Backend) ResolveMemberName(string) (string, error) {
	return "", &identityquery.Error{Code: identityquery.Unsupported, Cause: errors.New("fixture has no DN member lookup")}
}
func (b *Backend) GetNetbiosName() (string, error) { return "EXAMPLE", b.check() }
func (b *Backend) GetDomainProperties() (identityquery.DomainProperties, error) {
	return identityquery.DomainProperties{NativeMode: true, ActiveDirectory: true}, b.check()
}
func (b *Backend) GetDomainSID() (string, error) { return SID, b.check() }
func (b *Backend) GetQueryController() (identityquery.ControllerInfo, error) {
	return identityquery.ControllerInfo{
		Hostname: "dc.example.test", Domain: "example.test", Forest: "example.test",
		DomainGUID: GUID, Address: netip.MustParseAddr("192.0.2.10"), ServerSite: "Fixture-Site",
	}, b.check()
}

func (b *Backend) GetComputerSID(string) (string, error) {
	return SID + "-3000", b.check()
}

func (b *Backend) ListUsers() ([]*ldapattr.UserInfo, error) {
	return b.Users, b.check()
}

func (b *Backend) ListGroups() ([]*ldapattr.GroupInfo, error) {
	return b.Groups, b.check()
}

func (b *Backend) ListPOSIXUsers() ([]*ldapattr.UserInfo, error) {
	return b.ListUsers()
}

func (b *Backend) ListPOSIXGroups() ([]*ldapattr.GroupInfo, error) {
	return b.ListGroups()
}

func (b *Backend) CompletePOSIXUsers() ([]*ldapattr.UserInfo, error)   { return b.ListUsers() }
func (b *Backend) CompletePOSIXGroups() ([]*ldapattr.GroupInfo, error) { return b.ListGroups() }

func Borrow(service *identityquery.Service) identityquery.Borrow {
	return func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
		return read(ctx, service)
	}
}

// ExpandEnumeration crosses both stock clients' page boundaries without
// changing the original records used by point-lookup qualification.
func ExpandEnumeration(b *Backend) {
	for i := range 260 {
		user, group := fmt.Sprintf("user%03d", i), fmt.Sprintf("group%03d", i)
		b.Users = append(b.Users, &ldapattr.UserInfo{
			Username: user, UID: 30000 + uint32(i), GID: 21001,
			SID: fmt.Sprintf("%s-%d", SID, 4000+i), DN: "CN=" + user + ",DC=example,DC=test", HomeDirectory: "/home/" + user, Shell: "/bin/sh",
		})
		b.Groups = append(b.Groups, &ldapattr.GroupInfo{
			Name: group, GID: 31000 + uint32(i),
			SID: fmt.Sprintf("%s-%d", SID, 5000+i), DN: "CN=" + group + ",DC=example,DC=test",
		})
	}
}
