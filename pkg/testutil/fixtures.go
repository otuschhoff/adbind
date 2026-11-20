package testutil

import (
	"fmt"

	goaldap "github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldap"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
)

// UserBuilder helps construct test users
type UserBuilder struct {
	Username string
	UID      uint32
	GID      uint32
	SID      string
	Gecos    string
	Home     string
	Shell    string
	DN       string
}

func NewUserBuilder(username string) *UserBuilder {
	return &UserBuilder{
		Username: username,
		UID:      1000 + uint32(len(username)),
		GID:      1000,
		SID:      fmt.Sprintf("S-1-5-21-921433537-112512025-969971156-1001"),
		Gecos:    fmt.Sprintf("Test User %s", username),
		Home:     fmt.Sprintf("/home/%s", username),
		Shell:    "/bin/bash",
		DN:       fmt.Sprintf("cn=%s,ou=users,dc=example,dc=com", username),
	}
}

func (u *UserBuilder) WithUID(uid uint32) *UserBuilder {
	u.UID = uid
	return u
}

func (u *UserBuilder) WithGID(gid uint32) *UserBuilder {
	u.GID = gid
	return u
}

func (u *UserBuilder) WithSID(sid string) *UserBuilder {
	u.SID = sid
	return u
}

func (u *UserBuilder) WithHome(home string) *UserBuilder {
	u.Home = home
	return u
}

func (u *UserBuilder) WithShell(shell string) *UserBuilder {
	u.Shell = shell
	return u
}

func (u *UserBuilder) Build() *ldap.UserInfo {
	return &ldap.UserInfo{
		Username:      u.Username,
		UID:           u.UID,
		GID:           u.GID,
		SID:           u.SID,
		Gecos:         u.Gecos,
		HomeDirectory: u.Home,
		Shell:         u.Shell,
		DN:            u.DN,
	}
}

func (u *UserBuilder) BuildADClient() *ldapclient.UserInfo {
	return &ldapclient.UserInfo{
		Username:      u.Username,
		UID:           u.UID,
		GID:           u.GID,
		SID:           u.SID,
		Gecos:         u.Gecos,
		HomeDirectory: u.Home,
		Shell:         u.Shell,
		DN:            u.DN,
	}
}

// GroupBuilder helps construct test groups
type GroupBuilder struct {
	Name    string
	GID     uint32
	SID     string
	Members []string
	DN      string
}

func NewGroupBuilder(name string) *GroupBuilder {
	return &GroupBuilder{
		Name:    name,
		GID:     2000 + uint32(len(name)),
		SID:     fmt.Sprintf("S-1-5-21-921433537-112512025-969971156-2001"),
		Members: []string{},
		DN:      fmt.Sprintf("cn=%s,ou=groups,dc=example,dc=com", name),
	}
}

func (g *GroupBuilder) WithGID(gid uint32) *GroupBuilder {
	g.GID = gid
	return g
}

func (g *GroupBuilder) WithSID(sid string) *GroupBuilder {
	g.SID = sid
	return g
}

func (g *GroupBuilder) WithMembers(members ...string) *GroupBuilder {
	g.Members = members
	return g
}

func (g *GroupBuilder) Build() *ldap.GroupInfo {
	return &ldap.GroupInfo{
		Name:    g.Name,
		GID:     g.GID,
		SID:     g.SID,
		Members: g.Members,
		DN:      g.DN,
	}
}

func (g *GroupBuilder) BuildADClient() *ldapclient.GroupInfo {
	return &ldapclient.GroupInfo{
		Name:    g.Name,
		GID:     g.GID,
		SID:     g.SID,
		Members: g.Members,
		DN:      g.DN,
	}
}

// LDAPEntryBuilder helps construct test LDAP entries
type LDAPEntryBuilder struct {
	DN         string
	Attributes map[string][]string
}

func NewLDAPEntryBuilder(dn string) *LDAPEntryBuilder {
	return &LDAPEntryBuilder{
		DN:         dn,
		Attributes: make(map[string][]string),
	}
}

func (e *LDAPEntryBuilder) AddAttribute(name string, values ...string) *LDAPEntryBuilder {
	e.Attributes[name] = values
	return e
}

func (e *LDAPEntryBuilder) AddUIDNumber(uid uint32) *LDAPEntryBuilder {
	return e.AddAttribute("uidNumber", fmt.Sprintf("%d", uid))
}

func (e *LDAPEntryBuilder) AddGIDNumber(gid uint32) *LDAPEntryBuilder {
	return e.AddAttribute("gidNumber", fmt.Sprintf("%d", gid))
}

func (e *LDAPEntryBuilder) AddObjectSID(sid string) *LDAPEntryBuilder {
	return e.AddAttribute("objectSid", sid)
}

func (e *LDAPEntryBuilder) Build() *goaldap.Entry {
	entry := &goaldap.Entry{DN: e.DN}
	for name, values := range e.Attributes {
		entry.Attributes = append(entry.Attributes, &goaldap.EntryAttribute{
			Name:   name,
			Values: values,
		})
	}
	return entry
}

// FixtureData holds common test fixtures
type FixtureData struct {
	User      *ldap.UserInfo
	ADUser    *ldapclient.UserInfo
	Group     *ldap.GroupInfo
	ADGroup   *ldapclient.GroupInfo
	LDAPEntry *goaldap.Entry
}

// NewFixtures creates standard test fixtures
func NewFixtures() *FixtureData {
	user := NewUserBuilder("testuser").
		WithUID(1001).
		WithGID(1000).
		WithSID("S-1-5-21-921433537-112512025-969971156-1001").
		Build()

	group := NewGroupBuilder("testgroup").
		WithGID(2001).
		WithSID("S-1-5-21-921433537-112512025-969971156-2001").
		WithMembers("testuser").
		Build()

	ldapEntry := NewLDAPEntryBuilder("cn=testuser,ou=users,dc=example,dc=com").
		AddAttribute("objectClass", "user", "person").
		AddAttribute("cn", "testuser").
		AddAttribute("userPrincipalName", "testuser@example.com").
		AddUIDNumber(1001).
		AddGIDNumber(1000).
		AddObjectSID("S-1-5-21-921433537-112512025-969971156-1001").
		Build()

	adUser := &ldapclient.UserInfo{
		Username:      user.Username,
		UID:           user.UID,
		GID:           user.GID,
		SID:           user.SID,
		Gecos:         user.Gecos,
		HomeDirectory: user.HomeDirectory,
		Shell:         user.Shell,
		DN:            user.DN,
	}

	adGroup := &ldapclient.GroupInfo{
		Name:    group.Name,
		GID:     group.GID,
		SID:     group.SID,
		Members: group.Members,
		DN:      group.DN,
	}

	return &FixtureData{
		User:      user,
		ADUser:    adUser,
		Group:     group,
		ADGroup:   adGroup,
		LDAPEntry: ldapEntry,
	}
}

// StandardTestUsers returns a set of standard test users
func StandardTestUsers() map[string]*ldap.UserInfo {
	users := make(map[string]*ldap.UserInfo)

	for i := 1; i <= 5; i++ {
		username := fmt.Sprintf("user%d", i)
		user := NewUserBuilder(username).
			WithUID(1000 + uint32(i)).
			WithGID(1000).
			WithSID(fmt.Sprintf("S-1-5-21-921433537-112512025-969971156-100%d", i)).
			Build()
		users[username] = user
	}

	return users
}

// StandardTestGroups returns a set of standard test groups
func StandardTestGroups() map[string]*ldap.GroupInfo {
	groups := make(map[string]*ldap.GroupInfo)

	for i := 1; i <= 3; i++ {
		groupname := fmt.Sprintf("group%d", i)
		group := NewGroupBuilder(groupname).
			WithGID(2000 + uint32(i)).
			WithSID(fmt.Sprintf("S-1-5-21-921433537-112512025-969971156-200%d", i)).
			Build()
		groups[groupname] = group
	}

	return groups
}
