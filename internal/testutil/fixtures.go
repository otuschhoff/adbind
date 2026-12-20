package testutil

import (
	"fmt"
	"math"
	"strconv"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/ldap"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	goaldap "github.com/otuschhoff/ldap/v3"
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

// NewUserBuilder seeds an example.com user with UID 1000 plus the username's
// byte length, primary GID 1000, and a fixed test SID.
func NewUserBuilder(username string) *UserBuilder {
	return &UserBuilder{
		Username: username,
		UID:      1000 + fixtureNameLength(username),
		GID:      1000,
		SID:      "S-1-5-21-921433537-112512025-969971156-1001",
		Gecos:    "Test User " + username,
		Home:     "/home/" + username,
		Shell:    "/bin/bash",
		DN:       fmt.Sprintf("cn=%s,ou=users,dc=example,dc=com", username),
	}
}

// WithUID overrides the length-derived UID without changing the SID and returns u.
func (u *UserBuilder) WithUID(uid uint32) *UserBuilder {
	u.UID = uid
	return u
}

// WithGID overrides the primary group ID without changing the UID and returns u.
func (u *UserBuilder) WithGID(gid uint32) *UserBuilder {
	u.GID = gid
	return u
}

// WithSID stores the supplied SID verbatim and returns u.
func (u *UserBuilder) WithSID(sid string) *UserBuilder {
	u.SID = sid
	return u
}

// WithHome replaces the default /home/<username> path, including with an empty
// value, and returns u.
func (u *UserBuilder) WithHome(home string) *UserBuilder {
	u.Home = home
	return u
}

// WithShell replaces the default /bin/bash shell, including with an empty
// value, and returns u.
func (u *UserBuilder) WithShell(shell string) *UserBuilder {
	u.Shell = shell
	return u
}

// Build snapshots the builder's current fields into a new LDAP user fixture.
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

// BuildADClient snapshots the current fields into a new user fixture for
// ldapclient-based tests.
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

// NewGroupBuilder seeds an empty example.com group with GID 2000 plus the
// name's byte length and a fixed test SID.
func NewGroupBuilder(name string) *GroupBuilder {
	return &GroupBuilder{
		Name:    name,
		GID:     2000 + fixtureNameLength(name),
		SID:     "S-1-5-21-921433537-112512025-969971156-2001",
		Members: []string{},
		DN:      fmt.Sprintf("cn=%s,ou=groups,dc=example,dc=com", name),
	}
}

// fixtureNameLength keeps the low 32 bits for the length-derived fixture IDs.
func fixtureNameLength(name string) uint32 {
	return uint32(uint64(len(name)) & math.MaxUint32)
}

// WithGID overrides the length-derived group ID without changing the SID and returns g.
func (g *GroupBuilder) WithGID(gid uint32) *GroupBuilder {
	g.GID = gid
	return g
}

// WithSID stores the supplied SID verbatim and returns g.
func (g *GroupBuilder) WithSID(sid string) *GroupBuilder {
	g.SID = sid
	return g
}

// WithMembers replaces, rather than appends to, the member list and returns g.
// It does not copy the supplied slice.
func (g *GroupBuilder) WithMembers(members ...string) *GroupBuilder {
	g.Members = members
	return g
}

// Build creates a new LDAP group fixture that shares the builder's member slice.
func (g *GroupBuilder) Build() *ldap.GroupInfo {
	return &ldap.GroupInfo{
		Name:    g.Name,
		GID:     g.GID,
		SID:     g.SID,
		Members: g.Members,
		DN:      g.DN,
	}
}

// BuildADClient creates a group fixture for ldapclient-based tests without
// copying the member slice.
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

// NewLDAPEntryBuilder starts a fixture with the supplied DN and no attributes.
func NewLDAPEntryBuilder(dn string) *LDAPEntryBuilder {
	return &LDAPEntryBuilder{
		DN:         dn,
		Attributes: make(map[string][]string),
	}
}

// AddAttribute sets the values for the exact attribute name, replacing any
// previous values without copying the slice, and returns e.
func (e *LDAPEntryBuilder) AddAttribute(name string, values ...string) *LDAPEntryBuilder {
	e.Attributes[name] = values
	return e
}

// AddUIDNumber sets uidNumber to a single decimal string and returns e.
func (e *LDAPEntryBuilder) AddUIDNumber(uid uint32) *LDAPEntryBuilder {
	return e.AddAttribute("uidNumber", strconv.FormatUint(uint64(uid), 10))
}

// AddGIDNumber sets gidNumber to a single decimal string and returns e.
func (e *LDAPEntryBuilder) AddGIDNumber(gid uint32) *LDAPEntryBuilder {
	return e.AddAttribute("gidNumber", strconv.FormatUint(uint64(gid), 10))
}

// AddObjectSID sets objectSid to the supplied text, not a binary SID, and returns e.
func (e *LDAPEntryBuilder) AddObjectSID(sid string) *LDAPEntryBuilder {
	return e.AddAttribute(schema.AttrObjectSID, sid)
}

// Build creates an entry with attributes in unspecified order. The attributes
// share their value slices with the builder.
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
