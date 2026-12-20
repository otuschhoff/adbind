package testutil

import (
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldap"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
)

// TestUserBuilder verifies user builder functionality
func TestUserBuilder(t *testing.T) {
	tests := []struct {
		name     string
		builder  func() *UserBuilder
		wantUser bool
	}{
		{
			name: "basic user",
			builder: func() *UserBuilder {
				return NewUserBuilder("alice")
			},
			wantUser: true,
		},
		{
			name: "user with custom UID",
			builder: func() *UserBuilder {
				return NewUserBuilder("bob").WithUID(5000)
			},
			wantUser: true,
		},
		{
			name: "user with custom GID and Shell",
			builder: func() *UserBuilder {
				return NewUserBuilder("charlie").WithGID(5001).WithShell("/bin/zsh")
			},
			wantUser: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			builder := tt.builder()
			user := builder.Build()

			if tt.wantUser && user == nil {
				t.Error("expected user, got nil")
			}

			if user != nil {
				AssertNotNil(t, user, "user should not be nil")
				AssertTrue(t, len(user.Username) > 0, "username should not be empty")
				AssertTrue(t, user.UID > 0, "UID should be positive")
				AssertTrue(t, user.GID > 0, "GID should be positive")
			}
		})
	}
}

// TestGroupBuilder verifies group builder functionality
func TestGroupBuilder(t *testing.T) {
	tests := []struct {
		name      string
		builder   func() *GroupBuilder
		wantGroup bool
	}{
		{
			name: "basic group",
			builder: func() *GroupBuilder {
				return NewGroupBuilder("developers")
			},
			wantGroup: true,
		},
		{
			name: "group with members",
			builder: func() *GroupBuilder {
				return NewGroupBuilder("admins").WithMembers("alice", "bob")
			},
			wantGroup: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			builder := tt.builder()
			group := builder.Build()

			if tt.wantGroup && group == nil {
				t.Error("expected group, got nil")
			}

			if group != nil {
				AssertNotNil(t, group, "group should not be nil")
				AssertTrue(t, len(group.Name) > 0, "group name should not be empty")
				AssertTrue(t, group.GID > 0, "GID should be positive")
			}
		})
	}
}

// TestLDAPEntryBuilder verifies LDAP entry builder functionality
func TestLDAPEntryBuilder(t *testing.T) {
	tests := []struct {
		name      string
		builder   func() *LDAPEntryBuilder
		wantEntry bool
	}{
		{
			name: "entry with no attributes",
			builder: func() *LDAPEntryBuilder {
				return NewLDAPEntryBuilder("cn=test,dc=example,dc=com")
			},
			wantEntry: true,
		},
		{
			name: "entry with attributes",
			builder: func() *LDAPEntryBuilder {
				return NewLDAPEntryBuilder("cn=user,dc=example,dc=com").
					AddAttribute("cn", "user").
					AddUIDNumber(1001).
					AddGIDNumber(1000)
			},
			wantEntry: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			builder := tt.builder()
			entry := builder.Build()

			if tt.wantEntry && entry == nil {
				t.Error("expected entry, got nil")
			}

			if entry != nil {
				AssertNotNil(t, entry, "entry should not be nil")
				AssertTrue(t, len(entry.DN) > 0, "DN should not be empty")
			}
		})
	}
}

// TestMockDNSResolver verifies mock DNS resolver
func TestMockDNSResolver(t *testing.T) {
	resolver := NewMockDNSResolver()

	tests := []struct {
		name    string
		service string
		setup   func()
		wantErr bool
	}{
		{
			name:    "lookup non-existent service",
			service: "_ldap._tcp.dc._msdcs.example.com",
			setup: func() {
				// No setup
			},
			wantErr: true,
		},
		{
			name:    "lookup existing service",
			service: "_ldap._tcp.dc._msdcs.example.com",
			setup: func() {
				// Add records
				resolver.SetRecords("_ldap._tcp.dc._msdcs.example.com", nil)
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.setup()
			_, err := resolver.LookupSRV(t.Context(), tt.service)

			if tt.wantErr && err == nil {
				t.Error("expected error, got nil")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

// TestMockLDAPUserSearcher verifies mock LDAP user searcher
func TestMockLDAPUserSearcher(t *testing.T) {
	searcher := NewMockLDAPUserSearcher()

	// Setup
	testUser := NewUserBuilder("alice").WithUID(1001).Build()
	searcher.SetUser("alice", testUser)

	tests := []struct {
		name     string
		fn       func() (*ldap.UserInfo, error)
		wantUser bool
	}{
		{
			name: "get user by name - found",
			fn: func() (*ldap.UserInfo, error) {
				return searcher.GetUserByName(t.Context(), "alice")
			},
			wantUser: true,
		},
		{
			name: "get user by name - not found",
			fn: func() (*ldap.UserInfo, error) {
				return searcher.GetUserByName(t.Context(), "bob")
			},
			wantUser: false,
		},
		{
			name: "get user by UID - found",
			fn: func() (*ldap.UserInfo, error) {
				return searcher.GetUserByUID(t.Context(), 1001)
			},
			wantUser: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user, err := tt.fn()

			if tt.wantUser && user == nil {
				t.Error("expected user, got nil")
			}
			if !tt.wantUser && user != nil {
				t.Errorf("expected nil, got %v", user)
			}
			// Suppress unused error variable
			_ = err
		})
	}
}

// TestMockADClient verifies mock AD client
func TestMockADClient(t *testing.T) {
	client := NewMockADClient()

	// Setup
	testUser := &ldapclient.UserInfo{
		Username:      "alice",
		UID:           1001,
		GID:           1000,
		SID:           "S-1-5-21-921433537-112512025-969971156-1001",
		Gecos:         "Test User alice",
		HomeDirectory: "/home/alice",
		Shell:         "/bin/bash",
		DN:            "cn=alice,ou=users,dc=example,dc=com",
	}
	client.SetUser("alice", testUser)

	// Test found
	user, err := client.GetPwNam("alice")
	if user == nil {
		t.Error("expected user alice to be found")
	}
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	// Test not found
	user, err = client.GetPwNam("nonexistent")
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("expected not-found error, got %v", err)
	}
	if user != nil {
		t.Errorf("expected nil for nonexistent user, got %v", user)
	}
}

// TestFixtures verifies fixture data
func TestFixtures(t *testing.T) {
	fixtures := NewFixtures()

	AssertNotNil(t, fixtures.User, "user fixture should not be nil")
	AssertNotNil(t, fixtures.ADUser, "AD user fixture should not be nil")
	AssertNotNil(t, fixtures.Group, "group fixture should not be nil")
	AssertNotNil(t, fixtures.ADGroup, "AD group fixture should not be nil")
	AssertNotNil(t, fixtures.LDAPEntry, "LDAP entry fixture should not be nil")

	AssertStringEqual(t, "testuser", fixtures.User.Username, "user fixture username")
	AssertUint32Equal(t, 1001, fixtures.User.UID, "user fixture UID")
	AssertStringEqual(t, "testgroup", fixtures.Group.Name, "group fixture name")
	AssertUint32Equal(t, 2001, fixtures.Group.GID, "group fixture GID")
}

// TestStandardTestUsers verifies standard test users fixture
func TestStandardTestUsers(t *testing.T) {
	users := StandardTestUsers()

	AssertEqual(t, 5, len(users), "should have 5 standard users")

	// Check specific user
	if user, ok := users["user1"]; ok {
		AssertStringEqual(t, "user1", user.Username, "user name should match")
		AssertUint32Equal(t, 1001, user.UID, "user1 UID should be 1001")
	} else {
		t.Error("user1 not found in standard test users")
	}
}

// TestStandardTestGroups verifies standard test groups fixture
func TestStandardTestGroups(t *testing.T) {
	groups := StandardTestGroups()

	AssertEqual(t, 3, len(groups), "should have 3 standard groups")

	// Check specific group
	if group, ok := groups["group1"]; ok {
		AssertStringEqual(t, "group1", group.Name, "group name should match")
		AssertUint32Equal(t, 2001, group.GID, "group1 GID should be 2001")
	} else {
		t.Error("group1 not found in standard test groups")
	}
}
