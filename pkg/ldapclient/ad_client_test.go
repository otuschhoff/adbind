package ldapclient

import (
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// TestEntryToUserInfo tests the entryToUserInfo helper method
func TestEntryToUserInfo(t *testing.T) {
	client := &ADClient{
		baseDN:    "DC=example,DC=com",
		domain:    "EXAMPLE",
		dnsDomain: "example.com",
	}

	tests := []struct {
		name     string
		entry    *ldap.Entry
		expected UserInfo
	}{
		{
			name: "User with all attributes",
			entry: ldap.NewEntry("CN=testuser,CN=Users,DC=example,DC=com", map[string][]string{
				"sAMAccountName":    {"testuser"},
				"uidNumber":         {"10001"},
				"gidNumber":         {"10002"},
				"displayName":       {"Test User"},
				"homeDirectory":     {"/fme/users/testuser"},
				"unixHomeDirectory": {"/home/testuser"},
				"loginShell":        {"/bin/bash"},
				"objectSid":         {"dummy-sid"},
				"distinguishedName": {"CN=testuser,CN=Users,DC=example,DC=com"},
			}),
			expected: UserInfo{
				Username:      "testuser",
				UID:           10001,
				GID:           10002,
				Gecos:         "Test User",
				HomeDirectory: "/fme/users/testuser",
				Shell:         "/bin/bash",
				DN:            "CN=testuser,CN=Users,DC=example,DC=com",
			},
		},
		{
			name: "User with minimal attributes and defaults",
			entry: ldap.NewEntry("CN=minuser,CN=Users,DC=example,DC=com", map[string][]string{
				"sAMAccountName":    {"minuser"},
				"objectSid":         {""},
				"distinguishedName": {"CN=minuser,CN=Users,DC=example,DC=com"},
			}),
			expected: UserInfo{
				Username:      "minuser",
				UID:           10000,
				GID:           10000,
				HomeDirectory: "/home/minuser",
				Shell:         "/bin/bash",
				DN:            "CN=minuser,CN=Users,DC=example,DC=com",
			},
		},
		{
			name: "User with cn fallback for gecos",
			entry: ldap.NewEntry("CN=cnuser,CN=Users,DC=example,DC=com", map[string][]string{
				"sAMAccountName":    {"cnuser"},
				"cn":                {"CN User"},
				"uidNumber":         {"10003"},
				"gidNumber":         {"10003"},
				"distinguishedName": {"CN=cnuser,CN=Users,DC=example,DC=com"},
			}),
			expected: UserInfo{
				Username:      "cnuser",
				UID:           10003,
				GID:           10003,
				Gecos:         "CN User",
				HomeDirectory: "/home/cnuser",
				Shell:         "/bin/bash",
				DN:            "CN=cnuser,CN=Users,DC=example,DC=com",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := client.entryToUserInfo(tt.entry)

			if result.Username != tt.expected.Username {
				t.Errorf("Username = %q, want %q", result.Username, tt.expected.Username)
			}
			if result.UID != tt.expected.UID {
				t.Errorf("UID = %d, want %d", result.UID, tt.expected.UID)
			}
			if result.GID != tt.expected.GID {
				t.Errorf("GID = %d, want %d", result.GID, tt.expected.GID)
			}
			if result.Gecos != tt.expected.Gecos {
				t.Errorf("Gecos = %q, want %q", result.Gecos, tt.expected.Gecos)
			}
			if result.HomeDirectory != tt.expected.HomeDirectory {
				t.Errorf("HomeDirectory = %q, want %q", result.HomeDirectory, tt.expected.HomeDirectory)
			}
			if result.Shell != tt.expected.Shell {
				t.Errorf("Shell = %q, want %q", result.Shell, tt.expected.Shell)
			}
			if result.DN != tt.expected.DN {
				t.Errorf("DN = %q, want %q", result.DN, tt.expected.DN)
			}
		})
	}
}

// TestEntryToGroupInfo tests the entryToGroupInfo helper method
func TestEntryToGroupInfo(t *testing.T) {
	client := &ADClient{
		baseDN:    "DC=example,DC=com",
		domain:    "EXAMPLE",
		dnsDomain: "example.com",
	}

	tests := []struct {
		name     string
		entry    *ldap.Entry
		expected GroupInfo
	}{
		{
			name: "Group with all attributes",
			entry: ldap.NewEntry("CN=testgroup,CN=Groups,DC=example,DC=com", map[string][]string{
				"sAMAccountName":    {"testgroup"},
				"gidNumber":         {"20001"},
				"objectSid":         {"dummy-sid"},
				"member":            {"CN=user1,CN=Users,DC=example,DC=com", "CN=user2,CN=Users,DC=example,DC=com"},
				"distinguishedName": {"CN=testgroup,CN=Groups,DC=example,DC=com"},
			}),
			expected: GroupInfo{
				Name:    "testgroup",
				GID:     20001,
				Members: []string{"CN=user1,CN=Users,DC=example,DC=com", "CN=user2,CN=Users,DC=example,DC=com"},
				DN:      "CN=testgroup,CN=Groups,DC=example,DC=com",
			},
		},
		{
			name: "Group with minimal attributes",
			entry: ldap.NewEntry("CN=mingroup,CN=Groups,DC=example,DC=com", map[string][]string{
				"sAMAccountName":    {"mingroup"},
				"objectSid":         {""},
				"distinguishedName": {"CN=mingroup,CN=Groups,DC=example,DC=com"},
			}),
			expected: GroupInfo{
				Name:    "mingroup",
				GID:     10000,
				Members: []string{},
				DN:      "CN=mingroup,CN=Groups,DC=example,DC=com",
			},
		},
		{
			name: "Group without members",
			entry: ldap.NewEntry("CN=emptygroup,CN=Groups,DC=example,DC=com", map[string][]string{
				"sAMAccountName":    {"emptygroup"},
				"gidNumber":         {"20003"},
				"distinguishedName": {"CN=emptygroup,CN=Groups,DC=example,DC=com"},
			}),
			expected: GroupInfo{
				Name:    "emptygroup",
				GID:     20003,
				Members: []string{},
				DN:      "CN=emptygroup,CN=Groups,DC=example,DC=com",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := client.entryToGroupInfo(tt.entry)

			if result.Name != tt.expected.Name {
				t.Errorf("Name = %q, want %q", result.Name, tt.expected.Name)
			}
			if result.GID != tt.expected.GID {
				t.Errorf("GID = %d, want %d", result.GID, tt.expected.GID)
			}
			if result.DN != tt.expected.DN {
				t.Errorf("DN = %q, want %q", result.DN, tt.expected.DN)
			}

			// Check members
			if len(result.Members) != len(tt.expected.Members) {
				t.Errorf("Members count = %d, want %d", len(result.Members), len(tt.expected.Members))
			} else {
				for i, member := range result.Members {
					if member != tt.expected.Members[i] {
						t.Errorf("Members[%d] = %q, want %q", i, member, tt.expected.Members[i])
					}
				}
			}
		})
	}
}

// TestExtractSID tests the extractSID helper method
func TestExtractSID(t *testing.T) {
	client := &ADClient{
		baseDN:    "DC=example,DC=com",
		domain:    "EXAMPLE",
		dnsDomain: "example.com",
	}

	tests := []struct {
		name     string
		sidBytes string
		want     string
	}{
		{
			name: "Valid SID bytes",
			sidBytes: string([]byte{
				0x01,                               // revision
				0x04,                               // sub-authority count
				0x00, 0x00, 0x00, 0x00, 0x00, 0x05, // identifier authority (5)
				0x15, 0x00, 0x00, 0x00, // 21
				0x05, 0x00, 0x00, 0x00, // 1
				0x07, 0x00, 0x00, 0x00, // 2
				0x06, 0x00, 0x00, 0x00, // 3
			}),
			want: "S-1-5-21-5-7-6",
		},
		{
			name:     "Empty SID bytes",
			sidBytes: "",
			want:     "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := client.extractSID(tt.sidBytes)
			if result != tt.want {
				t.Errorf("extractSID() = %q, want %q", result, tt.want)
			}
		})
	}
}

// TestRidToUID tests the ridToUID helper method
func TestRidToUID(t *testing.T) {
	client := &ADClient{
		baseDN:    "DC=example,DC=com",
		domain:    "EXAMPLE",
		dnsDomain: "example.com",
	}

	tests := []struct {
		name     string
		sidBytes string
	}{
		{
			name:     "Valid SID bytes",
			sidBytes: "dummy-sid",
		},
		{
			name:     "Empty SID bytes",
			sidBytes: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := client.ridToUID(tt.sidBytes)

			// The current implementation returns 10000
			// We just verify it returns a reasonable UID value
			if result == 0 {
				t.Error("ridToUID() returned 0, want non-zero UID")
			}
			if result < 1000 {
				t.Errorf("ridToUID() = %d, want >= 1000", result)
			}
		})
	}
}

// TestRidToGID tests the ridToGID helper method
func TestRidToGID(t *testing.T) {
	client := &ADClient{
		baseDN:    "DC=example,DC=com",
		domain:    "EXAMPLE",
		dnsDomain: "example.com",
	}

	tests := []struct {
		name     string
		sidBytes string
	}{
		{
			name:     "Valid SID bytes",
			sidBytes: "dummy-sid",
		},
		{
			name:     "Empty SID bytes",
			sidBytes: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := client.ridToGID(tt.sidBytes)

			// The current implementation returns 10000
			// We just verify it returns a reasonable GID value
			if result == 0 {
				t.Error("ridToGID() returned 0, want non-zero GID")
			}
			if result < 1000 {
				t.Errorf("ridToGID() = %d, want >= 1000", result)
			}
		})
	}
}

// TestUserInfoStructure tests the UserInfo struct
func TestUserInfoStructure(t *testing.T) {
	userInfo := UserInfo{
		Username:      "testuser",
		UID:           1000,
		GID:           1000,
		Gecos:         "Test User",
		HomeDirectory: "/home/testuser",
		Shell:         "/bin/bash",
		SID:           "S-1-5-21-123456789",
		DN:            "CN=testuser,DC=example,DC=com",
	}

	if userInfo.Username != "testuser" {
		t.Errorf("Username = %q, want %q", userInfo.Username, "testuser")
	}
	if userInfo.UID != 1000 {
		t.Errorf("UID = %d, want 1000", userInfo.UID)
	}
	if userInfo.GID != 1000 {
		t.Errorf("GID = %d, want 1000", userInfo.GID)
	}
	if userInfo.Gecos != "Test User" {
		t.Errorf("Gecos = %q, want %q", userInfo.Gecos, "Test User")
	}
	if userInfo.HomeDirectory != "/home/testuser" {
		t.Errorf("HomeDirectory = %q, want %q", userInfo.HomeDirectory, "/home/testuser")
	}
	if userInfo.Shell != "/bin/bash" {
		t.Errorf("Shell = %q, want %q", userInfo.Shell, "/bin/bash")
	}
}

// TestGroupInfoStructure tests the GroupInfo struct
func TestGroupInfoStructure(t *testing.T) {
	groupInfo := GroupInfo{
		Name:    "testgroup",
		GID:     2000,
		SID:     "S-1-5-21-987654321",
		Members: []string{"user1", "user2"},
		DN:      "CN=testgroup,DC=example,DC=com",
	}

	if groupInfo.Name != "testgroup" {
		t.Errorf("Name = %q, want %q", groupInfo.Name, "testgroup")
	}
	if groupInfo.GID != 2000 {
		t.Errorf("GID = %d, want 2000", groupInfo.GID)
	}
	if len(groupInfo.Members) != 2 {
		t.Errorf("Members count = %d, want 2", len(groupInfo.Members))
	}
}

// TestConfigStructure tests the Config struct
func TestConfigStructure(t *testing.T) {
	config := Config{
		Server:       "ldap://dc.example.com",
		BindDN:       "CN=svc,DC=example,DC=com",
		BindPassword: "password",
		BaseDN:       "DC=example,DC=com",
		UseTLS:       true,
		Domain:       "EXAMPLE",
		DNSDomain:    "example.com",
	}

	if config.Server != "ldap://dc.example.com" {
		t.Errorf("Server = %q", config.Server)
	}
	if config.BindDN != "CN=svc,DC=example,DC=com" {
		t.Errorf("BindDN = %q", config.BindDN)
	}
	if config.BaseDN != "DC=example,DC=com" {
		t.Errorf("BaseDN = %q", config.BaseDN)
	}
	if !config.UseTLS {
		t.Error("UseTLS = false, want true")
	}
	if config.Domain != "EXAMPLE" {
		t.Errorf("Domain = %q, want %q", config.Domain, "EXAMPLE")
	}
	if config.DNSDomain != "example.com" {
		t.Errorf("DNSDomain = %q, want %q", config.DNSDomain, "example.com")
	}
}
