package ldap

import (
	"fmt"
	"github.com/otuschhoff/adbind/pkg/logging"

	"github.com/go-ldap/ldap/v3"
)

// userSearcher implements UserSearcher interface.
type userSearcher struct {
	conn     ConnProvider
	searcher Searcher
	debug    bool
}

// NewUserSearcher creates a new user searcher.
func NewUserSearcher(conn ConnProvider, searcher Searcher) UserSearcher {
	return &userSearcher{
		conn:     conn,
		searcher: searcher,
	}
}

// GetUserByName finds a user by sAMAccountName.
func (u *userSearcher) GetUserByName(username string) (*UserInfo, error) {
	if u.debug {
		logging.Infof("[LDAP-USER] Getting user by name: %s", username)
	}

	searchRequest := ldap.NewSearchRequest(
		u.conn.GetBaseDN(),
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=user)(sAMAccountName=%s))", ldap.EscapeFilter(username)),
		[]string{"sAMAccountName", "uidNumber", "gidNumber", "gecos", "homeDirectory", "unixHomeDirectory",
			"loginShell", "objectSid", "cn", "displayName", "distinguishedName"},
		nil,
	)

	entries, err := u.searcher.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("search failed: %v", err)
	}

	if len(entries) == 0 {
		return nil, fmt.Errorf("user not found: %s", username)
	}

	return u.entryToUserInfo(entries[0]), nil
}

// GetUserByUID finds a user by uidNumber.
func (u *userSearcher) GetUserByUID(uid uint32) (*UserInfo, error) {
	if u.debug {
		logging.Infof("[LDAP-USER] Getting user by UID: %d", uid)
	}

	searchRequest := ldap.NewSearchRequest(
		u.conn.GetBaseDN(),
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=user)(uidNumber=%d))", uid),
		[]string{"sAMAccountName", "uidNumber", "gidNumber", "gecos", "homeDirectory", "unixHomeDirectory",
			"loginShell", "objectSid", "cn", "displayName", "distinguishedName"},
		nil,
	)

	entries, err := u.searcher.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("search failed: %v", err)
	}

	if len(entries) == 0 {
		return nil, fmt.Errorf("user not found: uid=%d", uid)
	}

	return u.entryToUserInfo(entries[0]), nil
}

// GetUserBySID finds a user by objectSid.
func (u *userSearcher) GetUserBySID(sid string) (*UserInfo, error) {
	if u.debug {
		logging.Infof("[LDAP-USER] Getting user by SID: %s", sid)
	}

	searchRequest := ldap.NewSearchRequest(
		u.conn.GetBaseDN(),
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=user)(objectSid=%s))", ldap.EscapeFilter(sid)),
		[]string{"sAMAccountName", "uidNumber", "gidNumber", "gecos", "homeDirectory", "unixHomeDirectory",
			"loginShell", "objectSid", "cn", "displayName", "distinguishedName"},
		nil,
	)

	entries, err := u.searcher.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("search failed: %v", err)
	}

	if len(entries) == 0 {
		return nil, fmt.Errorf("user not found: sid=%s", sid)
	}

	return u.entryToUserInfo(entries[0]), nil
}

// ListUsers retrieves all users from the domain.
func (u *userSearcher) ListUsers() ([]*UserInfo, error) {
	if u.debug {
		logging.Infof("[LDAP-USER] Listing all users")
	}

	searchRequest := ldap.NewSearchRequest(
		u.conn.GetBaseDN(),
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(&(objectClass=user)(objectCategory=person))",
		[]string{"sAMAccountName", "uidNumber", "gidNumber", "gecos", "homeDirectory", "unixHomeDirectory",
			"loginShell", "objectSid", "cn", "displayName", "distinguishedName"},
		nil,
	)

	entries, err := u.searcher.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("search failed: %v", err)
	}

	users := make([]*UserInfo, 0, len(entries))
	for _, entry := range entries {
		user := u.entryToUserInfo(entry)
		if user != nil {
			users = append(users, user)
		}
	}

	if u.debug {
		logging.Infof("[LDAP-USER] Listed %d users", len(users))
	}

	return users, nil
}

// Authenticate verifies a user's credentials with a bind attempt.
func (u *userSearcher) Authenticate(username, password string) error {
	if u.debug {
		logging.Infof("[LDAP-USER] Authenticating user: %s", username)
	}

	// Get the user's DN first
	user, err := u.GetUserByName(username)
	if err != nil {
		return fmt.Errorf("user lookup failed: %v", err)
	}

	// Create a temporary connection for authentication
	ldapURL := "ldap://localhost"
	conn, err := ldap.DialURL(ldapURL)
	if err != nil {
		return fmt.Errorf("failed to connect: %v", err)
	}
	defer conn.Close()

	// Try to bind with the user's DN
	err = conn.Bind(user.DN, password)
	if err != nil {
		return fmt.Errorf("authentication failed: %v", err)
	}

	if u.debug {
		logging.Infof("[LDAP-USER] Authentication successful for: %s", username)
	}

	return nil
}

// entryToUserInfo converts an LDAP entry to UserInfo (private method).
func (u *userSearcher) entryToUserInfo(entry *ldap.Entry) *UserInfo {
	user := &UserInfo{
		Username:      entry.GetAttributeValue("sAMAccountName"),
		DN:            entry.DN,
		Gecos:         entry.GetAttributeValue("displayName"),
		HomeDirectory: entry.GetAttributeValue("unixHomeDirectory"),
		Shell:         entry.GetAttributeValue("loginShell"),
		SID:           entry.GetAttributeValue("objectSid"),
	}

	// Parse UID/GID from string attributes
	if uidStr := entry.GetAttributeValue("uidNumber"); uidStr != "" {
		fmt.Sscanf(uidStr, "%d", &user.UID)
	}
	if gidStr := entry.GetAttributeValue("gidNumber"); gidStr != "" {
		fmt.Sscanf(gidStr, "%d", &user.GID)
	}

	// Fallback to default shell if not set
	if user.Shell == "" {
		user.Shell = "/bin/bash"
	}

	// Fallback to home directory if not set
	if user.HomeDirectory == "" {
		user.HomeDirectory = fmt.Sprintf("/home/%s", user.Username)
	}

	return user
}

// SetDebug enables or disables debug logging.
func (u *userSearcher) SetDebug(enabled bool) {
	u.debug = enabled
}
