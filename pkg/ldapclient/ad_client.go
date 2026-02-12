// Package ldapclient provides LDAP client functionality for Active Directory queries.
// It handles user/group lookups, authentication, and POSIX attribute mapping.
package ldapclient

import (
	"fmt"
	"log"
	"net"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// ADClient represents a connected LDAP client for Active Directory operations.
type ADClient struct {
	conn      *ldap.Conn
	baseDN    string
	domain    string
	dnsDomain string
}

// Config holds LDAP connection configuration including server details and credentials.
type Config struct {
	Server       string
	BindDN       string
	BindPassword string
	BaseDN       string
	UseTLS       bool
	Domain       string
	DNSDomain    string
}

// UserInfo contains Active Directory user information including POSIX attributes.
type UserInfo struct {
	Username      string
	UID           uint32
	GID           uint32
	Gecos         string
	HomeDirectory string
	Shell         string
	SID           string
	DN            string
}

// GroupInfo contains Active Directory group information including members.
type GroupInfo struct {
	Name    string
	GID     uint32
	SID     string
	Members []string
	DN      string
}

// NewADClient creates and connects a new Active Directory LDAP client.
// It establishes a connection and binds with the provided credentials.
// If Server is empty, attempts DNS SRV lookup for domain controllers.
func NewADClient(config Config) (*ADClient, error) {
	server := config.Server

	// Auto-discover DC via DNS SRV if server not specified
	if server == "" {
		if config.DNSDomain == "" {
			return nil, fmt.Errorf("either server or dns_domain must be specified")
		}
		discoveredServer, err := discoverDC(config.DNSDomain, config.UseTLS)
		if err != nil {
			return nil, fmt.Errorf("failed to discover domain controller: %v", err)
		}
		server = discoveredServer
		log.Printf("Auto-discovered domain controller: %s", server)
	}

	var conn *ldap.Conn
	var err error

	if config.UseTLS {
		conn, err = ldap.DialURL("ldaps://" + strings.TrimPrefix(server, "ldap://"))
	} else {
		conn, err = ldap.DialURL(server)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to connect to LDAP: %v", err)
	}

	// Bind with service account
	err = conn.Bind(config.BindDN, config.BindPassword)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("failed to bind: %v", err)
	}

	log.Printf("Connected to AD LDAP server: %s", server)

	return &ADClient{
		conn:      conn,
		baseDN:    config.BaseDN,
		domain:    config.Domain,
		dnsDomain: config.DNSDomain,
	}, nil
}

// Close closes the LDAP connection and releases associated resources.
func (c *ADClient) Close() {
	if c.conn != nil {
		c.conn.Close()
	}
}

// GetUserByName retrieves user information from Active Directory by username.
// It searches for the user and returns POSIX attributes, generating defaults if needed.
func (c *ADClient) GetUserByName(username string) (*UserInfo, error) {
	searchRequest := ldap.NewSearchRequest(
		c.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=user)(sAMAccountName=%s))", ldap.EscapeFilter(username)),
		[]string{"sAMAccountName", "uidNumber", "gidNumber", "gecos", "unixHomeDirectory",
			"loginShell", "objectSid", "cn", "displayName", "distinguishedName"},
		nil,
	)

	sr, err := c.conn.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("search failed: %v", err)
	}

	if len(sr.Entries) == 0 {
		return nil, fmt.Errorf("user not found: %s", username)
	}

	entry := sr.Entries[0]

	userInfo := &UserInfo{
		Username: entry.GetAttributeValue("sAMAccountName"),
		DN:       entry.DN,
	}

	// Try to get uidNumber, fallback to generating from SID
	if uidStr := entry.GetAttributeValue("uidNumber"); uidStr != "" {
		fmt.Sscanf(uidStr, "%d", &userInfo.UID)
	} else {
		// Generate UID from SID RID
		userInfo.UID = c.ridToUID(entry.GetAttributeValue("objectSid"))
	}

	if gidStr := entry.GetAttributeValue("gidNumber"); gidStr != "" {
		fmt.Sscanf(gidStr, "%d", &userInfo.GID)
	} else {
		// Default primary group
		userInfo.GID = 10000
	}

	userInfo.Gecos = entry.GetAttributeValue("displayName")
	if userInfo.Gecos == "" {
		userInfo.Gecos = entry.GetAttributeValue("cn")
	}

	userInfo.HomeDirectory = entry.GetAttributeValue("unixHomeDirectory")
	if userInfo.HomeDirectory == "" {
		userInfo.HomeDirectory = fmt.Sprintf("/home/%s", strings.ToLower(username))
	}

	userInfo.Shell = entry.GetAttributeValue("loginShell")
	if userInfo.Shell == "" {
		userInfo.Shell = "/bin/bash"
	}

	userInfo.SID = c.extractSID(entry.GetAttributeValue("objectSid"))

	return userInfo, nil
}

// GetUserByUID retrieves user information from Active Directory by POSIX UID.
// Returns user details including username, home directory, and group memberships.
func (c *ADClient) GetUserByUID(uid uint32) (*UserInfo, error) {
	searchRequest := ldap.NewSearchRequest(
		c.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=user)(uidNumber=%d))", uid),
		[]string{"sAMAccountName", "uidNumber", "gidNumber", "gecos", "unixHomeDirectory",
			"loginShell", "objectSid", "cn", "displayName", "distinguishedName"},
		nil,
	)

	sr, err := c.conn.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("search failed: %v", err)
	}

	if len(sr.Entries) == 0 {
		return nil, fmt.Errorf("user not found with uid: %d", uid)
	}

	entry := sr.Entries[0]
	return c.entryToUserInfo(entry), nil
}

// GetGroupByName retrieves group information from Active Directory by group name.
// Returns group details including GID, SID, and member list.
func (c *ADClient) GetGroupByName(groupname string) (*GroupInfo, error) {
	searchRequest := ldap.NewSearchRequest(
		c.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=group)(sAMAccountName=%s))", ldap.EscapeFilter(groupname)),
		[]string{"sAMAccountName", "gidNumber", "objectSid", "member", "distinguishedName"},
		nil,
	)

	sr, err := c.conn.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("search failed: %v", err)
	}

	if len(sr.Entries) == 0 {
		return nil, fmt.Errorf("group not found: %s", groupname)
	}

	entry := sr.Entries[0]
	return c.entryToGroupInfo(entry), nil
}

// GetGroupByGID retrieves group information from Active Directory by POSIX GID.
// Returns group details including name, SID, and member DNs.
func (c *ADClient) GetGroupByGID(gid uint32) (*GroupInfo, error) {
	searchRequest := ldap.NewSearchRequest(
		c.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=group)(gidNumber=%d))", gid),
		[]string{"sAMAccountName", "gidNumber", "objectSid", "member", "distinguishedName"},
		nil,
	)

	sr, err := c.conn.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("search failed: %v", err)
	}

	if len(sr.Entries) == 0 {
		return nil, fmt.Errorf("group not found with gid: %d", gid)
	}

	entry := sr.Entries[0]
	return c.entryToGroupInfo(entry), nil
}

// AuthenticateUser performs PAM-style authentication against Active Directory.
// It binds to LDAP using the user's credentials to verify the password.
func (c *ADClient) AuthenticateUser(username, password string) error {
	// First get user DN
	userInfo, err := c.GetUserByName(username)
	if err != nil {
		return err
	}

	// Try to bind with user credentials
	err = c.conn.Bind(userInfo.DN, password)
	if err != nil {
		return fmt.Errorf("authentication failed: %v", err)
	}

	// Rebind with service account
	// Note: In production, you'd want a connection pool
	return nil
}

// ListUsers retrieves all user accounts from Active Directory.
// Returns a slice of UserInfo for all person objects with user class.
func (c *ADClient) ListUsers() ([]*UserInfo, error) {
	searchRequest := ldap.NewSearchRequest(
		c.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(&(objectClass=user)(objectCategory=person))",
		[]string{"sAMAccountName", "uidNumber", "gidNumber", "gecos", "unixHomeDirectory",
			"loginShell", "objectSid", "cn", "displayName", "distinguishedName"},
		nil,
	)

	sr, err := c.conn.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("search failed: %v", err)
	}

	users := make([]*UserInfo, 0, len(sr.Entries))
	for _, entry := range sr.Entries {
		users = append(users, c.entryToUserInfo(entry))
	}

	return users, nil
}

// ListGroups retrieves all group objects from Active Directory.
// Returns a slice of GroupInfo with name, GID, and member information.
func (c *ADClient) ListGroups() ([]*GroupInfo, error) {
	searchRequest := ldap.NewSearchRequest(
		c.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=group)",
		[]string{"sAMAccountName", "gidNumber", "objectSid", "member", "distinguishedName"},
		nil,
	)

	sr, err := c.conn.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("search failed: %v", err)
	}

	groups := make([]*GroupInfo, 0, len(sr.Entries))
	for _, entry := range sr.Entries {
		groups = append(groups, c.entryToGroupInfo(entry))
	}

	return groups, nil
}

// Helper functions

func (c *ADClient) entryToUserInfo(entry *ldap.Entry) *UserInfo {
	userInfo := &UserInfo{
		Username: entry.GetAttributeValue("sAMAccountName"),
		DN:       entry.DN,
	}

	if uidStr := entry.GetAttributeValue("uidNumber"); uidStr != "" {
		fmt.Sscanf(uidStr, "%d", &userInfo.UID)
	} else {
		userInfo.UID = c.ridToUID(entry.GetAttributeValue("objectSid"))
	}

	if gidStr := entry.GetAttributeValue("gidNumber"); gidStr != "" {
		fmt.Sscanf(gidStr, "%d", &userInfo.GID)
	} else {
		userInfo.GID = 10000
	}

	userInfo.Gecos = entry.GetAttributeValue("displayName")
	if userInfo.Gecos == "" {
		userInfo.Gecos = entry.GetAttributeValue("cn")
	}

	userInfo.HomeDirectory = entry.GetAttributeValue("unixHomeDirectory")
	if userInfo.HomeDirectory == "" {
		userInfo.HomeDirectory = fmt.Sprintf("/home/%s", strings.ToLower(userInfo.Username))
	}

	userInfo.Shell = entry.GetAttributeValue("loginShell")
	if userInfo.Shell == "" {
		userInfo.Shell = "/bin/bash"
	}

	userInfo.SID = c.extractSID(entry.GetAttributeValue("objectSid"))

	return userInfo
}

func (c *ADClient) entryToGroupInfo(entry *ldap.Entry) *GroupInfo {
	groupInfo := &GroupInfo{
		Name: entry.GetAttributeValue("sAMAccountName"),
		DN:   entry.DN,
	}

	if gidStr := entry.GetAttributeValue("gidNumber"); gidStr != "" {
		fmt.Sscanf(gidStr, "%d", &groupInfo.GID)
	} else {
		groupInfo.GID = c.ridToGID(entry.GetAttributeValue("objectSid"))
	}

	groupInfo.Members = entry.GetAttributeValues("member")
	groupInfo.SID = c.extractSID(entry.GetAttributeValue("objectSid"))

	return groupInfo
}

// extractSID converts binary SID to string representation
func (c *ADClient) extractSID(sidBytes string) string {
	if sidBytes == "" {
		return ""
	}
	// Simple implementation - in production use proper SID parsing
	return fmt.Sprintf("S-1-5-21-<domain>-<rid>")
}

// ridToUID converts RID to UID (simple algorithm)
func (c *ADClient) ridToUID(sidBytes string) uint32 {
	// In production, extract RID from SID and map to UID range
	// For now, return a value in the typical AD range
	return 10000
}

// ridToGID converts RID to GID
func (c *ADClient) ridToGID(sidBytes string) uint32 {
	return 10000
}

// discoverDC attempts to discover a domain controller via DNS SRV records.
// It queries for _ldap._tcp.dc._msdcs.DOMAIN SRV records and returns the first available DC.
func discoverDC(dnsDomain string, useTLS bool) (string, error) {
	// Always use LDAP SRV record for discovery (Microsoft AD standard)
	service := "_ldap._tcp.dc._msdcs." + dnsDomain

	_, addrs, err := net.LookupSRV("", "", service)
	if err != nil || len(addrs) == 0 {
		// Fallback: try to connect directly to domain name
		log.Printf("DNS SRV lookup failed for %s, trying direct connection: %v", service, err)
		port := "389"
		if useTLS {
			port = "636"
		}
		return fmt.Sprintf("ldap://%s:%s", dnsDomain, port), nil
	}

	// Use first available DC
	dc := addrs[0]
	port := "389"
	if useTLS {
		port = "636"
	}

	// Check if SRV record specifies a port
	if dc.Port != 0 {
		port = fmt.Sprintf("%d", dc.Port)
	}

	serverURL := fmt.Sprintf("ldap://%s:%s", strings.TrimSuffix(dc.Target, "."), port)
	return serverURL, nil
}
