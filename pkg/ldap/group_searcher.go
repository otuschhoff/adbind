package ldap

import (
	"fmt"
	"github.com/otuschhoff/adbind/pkg/logging"

	"github.com/go-ldap/ldap/v3"
)

// groupSearcher implements GroupSearcher interface.
type groupSearcher struct {
	conn     ConnProvider
	searcher Searcher
	debug    bool
}

// NewGroupSearcher creates a new group searcher.
func NewGroupSearcher(conn ConnProvider, searcher Searcher) GroupSearcher {
	return &groupSearcher{
		conn:     conn,
		searcher: searcher,
	}
}

// GetGroupByName finds a group by sAMAccountName.
func (g *groupSearcher) GetGroupByName(groupname string) (*GroupInfo, error) {
	if g.debug {
		logging.Infof("[LDAP-GROUP] Getting group by name: %s", groupname)
	}

	searchRequest := ldap.NewSearchRequest(
		g.conn.GetBaseDN(),
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=group)(sAMAccountName=%s))", ldap.EscapeFilter(groupname)),
		[]string{"sAMAccountName", "gidNumber", "objectSid", "member", "distinguishedName"},
		nil,
	)

	entries, err := g.searcher.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("search failed: %v", err)
	}

	if len(entries) == 0 {
		return nil, fmt.Errorf("group not found: %s", groupname)
	}

	return g.entryToGroupInfo(entries[0]), nil
}

// GetGroupByGID finds a group by gidNumber.
func (g *groupSearcher) GetGroupByGID(gid uint32) (*GroupInfo, error) {
	if g.debug {
		logging.Infof("[LDAP-GROUP] Getting group by GID: %d", gid)
	}

	searchRequest := ldap.NewSearchRequest(
		g.conn.GetBaseDN(),
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=group)(gidNumber=%d))", gid),
		[]string{"sAMAccountName", "gidNumber", "objectSid", "member", "distinguishedName"},
		nil,
	)

	entries, err := g.searcher.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("search failed: %v", err)
	}

	if len(entries) == 0 {
		return nil, fmt.Errorf("group not found: gid=%d", gid)
	}

	return g.entryToGroupInfo(entries[0]), nil
}

// ListGroups retrieves all groups from the domain.
func (g *groupSearcher) ListGroups() ([]*GroupInfo, error) {
	if g.debug {
		logging.Infof("[LDAP-GROUP] Listing all groups")
	}

	searchRequest := ldap.NewSearchRequest(
		g.conn.GetBaseDN(),
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(&(objectClass=group)(objectCategory=group))",
		[]string{"sAMAccountName", "gidNumber", "objectSid", "member", "distinguishedName"},
		nil,
	)

	entries, err := g.searcher.Search(searchRequest)
	if err != nil {
		return nil, fmt.Errorf("search failed: %v", err)
	}

	groups := make([]*GroupInfo, 0, len(entries))
	for _, entry := range entries {
		group := g.entryToGroupInfo(entry)
		if group != nil {
			groups = append(groups, group)
		}
	}

	if g.debug {
		logging.Infof("[LDAP-GROUP] Listed %d groups", len(groups))
	}

	return groups, nil
}

// GetUserGroups retrieves all groups a user is a member of.
func (g *groupSearcher) GetUserGroups(username string) ([]uint32, error) {
	if g.debug {
		logging.Infof("[LDAP-GROUP] Getting groups for user: %s", username)
	}

	// Use memberOf attribute in user entry to get groups
	userSearchRequest := ldap.NewSearchRequest(
		g.conn.GetBaseDN(),
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(sAMAccountName=%s)", ldap.EscapeFilter(username)),
		[]string{"memberOf"},
		nil,
	)

	userEntries, err := g.searcher.Search(userSearchRequest)
	if err != nil {
		return nil, fmt.Errorf("user search failed: %v", err)
	}

	if len(userEntries) == 0 {
		return nil, fmt.Errorf("user not found: %s", username)
	}

	memberOfDNs := userEntries[0].GetAttributeValues("memberOf")
	gids := make([]uint32, 0, len(memberOfDNs))

	// Look up each group to get GID
	for _, groupDN := range memberOfDNs {
		groupSearchRequest := ldap.NewSearchRequest(
			groupDN,
			ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
			"(objectClass=group)",
			[]string{"gidNumber"},
			nil,
		)

		groupEntries, err := g.searcher.Search(groupSearchRequest)
		if err != nil {
			if g.debug {
				logging.Infof("[LDAP-GROUP] Failed to get GID for group %s: %v", groupDN, err)
			}
			continue
		}

		if len(groupEntries) > 0 {
			if gidStr := groupEntries[0].GetAttributeValue("gidNumber"); gidStr != "" {
				var gid uint32
				fmt.Sscanf(gidStr, "%d", &gid)
				if gid > 0 {
					gids = append(gids, gid)
				}
			}
		}
	}

	if g.debug {
		logging.Infof("[LDAP-GROUP] User %s is in %d groups", username, len(gids))
	}

	return gids, nil
}

// entryToGroupInfo converts an LDAP entry to GroupInfo (private method).
func (g *groupSearcher) entryToGroupInfo(entry *ldap.Entry) *GroupInfo {
	group := &GroupInfo{
		Name:    entry.GetAttributeValue("sAMAccountName"),
		SID:     entry.GetAttributeValue("objectSid"),
		DN:      entry.DN,
		Members: entry.GetAttributeValues("member"),
	}

	// Parse GID from string attribute
	if gidStr := entry.GetAttributeValue("gidNumber"); gidStr != "" {
		fmt.Sscanf(gidStr, "%d", &group.GID)
	}

	return group
}

// SetDebug enables or disables debug logging.
func (g *groupSearcher) SetDebug(enabled bool) {
	g.debug = enabled
}
