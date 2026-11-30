package ldap

import (
	"fmt"

	"github.com/otuschhoff/adbind/pkg/ldapquery"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/sidlookup"
)

// DirectoryGroupSearcher looks up groups through an LDAP connection provider.
type DirectoryGroupSearcher struct {
	logger *logging.Logger

	conn     ConnProvider
	searcher Searcher
	debug    bool
}

// NewGroupSearcher creates a group query facade over the supplied connection and searcher.
func NewGroupSearcher(appLogger *logging.Logger, conn ConnProvider, searcher Searcher) *DirectoryGroupSearcher {
	return &DirectoryGroupSearcher{logger: appLogger, conn: conn, searcher: searcher}
}

func (g *DirectoryGroupSearcher) queries() *ldapquery.QueryExecutor {
	return ldapquery.NewQueryExecutor(g.logger, mappingSearcher{g.searcher}, g.conn.GetBaseDN(), 0)
}

// GetGroupByName finds a unique account name with a verified POSIX GID mapping.
func (g *DirectoryGroupSearcher) GetGroupByName(name string) (*GroupInfo, error) {
	if g.debug {
		g.logger.Infof("[LDAP-GROUP] Getting group by name: %s", name)
	}
	group, err := g.queries().GetGroupByName(name)
	if err != nil {
		return group, fmt.Errorf("lookup ldap group by name: %w", err)
	}
	return group, nil
}

// GetGroupByGID finds a unique gidNumber and verifies its SID mapping when present.
func (g *DirectoryGroupSearcher) GetGroupByGID(gid uint32) (*GroupInfo, error) {
	if g.debug {
		g.logger.Infof("[LDAP-GROUP] Getting group by GID: %d", gid)
	}
	group, err := g.queries().GetGroupByGID(gid)
	if err != nil {
		return group, fmt.Errorf("lookup ldap group by gid: %w", err)
	}
	return group, nil
}

// ListGroups returns POSIX groups from a single unpaged search without partial results.
func (g *DirectoryGroupSearcher) ListGroups() ([]*GroupInfo, error) {
	if g.debug {
		g.logger.Infof("[LDAP-GROUP] Listing POSIX groups")
	}
	groups, err := g.queries().ListGroups()
	if err != nil {
		return groups, fmt.Errorf("list ldap posix groups: %w", err)
	}
	return groups, nil
}

// GetUserGroups returns validated GIDs for direct memberOf security groups only.
func (g *DirectoryGroupSearcher) GetUserGroups(username string) ([]uint32, error) {
	if g.debug {
		g.logger.Infof("[LDAP-GROUP] Getting POSIX groups for user: %s", username)
	}
	gids, err := sidlookup.NewLookup(g.logger, mappingSearcher{g.searcher}, g.conn.GetBaseDN(), "").GetUserGroups(username)
	if err != nil {
		return gids, fmt.Errorf("lookup ldap user group ids: %w", err)
	}
	return gids, nil
}

// SetDebug controls diagnostic logging for group queries.
func (g *DirectoryGroupSearcher) SetDebug(enabled bool) { g.debug = enabled }
