package ldap

import (
	"fmt"

	"github.com/otuschhoff/adbind/pkg/ldapquery"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/sidlookup"
)

type groupSearcher struct {
	conn     ConnProvider
	searcher Searcher
	debug    bool
}

// NewGroupSearcher creates a group query facade over the supplied connection and searcher.
func NewGroupSearcher(conn ConnProvider, searcher Searcher) GroupSearcher {
	return &groupSearcher{conn: conn, searcher: searcher}
}

func (g *groupSearcher) queries() *ldapquery.QueryExecutor {
	return ldapquery.NewQueryExecutor(mappingSearcher{g.searcher}, g.conn.GetBaseDN(), 0)
}

func (g *groupSearcher) GetGroupByName(name string) (*GroupInfo, error) {
	if g.debug {
		logging.Infof("[LDAP-GROUP] Getting group by name: %s", name)
	}
	group, err := g.queries().GetGroupByName(name)
	if err != nil {
		return group, fmt.Errorf("lookup ldap group by name: %w", err)
	}
	return group, nil
}

func (g *groupSearcher) GetGroupByGID(gid uint32) (*GroupInfo, error) {
	if g.debug {
		logging.Infof("[LDAP-GROUP] Getting group by GID: %d", gid)
	}
	group, err := g.queries().GetGroupByGID(gid)
	if err != nil {
		return group, fmt.Errorf("lookup ldap group by gid: %w", err)
	}
	return group, nil
}

func (g *groupSearcher) ListGroups() ([]*GroupInfo, error) {
	if g.debug {
		logging.Infof("[LDAP-GROUP] Listing POSIX groups")
	}
	groups, err := g.queries().ListGroups()
	if err != nil {
		return groups, fmt.Errorf("list ldap posix groups: %w", err)
	}
	return groups, nil
}

func (g *groupSearcher) GetUserGroups(username string) ([]uint32, error) {
	if g.debug {
		logging.Infof("[LDAP-GROUP] Getting POSIX groups for user: %s", username)
	}
	gids, err := sidlookup.NewLookup(mappingSearcher{g.searcher}, g.conn.GetBaseDN(), "").GetUserGroups(username)
	if err != nil {
		return gids, fmt.Errorf("lookup ldap user group ids: %w", err)
	}
	return gids, nil
}

func (g *groupSearcher) SetDebug(enabled bool) { g.debug = enabled }
