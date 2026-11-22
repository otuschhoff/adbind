package ldap

import (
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
	return g.queries().GetGroupByName(name)
}

func (g *groupSearcher) GetGroupByGID(gid uint32) (*GroupInfo, error) {
	if g.debug {
		logging.Infof("[LDAP-GROUP] Getting group by GID: %d", gid)
	}
	return g.queries().GetGroupByGID(gid)
}

func (g *groupSearcher) ListGroups() ([]*GroupInfo, error) {
	if g.debug {
		logging.Infof("[LDAP-GROUP] Listing POSIX groups")
	}
	return g.queries().ListGroups()
}

func (g *groupSearcher) GetUserGroups(username string) ([]uint32, error) {
	if g.debug {
		logging.Infof("[LDAP-GROUP] Getting POSIX groups for user: %s", username)
	}
	return sidlookup.NewLookup(mappingSearcher{g.searcher}, g.conn.GetBaseDN(), "").GetUserGroups(username)
}

func (g *groupSearcher) SetDebug(enabled bool) { g.debug = enabled }
