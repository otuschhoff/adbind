package ldap

import (
	"fmt"

	"github.com/otuschhoff/adbind/pkg/ldapquery"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/sidlookup"
)

type userSearcher struct {
	conn     ConnProvider
	searcher Searcher
	debug    bool
}

// NewUserSearcher creates a user query facade over the supplied connection and searcher.
func NewUserSearcher(conn ConnProvider, searcher Searcher) UserSearcher {
	return &userSearcher{conn: conn, searcher: searcher}
}

func (u *userSearcher) queries() *ldapquery.QueryExecutor {
	return ldapquery.NewQueryExecutor(mappingSearcher{u.searcher}, u.conn.GetBaseDN(), 0)
}

func (u *userSearcher) GetUserByName(username string) (*UserInfo, error) {
	if u.debug {
		logging.Infof("[LDAP-USER] Getting user by name: %s", username)
	}
	return u.queries().GetUserByName(username)
}

func (u *userSearcher) GetUserByUID(uid uint32) (*UserInfo, error) {
	if u.debug {
		logging.Infof("[LDAP-USER] Getting user by UID: %d", uid)
	}
	return u.queries().GetUserByUID(uid)
}

func (u *userSearcher) GetUserBySID(sid string) (*UserInfo, error) {
	if u.debug {
		logging.Infof("[LDAP-USER] Getting user by SID: %s", sid)
	}
	return sidlookup.NewLookup(mappingSearcher{u.searcher}, u.conn.GetBaseDN(), "").GetUserBySID(sid)
}

func (u *userSearcher) ListUsers() ([]*UserInfo, error) {
	if u.debug {
		logging.Infof("[LDAP-USER] Listing POSIX users")
	}
	return u.queries().ListUsers()
}

func (u *userSearcher) Authenticate(_, _ string) error {
	return fmt.Errorf("password authentication requires the ADClient verified TLS backend; LDAP query facade does not own an authentication endpoint")
}

func (u *userSearcher) SetDebug(enabled bool) { u.debug = enabled }
