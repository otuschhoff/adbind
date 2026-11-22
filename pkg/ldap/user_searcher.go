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
	user, err := u.queries().GetUserByName(username)
	if err != nil {
		return user, fmt.Errorf("lookup ldap user by name: %w", err)
	}
	return user, nil
}

func (u *userSearcher) GetUserByUID(uid uint32) (*UserInfo, error) {
	if u.debug {
		logging.Infof("[LDAP-USER] Getting user by UID: %d", uid)
	}
	user, err := u.queries().GetUserByUID(uid)
	if err != nil {
		return user, fmt.Errorf("lookup ldap user by uid: %w", err)
	}
	return user, nil
}

func (u *userSearcher) GetUserBySID(sid string) (*UserInfo, error) {
	if u.debug {
		logging.Infof("[LDAP-USER] Getting user by SID: %s", sid)
	}
	user, err := sidlookup.NewLookup(mappingSearcher{u.searcher}, u.conn.GetBaseDN(), "").GetUserBySID(sid)
	if err != nil {
		return user, fmt.Errorf("lookup ldap user by sid: %w", err)
	}
	return user, nil
}

func (u *userSearcher) ListUsers() ([]*UserInfo, error) {
	if u.debug {
		logging.Infof("[LDAP-USER] Listing POSIX users")
	}
	users, err := u.queries().ListUsers()
	if err != nil {
		return users, fmt.Errorf("list ldap posix users: %w", err)
	}
	return users, nil
}

func (u *userSearcher) Authenticate(_, _ string) error {
	return fmt.Errorf("password authentication requires the ADClient verified TLS backend; LDAP query facade does not own an authentication endpoint")
}

func (u *userSearcher) SetDebug(enabled bool) { u.debug = enabled }
