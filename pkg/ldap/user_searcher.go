package ldap

import (
	"errors"
	"fmt"

	"github.com/otuschhoff/adbind/pkg/ldapquery"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/sidlookup"
)

// DirectoryUserSearcher looks up users through an LDAP connection provider.
type DirectoryUserSearcher struct {
	logger *logging.Logger

	conn     ConnProvider
	searcher Searcher
	debug    bool
}

// NewUserSearcher creates a user query facade over the supplied connection and searcher.
func NewUserSearcher(appLogger *logging.Logger, conn ConnProvider, searcher Searcher) *DirectoryUserSearcher {
	return &DirectoryUserSearcher{logger: appLogger, conn: conn, searcher: searcher}
}

func (u *DirectoryUserSearcher) queries() *ldapquery.QueryExecutor {
	return ldapquery.NewQueryExecutor(u.logger, mappingSearcher{u.searcher}, u.conn.GetBaseDN(), 0)
}

// GetUserByName finds a unique account name with a verified POSIX UID mapping.
func (u *DirectoryUserSearcher) GetUserByName(username string) (*UserInfo, error) {
	if u.debug {
		u.logger.Infof("[LDAP-USER] Getting user by name: %s", username)
	}
	user, err := u.queries().GetUserByName(username)
	if err != nil {
		return user, fmt.Errorf("lookup ldap user by name: %w", err)
	}
	return user, nil
}

// GetUserByUID finds a unique uidNumber and verifies its SID mapping when present.
func (u *DirectoryUserSearcher) GetUserByUID(uid uint32) (*UserInfo, error) {
	if u.debug {
		u.logger.Infof("[LDAP-USER] Getting user by UID: %d", uid)
	}
	user, err := u.queries().GetUserByUID(uid)
	if err != nil {
		return user, fmt.Errorf("lookup ldap user by uid: %w", err)
	}
	return user, nil
}

// GetUserBySID accepts a binary or canonical textual SID and verifies the UID mapping.
func (u *DirectoryUserSearcher) GetUserBySID(sid string) (*UserInfo, error) {
	if u.debug {
		u.logger.Infof("[LDAP-USER] Getting user by SID: %s", sid)
	}
	user, err := sidlookup.NewLookup(u.logger, mappingSearcher{u.searcher}, u.conn.GetBaseDN(), "").GetUserBySID(sid)
	if err != nil {
		return user, fmt.Errorf("lookup ldap user by sid: %w", err)
	}
	return user, nil
}

// ListUsers returns POSIX users from a single unpaged search without partial results.
func (u *DirectoryUserSearcher) ListUsers() ([]*UserInfo, error) {
	if u.debug {
		u.logger.Infof("[LDAP-USER] Listing POSIX users")
	}
	users, err := u.queries().ListUsers()
	if err != nil {
		return users, fmt.Errorf("list ldap posix users: %w", err)
	}
	return users, nil
}

// Authenticate rejects password authentication; use the verified TLS backend.
func (u *DirectoryUserSearcher) Authenticate(_, _ string) error {
	return errors.New("password authentication requires the ADClient verified TLS backend; LDAP query facade does not own an authentication endpoint")
}

// SetDebug controls diagnostic logging for user queries.
func (u *DirectoryUserSearcher) SetDebug(enabled bool) { u.debug = enabled }
