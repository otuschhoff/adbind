package ldapclient

import (
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/stats"
)

type persistentSearcher struct {
	conn      *ldap.Conn
	dc        string
	debugLDAP bool
}

func (s *persistentSearcher) DCName() string {
	if s == nil {
		return ""
	}
	return s.dc
}

func newPersistentSearcher(conn *ldap.Conn, serverHost string, debugLDAP bool) *persistentSearcher {
	return &persistentSearcher{
		conn:      conn,
		dc:        strings.ToLower(strings.TrimSpace(serverHost)),
		debugLDAP: debugLDAP,
	}
}

func (s *persistentSearcher) Search(searchRequest *ldap.SearchRequest) (*ldap.SearchResult, error) {
	stats.IncLDAP()
	logLDAPSearchRequest(s.debugLDAP, s.dc, searchRequest)
	sr, err := s.conn.Search(searchRequest)
	if err != nil {
		return nil, err
	}
	ldapcache.SaveEntries(s.dc, sr.Entries)
	return sr, nil
}
