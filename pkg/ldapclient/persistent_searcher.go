package ldapclient

import (
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
)

type persistentSearcher struct {
	conn *ldap.Conn
	dc   string
}

func newPersistentSearcher(conn *ldap.Conn, serverHost string) *persistentSearcher {
	return &persistentSearcher{conn: conn, dc: strings.ToLower(strings.TrimSpace(serverHost))}
}

func (s *persistentSearcher) Search(searchRequest *ldap.SearchRequest) (*ldap.SearchResult, error) {
	sr, err := s.conn.Search(searchRequest)
	if err != nil {
		return nil, err
	}
	ldapcache.SaveEntries(s.dc, sr.Entries)
	return sr, nil
}
