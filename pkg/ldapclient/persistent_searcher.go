package ldapclient

import (
	"context"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/stats"
)

type persistentSearcher struct {
	conn      *ldap.Conn
	dc        string
	debugLDAP bool
	ctx       context.Context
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
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	return s.SearchContext(ctx, searchRequest)
}

func (s *persistentSearcher) SearchContext(ctx context.Context, searchRequest *ldap.SearchRequest) (*ldap.SearchResult, error) {
	stats.IncLDAP()
	logLDAPSearchRequest(s.debugLDAP, s.dc, searchRequest)
	sr, err := ldaputil.SearchContext(ctx, s.conn, searchRequest)
	if err != nil {
		return nil, err
	}
	ldapcache.SaveEntries(s.dc, sr.Entries)
	return sr, nil
}
