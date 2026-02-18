package ldap

import (
	"fmt"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/stats"

	"github.com/go-ldap/ldap/v3"
)

// searcher implements Searcher interface for basic LDAP operations.
type searcher struct {
	conn     ConnProvider
	pageSize int
	debug    bool
}

// NewSearcher creates a new searcher with the given connection provider.
func NewSearcher(conn ConnProvider) Searcher {
	return &searcher{
		conn:     conn,
		pageSize: conn.GetPageSize(),
	}
}

// Search executes an LDAP search request with automatic paging.
func (s *searcher) Search(req *ldap.SearchRequest) ([]*ldap.Entry, error) {
	return s.SearchWithContext(req, 30*time.Second)
}

// SearchWithContext executes search with timeout support.
// Note: go-ldap doesn't support true context-based timeouts currently.
// This method provides the interface for future compatibility.
func (s *searcher) SearchWithContext(req *ldap.SearchRequest, timeout time.Duration) ([]*ldap.Entry, error) {
	stats.IncLDAP()
	if s.conn.GetConn() == nil {
		return nil, fmt.Errorf("LDAP connection not available")
	}

	// Execute search using go-ldap's standard Search method
	sr, err := s.conn.GetConn().Search(req)
	if err != nil {
		if s.debug {
			logging.Infof("[LDAP-SEARCH] Search failed: %v", err)
		}
		return nil, fmt.Errorf("search failed: %v", err)
	}

	if s.debug {
		logging.Infof("[LDAP-SEARCH] Search returned %d entries", len(sr.Entries))
	}

	ldapcache.SaveEntries(s.conn.GetDNSDomain(), sr.Entries)

	return sr.Entries, nil
}

// SetDebug enables or disables debug logging.
func (s *searcher) SetDebug(enabled bool) {
	s.debug = enabled
}
