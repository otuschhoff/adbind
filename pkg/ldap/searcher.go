package ldap

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/ad/compat/ldapread"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/stats"
)

// DirectorySearcher implements Searcher interface for basic LDAP operations.
type DirectorySearcher struct {
	conn     ConnProvider
	pageSize int
	debug    bool
}

// NewSearcher creates a new searcher with the given connection provider.
func NewSearcher(conn ConnProvider) *DirectorySearcher {
	return &DirectorySearcher{
		conn:     conn,
		pageSize: conn.GetPageSize(),
	}
}

// Search executes a single LDAP search with the default 30-second budget.
func (s *DirectorySearcher) Search(req *ldap.SearchRequest) ([]*ldap.Entry, error) {
	return s.SearchWithContext(req, 30*time.Second)
}

// SearchWithContext applies a per-search timeout without modifying the connection.
func (s *DirectorySearcher) SearchWithContext(req *ldap.SearchRequest, timeout time.Duration) ([]*ldap.Entry, error) {
	stats.IncLDAP()
	if timeout <= 0 {
		return nil, fmt.Errorf("search failed: %w", context.DeadlineExceeded)
	}
	conn := s.conn.GetConn()
	if conn == nil {
		return nil, errors.New("LDAP connection not available")
	}
	sr, err := ldapread.SearchWithTimeout(context.Background(), conn, req, timeout)
	if err != nil {
		if s.debug {
			logging.Infof("[LDAP-SEARCH] Search failed: %v", err)
		}
		return nil, fmt.Errorf("search failed: %w", err)
	}

	if s.debug {
		logging.Infof("[LDAP-SEARCH] Search returned %d entries", len(sr.Entries))
	}

	entries := sr.Entries
	if entries == nil {
		entries = []*ldap.Entry{}
	}
	ldapcache.SaveEntries(s.conn.GetDNSDomain(), entries)

	return entries, nil
}

// SetDebug enables or disables debug logging.
func (s *DirectorySearcher) SetDebug(enabled bool) {
	s.debug = enabled
}
