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
	logger *logging.Logger

	metrics  *stats.Collector
	conn     ConnProvider
	pageSize int
	debug    bool
}

// NewSearcher creates a new searcher with the given connection provider.
func NewSearcher(appLogger *logging.Logger, conn ConnProvider, collectors ...*stats.Collector) *DirectorySearcher {
	var metrics *stats.Collector
	if len(collectors) != 0 {
		metrics = collectors[0]
	}
	return &DirectorySearcher{
		logger:   appLogger,
		metrics:  metrics,
		conn:     conn,
		pageSize: conn.GetPageSize(),
	}
}

// Metrics returns the collector shared with directory query executors.
func (s *DirectorySearcher) Metrics() *stats.Collector { return s.metrics }

// Search executes a single LDAP search with the default 30-second budget.
func (s *DirectorySearcher) Search(req *ldap.SearchRequest) ([]*ldap.Entry, error) {
	return s.SearchWithContext(req, 30*time.Second)
}

// SearchWithContext applies a per-search timeout without modifying the connection.
func (s *DirectorySearcher) SearchWithContext(req *ldap.SearchRequest, timeout time.Duration) ([]*ldap.Entry, error) {
	s.metrics.IncLDAP()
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
			s.logger.Infof("[LDAP-SEARCH] Search failed: %v", err)
		}
		return nil, fmt.Errorf("search failed: %w", err)
	}

	if s.debug {
		s.logger.Infof("[LDAP-SEARCH] Search returned %d entries", len(sr.Entries))
	}

	entries := sr.Entries
	if entries == nil {
		entries = []*ldap.Entry{}
	}
	(ldapcache.Writer{}).SaveEntries(s.conn.GetDNSDomain(), entries)

	return entries, nil
}

// SetDebug enables or disables debug logging.
func (s *DirectorySearcher) SetDebug(enabled bool) {
	s.debug = enabled
}
