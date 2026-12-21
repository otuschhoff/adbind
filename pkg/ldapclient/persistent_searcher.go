package ldapclient

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/stats"
	"github.com/otuschhoff/ldap/v3"
)

type persistentSearcher struct {
	logger *logging.Logger

	metrics       *stats.Collector
	cacheWriter   ldapcache.Writer
	conn          *ldap.Conn
	dc            string
	debugLDAP     bool
	ctx           context.Context
	noCacheWrites bool
}

func (s *persistentSearcher) DCName() string {
	if s == nil {
		return ""
	}
	return s.dc
}

func (s *persistentSearcher) Metrics() *stats.Collector { return s.metrics }

func newPersistentSearcher(appLogger *logging.Logger, conn *ldap.Conn, serverHost string, debugLDAP bool, metrics *stats.Collector, writer ldapcache.Writer) *persistentSearcher {
	return &persistentSearcher{
		logger:      appLogger,
		metrics:     metrics,
		cacheWriter: writer,
		conn:        conn,
		dc:          strings.ToLower(strings.TrimSpace(serverHost)),
		debugLDAP:   debugLDAP,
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
	if s == nil {
		return nil, &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: errors.New("LDAP searcher is nil")}
	}
	if ctx == nil {
		return nil, errors.New("LDAP search requires context")
	}
	if searchRequest == nil {
		return nil, &ldap.Error{ResultCode: ldap.LDAPResultProtocolError, Err: errors.New("LDAP search request is required")}
	}
	request := *searchRequest
	request.Attributes = slices.Clone(searchRequest.Attributes)
	noAttributes := len(request.Attributes) == 1 && request.Attributes[0] == "1.1"
	if len(request.Attributes) == 0 {
		request.Attributes = []string{"*"}
	}
	if !noAttributes {
		request.Attributes = append(request.Attributes, "objectClass", schema.AttrObjectGUID)
	}
	searchRequest = &request
	s.metrics.IncLDAP()
	logLDAPSearchRequest(s.logger, s.debugLDAP, s.dc, searchRequest)
	sr, err := ldaputil.SearchContext(ctx, s.conn, searchRequest)
	if err != nil {
		return nil, fmt.Errorf("search persistent LDAP connection: %w", err)
	}
	if len(sr.Referrals) != 0 {
		// Keep the live reply for the caller, but do not cache an incomplete search.
		return sr, nil
	}
	if s.cacheWriter.State.ActiveStore() != nil && !noAttributes && !s.noCacheWrites {
		s.cacheSearchEntries(sr.Entries, searchRequest.Attributes)
	}
	return sr, nil
}

func (s *persistentSearcher) cacheSearchEntries(raw []*ldap.Entry, attributes []string) {
	entries := make([]*ldap.Entry, 0, len(raw))
	for _, entry := range raw {
		if entry == nil || entry.DN == "" {
			continue
		}
		entries = append(entries, entry)
	}
	// The live result is complete even if optional cache admission fails.
	// The cache owner reports the failure; refresh workflows remain strict.
	_ = s.cacheWriter.SaveProjectedEntries(s.dc, entries, attributes)
}
