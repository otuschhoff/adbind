package ldap

import "github.com/go-ldap/ldap/v3"

type mappingSearcher struct{ searcher Searcher }

func (s mappingSearcher) Search(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
	entries, err := s.searcher.Search(req)
	if err != nil {
		return nil, err
	}
	return &ldap.SearchResult{Entries: entries}, nil
}
