package ldap

import (
	"fmt"

	"github.com/go-ldap/ldap/v3"
)

type mappingSearcher struct{ searcher Searcher }

func (s mappingSearcher) Search(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
	entries, err := s.searcher.Search(req)
	if err != nil {
		return nil, fmt.Errorf("search ldap identity entries: %w", err)
	}
	return &ldap.SearchResult{Entries: entries}, nil
}
