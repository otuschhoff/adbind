package ldap

import (
	"strconv"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

type groupBenchmarkSearcher struct {
	entries []*ldap.Entry
}

func (s *groupBenchmarkSearcher) Search(*ldap.SearchRequest) ([]*ldap.Entry, error) {
	return s.entries, nil
}

func (s *groupBenchmarkSearcher) SearchWithContext(req *ldap.SearchRequest, _ time.Duration) ([]*ldap.Entry, error) {
	return s.Search(req)
}

func BenchmarkDirectoryListGroups(b *testing.B) {
	const base = "dc=example,dc=test"
	for _, spec := range []struct {
		name  string
		count int
		bad   bool
	}{
		{name: "rows=1", count: 1},
		{name: "rows=100", count: 100},
		{name: "rows=1000", count: 1000},
		{name: "reject-first-of-1000", count: 1000, bad: true},
	} {
		b.Run(spec.name, func(b *testing.B) {
			count := spec.count
			entries := make([]*ldap.Entry, count)
			for i := range entries {
				id := uint32(2001 + i)
				name := "group-" + strconv.FormatUint(uint64(id), 10)
				entries[i] = ldap.NewEntry("cn="+name+","+base, map[string][]string{
					"sAMAccountName": {name},
					"gidNumber":      {strconv.FormatUint(uint64(id), 10)},
					"objectSid":      {enumerationBinarySID(id)},
					"member":         {"cn=account," + base},
				})
			}
			if spec.bad {
				entries[0].Attributes = nil
			}
			searcher := NewGroupSearcher(nil, &mockConnProvider{baseDN: base}, &groupBenchmarkSearcher{entries: entries})
			b.ReportAllocs()
			for b.Loop() {
				groups, err := searcher.ListGroups()
				if spec.bad {
					if err == nil || groups != nil {
						b.Fatalf("expected rejection without partial groups: %v", err)
					}
				} else if err != nil || len(groups) != count {
					b.Fatalf("list groups: got %d rows, want %d: %v", len(groups), count, err)
				}
			}
		})
	}
}
