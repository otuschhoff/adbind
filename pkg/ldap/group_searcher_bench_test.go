package ldap

import (
	"encoding/binary"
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
	for _, count := range []int{1, 100, 1000} {
		b.Run("rows="+strconv.Itoa(count), func(b *testing.B) {
			entries := make([]*ldap.Entry, count)
			for i := range entries {
				id := uint32(2001 + i)
				name := "group-" + strconv.FormatUint(uint64(id), 10)
				sid := [28]byte{1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3}
				binary.LittleEndian.PutUint32(sid[24:], id)
				entries[i] = ldap.NewEntry("cn="+name+","+base, map[string][]string{
					"sAMAccountName": {name},
					"gidNumber":      {strconv.FormatUint(uint64(id), 10)},
					"objectSid":      {string(sid[:])},
					"member":         {"cn=account," + base},
				})
			}
			searcher := NewGroupSearcher(nil, &mockConnProvider{baseDN: base}, &groupBenchmarkSearcher{entries: entries})
			b.ReportAllocs()
			for b.Loop() {
				groups, err := searcher.ListGroups()
				if err != nil || len(groups) != count {
					b.Fatalf("list groups: got %d rows, want %d: %v", len(groups), count, err)
				}
			}
		})
	}
}
