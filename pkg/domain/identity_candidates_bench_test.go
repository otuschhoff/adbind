package domain

import (
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
)

func BenchmarkIdentityRebuildStages(b *testing.B) {
	const count = 10_000
	const local = count/2 + 2
	d := capacityDomain(b, count)
	state, store := d.LDAPCacheState(), d.identityStore()
	policy := state.CurrentPolicy()
	records := make([]ldapcache.ObjectRecord, 0, local)
	if err := d.iterateCachedObjects(func(record ldapcache.ObjectRecord) error {
		records = append(records, record)
		return nil
	}); err != nil || len(records) != local {
		b.Fatalf("prepare local records: count=%d err=%v", len(records), err)
	}

	b.Run("scan_decode", func(b *testing.B) {
		for b.Loop() {
			seen := 0
			err := state.IterateDomainObjectRecordsContext(b.Context(), store, d.dnsDomain, func(ldapcache.ObjectRecord) error {
				seen++
				return nil
			})
			if err != nil || seen != local {
				b.Fatalf("scan: count=%d err=%v", seen, err)
			}
		}
	})
	b.Run("domain_from_dn", func(b *testing.B) {
		for b.Loop() {
			for _, record := range records {
				if got := ldapcache.DomainForDN(record.DN); got != d.dnsDomain {
					b.Fatalf("domain from DN = %q, want %q", got, d.dnsDomain)
				}
			}
		}
	})
	b.Run("index_records", func(b *testing.B) {
		expires := time.Now().Add(policy.TTL)
		for b.Loop() {
			snapshot := identitySnapshot{expires: expires, keys: make(map[identityKey][]string)}
			for _, record := range records {
				snapshot.indexRecord(record, policy)
			}
			// EqualFoldKey selects the lowest rune in each fold cycle.
			key := identityKey{"user", "samaccountname", "COLLISION"}
			if snapshot.records != local || snapshot.overBudget || len(snapshot.keys[key]) != 2 {
				b.Fatalf("index: count=%d over_budget=%t collision=%v", snapshot.records, snapshot.overBudget, snapshot.keys[key])
			}
		}
	})
}
