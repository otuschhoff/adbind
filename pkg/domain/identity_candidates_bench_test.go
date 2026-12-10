package domain

import (
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
)

// Run with -benchtime=1x. The fixture and store are live in both samples.
func BenchmarkIdentitySnapshotLiveHeap(b *testing.B) {
	for _, count := range []int{10_000, 100_000} {
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			d := capacityDomain(b, count)
			var before, after runtime.MemStats
			var retained float64
			for b.Loop() {
				runtime.GC()
				runtime.ReadMemStats(&before)
				snapshot, err := d.buildIdentitySnapshot(b.Context(), d.identityStore())
				if err != nil || snapshot.overBudget || snapshot.records != count/2+2 {
					b.Fatalf("expected a complete snapshot for %d fixture rows, build error: %v", count, err)
				}
				runtime.GC()
				runtime.ReadMemStats(&after)
				runtime.KeepAlive(snapshot)
				runtime.KeepAlive(d)
				retained = float64(after.HeapAlloc) - float64(before.HeapAlloc)
			}
			b.ReportMetric(retained, "live-B")
		})
	}
}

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
			err := state.IterateDomainIdentityRecordsContext(b.Context(), store, d.dnsDomain, func(ldapcache.IdentityRecord) error {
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
