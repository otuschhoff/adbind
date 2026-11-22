//go:build linux

package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

func BenchmarkProtectedCacheCapacity(b *testing.B) {
	binary := buildLinuxDaemon(b)
	for _, scenario := range []string{"warm", "cold-miss", "refresh"} {
		b.Run(scenario, func(b *testing.B) {
			peer := &linuxCachePeer{}
			peer.version.Store(1)
			f := startLinuxDirectoryFixture(b, binary, linuxCachePolicy,
				"{ldap_max_entries: 4, ldap_max_bytes: 65536, ldap_max_record_bytes: 4096, ldap_ttl_seconds: 300}", peer.reply)
			conn := f.dial(b)
			defer func() {
				if err := conn.Close(); err != nil {
					b.Error(err)
				}
			}()
			var bases [16]string
			for index := range bases {
				bases[index] = fmt.Sprintf("cn=CacheBench%02d,dc=example,dc=test", index)
			}
			first, err := conn.Search(cacheExecutableQuery(bases[0], "(objectClass=*)", "cn"))
			if err != nil || len(first.Entries) != 1 {
				b.Fatal("cache capacity preflight", err)
			}
			initial := first.Entries[0].GetAttributeValue("cn")
			if !strings.HasSuffix(initial, "-v1") {
				b.Fatal("cache preflight source version", initial)
			}
			calls := func() int {
				total := 0
				for _, base := range bases {
					total += peer.calls(base)
				}
				return total
			}
			before := calls()
			replyBytes := 0
			b.ReportAllocs()
			b.ResetTimer()
			for index := 0; index < b.N; index++ {
				base, expected := bases[0], initial
				if scenario == "cold-miss" {
					base = bases[(index+1)%len(bases)]
				} else if scenario == "refresh" {
					version := peer.version.Add(1)
					from, to := 250+index%2, 250+(index+1)%2
					f.replace(b, fmt.Sprintf("negative_ttl: %dms", from), fmt.Sprintf("negative_ttl: %dms", to))
					if connCloseErr := conn.Close(); connCloseErr != nil {
						b.Fatal(connCloseErr)
					}
					conn, err = ldap.DialURL(f.url)
					if err != nil {
						b.Fatal(err)
					}
					conn.SetTimeout(4 * time.Second)
					expected = strings.TrimSuffix(initial, "-v1") + fmt.Sprintf("-v%d", version)
				}
				result, err := conn.Search(cacheExecutableQuery(base, "(objectClass=*)", "cn"))
				if err != nil {
					b.Fatal(err)
				}
				if len(result.Entries) != 1 || result.Entries[0].DN != base ||
					len(result.Entries[0].Attributes) != 1 || result.Entries[0].GetAttributeValue("cn") != expected {
					b.Fatal("cache capacity returned an incomplete or stale projection", result)
				}
				replyBytes = len(base) + len(expected) + len("cn")
			}
			b.StopTimer()
			sourceCalls := calls() - before
			expectedCalls := b.N
			if scenario == "warm" {
				expectedCalls = 0
			}
			if sourceCalls != expectedCalls {
				b.Fatalf("cache path was not measured as declared: %d source calls, expected %d", sourceCalls, expectedCalls)
			}
			snapshot := f.snapshot(b)
			if snapshot.LDAP == nil {
				b.Fatal("cache capacity process metrics unavailable")
			}
			cache := snapshot.LDAP.Cache
			if cache.Storage.Entries > 4 || cache.Storage.Bytes > 65536 ||
				cache.Flights != 0 || cache.Waiters != 0 {
				b.Fatal("cache capacity ownership exceeded or retained its bounds", cache)
			}
			b.ReportMetric(float64(sourceCalls)/float64(b.N), "source-calls/op")
			b.ReportMetric(float64(replyBytes), "projection-B")
			b.ReportMetric(float64(cache.Storage.Entries), "cache-entries")
			b.ReportMetric(float64(cache.Storage.Bytes), "cache-B")
		})
	}
}
