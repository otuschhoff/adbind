package domain

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
)

func capacityDomain(tb testing.TB, count int) *Domain {
	tb.Helper()
	entries := make([]*ldap.Entry, 0, count+2)
	for i := 0; i < count; i++ {
		class := "user"
		if i%2 == 1 {
			class = "group"
		}
		entry := posixEntry(fmt.Sprintf("%s%06d", class, i), class,
			strconv.Itoa(100000+i), strconv.Itoa(200000+i), fmt.Sprintf("S-1-5-21-5-7-6-%d", 100000+i))
		if i%4 >= 2 {
			entry.DN = fmt.Sprintf("CN=%s%06d,DC=other,DC=test", class, i)
		}
		entries = append(entries, entry)
	}
	for i := 0; i < 2; i++ {
		entry := posixEntry(fmt.Sprintf("collision%d", i), "user",
			strconv.Itoa(900000+i), "200001", fmt.Sprintf("S-1-5-21-5-7-6-%d", 900000+i))
		for _, attribute := range entry.Attributes {
			if attribute.Name == "sAMAccountName" {
				attribute.Values = []string{"collision"}
			}
		}
		entries = append(entries, entry)
	}
	return capacityDomainWithEntries(tb, entries, ldapcache.Policy{
		TTL: time.Hour, MaxEntries: count + 4, MaxBytes: 512 << 20, MaxRecordBytes: 1 << 20,
	})
}

func capacityDomainWithEntries(tb testing.TB, entries []*ldap.Entry, policy ldapcache.Policy) *Domain {
	tb.Helper()
	if err := persist.CloseGlobal(); err != nil {
		tb.Fatal(err)
	}
	previous := ldapcache.CurrentPolicy()
	if err := ldapcache.ConfigurePolicy(policy); err != nil {
		tb.Fatal(err)
	}
	directory := tb.TempDir()
	tb.Cleanup(func() {
		if err := persist.CloseGlobal(); err != nil {
			tb.Error(err)
		}
		if err := ldapcache.ConfigurePolicy(previous); err != nil {
			tb.Error(err)
		}
	})
	store, err := persist.InitializeGlobal(directory)
	if err != nil {
		tb.Fatal(err)
	}
	// Authoritative records, without expendable single-value secondary hints.
	// Bounded transactions keep large fixture setup outside bbolt's dirty-node
	// bulk-insertion cost; setup is excluded from every measurement.
	for start := 0; start < len(entries); start += 128 {
		if updateErr := store.Update(func(tx *persist.Transaction) error {
			for _, entry := range entries[start:min(start+128, len(entries))] {
				now := time.Now().UTC()
				record := ldapcache.ObjectRecord{
					Version: 2, DN: entry.DN, UpdatedAt: now, ExpiresAt: now.Add(policy.TTL),
					Attributes: make(map[string][]string), AttributeExpiry: make(map[string]time.Time),
				}
				for _, attr := range entry.Attributes {
					name := strings.ToLower(attr.Name)
					record.Attributes[name] = attr.Values
					record.AttributeExpiry[name] = record.ExpiresAt
				}
				key := "ldap:obj:v2:" + ldapcache.DomainForDN(entry.DN) + ":" + strings.ToLower(entry.DN)
				if recordErr := tx.SetJSONWithExpiry(key, record, record.ExpiresAt); recordErr != nil {
					return recordErr
				}
			}
			return nil
		}); updateErr != nil {
			tb.Fatal(updateErr)
		}
	}
	d, err := New(Config{DNSDomain: "example.test", KerberosKeytab: "unused", KerberosPrincipal: "unused", ExternalInfrastructure: true})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(d.lifecycleCancel)
	return d
}

func BenchmarkIdentityCapacity(b *testing.B) {
	for _, count := range []int{1000, 10000, 100000} {
		if !b.Run(strconv.Itoa(count), func(b *testing.B) {
			d := capacityDomain(b, count)
			b.Logf("Go=%s CPUs=%d mixed-domain objects=%d TTL=1h benchmark-only", runtime.Version(), runtime.NumCPU(), count+2)
			info, err := os.Stat(d.idx.store.Dir())
			if err != nil {
				b.Fatal(err)
			}
			operations := []struct {
				name, class, attribute, value string
				want                          error
			}{
				{"name", "user", "sAMAccountName", "user000000", nil},
				{"uid", "user", "uidNumber", "100000", nil},
				{"gid", "group", "gidNumber", "200001", nil},
				{"sid", "user", "objectSid", "S-1-5-21-5-7-6-100000", nil},
				{"negative", "user", "sAMAccountName", "absent", nil},
				{"ambiguous", "user", "sAMAccountName", "collision", ldapattr.ErrAmbiguousMapping},
			}
			for _, operation := range operations {
				for _, cold := range []bool{false, true} {
					state := "warm"
					if cold {
						state = "cold"
					}
					if !b.Run(operation.name+"/"+state, func(b *testing.B) {
						run := func() {
							entry, found, err := d.cachedMappedEntry(operation.class, operation.attribute, operation.value)
							if !errors.Is(err, operation.want) || (operation.name == "negative" && (found || entry != nil)) {
								b.Fatalf("lookup %s: found=%t entry=%v error=%v", operation.name, found, entry, err)
							}
							if operation.want == nil && operation.name != "negative" && (!found || entry == nil) {
								b.Fatal("valid fixture missing")
							}
						}
						run()
						samples := make([]time.Duration, 0, min(b.N, 4096))
						b.ReportAllocs()
						b.ResetTimer()
						for i := 0; i < b.N; i++ {
							if cold {
								ldapcache.InvalidateQueries()
							}
							start := time.Now()
							run()
							if len(samples) < cap(samples) {
								samples = append(samples, time.Since(start))
							}
						}
						b.StopTimer()
						slices.Sort(samples)
						b.ReportMetric(float64(samples[len(samples)/2].Nanoseconds()), "p50-ns")
						b.ReportMetric(float64(samples[(len(samples)*95+99)/100-1].Nanoseconds()), "p95-ns")
						b.ReportMetric(float64(info.Size()), "db-bytes")
						b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "lookups/s")
					}) {
						b.FailNow()
					}
				}
			}
		}) {
			b.FailNow()
		}
	}
}

func BenchmarkIdentityRefresh(b *testing.B) {
	for _, count := range []int{1000, 10000, 100000} {
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			d := capacityDomain(b, count)
			ctx, cancel := context.WithCancel(b.Context())
			done := make(chan struct{})
			var writes atomic.Uint64
			go func() {
				defer close(done)
				ticker := time.NewTicker(20 * time.Millisecond)
				defer ticker.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-ticker.C:
						entry := posixEntry("user000000", "user", "100000", "200000", "S-1-5-21-5-7-6-100000")
						if err := (ldapcache.Writer{}).SaveProjectedEntry("fixture.invalid", entry, []string{"*"}); err != nil {
							b.Error(err)
							return
						}
						writes.Add(1)
					}
				}
			}()
			var refused atomic.Uint64
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					entry, found, err := d.cachedMappedEntry("user", "sAMAccountName", "user000000")
					if errors.Is(err, ldapattr.ErrIdentityChanged) {
						refused.Add(1)
					} else if err != nil || !found || entry.GetAttributeValue("sAMAccountName") != "user000000" {
						b.Errorf("refresh lookup: found=%t entry=%v error=%v", found, entry, err)
					}
				}
			})
			cancel()
			<-done
			b.StopTimer()
			b.ReportMetric(float64(writes.Load()), "refreshes")
			b.ReportMetric(float64(refused.Load()), "fenced")
			b.ReportMetric(float64(b.N)-float64(refused.Load()), "validated")
			b.ReportMetric(float64(writes.Load())/b.Elapsed().Seconds(), "refreshes/s")
		})
	}
}

func BenchmarkIdentityCancellation(b *testing.B) {
	d := capacityDomain(b, 1000)
	ctx, cancel := context.WithCancel(b.Context())
	cancel()
	view := d.WithContext(ctx)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if entry, _, err := view.cachedMappedEntry("user", "sAMAccountName", "user000000"); entry != nil || !errors.Is(err, context.Canceled) {
			b.Fatalf("cancelled lookup: entry=%v error=%v", entry, err)
		}
	}
}
