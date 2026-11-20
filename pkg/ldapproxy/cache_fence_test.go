package ldapproxy

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
)

func TestCacheInflightInvalidationRejectsStaleResultAndDrains(t *testing.T) {
	for _, directoryUpdate := range []bool{true, false} {
		t.Run(fmt.Sprintf("directory-update-%t", directoryUpdate), func(t *testing.T) {
			started, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			defer unblock()
			var calls atomic.Int32
			session := &fixtureSession{dc: "dc1", machine: true, search: func(ctx context.Context, _ *ldap.SearchRequest) (*ldap.SearchResult, error) {
				if calls.Add(1) == 1 {
					close(started)
					select {
					case <-release:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				return successfulEntry("current"), nil
			}}
			backend, _, options := cachingBackend(t, session)
			var generation atomic.Uint64
			backend.cacheGeneration = func() string { return fmt.Sprint(generation.Load()) }
			type outcome struct {
				read *readResult
				err  error
			}
			done := make(chan outcome, 1)
			go func() {
				read, err := backend.cachedRead(t.Context(), backendQuery(), nil, nil, options)
				done <- outcome{read, err}
			}()
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("cold producer did not reach invalidation boundary")
			}
			if directoryUpdate {
				ldapcache.InvalidateQueries()
			} else {
				generation.Add(1)
			}
			unblock()
			select {
			case result := <-done:
				if result.read != nil {
					result.read.close()
				}
				code, message := errorResult(result.err)
				if result.read != nil || code != ldap.LDAPResultUnavailable || message != "directory cache generation changed during lookup" {
					t.Fatalf("changed authority returned stale data or lost classification: read=%v error=%v code=%d", result.read, result.err, code)
				}
			case <-time.After(time.Second):
				t.Fatal("invalidated producer did not join")
			}
			waitCache(t, func() bool {
				stats := backend.CacheSnapshot()
				return stats.Flights == 0 && stats.Waiters == 0
			})
			if stats := backend.CacheSnapshot(); stats.Fills != 0 || stats.Storage.Entries != 0 {
				t.Fatal("invalidated producer admitted stale cache data", stats)
			}
			read := cacheRead(t, backend, backendQuery(), nil, options)
			value := string(read.result.Entries[0].GetRawAttributeValue("cn"))
			stats := backend.CacheSnapshot()
			if value != "current" || calls.Load() != 2 || stats.Fills != 1 {
				t.Fatalf("fresh lookup did not recover independently: value=%q calls=%d stats=%+v", value, calls.Load(), stats)
			}
		})
	}
}
