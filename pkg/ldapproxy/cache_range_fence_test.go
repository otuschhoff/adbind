package ldapproxy

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/ldap/v3"
)

func TestCacheRangedReadRejectsConcurrentLegacyMetadataObservation(t *testing.T) {
	stores := new(persist.Owner)
	if _, err := stores.Open(filepath.Join(t.TempDir(), "cache.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := stores.Close(); err != nil {
			t.Error(err)
		}
	})
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	session := &fixtureSession{dc: "dc1", machine: true, search: func(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
		attribute, value := "member;range=0-0", "CN=alice,DC=example,DC=test"
		if request.Scope == ldap.ScopeBaseObject {
			if !slices.Equal(request.Attributes, []string{"member;range=1-*"}) {
				return nil, fmt.Errorf("unexpected range projection: %v", request.Attributes)
			}
			select {
			case <-started:
			default:
				close(started)
			}
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			attribute, value = "member;range=1-*", "CN=bob,DC=example,DC=test"
		}
		return &ldap.SearchResult{Entries: []*ldap.Entry{
			ldap.NewEntry("CN=group,DC=example,DC=test", map[string][]string{attribute: {value}}),
		}}, nil
	}}
	backend, _, options := cachingBackend(t, session)
	backend.cacheState = ldapcache.NewState(nil, stores)
	backend.cacheGeneration = func() string { return "unchanged-pool" }
	q := backendQuery()
	q.Attributes = []string{"member"}
	scope, pool, revision, err := backend.cacheScope(options, nil)
	if err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		read *readResult
		err  error
	}
	done := make(chan outcome, 1)
	go func() {
		read, readErr := backend.cachedRead(t.Context(), q, nil, nil, options)
		done <- outcome{read, readErr}
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("second range did not reach the mutation boundary")
	}
	if saveErr := (ldapcache.Writer{State: backend.cacheState}).SaveProjectedEntries("dc1", []*ldap.Entry{
		ldap.NewEntry("CN=metadata,DC=example,DC=test", map[string][]string{"cn": {"metadata"}}),
	}, []string{"cn"}); saveErr != nil {
		t.Fatal(saveErr)
	}
	current, currentPool, currentRevision, err := backend.cacheScope(options, nil)
	if err != nil || pool != currentPool || revision >= currentRevision || scope == current {
		t.Fatalf("legacy observation did not isolate directory invalidation: pool_changed=%t revision=%d->%d scope_changed=%t error=%v",
			pool != currentPool, revision, currentRevision, scope != current, err)
	}
	unblock()
	select {
	case result := <-done:
		if result.read != nil {
			result.read.close()
		}
		code, message := errorResult(result.err)
		if result.read != nil || code != ldap.LDAPResultUnavailable || message != "directory cache generation changed during lookup" {
			t.Fatalf("concurrent metadata observation admitted membership: read=%v error=%v", result.read, result.err)
		}
	case <-time.After(time.Second):
		t.Fatal("invalidated ranged producer did not return")
	}
	waitCache(t, func() bool {
		stats := backend.CacheSnapshot()
		return stats.Flights == 0 && stats.Waiters == 0
	})
	if stats := backend.CacheSnapshot(); stats.Fills != 0 || stats.Storage.Entries != 0 || session.calls.Load() != 2 || session.releases.Load() != 1 {
		t.Fatal("invalidated ranges were cached, replayed or leaked", stats, session.calls.Load(), session.releases.Load())
	}
	read := cacheRead(t, backend, q, nil, options)
	if !slices.EqualFunc(read.result.Entries[0].GetRawAttributeValues("member"),
		[]string{"CN=alice,DC=example,DC=test", "CN=bob,DC=example,DC=test"},
		func(value []byte, expected string) bool { return string(value) == expected }) || session.calls.Load() != 4 {
		t.Fatal("independent stable read did not return complete membership", read.result, session.calls.Load())
	}
}
