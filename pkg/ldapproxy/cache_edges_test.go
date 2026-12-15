package ldapproxy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/ldap/v3"
)

func TestCacheAuthoritativeNotFoundIsShortAndScoped(t *testing.T) {
	session := &fixtureSession{dc: "dc1", machine: true, search: func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
		return nil, ldap.NewError(32, errors.New("private-upstream-diagnostic"))
	}}
	b, clock, options := cachingBackend(t, session)
	for range 2 {
		_, err := b.cachedRead(context.Background(), backendQuery(), nil, nil, options)
		code, message := proxyError(err)
		if code != 32 || strings.Contains(message, "private") {
			t.Fatal(err)
		}
	}
	if session.calls.Load() != 1 {
		t.Fatal("not-found result did not negative-cache", session.calls.Load())
	}
	clock.advance(5 * time.Second)
	_, err := b.cachedRead(context.Background(), backendQuery(), nil, nil, options)
	if code, _ := proxyError(err); code != 32 || session.calls.Load() != 2 {
		t.Fatal(err, session.calls.Load())
	}
	options.generation++
	_, err = b.cachedRead(context.Background(), backendQuery(), nil, nil, options)
	if code, _ := proxyError(err); code != 32 || session.calls.Load() != 3 {
		t.Fatal("not-found crossed policy generation", err)
	}
}

func TestCacheExactKeyIncludesFilterProjectionLimitsAndTypes(t *testing.T) {
	session := &fixtureSession{dc: "dc1", machine: true, search: func(_ context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
		entry := &ldap.Entry{DN: "CN=group,DC=example,DC=test"}
		for _, name := range request.Attributes {
			if name == "1.1" {
				continue
			}
			attr := &ldap.EntryAttribute{Name: name}
			if !request.TypesOnly {
				attr.ByteValues = [][]byte{[]byte("group")}
			}
			entry.Attributes = append(entry.Attributes, attr)
		}
		return &ldap.SearchResult{Entries: []*ldap.Entry{entry}}, nil
	}}
	b, _, options := cachingBackend(t, session)
	queries := []Query{backendQuery(), backendQuery(), backendQuery(), backendQuery(), backendQuery(), backendQuery()}
	queries[1].Filter = compiled(t, "(cn=different)")
	queries[2].Attributes = []string{"cn", "samaccountname"}
	queries[3].Size = 2
	queries[4].Time = 3
	queries[5].TypesOnly = true
	for _, q := range queries {
		cacheRead(t, b, q, nil, options)
	}
	if session.calls.Load() != 6 {
		t.Fatal("different exact query shapes merged", session.calls.Load())
	}
	for _, q := range queries {
		cacheRead(t, b, q, nil, options)
	}
	if session.calls.Load() != 6 {
		t.Fatal("unchanged keys missed", session.calls.Load())
	}
}

func TestCacheLastWaiterAndInvalidatedFlightNeverFill(t *testing.T) {
	for _, invalidated := range []bool{false, true} {
		t.Run(fmt.Sprint(invalidated), func(t *testing.T) {
			started, release, joined := make(chan struct{}), make(chan struct{}), make(chan struct{})
			session := &fixtureSession{dc: "dc1", machine: true, search: func(ctx context.Context, _ *ldap.SearchRequest) (*ldap.SearchResult, error) {
				close(started)
				defer close(joined)
				select {
				case <-release:
					return successfulEntry("group"), nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}}
			b, _, options := cachingBackend(t, session)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				read, err := b.cachedRead(ctx, backendQuery(), nil, nil, options)
				if read != nil {
					read.close()
				}
				done <- err
			}()
			<-started
			if invalidated {
				b.InvalidateCache()
				close(release)
			} else {
				cancel()
			}
			if err := <-done; err == nil {
				t.Fatal("invalidated/canceled worker returned success")
			}
			select {
			case <-joined:
			default:
				t.Fatal("worker returned before upstream join")
			}
			if b.CacheSnapshot().Storage.Entries != 0 || b.CacheSnapshot().Flights != 0 || session.releases.Load() != 1 {
				t.Fatal("obsolete lookup filled or leaked", b.CacheSnapshot(), session.releases.Load())
			}
		})
	}
}

func TestCacheCompleteRangesAndNoPartialAbsence(t *testing.T) {
	for _, partial := range []bool{false, true} {
		session := &fixtureSession{dc: "dc1", machine: true, search: func(_ context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
			attribute, value := "member;range=0-0", "CN=alice,DC=example,DC=test"
			if request.Scope == ldap.ScopeBaseObject {
				if partial {
					return nil, ldap.NewError(52, errors.New("range outage"))
				}
				attribute, value = "member;range=1-*", "CN=bob,DC=example,DC=test"
			}
			return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=group,DC=example,DC=test", map[string][]string{attribute: {value}})}}, nil
		}}
		b, _, options := cachingBackend(t, session)
		q := backendQuery()
		q.Attributes = []string{"member"}
		count := 100
		if partial {
			count = 2
		}
		for range count {
			read, err := b.cachedRead(context.Background(), q, nil, nil, options)
			if partial {
				if err == nil || read != nil {
					t.Fatal("partial membership became success")
				}
			} else {
				if err != nil || len(read.result.Entries[0].GetRawAttributeValues("member")) != 2 {
					t.Fatal(read, err)
				}
				read.close()
			}
		}
		if partial && b.CacheSnapshot().Storage.Entries != 0 {
			t.Fatal("range failure entered cache")
		}
		if !partial && (session.calls.Load() != 2 || b.Snapshot().Reads != 1) {
			t.Fatal("range completion or cache re-submitted", session.calls.Load(), b.Snapshot())
		}
	}
}

func TestCacheNegativeReuseIsFiveSecondsAndNeverPrimaryOrNested(t *testing.T) {
	session := &fixtureSession{dc: "dc1", machine: true, search: func(_ context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
		if request.Scope == ldap.ScopeBaseObject {
			return &ldap.SearchResult{}, nil
		}
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=group,DC=example,DC=test", map[string][]string{"cn": {"group"}, "member": {"CN=alice,DC=example,DC=test"}})}}, nil
	}}
	b, clock, options := cachingBackend(t, session)
	source := backendQuery()
	source.Attributes = []string{"cn", "member"}
	cacheRead(t, b, source, nil, options)
	q := backendQuery()
	q.BaseDN, q.Scope, q.Filter = "CN=group,DC=example,DC=test", 0, compiled(t, "(member=CN=bob,DC=example,DC=test)")
	if len(cacheRead(t, b, q, nil, options).result.Entries) != 0 || session.calls.Load() != 1 {
		t.Fatal("complete set did not provide bounded direct absence")
	}
	clock.advance(5 * time.Second)
	cacheRead(t, b, q, nil, options)
	if session.calls.Load() != 2 {
		t.Fatal("negative reuse outlived five-second proof")
	}
	q.Filter = compiled(t, "(memberOf=CN=parent,DC=example,DC=test)")
	cacheRead(t, b, q, nil, options)
	if session.calls.Load() != 3 {
		t.Fatal("unfetched memberOf inferred primary/nested absence")
	}
	q.Filter = compiled(t, "(member:1.2.840.113556.1.4.1941:=CN=alice,DC=example,DC=test)")
	if cacheEligible(q) {
		t.Fatal("nested matching rule evaluated over partial graph")
	}
}

func TestCacheUserSnapshotsNeverEnterPersistentObjectOrIndexes(t *testing.T) {
	stores := new(persist.Owner)
	store, err := stores.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := stores.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	session := &fixtureSession{dc: "dc1", identity: "alice", search: func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
		return successfulEntry("alice"), nil
	}}
	b, _, options := cachingBackend(t)
	b.cacheState = ldapcache.NewState(nil, stores)
	cacheRead(t, b, backendQuery(), &authorization{identity: "alice", sessions: []readSession{session}}, options)
	err = store.IterateCBORPrefix("ldap:", func() any { return &map[string]any{} }, func(string, any) error { return errors.New("authorization-scoped data persisted") })
	if err != nil {
		t.Fatal(err)
	}
	b.cacheState.InvalidateQueries()
}
