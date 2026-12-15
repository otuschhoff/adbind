package ldapproxy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/ldap/v3"
)

type cacheClock struct{ nanos atomic.Int64 }

func (c *cacheClock) now() time.Time                 { return time.Unix(0, c.nanos.Load()) }
func (c *cacheClock) advance(duration time.Duration) { c.nanos.Add(int64(duration)) }

func cachingBackend(t *testing.T, sessions ...readSession) (*Backend, *cacheClock, cacheOptions) {
	t.Helper()
	b := backendFixture(sessions...)
	b.cacheState = ldapcache.NewState(nil, nil)
	clock := &cacheClock{}
	clock.nanos.Store(time.Now().UnixNano())
	if err := b.configureCache(ldapcache.Policy{}, clock.now); err != nil {
		t.Fatal(err)
	}
	return b, clock, cacheOptions{enabled: true, negativeTTL: 5 * time.Second, generation: 1}
}

func cacheRead(t *testing.T, b *Backend, q Query, user *authorization, options cacheOptions) *readResult {
	t.Helper()
	read, err := b.cachedRead(context.Background(), q, user, nil, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(read.close)
	return read
}

func waitCache(t *testing.T, predicate func() bool) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for !predicate() {
		if time.Now().After(deadline) {
			t.Fatal("cache synchronization timed out")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestCacheHundredSequentialAndConcurrentSearches(t *testing.T) {
	for _, concurrent := range []bool{false, true} {
		t.Run(fmt.Sprint(concurrent), func(t *testing.T) {
			release := make(chan struct{})
			var searches atomic.Int32
			session := &fixtureSession{dc: "dc1", machine: true, search: func(ctx context.Context, _ *ldap.SearchRequest) (*ldap.SearchResult, error) {
				searches.Add(1)
				if concurrent {
					select {
					case <-release:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				return successfulEntry("group"), nil
			}}
			b, _, options := cachingBackend(t, session)
			var wg sync.WaitGroup
			errors := make(chan error, 100)
			for range 100 {
				run := func() {
					read, err := b.cachedRead(context.Background(), backendQuery(), nil, nil, options)
					if err == nil {
						if len(read.result.Entries) != 1 {
							err = fmt.Errorf("wrong result shape")
						}
						read.close()
					}
					errors <- err
				}
				if concurrent {
					wg.Add(1)
					go func() { defer wg.Done(); run() }()
				} else {
					run()
				}
			}
			if concurrent {
				waitCache(t, func() bool { return b.CacheSnapshot().Misses == 100 })
				close(release)
				wg.Wait()
			}
			for range 100 {
				if err := <-errors; err != nil {
					t.Fatal(err)
				}
			}
			if searches.Load() != 1 || b.Snapshot().Reads != 1 || b.Snapshot().Attempts != 1 {
				t.Fatal("requests were not one logical bounded read", searches.Load(), b.Snapshot())
			}
			if !concurrent && b.CacheSnapshot().Hits != 99 {
				t.Fatal("warm queries did not hit", b.CacheSnapshot())
			}
		})
	}
}

func TestColdCacheSingleflightRetainsOnlyTwoHedgedAttempts(t *testing.T) {
	first := &fixtureSession{dc: "dc1", machine: true, search: func(ctx context.Context, _ *ldap.SearchRequest) (*ldap.SearchResult, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	release := make(chan struct{})
	second := &fixtureSession{dc: "dc2", machine: true, search: func(ctx context.Context, _ *ldap.SearchRequest) (*ldap.SearchResult, error) {
		select {
		case <-release:
			return successfulEntry("winner"), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
	b, _, options := cachingBackend(t, first, second)
	var wg sync.WaitGroup
	failures := make(chan error, 100)
	for range 100 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			read, err := b.cachedRead(context.Background(), backendQuery(), nil, nil, options)
			if err == nil {
				read.close()
			}
			failures <- err
		}()
	}
	waitCache(t, func() bool { return b.CacheSnapshot().Misses == 100 })
	close(release)
	wg.Wait()
	for range 100 {
		if err := <-failures; err != nil {
			t.Fatal(err)
		}
	}
	if b.Snapshot().Reads != 1 || b.Snapshot().Attempts != 2 || b.Snapshot().Hedges != 1 {
		t.Fatal("singleflight confused logical reads with hedged attempts", b.Snapshot())
	}
}

func TestCacheWaiterCancellationDoesNotCancelSurvivor(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	session := &fixtureSession{dc: "dc1", machine: true, search: func(ctx context.Context, _ *ldap.SearchRequest) (*ldap.SearchResult, error) {
		close(started)
		select {
		case <-release:
			return successfulEntry("group"), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
	b, _, options := cachingBackend(t, session)
	ctx, cancel := context.WithCancel(context.Background())
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { _, err := b.cachedRead(ctx, backendQuery(), nil, nil, options); first <- err }()
	<-started
	go func() {
		read, err := b.cachedRead(context.Background(), backendQuery(), nil, nil, options)
		if read != nil {
			read.close()
		}
		second <- err
	}()
	waitCache(t, func() bool { return b.CacheSnapshot().Waiters == 2 })
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	close(release)
	if err := <-second; err != nil {
		t.Fatal("survivor was canceled", err)
	}
	if session.calls.Load() != 1 || b.Snapshot().Reads != 1 {
		t.Fatal(b.Snapshot())
	}
}

func TestCacheTTLNegativeZeroAndOutageNeverExtendFreshness(t *testing.T) {
	var empty, outage atomic.Bool
	session := &fixtureSession{dc: "dc1", machine: true, search: func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
		if outage.Load() {
			return nil, ldap.NewError(ldap.LDAPResultUnavailable, errors.New("offline"))
		}
		if empty.Load() {
			return &ldap.SearchResult{}, nil
		}
		return successfulEntry("group"), nil
	}}
	b, clock, options := cachingBackend(t, session)
	q := backendQuery()
	cacheRead(t, b, q, nil, options)
	for range 100 {
		clock.advance(time.Second)
		cacheRead(t, b, q, nil, options)
	}
	if session.calls.Load() != 1 {
		t.Fatal("hits submitted reads")
	}
	clock.advance(200 * time.Second)
	outage.Store(true)
	if _, err := b.cachedRead(context.Background(), q, nil, nil, options); err == nil {
		t.Fatal("expired membership authorized during outage")
	}
	outage.Store(false)
	empty.Store(true)
	b.InvalidateCache()
	cacheRead(t, b, q, nil, options)
	clock.advance(4 * time.Second)
	cacheRead(t, b, q, nil, options)
	negativeCalls := session.calls.Load()
	clock.advance(time.Second)
	cacheRead(t, b, q, nil, options)
	if session.calls.Load() != negativeCalls+1 {
		t.Fatal("negative TTL exceeded five seconds")
	}
	b.InvalidateCache()
	options.negativeTTL = 0
	before := session.calls.Load()
	for range 2 {
		cacheRead(t, b, q, nil, options)
	}
	if session.calls.Load() != before+2 {
		t.Fatal("zero negative TTL cached absence")
	}
}

func TestCacheAuthorizationGenerationBypassAndCloning(t *testing.T) {
	var generation atomic.Int64
	machine := &fixtureSession{dc: "dc1", machine: true, search: func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
		return successfulEntry("machine"), nil
	}}
	userSession := &fixtureSession{dc: "dc1", identity: "alice", search: func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
		return successfulEntry("alice"), nil
	}}
	b, _, options := cachingBackend(t, machine)
	b.cacheGeneration = func() string { return fmt.Sprint(generation.Load()) }
	q := backendQuery()
	first := cacheRead(t, b, q, nil, options)
	first.result.Entries[0].Attributes[0].ByteValues[0][0] = 'X'
	second := cacheRead(t, b, q, nil, options)
	if string(second.result.Entries[0].GetRawAttributeValue("cn")) != "machine" {
		t.Fatal("caller mutated retained cache data")
	}
	user := &authorization{identity: "alice", sessions: []readSession{userSession}}
	result := cacheRead(t, b, q, user, options)
	if string(result.result.Entries[0].GetRawAttributeValue("cn")) != "alice" || userSession.calls.Load() != 1 {
		t.Fatal("machine result leaked to user")
	}
	cacheRead(t, b, q, user, options)
	otherContext := &authorization{identity: "alice", sessions: []readSession{userSession}}
	cacheRead(t, b, q, otherContext, options)
	if userSession.calls.Load() != 2 {
		t.Fatal("authentication context generation was ignored")
	}
	userSession.stale.Store(true)
	if _, err := b.cachedRead(context.Background(), q, user, nil, options); err == nil {
		t.Fatal("stale user session used cache")
	}
	generation.Add(1)
	cacheRead(t, b, q, nil, options)
	options.generation++
	cacheRead(t, b, q, nil, options)
	b.cacheState.InvalidateQueries()
	cacheRead(t, b, q, nil, options)
	before := machine.calls.Load()
	options.enabled = false
	for range 2 {
		cacheRead(t, b, q, nil, options)
	}
	if machine.calls.Load() != before+2 {
		t.Fatal("configuration bypass used cache or flights")
	}
}

func compiled(t *testing.T, filter string) []byte {
	t.Helper()
	packet, err := ldap.CompileFilter(filter)
	if err != nil {
		t.Fatal(err)
	}
	return packet.Bytes()
}

func TestCacheProjectionsDirectMembershipAndPrimaryGroupBoundary(t *testing.T) {
	groupDN := "CN=group,DC=example,DC=test"
	alice := "CN=alice,DC=example,DC=test"
	session := &fixtureSession{dc: "dc1", machine: true, search: func(_ context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
		attrs := map[string][]string{"cn": {"group"}, "member": {alice}}
		if slices.Contains(request.Attributes, "primarygroupid") {
			attrs = map[string][]string{"primarygroupid": {"513"}}
		}
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry(groupDN, attrs)}}, nil
	}}
	b, clock, options := cachingBackend(t, session)
	source := backendQuery()
	source.Attributes = []string{"cn", "member"}
	cacheRead(t, b, source, nil, options)
	base := backendQuery()
	base.BaseDN, base.Scope, base.Filter = groupDN, 0, compiled(t, "(objectClass=*)")
	selected := cacheRead(t, b, base, nil, options)
	if len(selected.result.Entries[0].Attributes) != 1 || session.calls.Load() != 1 {
		t.Fatal("DN projection broadened or re-read")
	}
	base.Filter = compiled(t, "(member="+alice+")")
	if len(cacheRead(t, b, base, nil, options).result.Entries) != 1 {
		t.Fatal("complete direct member set lost positive")
	}
	base.Filter = compiled(t, "(member=CN=bob,DC=example,DC=test)")
	if len(cacheRead(t, b, base, nil, options).result.Entries) != 0 || session.calls.Load() != 1 {
		t.Fatal("complete direct member set did not prove exact LDAP absence")
	}
	// A requested but unfetched relationship/primary-group dependency is a miss.
	base.Filter, base.Attributes = compiled(t, "(primaryGroupID=513)"), []string{"primarygroupid"}
	cacheRead(t, b, base, nil, options)
	if session.calls.Load() != 2 {
		t.Fatal("memberOf/member implied primary-group membership")
	}
	clock.advance(300 * time.Second)
	if b.CacheSnapshot().Storage.Entries != 0 {
		t.Fatal("derived membership extended source TTL")
	}
}

func TestCacheErrorRangePagingAndVolatileEligibility(t *testing.T) {
	for _, code := range []uint16{3, 4, 11, 12, 50, 51, 52} {
		session := &fixtureSession{dc: "dc1", machine: true, search: func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
			return successfulEntry("partial"), ldap.NewError(code, errors.New("not cacheable"))
		}}
		b, _, options := cachingBackend(t, session)
		for range 2 {
			if _, err := b.cachedRead(context.Background(), backendQuery(), nil, nil, options); err == nil {
				t.Fatal(code)
			}
		}
		if session.calls.Load() != 2 || b.CacheSnapshot().Storage.Entries != 0 {
			t.Fatal("failure or partial response cached", code)
		}
	}
	for _, request := range []Query{
		{BaseDN: "DC=example,DC=test", Page: &PageRequest{Size: 1}},
		{BaseDN: "DC=example,DC=test", Attributes: []string{"member;range=0-*"}},
		{BaseDN: "DC=example,DC=test", Attributes: []string{"tokenGroups"}},
		{BaseDN: "DC=example,DC=test", Attributes: []string{"cn"}, Filter: compiled(t, "(uSNChanged=10)")},
	} {
		if cacheEligible(request) {
			t.Fatal("stateful/partial/volatile request cacheable", request)
		}
	}
	q := backendQuery()
	q.Filter = ber.NewString(ber.ClassContext, ber.TypePrimitive, 7, "cn", "present").Bytes()
	if !cacheEligible(q) {
		t.Fatal("valid exact query was excluded")
	}
}
