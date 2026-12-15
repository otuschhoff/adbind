package ldapproxy

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/ldap/v3"
)

func TestWireCacheHundredColdAndWarmRequestsWithAdmission(t *testing.T) {
	release := make(chan struct{})
	session := &fixtureSession{dc: "dc1", machine: true, search: func(ctx context.Context, _ *ldap.SearchRequest) (*ldap.SearchResult, error) {
		select {
		case <-release:
			return successfulEntry("group"), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
	b, _, options := cachingBackend(t, session)
	server := prepare(t, "127.0.0.1", true)
	server.backend, server.cacheOptions = b, options
	server.limits.MaxConnections, server.limits.MaxWorkers, server.limits.MaxBytes = 128, 256, 512<<20
	server.limits.RequestTimeout = 3 * time.Second
	address := fixture(t, server)
	clients := make([]*ldap.Conn, 100)
	for i := range clients {
		clients[i] = dial(t, address)
		clients[i].SetTimeout(3 * time.Second)
	}
	var wg sync.WaitGroup
	failures := make(chan error, 100)
	for _, client := range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			request := search("DC=example,DC=test", "(cn=*)", "cn")
			request.TimeLimit = 3
			result, err := client.Search(request)
			if err == nil && (len(result.Entries) != 1 || result.Entries[0].GetAttributeValue("cn") != "group") {
				err = fmt.Errorf("incorrect cached wire result")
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
	for range 100 {
		request := search("DC=example,DC=test", "(cn=*)", "cn")
		request.TimeLimit = 3
		if _, err := clients[0].Search(request); err != nil {
			t.Fatal(err)
		}
	}
	if session.calls.Load() != 1 || b.Snapshot().Reads != 1 || b.CacheSnapshot().Hits < 100 {
		t.Fatal("wire requests did not coalesce/cache", session.calls.Load(), b.Snapshot(), b.CacheSnapshot())
	}
}

func TestProtectedUserCacheHundredReadsDoNotSubmitPasswordsAgain(t *testing.T) {
	var binds, machine atomic.Int32
	first := protectedSessionFixture(t, "dc1", true, &binds)
	second := protectedSessionFixture(t, "dc2", false, &binds)
	b, _, options := cachingBackend(t)
	b.machine = func() ([]readSession, error) { machine.Add(1); return nil, errors.New("unexpected machine fallback") }
	server := prepare(t, "127.0.0.1", true)
	server.backend, server.cacheOptions = b, options
	client := dial(t, fixtureAuthorized(t, server, &authorization{identity: "user-one", sessions: []readSession{first, second}}))
	for range 100 {
		result, err := client.Search(search("DC=example,DC=test", "(cn=*)", "cn"))
		if err != nil || len(result.Entries) != 1 || result.Entries[0].GetAttributeValue("cn") != "visible" {
			t.Fatal(result, err)
		}
	}
	if binds.Load() != 2 || machine.Load() != 0 || b.Snapshot().Reads != 1 || b.Snapshot().Attempts != 2 || b.CacheSnapshot().Hits != 99 {
		t.Fatal("cached user reads submitted credentials or acquired machine rights", binds.Load(), machine.Load(), b.Snapshot(), b.CacheSnapshot())
	}
	assertCode(t, client.Bind("other@example.test", "fixture-only-password"), 52)
	if _, err := client.Search(search("DC=example,DC=test", "(cn=*)", "cn")); err == nil {
		t.Fatal("failed rebind retained cache privileges")
	}
	if b.CacheSnapshot().Storage.Entries != 0 {
		t.Fatal("failed rebind retained user-scoped snapshots")
	}
}

func TestWireCachePagingAlwaysUsesOwningSessionAndBypass(t *testing.T) {
	session := &fixtureSession{dc: "dc1", machine: true, search: func(_ context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
		result := successfulEntry("group")
		if len(request.Controls) != 0 {
			result.Controls = []ldap.Control{ldap.NewControlPaging(1)}
		}
		return result, nil
	}}
	b, _, options := cachingBackend(t, session)
	server := prepare(t, "127.0.0.1", true)
	server.backend, server.cacheOptions = b, options
	client := dial(t, fixture(t, server))
	for range 2 {
		request := search("DC=example,DC=test", "(cn=*)", "cn")
		request.Controls = []ldap.Control{ldap.NewControlPaging(1)}
		result, err := client.Search(request)
		if err != nil || len(result.Controls) != 1 {
			t.Fatal(result, err)
		}
	}
	if session.calls.Load() != 2 || b.CacheSnapshot().Storage.Entries != 0 {
		t.Fatal("page/cookie response entered general cache")
	}
	bypass := prepare(t, "127.0.0.1", true)
	options.enabled = false
	bypass.backend, bypass.cacheOptions = b, options
	fresh := dial(t, fixture(t, bypass))
	for range 2 {
		if _, err := fresh.Search(search("DC=example,DC=test", "(cn=*)", "cn")); err != nil {
			t.Fatal(err)
		}
	}
	if session.calls.Load() != 4 {
		t.Fatal("fresh-authorization bypass coalesced reads")
	}
}
