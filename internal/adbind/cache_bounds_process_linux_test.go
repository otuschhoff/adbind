//go:build linux

package adbind

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/ldap/v3"
)

func checkLastCacheWaiterCancellation(t *testing.T, f *linuxDirectoryFixture, closeWaiter func() error, result <-chan error) {
	t.Helper()
	if err := closeWaiter(); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err == nil {
		t.Fatal("last canceled waiter reported successful lookup")
	}
	waitLinux(t, func() bool {
		s := f.snapshot(t).LDAP.Cache
		return s.Waiters == 0 && s.Flights == 0
	}, "last waiter producer cancellation and join")
	if f.snapshot(t).LDAP.Cache.Fills != 0 {
		t.Fatal("canceled producer filled cache")
	}
}

func TestLinuxShippedCacheBoundsAndCoalescing(t *testing.T) {
	t.Parallel()
	binary := buildLinuxDaemon(t)
	t.Run("hundred-cold", func(t *testing.T) {
		release := make(chan struct{})
		var once sync.Once
		unblock := func() { once.Do(func() { close(release) }) }
		peer := &linuxCachePeer{}
		f := startLinuxDirectoryFixture(t, binary, linuxCachePolicy, "", func(request *ber.Packet, identity string) []byte {
			if request.Children[1].Tag == ldap.ApplicationSearchRequest && request.Children[1].Children[0].Value == "cn=CacheCold,dc=example,dc=test" {
				<-release
			}
			return peer.reply(request, identity)
		})
		t.Cleanup(unblock)
		clients := make([]*ldap.Conn, 100)
		for i := range clients {
			clients[i] = f.dial(t)
		}
		results := make(chan error, len(clients))
		for _, client := range clients {
			go func() {
				result, err := client.Search(cacheExecutableQuery("cn=CacheCold,dc=example,dc=test", "(objectClass=*)", "cn"))
				if err == nil && len(result.Entries) != 1 {
					err = fmt.Errorf("cold query did not return one complete entry")
				}
				results <- err
			}()
		}
		waitLinux(t, func() bool { return f.snapshot(t).LDAP.Cache.Waiters == 100 }, "100 admitted actual-daemon cold waiters")
		if s := f.snapshot(t).LDAP; s.Reads.Reads != 1 || s.Cache.Flights != 1 {
			t.Fatal("100 cold callers did not share one logical producer", s)
		}
		unblock()
		for range clients {
			if err := <-results; err != nil {
				t.Fatal(err)
			}
		}
		for range 100 {
			if _, err := clients[0].Search(cacheExecutableQuery("cn=CacheCold,dc=example,dc=test", "(objectClass=*)", "cn")); err != nil {
				t.Fatal(err)
			}
		}
		if s := f.snapshot(t).LDAP; peer.calls("cn=CacheCold,dc=example,dc=test") != 1 ||
			s.Reads.Reads != 1 || s.Cache.Shared != 100 || s.Cache.Hits != 100 || s.Cache.Fills != 1 || s.Cache.Flights != 0 || s.Cache.Waiters != 0 {
			t.Fatal("cold/warm actual daemon accounting did not match exact contract", s)
		}
		for _, client := range clients {
			if err := client.Close(); err != nil {
				t.Fatal(err)
			}
		}
		f.process.stop(t, syscall.SIGTERM)
		waitLinux(t, func() bool { return f.upstream.Active.Load() == 0 }, "100-client protected channel drain")
	})
	for _, last := range []bool{false, true} {
		t.Run(fmt.Sprintf("cancel-last-%t", last), func(t *testing.T) {
			release := make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			peer := &linuxCachePeer{}
			base := "cn=CacheCancel,dc=example,dc=test"
			f := startLinuxDirectoryFixture(t, binary, linuxCachePolicy, "", func(request *ber.Packet, identity string) []byte {
				if request.Children[1].Tag == ldap.ApplicationSearchRequest && request.Children[1].Children[0].Value == base {
					<-release
				}
				return peer.reply(request, identity)
			})
			t.Cleanup(unblock)
			first, second := f.dial(t), f.dial(t)
			firstResult, secondResult := make(chan error, 1), make(chan error, 1)
			go func() {
				_, err := first.Search(cacheExecutableQuery(base, "(objectClass=*)", "cn"))
				firstResult <- err
			}()
			go func() {
				_, err := second.Search(cacheExecutableQuery(base, "(objectClass=*)", "cn"))
				secondResult <- err
			}()
			waitLinux(t, func() bool { return f.snapshot(t).LDAP.Cache.Waiters == 2 }, "two blocked actual-daemon waiters")
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}
			if err := <-firstResult; err == nil {
				t.Fatal("closed waiter reported successful lookup")
			}
			waitLinux(t, func() bool { return f.snapshot(t).LDAP.Cache.Waiters == 1 }, "surviving waiter ownership")
			if last {
				checkLastCacheWaiterCancellation(t, f, second.Close, secondResult)
				unblock()
			} else {
				unblock()
				if err := <-secondResult; err != nil {
					t.Fatal("one waiter canceled a surviving lookup", err)
				}

				if s := f.snapshot(t).LDAP.Cache; s.Fills != 1 || s.Flights != 0 || s.Waiters != 0 {
					t.Fatal("surviving producer did not complete and join", s)
				}
			}
			f.process.stop(t, syscall.SIGTERM)
			waitLinux(t, func() bool { return f.upstream.Active.Load() == 0 }, "canceled flight protected channel drain")
		})
	}
	t.Run("shutdown-flight", func(t *testing.T) {
		release := make(chan struct{})
		var once sync.Once
		unblock := func() { once.Do(func() { close(release) }) }
		peer := &linuxCachePeer{}
		base := "cn=CacheShutdown,dc=example,dc=test"
		f := startLinuxDirectoryFixture(t, binary, linuxCachePolicy, "", func(request *ber.Packet, identity string) []byte {
			if request.Children[1].Tag == ldap.ApplicationSearchRequest && request.Children[1].Children[0].Value == base {
				<-release
			}
			return peer.reply(request, identity)
		})
		t.Cleanup(unblock)
		client := f.dial(t)
		result := make(chan error, 1)
		go func() {
			_, err := client.Search(cacheExecutableQuery(base, "(objectClass=*)", "cn"))
			result <- err
		}()
		waitLinux(t, func() bool {
			s := f.snapshot(t).LDAP.Cache
			return s.Flights == 1 && s.Waiters == 1
		}, "blocked producer at shutdown")
		f.process.stop(t, syscall.SIGTERM)
		if err := <-result; err == nil {
			t.Fatal("shutdown returned a successful incomplete query")
		}
		unblock()
		waitLinux(t, func() bool { return f.upstream.Active.Load() == 0 }, "shutdown canceled protected producer channel")
	})
	for _, limit := range []struct {
		name, config string
		maxEntries   int
		maxBytes     int
	}{
		{"entries", "{ldap_max_entries: 4, ldap_max_bytes: 65536, ldap_max_record_bytes: 4096}", 4, 65536},
		{"bytes", "{ldap_max_entries: 1000, ldap_max_bytes: 4096, ldap_max_record_bytes: 4096}", 1000, 4096},
	} {
		t.Run(limit.name, func(t *testing.T) {
			peer := &linuxCachePeer{}
			f := startLinuxDirectoryFixture(t, binary, linuxCachePolicy, limit.config, peer.reply)
			client := f.dial(t)
			if _, err := client.Search(cacheExecutableQuery("cn=CacheBoundWarm,dc=example,dc=test", "(objectClass=*)", "cn", "objectClass")); err != nil {
				t.Fatal(err)
			}
			fdPath := filepath.Join("/proc", fmt.Sprint(f.process.cmd.Process.Pid), "fd")
			baseline, err := os.ReadDir(fdPath)
			if err != nil {
				t.Fatal(err)
			}
			for round := range 4 {
				for i := range 20 {
					base := fmt.Sprintf("cn=CacheBound%d-%d,dc=example,dc=test", round, i)
					if _, clientSearchErr := client.Search(cacheExecutableQuery(base, "(objectClass=*)", "cn", "objectClass")); clientSearchErr != nil {
						t.Fatal(clientSearchErr)
					}
					storage := f.snapshot(t).LDAP.Cache.Storage
					if storage.Entries > limit.maxEntries || storage.Bytes > limit.maxBytes {
						t.Fatal("charged cache allocation exceeded configured cap", storage)
					}
				}
				current, readDirErr := os.ReadDir(fdPath)
				if readDirErr != nil || len(current) > len(baseline) {
					t.Fatal("completed bounded cache cycle accumulated descriptors", round, len(baseline), len(current), readDirErr)
				}
			}
			if storage := f.snapshot(t).LDAP.Cache.Storage; storage.Evictions == 0 || storage.Entries == 0 {
				t.Fatal("configured cap did not evict charged query/index records", storage)
			}
			after, err := os.ReadDir(fdPath)
			if err != nil || len(after) > len(baseline) {
				t.Fatal("repeated bounded cache cycles accumulated descriptors", len(baseline), len(after), err)
			}
			f.process.stop(t, syscall.SIGTERM)
			waitLinux(t, func() bool { return f.upstream.Active.Load() == 0 }, "bounded cache channel drain")
		})
	}
	t.Run("record-and-disabled", func(t *testing.T) {
		peer := &linuxCachePeer{}
		release := make(chan struct{})
		var once sync.Once
		unblock := func() { once.Do(func() { close(release) }) }
		f := startLinuxDirectoryFixture(t, binary, linuxCachePolicy,
			"{ldap_max_entries: 100, ldap_max_bytes: 4096, ldap_max_record_bytes: 1024}",
			func(request *ber.Packet, identity string) []byte {
				if request.Children[1].Tag == ldap.ApplicationSearchRequest && request.Children[1].Children[0].Value == "cn=CacheDisabledCold,dc=example,dc=test" {
					<-release
				}
				if request.Children[1].Tag == ldap.ApplicationSearchRequest && request.Children[1].Children[0].Value == "cn=CacheHuge,dc=example,dc=test" {
					peer.reply(request, identity)
					return ldaptest.Search(request, ldap.NewEntry("cn=CacheHuge,dc=example,dc=test", map[string][]string{"cn": {strings.Repeat("x", 2048)}}))
				}
				return peer.reply(request, identity)
			})
		t.Cleanup(unblock)
		client := f.dial(t)
		for range 2 {
			reply, err := client.Search(cacheExecutableQuery("cn=CacheHuge,dc=example,dc=test", "(objectClass=*)", "cn"))
			if err != nil || len(reply.Entries) != 1 || len(reply.Entries[0].GetAttributeValue("cn")) != 2048 {
				t.Fatal("oversized record was not returned intact without caching", err)
			}
		}
		if s := f.snapshot(t).LDAP.Cache; peer.calls("cn=CacheHuge,dc=example,dc=test") != 2 || s.Storage.Rejected != 2 || s.Storage.Entries != 0 {
			t.Fatal("record cap admitted oversized result/index data", s)
		}
		f.replace(t, "cache_enabled: true", "cache_enabled: false")
		clients := make([]*ldap.Conn, 2)
		for i := range clients {
			clients[i] = f.dial(t)
		}
		for range 100 {
			if _, err := clients[0].Search(cacheExecutableQuery("cn=CacheDisabled,dc=example,dc=test", "(objectClass=*)", "cn")); err != nil {
				t.Fatal(err)
			}
		}
		if s := f.snapshot(t).LDAP.Cache; s.Shared != 0 || s.Fills != 0 || s.Storage.Entries != 0 ||
			peer.calls("cn=CacheDisabled,dc=example,dc=test") != 100 {
			t.Fatal("disabled cache stored/coalesced queries", s)
		}
		result := make(chan error, 1)
		go func() {
			_, err := clients[0].Search(cacheExecutableQuery("cn=CacheDisabledCold,dc=example,dc=test", "(objectClass=*)", "cn"))
			result <- err
		}()
		waitLinux(t, func() bool { return f.snapshot(t).LDAP.Reads.Reads == 101 }, "disabled cold producer")
		second := make(chan error, 1)
		go func() {
			_, err := clients[1].Search(cacheExecutableQuery("cn=CacheDisabledCold,dc=example,dc=test", "(objectClass=*)", "cn"))
			second <- err
		}()
		waitLinux(t, func() bool { return f.snapshot(t).LDAP.Reads.Reads == 102 }, "two independent disabled-cache producers")
		unblock()
		if err := <-result; err != nil {
			t.Fatal(err)
		}
		if err := <-second; err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultBusy) {
			t.Fatal("independent disabled-cache read failed outside explicit upstream admission", err)
		}
		if s := f.snapshot(t).LDAP.Cache; s.Flights != 0 || s.Waiters != 0 || s.Shared != 0 || s.Fills != 0 || s.Storage.Entries != 0 {
			t.Fatal("disabled cache coalesced blocked concurrent callers", s)
		}
		f.process.stop(t, syscall.SIGTERM)
	})
}
