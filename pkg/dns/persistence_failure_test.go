package dns

import (
	"net"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	core "github.com/otuschhoff/adbind/internal/dnsowner"
	"github.com/otuschhoff/adbind/pkg/persist"
)

func persistenceFailures(health *persist.HealthTracker, area, operation string) uint64 {
	var count uint64
	for _, failure := range health.Snapshot(true).Failures {
		if failure.Area == area && failure.Operation == operation {
			count += failure.Failures
		}
	}
	return count
}

func assertPersistenceFailure(t *testing.T, health *persist.HealthTracker, area, operation string, action func()) {
	t.Helper()
	before := persistenceFailures(health, area, operation)
	action()
	if after := persistenceFailures(health, area, operation); after != before+1 {
		t.Fatalf("%s/%s failures=%d, want %d", area, operation, after, before+1)
	}
}

func TestClosedPersistenceKeepsDNSMemoryUsable(t *testing.T) {
	health := new(persist.HealthTracker)
	store, err := persist.Open(nil, t.TempDir(), persist.WithHealth(health))
	if err != nil {
		t.Fatal(err)
	}
	if closeErr := store.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	assertPersistenceFailure(t, health, "dns_srv", "hydrate", func() {
		cache := NewPersistentCache(nil, store, time.Minute, false)
		assertPersistenceFailure(t, health, "dns_srv", "write", func() {
			cache.Set("private-key", []*net.SRV{{Target: "dc.example.test.", Port: 389}}, time.Minute)
		})

		if records, negative, expired := cache.Get("private-key"); len(records) != 1 || negative || expired {
			t.Fatal("failed write damaged valid SRV memory")
		}
		assertPersistenceFailure(t, health, "dns_srv", "delete", func() { cache.Remove("private-key") })
		if records, negative, _ := cache.Get("private-key"); len(records) != 0 || negative {
			t.Fatal("failed delete retained SRV memory")
		}
		assertPersistenceFailure(t, health, "dns_srv", "write", func() { cache.SetNegative("negative", time.Minute) })
		if _, negative, expired := cache.Get("negative"); !negative || expired {
			t.Fatal("failed write damaged negative SRV memory")
		}
		assertPersistenceFailure(t, health, "dns_srv", "clear", cache.Clear)
		if records, negative, _ := cache.Get("negative"); len(records) != 0 || negative {
			t.Fatal("failed clear retained SRV memory")
		}
	})

	assertPersistenceFailure(t, health, "dns_host", "hydrate", func() {
		cache := NewPersistentHostCache(nil, store, time.Minute, false)
		assertPersistenceFailure(t, health, "dns_host", "write", func() { cache.Set("private-key", []string{"192.0.2.1"}, time.Minute) })
		if addresses, negative, expired := cache.Get("private-key"); len(addresses) != 1 || negative || expired {
			t.Fatal("failed write damaged valid host memory")
		}
		assertPersistenceFailure(t, health, "dns_host", "delete", func() { cache.Remove("private-key") })
		if addresses, negative, _ := cache.Get("private-key"); len(addresses) != 0 || negative {
			t.Fatal("failed delete retained host memory")
		}
		assertPersistenceFailure(t, health, "dns_host", "write", func() { cache.SetNegative("negative", time.Minute) })
		if _, negative, expired := cache.Get("negative"); !negative || expired {
			t.Fatal("failed write damaged negative host memory")
		}
		assertPersistenceFailure(t, health, "dns_host", "clear", cache.Clear)
		if addresses, negative, _ := cache.Get("negative"); len(addresses) != 0 || negative {
			t.Fatal("failed clear retained host memory")
		}
	})
}

func TestFailedWireInvalidationCannotResurrectAfterDiskRecovery(t *testing.T) {
	dir := t.TempDir()
	health := new(persist.HealthTracker)
	store, err := persist.Open(nil, dir, persist.WithHealth(health))
	if err != nil {
		t.Fatal(err)
	}
	cache := newWireCache(store, CacheLimits{})
	name := dnsmessage.MustNewName("example.test.")
	key := core.Key(name.String(), dnsmessage.TypeA)
	message := &dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
		}},
	}
	cache.put(key, message, time.Minute)
	if closeErr := store.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	assertPersistenceFailure(t, health, "dns_wire", "delete", func() { cache.removeName(name.String()) })
	recovered, err := persist.Open(nil, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := recovered.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	}()
	var stale wireEntry
	if found, err := recovered.GetCBOR(wirePrefix+key, &stale); err != nil || !found {
		t.Fatal("test did not retain stale disk answer after failed deletion", err)
	}
	cache.store = recovered
	if _, found := cache.get(key); found {
		t.Fatal("disk recovery resurrected the invalidated answer")
	}
	cache.put(key, message, time.Minute)
	if _, found := cache.get(key); !found {
		t.Fatal("degraded disk state disabled valid new memory answers")
	}
}

func TestWireCorruptDiskReadIsObservable(t *testing.T) {
	health := new(persist.HealthTracker)
	store, err := persist.Open(nil, t.TempDir(), persist.WithHealth(health))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	}()
	key := core.Key("example.test", dnsmessage.TypeA)
	for _, value := range []any{"invalid record shape", wireEntry{Version: 1, Packet: []byte{1}, StoredAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute)}} {
		if err := store.SetCBOR(wirePrefix+key, value); err != nil {
			t.Fatal(err)
		}
		assertPersistenceFailure(t, health, "dns_wire", "read", func() {
			if _, found := newWireCache(store, CacheLimits{}).get(key); found {
				t.Fatal("invalid persisted packet became an answer")
			}
		})

	}
}

func TestCorruptDNSHydrationIsObservable(t *testing.T) {
	health := new(persist.HealthTracker)
	store, err := persist.Open(nil, t.TempDir(), persist.WithHealth(health))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	}()
	for _, prefix := range []string{dnsSRVPrefix, dnsHostPrefix} {
		if err := store.SetCBOR(prefix+"private-key", "wrong shape"); err != nil {
			t.Fatal(err)
		}
	}
	assertPersistenceFailure(t, health, "dns_srv", "hydrate", func() { NewPersistentCache(nil, store, time.Minute, false) })
	assertPersistenceFailure(t, health, "dns_host", "hydrate", func() { NewPersistentHostCache(nil, store, time.Minute, false) })
}

func TestWirePersistenceFailureKeepsMemoryAndReportsMiss(t *testing.T) {
	health := new(persist.HealthTracker)
	store, err := persist.Open(nil, t.TempDir(), persist.WithHealth(health))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	cache := newWireCache(store, CacheLimits{})
	name := dnsmessage.MustNewName("example.test.")
	key := core.Key(name.String(), dnsmessage.TypeA)
	message := &dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
		}},
	}
	assertPersistenceFailure(t, health, "dns_wire", "write", func() { cache.put(key, message, time.Minute) })
	if got, found := cache.get(key); !found || got == nil {
		t.Fatal("failed durability write discarded valid wire memory")
	}
	assertPersistenceFailure(t, health, "dns_wire", "delete", func() { cache.removeName(name.String()) })
	if _, found := cache.get(key); found {
		t.Fatal("failed invalidation resurrected a removed answer")
	}
	cold := newWireCache(store, CacheLimits{})
	assertPersistenceFailure(t, health, "dns_wire", "read", func() {
		if _, found := cold.get(key); found {
			t.Fatal("closed-store read accepted")
		}
	})
}

func TestDisabledDNSPersistenceKeepsMemoryUsable(t *testing.T) {
	srv := NewPersistentCache(nil, nil, time.Minute, false)
	host := NewPersistentHostCache(nil, nil, time.Minute, false)
	srv.Set("key", []*net.SRV{{Target: "dc.example.test.", Port: 389}}, time.Minute)
	host.Set("key", []string{"192.0.2.1"}, time.Minute)
	if records, _, _ := srv.Get("key"); len(records) != 1 {
		t.Fatal("disabled store lost SRV memory")
	}
	if addresses, _, _ := host.Get("key"); len(addresses) != 1 {
		t.Fatal("disabled store lost host memory")
	}
	srv.SetNegative("negative", time.Minute)
	host.SetNegative("negative", time.Minute)
	srv.Remove("key")
	host.Remove("key")
	srv.Clear()
	host.Clear()
	if records, negative, _ := srv.Get("negative"); len(records) != 0 || negative {
		t.Fatal("disabled persistence prevented clearing negative SRV memory")
	}
	if addresses, negative, _ := host.Get("negative"); len(addresses) != 0 || negative {
		t.Fatal("disabled persistence prevented clearing negative host memory")
	}
}
