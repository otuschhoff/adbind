package dns

import (
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestPersistentSRVCache_HydratesEntries(t *testing.T) {
	tempDir := t.TempDir()
	store, err := persist.Open(nil, filepath.Join(tempDir, "badger"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			t.Errorf("close: %v", closeErr)
		}
	}()

	cache := NewPersistentCache(nil, store, time.Hour, false)
	records := []*net.SRV{{Target: "dc1.example.com.", Port: 389, Priority: 0, Weight: 100}}
	cache.Set("_ldap._tcp.dc._msdcs.example.com", records, 5*time.Minute)

	var saved persistedDNSEntry
	found, err := store.GetJSON(dnsSRVPrefix+"_ldap._tcp.dc._msdcs.example.com", &saved)
	if err != nil {
		t.Fatalf("get saved dns entry: %v", err)
	}
	if !found {
		t.Fatalf("expected saved dns entry")
	}
	if saved.CreatedAt.IsZero() || saved.ExpiresAt.IsZero() || saved.TTL <= 0 {
		t.Fatalf("expected created/expiry/ttl metadata populated, got %+v", saved)
	}

	hydrated := NewPersistentCache(nil, store, time.Hour, false)
	out, isNegative, expired := hydrated.Get("_ldap._tcp.dc._msdcs.example.com")
	if expired || isNegative {
		t.Fatalf("expected hydrated positive cache entry, expired=%v negative=%v", expired, isNegative)
	}
	if len(out) != 1 || out[0].Target != "dc1.example.com." {
		t.Fatalf("expected hydrated SRV record, got %+v", out)
	}
}

func TestPersistentHostCache_HydratesNegative(t *testing.T) {
	tempDir := t.TempDir()
	store, err := persist.Open(nil, filepath.Join(tempDir, "badger"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	}()

	hostCache := NewPersistentHostCache(nil, store, time.Hour, false)
	hostCache.SetNegative("missing.example.com", 5*time.Minute)

	hydrated := NewPersistentHostCache(nil, store, time.Hour, false)
	_, isNegative, expired := hydrated.Get("missing.example.com")
	if expired || !isNegative {
		t.Fatalf("expected hydrated negative host cache entry, expired=%v negative=%v", expired, isNegative)
	}
}
