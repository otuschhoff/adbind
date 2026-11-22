package dns

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/persist"
)

const (
	dnsSRVPrefix  = "dns:srv:"
	dnsHostPrefix = "dns:host:"
)

// FlushPersistentCaches removes all persisted DNS cache entries.
func FlushPersistentCaches(store *persist.Store) error {
	if store == nil {
		return nil
	}
	if err := store.DeletePrefix(wirePrefix); err != nil {
		persist.ReportFailure(persist.DNSWire, persist.Clear, err)
		return fmt.Errorf("clear persisted DNS wire cache: %w", err)
	}
	if err := store.DeletePrefix(dnsSRVPrefix); err != nil {
		persist.ReportFailure(persist.DNSSRV, persist.Clear, err)
		return fmt.Errorf("clear persisted DNS service cache: %w", err)
	}
	if err := store.DeletePrefix(dnsHostPrefix); err != nil {
		persist.ReportFailure(persist.DNSHost, persist.Clear, err)
		return fmt.Errorf("clear persisted DNS host cache: %w", err)
	}
	return nil
}

type persistedSRVRecord struct {
	Target   string `json:"target"`
	Port     uint16 `json:"port"`
	Priority uint16 `json:"priority"`
	Weight   uint16 `json:"weight"`
}

type persistedDNSEntry struct {
	CreatedAt time.Time            `json:"created_at"`
	TTL       time.Duration        `json:"ttl"`
	ExpiresAt time.Time            `json:"expires_at"`
	Negative  bool                 `json:"negative"`
	Records   []persistedSRVRecord `json:"records,omitempty"`
	Addresses []string             `json:"addresses,omitempty"`
}

type persistentSRVCache struct {
	mem   *memoryCache
	store *persist.Store
}

type persistentHostCache struct {
	mem   *memoryHostCache
	store *persist.Store
}

// NewPersistentCache creates an SRV cache that persists entries in store and hydrates them into memory.
func NewPersistentCache(store *persist.Store, negativeTTL time.Duration, debug bool) Cache {
	mem := &memoryCache{data: make(map[string]*cacheEntry), ttl: negativeTTL, debug: debug}
	pc := &persistentSRVCache{mem: mem, store: store}
	pc.hydrate()
	return pc
}

// NewPersistentHostCache creates an address cache that persists entries in store and hydrates them into memory.
func NewPersistentHostCache(store *persist.Store, negativeTTL time.Duration, debug bool) HostCache {
	mem := &memoryHostCache{data: make(map[string]*hostCacheEntry), ttl: negativeTTL, debug: debug}
	ph := &persistentHostCache{mem: mem, store: store}
	ph.hydrate()
	return ph
}

func (c *persistentSRVCache) SetDebug(enabled bool) { c.mem.SetDebug(enabled) }

func (c *persistentSRVCache) Get(key string) ([]*net.SRV, bool, bool) { return c.mem.Get(key) }

func (c *persistentSRVCache) Set(key string, records []*net.SRV, ttl time.Duration) {
	c.mem.Set(key, records, ttl)
	if c.store == nil {
		return
	}
	now := time.Now()
	entry := persistedDNSEntry{CreatedAt: now, TTL: ttl, ExpiresAt: now.Add(ttl), Negative: false}
	entry.Records = make([]persistedSRVRecord, 0, len(records))
	for _, rec := range records {
		if rec == nil {
			continue
		}
		entry.Records = append(entry.Records, persistedSRVRecord{
			Target:   strings.TrimSuffix(strings.TrimSpace(rec.Target), "."),
			Port:     rec.Port,
			Priority: rec.Priority,
			Weight:   rec.Weight,
		})
	}
	persist.ReportFailure(persist.DNSSRV, persist.Write, c.store.SetJSONWithExpiry(dnsSRVPrefix+key, entry, entry.ExpiresAt))
}

func (c *persistentSRVCache) SetNegative(key string, ttl time.Duration) {
	c.mem.SetNegative(key, ttl)
	if c.store == nil {
		return
	}
	now := time.Now()
	entry := persistedDNSEntry{CreatedAt: now, TTL: ttl, ExpiresAt: now.Add(ttl), Negative: true}
	persist.ReportFailure(persist.DNSSRV, persist.Write, c.store.SetJSONWithExpiry(dnsSRVPrefix+key, entry, entry.ExpiresAt))
}

func (c *persistentSRVCache) Remove(key string) {
	c.mem.Remove(key)
	if c.store != nil {
		persist.ReportFailure(persist.DNSSRV, persist.Delete, c.store.Delete(dnsSRVPrefix+key))
	}
}

func (c *persistentSRVCache) Clear() {
	c.mem.Clear()
	if c.store != nil {
		persist.ReportFailure(persist.DNSSRV, persist.Clear, c.store.DeletePrefix(dnsSRVPrefix))
	}
}

func (c *persistentSRVCache) hydrate() {
	if c.store == nil {
		return
	}
	err := c.store.IterateJSONPrefix(dnsSRVPrefix, func() any { return &persistedDNSEntry{} }, func(key string, value any) error {
		entry, ok := value.(*persistedDNSEntry)
		if !ok || entry == nil || !validPersistedDNSEntry(*entry) {
			return persist.ErrCorrupt
		}
		if entry.ExpiresAt.IsZero() || time.Now().After(entry.ExpiresAt) {
			return nil
		}
		cacheKey := strings.TrimPrefix(key, dnsSRVPrefix)
		c.mem.mu.Lock()
		defer c.mem.mu.Unlock()
		if entry.Negative {
			c.mem.data[cacheKey] = &cacheEntry{records: nil, expiry: entry.ExpiresAt, negative: true}
			return nil
		}
		records := make([]*net.SRV, 0, len(entry.Records))
		for _, rec := range entry.Records {
			records = append(records, &net.SRV{Target: ensureTrailingDot(rec.Target), Port: rec.Port, Priority: rec.Priority, Weight: rec.Weight})
		}
		c.mem.data[cacheKey] = &cacheEntry{records: records, expiry: entry.ExpiresAt, negative: false}
		return nil
	})
	persist.ReportFailure(persist.DNSSRV, persist.Hydrate, err)
	if err == nil && c.mem.debug {
		logging.Infof("[DNS-CACHE] Hydrated persistent SRV cache")
	}
}

func (c *persistentHostCache) SetDebug(enabled bool) { c.mem.SetDebug(enabled) }

func (c *persistentHostCache) Get(hostname string) ([]string, bool, bool) { return c.mem.Get(hostname) }

func (c *persistentHostCache) Set(hostname string, addresses []string, ttl time.Duration) {
	c.mem.Set(hostname, addresses, ttl)
	if c.store == nil {
		return
	}
	now := time.Now()
	entry := persistedDNSEntry{CreatedAt: now, TTL: ttl, ExpiresAt: now.Add(ttl), Negative: false, Addresses: append([]string(nil), addresses...)}
	persist.ReportFailure(persist.DNSHost, persist.Write, c.store.SetJSONWithExpiry(dnsHostPrefix+hostname, entry, entry.ExpiresAt))
}

func (c *persistentHostCache) SetNegative(hostname string, ttl time.Duration) {
	c.mem.SetNegative(hostname, ttl)
	if c.store == nil {
		return
	}
	now := time.Now()
	entry := persistedDNSEntry{CreatedAt: now, TTL: ttl, ExpiresAt: now.Add(ttl), Negative: true}
	persist.ReportFailure(persist.DNSHost, persist.Write, c.store.SetJSONWithExpiry(dnsHostPrefix+hostname, entry, entry.ExpiresAt))
}

func (c *persistentHostCache) Remove(hostname string) {
	c.mem.Remove(hostname)
	if c.store != nil {
		persist.ReportFailure(persist.DNSHost, persist.Delete, c.store.Delete(dnsHostPrefix+hostname))
	}
}

func (c *persistentHostCache) Clear() {
	c.mem.Clear()
	if c.store != nil {
		persist.ReportFailure(persist.DNSHost, persist.Clear, c.store.DeletePrefix(dnsHostPrefix))
	}
}

func (c *persistentHostCache) hydrate() {
	if c.store == nil {
		return
	}
	err := c.store.IterateJSONPrefix(dnsHostPrefix, func() any { return &persistedDNSEntry{} }, func(key string, value any) error {
		entry, ok := value.(*persistedDNSEntry)
		if !ok || entry == nil || !validPersistedDNSEntry(*entry) {
			return persist.ErrCorrupt
		}
		if entry.ExpiresAt.IsZero() || time.Now().After(entry.ExpiresAt) {
			return nil
		}
		host := strings.TrimPrefix(key, dnsHostPrefix)
		c.mem.mu.Lock()
		defer c.mem.mu.Unlock()
		if entry.Negative {
			c.mem.data[host] = &hostCacheEntry{addresses: nil, expiry: entry.ExpiresAt, negative: true}
			return nil
		}
		c.mem.data[host] = &hostCacheEntry{addresses: append([]string(nil), entry.Addresses...), expiry: entry.ExpiresAt, negative: false}
		return nil
	})
	persist.ReportFailure(persist.DNSHost, persist.Hydrate, err)
	if err == nil && c.mem.debug {
		logging.Infof("[DNS-CACHE] Hydrated persistent host cache")
	}
}

func validPersistedDNSEntry(entry persistedDNSEntry) bool {
	return !entry.CreatedAt.IsZero() && !entry.CreatedAt.After(time.Now()) &&
		entry.TTL > 0 && entry.ExpiresAt.Equal(entry.CreatedAt.Add(entry.TTL))
}
