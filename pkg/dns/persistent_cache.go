package dns

import (
	"fmt"
	"net"
	"slices"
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
		store.ReportFailure(persist.DNSWire, persist.Clear, err)
		return fmt.Errorf("clear persisted DNS wire cache: %w", err)
	}
	if err := store.DeletePrefix(dnsSRVPrefix); err != nil {
		store.ReportFailure(persist.DNSSRV, persist.Clear, err)
		return fmt.Errorf("clear persisted DNS service cache: %w", err)
	}
	if err := store.DeletePrefix(dnsHostPrefix); err != nil {
		store.ReportFailure(persist.DNSHost, persist.Clear, err)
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

// PersistentSRVCache keeps SRV records in memory and persists them to an optional store.
// Construct it with NewPersistentCache.
type PersistentSRVCache struct {
	logger *logging.Logger

	mem   *MemoryCache
	store *persist.Store
}

// PersistentHostCache keeps address records in memory and persists them to an optional store.
// Construct it with NewPersistentHostCache.
type PersistentHostCache struct {
	logger *logging.Logger

	mem   *MemoryHostCache
	store *persist.Store
}

// NewPersistentCache creates an SRV cache that persists entries in store and hydrates them into memory.
func NewPersistentCache(appLogger *logging.Logger, store *persist.Store, negativeTTL time.Duration, debug bool) *PersistentSRVCache {
	mem := &MemoryCache{logger: appLogger, data: make(map[string]*cacheEntry), ttl: negativeTTL, debug: debug}
	pc := &PersistentSRVCache{logger: appLogger, mem: mem, store: store}
	pc.hydrate()
	return pc
}

// NewPersistentHostCache creates an address cache that persists entries in store and hydrates them into memory.
func NewPersistentHostCache(appLogger *logging.Logger, store *persist.Store, negativeTTL time.Duration, debug bool) *PersistentHostCache {
	mem := &MemoryHostCache{logger: appLogger, data: make(map[string]*hostCacheEntry), ttl: negativeTTL, debug: debug}
	ph := &PersistentHostCache{logger: appLogger, mem: mem, store: store}
	ph.hydrate()
	return ph
}

// SetDebug controls logging for in-memory cache operations.
func (c *PersistentSRVCache) SetDebug(enabled bool) { c.mem.SetDebug(enabled) }

// Get returns the cached records, a negative-hit flag, and an expired-entry flag.
func (c *PersistentSRVCache) Get(key string) ([]*net.SRV, bool, bool) { return c.mem.Get(key) }

// Set stores an SRV answer in memory and attempts to persist it for the same TTL.
func (c *PersistentSRVCache) Set(key string, records []*net.SRV, ttl time.Duration) {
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
	c.store.ReportFailure(persist.DNSSRV, persist.Write, c.store.SetCBORWithExpiry(dnsSRVPrefix+key, entry, entry.ExpiresAt))
}

// SetNegative stores a negative SRV answer and attempts to persist it.
func (c *PersistentSRVCache) SetNegative(key string, ttl time.Duration) {
	c.mem.SetNegative(key, ttl)
	if c.store == nil {
		return
	}
	now := time.Now()
	entry := persistedDNSEntry{CreatedAt: now, TTL: ttl, ExpiresAt: now.Add(ttl), Negative: true}
	c.store.ReportFailure(persist.DNSSRV, persist.Write, c.store.SetCBORWithExpiry(dnsSRVPrefix+key, entry, entry.ExpiresAt))
}

// Remove evicts the SRV answer and attempts to delete its persisted copy.
func (c *PersistentSRVCache) Remove(key string) {
	c.mem.Remove(key)
	if c.store != nil {
		c.store.ReportFailure(persist.DNSSRV, persist.Delete, c.store.Delete(dnsSRVPrefix+key))
	}
}

// Clear clears all SRV answers and attempts to delete their persisted copies.
func (c *PersistentSRVCache) Clear() {
	c.mem.Clear()
	if c.store != nil {
		c.store.ReportFailure(persist.DNSSRV, persist.Clear, c.store.DeletePrefix(dnsSRVPrefix))
	}
}

func (c *PersistentSRVCache) hydrate() {
	if c.store == nil {
		return
	}
	now := time.Now()
	err := c.store.IterateCBORPrefix(dnsSRVPrefix, func() any { return &persistedDNSEntry{} }, func(key string, value any) error {
		entry, ok := value.(*persistedDNSEntry)
		if !ok || entry == nil || !validPersistedDNSEntryAt(*entry, now) {
			return persist.ErrCorrupt
		}
		if entry.ExpiresAt.IsZero() || now.After(entry.ExpiresAt) {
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
	c.store.ReportFailure(persist.DNSSRV, persist.Hydrate, err)
	if err == nil && c.mem.debug && c.logger != nil {
		c.logger.Infof("[DNS-CACHE] Hydrated persistent SRV cache")
	}
}

// SetDebug controls logging for in-memory cache operations.
func (c *PersistentHostCache) SetDebug(enabled bool) { c.mem.SetDebug(enabled) }

// Get returns the cached addresses, a negative-hit flag, and an expired-entry flag.
func (c *PersistentHostCache) Get(hostname string) ([]string, bool, bool) { return c.mem.Get(hostname) }

// Set stores an address answer in memory and attempts to persist it for the same TTL.
func (c *PersistentHostCache) Set(hostname string, addresses []string, ttl time.Duration) {
	c.mem.Set(hostname, addresses, ttl)
	if c.store == nil {
		return
	}
	now := time.Now()
	entry := persistedDNSEntry{CreatedAt: now, TTL: ttl, ExpiresAt: now.Add(ttl), Negative: false, Addresses: slices.Clone(addresses)}
	c.store.ReportFailure(persist.DNSHost, persist.Write, c.store.SetCBORWithExpiry(dnsHostPrefix+hostname, entry, entry.ExpiresAt))
}

// SetNegative stores a negative address answer and attempts to persist it.
func (c *PersistentHostCache) SetNegative(hostname string, ttl time.Duration) {
	c.mem.SetNegative(hostname, ttl)
	if c.store == nil {
		return
	}
	now := time.Now()
	entry := persistedDNSEntry{CreatedAt: now, TTL: ttl, ExpiresAt: now.Add(ttl), Negative: true}
	c.store.ReportFailure(persist.DNSHost, persist.Write, c.store.SetCBORWithExpiry(dnsHostPrefix+hostname, entry, entry.ExpiresAt))
}

// Remove evicts the address answer and attempts to delete its persisted copy.
func (c *PersistentHostCache) Remove(hostname string) {
	c.mem.Remove(hostname)
	if c.store != nil {
		c.store.ReportFailure(persist.DNSHost, persist.Delete, c.store.Delete(dnsHostPrefix+hostname))
	}
}

// Clear clears all address answers and attempts to delete their persisted copies.
func (c *PersistentHostCache) Clear() {
	c.mem.Clear()
	if c.store != nil {
		c.store.ReportFailure(persist.DNSHost, persist.Clear, c.store.DeletePrefix(dnsHostPrefix))
	}
}

func (c *PersistentHostCache) hydrate() {
	if c.store == nil {
		return
	}
	now := time.Now()
	err := c.store.IterateCBORPrefix(dnsHostPrefix, func() any { return &persistedDNSEntry{} }, func(key string, value any) error {
		entry, ok := value.(*persistedDNSEntry)
		if !ok || entry == nil || !validPersistedDNSEntryAt(*entry, now) {
			return persist.ErrCorrupt
		}
		if entry.ExpiresAt.IsZero() || now.After(entry.ExpiresAt) {
			return nil
		}
		host := strings.TrimPrefix(key, dnsHostPrefix)
		c.mem.mu.Lock()
		defer c.mem.mu.Unlock()
		if entry.Negative {
			c.mem.data[host] = &hostCacheEntry{addresses: nil, expiry: entry.ExpiresAt, negative: true}
			return nil
		}
		c.mem.data[host] = &hostCacheEntry{addresses: slices.Clone(entry.Addresses), expiry: entry.ExpiresAt, negative: false}
		return nil
	})
	c.store.ReportFailure(persist.DNSHost, persist.Hydrate, err)
	if err == nil && c.mem.debug && c.logger != nil {
		c.logger.Infof("[DNS-CACHE] Hydrated persistent host cache")
	}
}

func validPersistedDNSEntryAt(entry persistedDNSEntry, now time.Time) bool {
	return !entry.CreatedAt.IsZero() && !entry.CreatedAt.After(now) &&
		entry.TTL > 0 && entry.ExpiresAt.Equal(entry.CreatedAt.Add(entry.TTL))
}
