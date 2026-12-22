// Package dns provides DNS discovery, lookup, caching, and local resolver services.
package dns

import (
	"fmt"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
)

const defaultMemoryCacheMaxEntries = 4096

type ttlCacheEntry[E any] struct {
	value    []E
	expiry   time.Time
	negative bool
}

type ttlCache[E any] struct {
	mu         sync.RWMutex
	data       map[string]*ttlCacheEntry[E]
	maxEntries int
	debug      bool
}

func (c *ttlCache[E]) setDebug(enabled bool) {
	c.mu.Lock()
	c.debug = enabled
	c.mu.Unlock()
}

func (c *ttlCache[E]) debugEnabled() bool {
	c.mu.RLock()
	enabled := c.debug
	c.mu.RUnlock()
	return enabled
}

func (c *ttlCache[E]) get(key string, clone func([]E) []E) ([]E, bool, bool, bool) {
	c.mu.RLock()
	entry, ok := c.data[key]
	debug := c.debug
	if !ok {
		c.mu.RUnlock()
		return nil, false, false, debug
	}
	if time.Now().After(entry.expiry) {
		c.mu.RUnlock()
		return nil, false, true, debug
	}
	if entry.negative {
		c.mu.RUnlock()
		return nil, true, false, debug
	}
	out := clone(entry.value)
	c.mu.RUnlock()
	return out, false, false, debug
}

func (c *ttlCache[E]) setAt(key string, value []E, expiry time.Time, negative bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.data == nil {
		c.data = make(map[string]*ttlCacheEntry[E])
	}
	limit := c.maxEntries
	if limit <= 0 {
		limit = defaultMemoryCacheMaxEntries
	}
	if _, exists := c.data[key]; !exists && len(c.data) >= limit {
		c.evictLocked(time.Now(), limit)
	}
	c.data[key] = &ttlCacheEntry[E]{value: value, expiry: expiry, negative: negative}
	return c.debug
}

func (c *ttlCache[E]) evictLocked(now time.Time, limit int) {
	for k, entry := range c.data {
		if now.After(entry.expiry) {
			delete(c.data, k)
		}
	}
	if len(c.data) < limit {
		return
	}
	var victimKey string
	var victimExpiry time.Time
	first := true
	for k, entry := range c.data {
		if first || entry.expiry.Before(victimExpiry) {
			victimKey = k
			victimExpiry = entry.expiry
			first = false
		}
	}
	if !first {
		delete(c.data, victimKey)
	}
}

func (c *ttlCache[E]) remove(key string) {
	c.mu.Lock()
	delete(c.data, key)
	c.mu.Unlock()
}

func (c *ttlCache[E]) clear() bool {
	c.mu.Lock()
	clear(c.data)
	debug := c.debug
	c.mu.Unlock()
	return debug
}

func cloneSRVRecords(records []*net.SRV) []*net.SRV {
	if records == nil {
		return nil
	}
	out := make([]*net.SRV, len(records))
	for i, rec := range records {
		if rec != nil {
			copied := *rec
			out[i] = &copied
		}
	}
	return out
}

// MemoryCache stores SRV records in memory. Construct it with NewMemoryCache.
type MemoryCache struct {
	logger *logging.Logger
	store  ttlCache[*net.SRV]
}

// MemoryHostCache stores address records in memory. Construct it with NewMemoryHostCache.
type MemoryHostCache struct {
	logger *logging.Logger
	store  ttlCache[string]
}

// NewMemoryCache creates a new in-memory SRV record cache.
func NewMemoryCache(appLogger *logging.Logger, negativeTTL time.Duration) *MemoryCache {
	_ = negativeTTL
	return &MemoryCache{
		logger: appLogger,
		store:  ttlCache[*net.SRV]{data: make(map[string]*ttlCacheEntry[*net.SRV]), maxEntries: defaultMemoryCacheMaxEntries},
	}
}

// NewMemoryHostCache creates a new in-memory A/AAAA record cache.
func NewMemoryHostCache(appLogger *logging.Logger, negativeTTL time.Duration) *MemoryHostCache {
	_ = negativeTTL
	return &MemoryHostCache{
		logger: appLogger,
		store:  ttlCache[string]{data: make(map[string]*ttlCacheEntry[string]), maxEntries: defaultMemoryCacheMaxEntries},
	}
}

// SetDebug enables debug logging for cache operations.
func (c *MemoryCache) SetDebug(enabled bool) {
	if c == nil {
		return
	}
	c.store.setDebug(enabled)
}

// SetDebug enables debug logging for host cache operations.
func (c *MemoryHostCache) SetDebug(enabled bool) {
	if c == nil {
		return
	}
	c.store.setDebug(enabled)
}

// Get retrieves cached SRV records.
// Returns (records, isNegativeHit, isExpired)
// - records: non-nil if positive cache hit
// - isNegativeHit: true if negative cache hit (lookup failed)
// - isExpired: true if entry exists but is expired
func (c *MemoryCache) Get(key string) ([]*net.SRV, bool, bool) {
	if c == nil {
		return nil, false, false
	}
	records, negative, expired, debug := c.store.get(key, cloneSRVRecords)
	if debug && c.logger != nil && !expired {
		if negative {
			c.logger.Infof("[DNS-CACHE] Negative cache hit: %s (will return NXDOMAIN)", key)
		} else if records != nil {
			c.logger.Infof("[DNS-CACHE] Positive cache hit: %s (%d records)", key, len(records))
		}
	}
	return records, negative, expired
}

// Set stores SRV records in cache with TTL.
func (c *MemoryCache) Set(key string, records []*net.SRV, ttl time.Duration) {
	if c == nil {
		return
	}
	if c.store.setAt(key, cloneSRVRecords(records), time.Now().Add(ttl), false) && c.logger != nil {
		c.logger.Infof("[DNS-CACHE] Cached %d records for %s (TTL: %v)", len(records), key, formatDuration(ttl))
	}
}

// SetNegative stores a negative lookup result in cache.
func (c *MemoryCache) SetNegative(key string, ttl time.Duration) {
	if c == nil {
		return
	}
	if c.store.setAt(key, nil, time.Now().Add(ttl), true) && c.logger != nil {
		c.logger.Infof("[DNS-CACHE] Cached negative result for %s (TTL: %v)", key, formatDuration(ttl))
	}
}

// Remove deletes an entry from cache.
func (c *MemoryCache) Remove(key string) {
	if c == nil {
		return
	}
	c.store.remove(key)
}

// Clear removes all entries from cache.
func (c *MemoryCache) Clear() {
	if c == nil {
		return
	}
	if c.store.clear() && c.logger != nil {
		c.logger.Infof("[DNS-CACHE] Cache cleared")
	}
}

// Get retrieves cached A/AAAA records.
func (c *MemoryHostCache) Get(hostname string) ([]string, bool, bool) {
	if c == nil {
		return nil, false, false
	}
	addresses, negative, expired, debug := c.store.get(hostname, slices.Clone)
	if debug && c.logger != nil && !expired {
		if negative {
			c.logger.Infof("[DNS-CACHE] Negative host cache hit: %s", hostname)
		} else if addresses != nil {
			c.logger.Infof("[DNS-CACHE] Positive host cache hit: %s (%d addresses)", hostname, len(addresses))
		}
	}
	return addresses, negative, expired
}

// Set stores A/AAAA records in cache with TTL.
func (c *MemoryHostCache) Set(hostname string, addresses []string, ttl time.Duration) {
	if c == nil {
		return
	}
	if c.store.setAt(hostname, slices.Clone(addresses), time.Now().Add(ttl), false) && c.logger != nil {
		c.logger.Infof("[DNS-CACHE] Cached %d addresses for %s (TTL: %v)", len(addresses), hostname, formatDuration(ttl))
	}
}

// SetNegative stores a negative host lookup result.
func (c *MemoryHostCache) SetNegative(hostname string, ttl time.Duration) {
	if c == nil {
		return
	}
	if c.store.setAt(hostname, nil, time.Now().Add(ttl), true) && c.logger != nil {
		c.logger.Infof("[DNS-CACHE] Cached negative host result for %s (TTL: %v)", hostname, formatDuration(ttl))
	}
}

// Remove deletes an entry from host cache.
func (c *MemoryHostCache) Remove(hostname string) {
	if c == nil {
		return
	}
	c.store.remove(hostname)
}

// Clear removes all entries from host cache.
func (c *MemoryHostCache) Clear() {
	if c == nil {
		return
	}
	if c.store.clear() && c.logger != nil {
		c.logger.Infof("[DNS-CACHE] Host cache cleared")
	}
}

// formatDuration formats a duration for logging.
func formatDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%.0fs", d.Seconds())
	}
	if d < time.Hour {
		return fmt.Sprintf("%.0fm", d.Minutes())
	}
	return fmt.Sprintf("%.0fh", d.Hours())
}
