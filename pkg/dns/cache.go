package dns

import (
	"fmt"
	"github.com/otuschhoff/adbind/pkg/logging"
	"net"
	"sync"
	"time"
)

// memoryCache implements Cache interface with in-memory storage.
type memoryCache struct {
	mu    sync.RWMutex
	data  map[string]*cacheEntry
	ttl   time.Duration
	debug bool
}

// memoryHostCache implements HostCache interface with in-memory storage.
type memoryHostCache struct {
	mu    sync.RWMutex
	data  map[string]*hostCacheEntry
	ttl   time.Duration
	debug bool
}

// NewMemoryCache creates a new in-memory SRV record cache.
func NewMemoryCache(negativeTTL time.Duration) Cache {
	return &memoryCache{
		data: make(map[string]*cacheEntry),
		ttl:  negativeTTL,
	}
}

// NewMemoryHostCache creates a new in-memory A/AAAA record cache.
func NewMemoryHostCache(negativeTTL time.Duration) HostCache {
	return &memoryHostCache{
		data: make(map[string]*hostCacheEntry),
		ttl:  negativeTTL,
	}
}

// SetDebug enables debug logging for cache operations.
func (c *memoryCache) SetDebug(enabled bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.debug = enabled
}

// SetDebug enables debug logging for host cache operations.
func (c *memoryHostCache) SetDebug(enabled bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.debug = enabled
}

// Get retrieves cached SRV records.
// Returns (records, isNegativeHit, isExpired)
// - records: non-nil if positive cache hit
// - isNegativeHit: true if negative cache hit (lookup failed)
// - isExpired: true if entry exists but is expired
func (c *memoryCache) Get(key string) ([]*net.SRV, bool, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	entry, ok := c.data[key]
	if !ok {
		return nil, false, false
	}

	// Check if expired
	if time.Now().After(entry.expiry) {
		return nil, false, true
	}

	// Positive cache hit
	if !entry.negative {
		if c.debug {
			logging.Infof("[DNS-CACHE] Positive cache hit: %s (%d records)", key, len(entry.records))
		}
		return entry.records, false, false
	}

	// Negative cache hit
	if c.debug {
		logging.Infof("[DNS-CACHE] Negative cache hit: %s (will return NXDOMAIN)", key)
	}
	return nil, true, false
}

// Set stores SRV records in cache with TTL.
func (c *memoryCache) Set(key string, records []*net.SRV, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.data[key] = &cacheEntry{
		records:  records,
		expiry:   time.Now().Add(ttl),
		negative: false,
	}
	if c.debug {
		logging.Infof("[DNS-CACHE] Cached %d records for %s (TTL: %v)", len(records), key, formatDuration(ttl))
	}
}

// SetNegative stores a negative lookup result in cache.
func (c *memoryCache) SetNegative(key string, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.data[key] = &cacheEntry{
		records:  nil,
		expiry:   time.Now().Add(ttl),
		negative: true,
	}
	if c.debug {
		logging.Infof("[DNS-CACHE] Cached negative result for %s (TTL: %v)", key, formatDuration(ttl))
	}
}

// Remove deletes an entry from cache.
func (c *memoryCache) Remove(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.data, key)
}

// Clear removes all entries from cache.
func (c *memoryCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data = make(map[string]*cacheEntry)
	if c.debug {
		logging.Infof("[DNS-CACHE] Cache cleared")
	}
}

// Get retrieves cached A/AAAA records.
func (c *memoryHostCache) Get(hostname string) ([]string, bool, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	entry, ok := c.data[hostname]
	if !ok {
		return nil, false, false
	}

	// Check if expired
	if time.Now().After(entry.expiry) {
		return nil, false, true
	}

	// Positive cache hit
	if !entry.negative {
		if c.debug {
			logging.Infof("[DNS-CACHE] Positive host cache hit: %s (%d addresses)", hostname, len(entry.addresses))
		}
		return entry.addresses, false, false
	}

	// Negative cache hit
	if c.debug {
		logging.Infof("[DNS-CACHE] Negative host cache hit: %s", hostname)
	}
	return nil, true, false
}

// Set stores A/AAAA records in cache with TTL.
func (c *memoryHostCache) Set(hostname string, addresses []string, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.data[hostname] = &hostCacheEntry{
		addresses: addresses,
		expiry:    time.Now().Add(ttl),
		negative:  false,
	}
	if c.debug {
		logging.Infof("[DNS-CACHE] Cached %d addresses for %s (TTL: %v)", len(addresses), hostname, formatDuration(ttl))
	}
}

// SetNegative stores a negative host lookup result.
func (c *memoryHostCache) SetNegative(hostname string, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.data[hostname] = &hostCacheEntry{
		addresses: nil,
		expiry:    time.Now().Add(ttl),
		negative:  true,
	}
	if c.debug {
		logging.Infof("[DNS-CACHE] Cached negative host result for %s (TTL: %v)", hostname, formatDuration(ttl))
	}
}

// Remove deletes an entry from host cache.
func (c *memoryHostCache) Remove(hostname string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.data, hostname)
}

// Clear removes all entries from host cache.
func (c *memoryHostCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data = make(map[string]*hostCacheEntry)
	if c.debug {
		logging.Infof("[DNS-CACHE] Host cache cleared")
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
