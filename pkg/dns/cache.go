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

// MemoryCache stores SRV records in memory. Construct it with NewMemoryCache.
type MemoryCache struct {
	logger *logging.Logger

	mu    sync.RWMutex
	data  map[string]*cacheEntry
	ttl   time.Duration
	debug bool
}

// MemoryHostCache stores address records in memory. Construct it with NewMemoryHostCache.
type MemoryHostCache struct {
	logger *logging.Logger

	mu    sync.RWMutex
	data  map[string]*hostCacheEntry
	ttl   time.Duration
	debug bool
}

// NewMemoryCache creates a new in-memory SRV record cache.
func NewMemoryCache(appLogger *logging.Logger, negativeTTL time.Duration) *MemoryCache {
	return &MemoryCache{
		logger: appLogger,
		data:   make(map[string]*cacheEntry),
		ttl:    negativeTTL,
	}
}

// NewMemoryHostCache creates a new in-memory A/AAAA record cache.
func NewMemoryHostCache(appLogger *logging.Logger, negativeTTL time.Duration) *MemoryHostCache {
	return &MemoryHostCache{
		logger: appLogger,
		data:   make(map[string]*hostCacheEntry),
		ttl:    negativeTTL,
	}
}

// SetDebug enables debug logging for cache operations.
func (c *MemoryCache) SetDebug(enabled bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.debug = enabled
}

// SetDebug enables debug logging for host cache operations.
func (c *MemoryHostCache) SetDebug(enabled bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.debug = enabled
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
		if c.debug && c.logger != nil {
			c.logger.Infof("[DNS-CACHE] Positive cache hit: %s (%d records)", key, len(entry.records))
		}
		return slices.Clone(entry.records), false, false
	}

	// Negative cache hit
	if c.debug && c.logger != nil {
		c.logger.Infof("[DNS-CACHE] Negative cache hit: %s (will return NXDOMAIN)", key)
	}
	return nil, true, false
}

// Set stores SRV records in cache with TTL.
func (c *MemoryCache) Set(key string, records []*net.SRV, ttl time.Duration) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	c.data[key] = &cacheEntry{
		records:  slices.Clone(records),
		expiry:   time.Now().Add(ttl),
		negative: false,
	}
	if c.debug && c.logger != nil {
		c.logger.Infof("[DNS-CACHE] Cached %d records for %s (TTL: %v)", len(records), key, formatDuration(ttl))
	}
}

// SetNegative stores a negative lookup result in cache.
func (c *MemoryCache) SetNegative(key string, ttl time.Duration) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	c.data[key] = &cacheEntry{
		records:  nil,
		expiry:   time.Now().Add(ttl),
		negative: true,
	}
	if c.debug && c.logger != nil {
		c.logger.Infof("[DNS-CACHE] Cached negative result for %s (TTL: %v)", key, formatDuration(ttl))
	}
}

// Remove deletes an entry from cache.
func (c *MemoryCache) Remove(key string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.data, key)
}

// Clear removes all entries from cache.
func (c *MemoryCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data = make(map[string]*cacheEntry)
	if c.debug && c.logger != nil {
		c.logger.Infof("[DNS-CACHE] Cache cleared")
	}
}

// Get retrieves cached A/AAAA records.
func (c *MemoryHostCache) Get(hostname string) ([]string, bool, bool) {
	if c == nil {
		return nil, false, false
	}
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
		if c.debug && c.logger != nil {
			c.logger.Infof("[DNS-CACHE] Positive host cache hit: %s (%d addresses)", hostname, len(entry.addresses))
		}
		return slices.Clone(entry.addresses), false, false
	}

	// Negative cache hit
	if c.debug && c.logger != nil {
		c.logger.Infof("[DNS-CACHE] Negative host cache hit: %s", hostname)
	}
	return nil, true, false
}

// Set stores A/AAAA records in cache with TTL.
func (c *MemoryHostCache) Set(hostname string, addresses []string, ttl time.Duration) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	c.data[hostname] = &hostCacheEntry{
		addresses: slices.Clone(addresses),
		expiry:    time.Now().Add(ttl),
		negative:  false,
	}
	if c.debug && c.logger != nil {
		c.logger.Infof("[DNS-CACHE] Cached %d addresses for %s (TTL: %v)", len(addresses), hostname, formatDuration(ttl))
	}
}

// SetNegative stores a negative host lookup result.
func (c *MemoryHostCache) SetNegative(hostname string, ttl time.Duration) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	c.data[hostname] = &hostCacheEntry{
		addresses: nil,
		expiry:    time.Now().Add(ttl),
		negative:  true,
	}
	if c.debug && c.logger != nil {
		c.logger.Infof("[DNS-CACHE] Cached negative host result for %s (TTL: %v)", hostname, formatDuration(ttl))
	}
}

// Remove deletes an entry from host cache.
func (c *MemoryHostCache) Remove(hostname string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.data, hostname)
}

// Clear removes all entries from host cache.
func (c *MemoryHostCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data = make(map[string]*hostCacheEntry)
	if c.debug && c.logger != nil {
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
