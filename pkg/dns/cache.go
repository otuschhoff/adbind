// Package dns provides DNS discovery, lookup, caching, and local resolver services.
package dns

import (
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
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

// ============================================================================
// Global cache storage (backward compatibility with dnscache API)
// ============================================================================

// Entry represents a cached DNS query result with TTL support (for global cache).
type Entry struct {
	records       []*net.SRV // For SRV queries
	addresses     []string   // For A/AAAA queries
	ptrRecords    []string   // For PTR queries
	ttl           time.Duration
	lastRefreshed time.Time
	negative      bool
}

var (
	// cacheMu protects all global cache state
	cacheMu     sync.Mutex
	cache       = make(map[string]*Entry)
	negativeTTL = time.Hour
	debugCache  bool
	debugLookup bool
)

// SetDebugCache enables or disables DNS cache debug logging.
func SetDebugCache(enabled bool) {
	debugCache = enabled
	if enabled {
		logging.Infof("[DNS-CACHE] Debug logging enabled")
	}
}

// SetDebugLookup enables or disables DNS lookup debug logging.
func SetDebugLookup(enabled bool) {
	debugLookup = enabled
	if enabled {
		logging.Infof("[DNS-LOOKUP] Debug logging enabled")
	}
}

// SetNegativeTTL sets the TTL for negative DNS cache entries.
// If ttl is <= 0, it defaults to 1 hour.
func SetNegativeTTL(ttl time.Duration) {
	if ttl <= 0 {
		ttl = time.Hour
	}
	negativeTTL = ttl
}

// GetDebugCache returns the current debug cache setting.
func GetDebugCache() bool {
	return debugCache
}

// GetDebugLookup returns the current debug lookup setting.
func GetDebugLookup() bool {
	return debugLookup
}

// isValid checks if a DNS cache entry should be refreshed.
func (e *Entry) isValid() bool {
	if e == nil || e.ttl == 0 {
		return false
	}
	// Re-lookup if half the TTL has passed
	refreshTime := e.lastRefreshed.Add(e.ttl / 2)
	return time.Now().Before(refreshTime)
}

// cacheKey creates a cache key from query type and domain.
func cacheKey(queryType string, domain string) string {
	return queryType + ":" + domain
}

// formatExpiryDuration formats a duration as "(expiry in hh:mm:ss)" or "(expiry in mm:ss)".
// For durations < 1 hour, omits the hour component.
func formatExpiryDuration(d time.Duration) string {
	totalSeconds := int(d.Seconds())
	hours := totalSeconds / 3600
	minutes := (totalSeconds % 3600) / 60
	seconds := totalSeconds % 60

	if hours > 0 {
		return fmt.Sprintf("(expiry in %d:%02d:%02d)", hours, minutes, seconds)
	}
	return fmt.Sprintf("(expiry in %d:%02d)", minutes, seconds)
}

// GetSRV returns cached SRV records if still valid.
func GetSRV(queryType string, domain string) ([]*net.SRV, bool) {
	cacheMu.Lock()
	defer cacheMu.Unlock()

	key := cacheKey(queryType, domain)
	entry, exists := cache[key]
	if exists && entry.isValid() {
		if debugCache {
			expiryIn := entry.lastRefreshed.Add(entry.ttl).Sub(time.Now())
			if entry.negative {
				logging.Infof("[DNS-CACHE] Negative cache hit (SRV): %s (TTL: %v) %s", domain, entry.ttl, formatExpiryDuration(expiryIn))
			} else {
				logging.Infof("[DNS-CACHE] Cache hit (SRV): %s (TTL: %v) %s", domain, entry.ttl, formatExpiryDuration(expiryIn))
			}
		}
		if entry.negative {
			return nil, true
		}
		return entry.records, false
	}
	if debugCache && exists {
		if entry.negative {
			logging.Infof("[DNS-CACHE] Negative cache expired (SRV): %s (was TTL: %v)", domain, entry.ttl)
		} else {
			logging.Infof("[DNS-CACHE] Cache expired (SRV): %s (was TTL: %v)", domain, entry.ttl)
		}
	}
	return nil, false
}

// GetAddresses returns cached A/AAAA records if still valid.
func GetAddresses(domain string) ([]string, bool) {
	cacheMu.Lock()
	defer cacheMu.Unlock()

	key := cacheKey("A", domain)
	entry, exists := cache[key]
	if exists && entry.isValid() {
		if debugCache {
			expiryIn := entry.lastRefreshed.Add(entry.ttl).Sub(time.Now())
			if entry.negative {
				logging.Infof("[DNS-CACHE] Negative cache hit (A): %s (TTL: %v) %s", domain, entry.ttl, formatExpiryDuration(expiryIn))
			} else {
				logging.Infof("[DNS-CACHE] Cache hit (A): %s (TTL: %v) %s", domain, entry.ttl, formatExpiryDuration(expiryIn))
			}
		}
		if entry.negative {
			return nil, true
		}
		return entry.addresses, false
	}
	if debugCache && exists {
		if entry.negative {
			logging.Infof("[DNS-CACHE] Negative cache expired (A): %s (was TTL: %v)", domain, entry.ttl)
		} else {
			logging.Infof("[DNS-CACHE] Cache expired (A): %s (was TTL: %v)", domain, entry.ttl)
		}
	}
	return nil, false
}

// GetPTR returns cached PTR records if still valid.
func GetPTR(ipAddr string) ([]string, bool) {
	cacheMu.Lock()
	defer cacheMu.Unlock()

	key := cacheKey("PTR", ipAddr)
	entry, exists := cache[key]
	if exists && entry.isValid() {
		if debugCache {
			expiryIn := entry.lastRefreshed.Add(entry.ttl).Sub(time.Now())
			if entry.negative {
				logging.Infof("[DNS-CACHE] Negative cache hit (PTR): %s (TTL: %v) %s", ipAddr, entry.ttl, formatExpiryDuration(expiryIn))
			} else {
				logging.Infof("[DNS-CACHE] Cache hit (PTR): %s (TTL: %v) %s", ipAddr, entry.ttl, formatExpiryDuration(expiryIn))
			}
		}
		if entry.negative {
			return nil, true
		}
		return entry.ptrRecords, false
	}
	if debugCache && exists {
		if entry.negative {
			logging.Infof("[DNS-CACHE] Negative cache expired (PTR): %s (was TTL: %v)", ipAddr, entry.ttl)
		} else {
			logging.Infof("[DNS-CACHE] Cache expired (PTR): %s (was TTL: %v)", ipAddr, entry.ttl)
		}
	}
	return nil, false
}

// Set stores a DNS query result in the global cache with TTL.
func Set(queryType string, domain string, records []*net.SRV, addresses []string, ptrRecords []string, ttl time.Duration, negative bool) {
	cacheMu.Lock()
	defer cacheMu.Unlock()

	key := cacheKey(queryType, domain)
	cache[key] = &Entry{
		records:       records,
		addresses:     addresses,
		ptrRecords:    ptrRecords,
		ttl:           ttl,
		lastRefreshed: time.Now(),
		negative:      negative,
	}
	if debugCache {
		expiresAt := time.Now().Add(ttl)
		if negative {
			logging.Infof("[DNS-CACHE] Negative cache updated (%s): %s (TTL: %v) expires at %s", queryType, domain, ttl, expiresAt.Format("2006-01-02 15:04:05"))
		} else {
			logging.Infof("[DNS-CACHE] Cache updated (%s): %s (TTL: %v) expires at %s", queryType, domain, ttl, expiresAt.Format("2006-01-02 15:04:05"))
		}
	}
}

// SetNegative stores a negative (no results) cache entry with default TTL.
func SetNegative(queryType string, domain string) {
	Set(queryType, domain, nil, nil, nil, negativeTTL, true)
}
