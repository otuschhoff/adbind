// Package dns provides DNS discovery, lookup, caching, and local resolver services.
package dns

import (
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
)

// MemoryCache stores SRV records in memory. Construct it with NewMemoryCache.
type MemoryCache struct {
	mu    sync.RWMutex
	data  map[string]*cacheEntry
	ttl   time.Duration
	debug bool
}

// MemoryHostCache stores address records in memory. Construct it with NewMemoryHostCache.
type MemoryHostCache struct {
	mu    sync.RWMutex
	data  map[string]*hostCacheEntry
	ttl   time.Duration
	debug bool
}

// NewMemoryCache creates a new in-memory SRV record cache.
func NewMemoryCache(negativeTTL time.Duration) *MemoryCache {
	return &MemoryCache{
		data: make(map[string]*cacheEntry),
		ttl:  negativeTTL,
	}
}

// NewMemoryHostCache creates a new in-memory A/AAAA record cache.
func NewMemoryHostCache(negativeTTL time.Duration) *MemoryHostCache {
	return &MemoryHostCache{
		data: make(map[string]*hostCacheEntry),
		ttl:  negativeTTL,
	}
}

// SetDebug enables debug logging for cache operations.
func (c *MemoryCache) SetDebug(enabled bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.debug = enabled
}

// SetDebug enables debug logging for host cache operations.
func (c *MemoryHostCache) SetDebug(enabled bool) {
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
func (c *MemoryCache) Set(key string, records []*net.SRV, ttl time.Duration) {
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
func (c *MemoryCache) SetNegative(key string, ttl time.Duration) {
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
func (c *MemoryCache) Remove(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.data, key)
}

// Clear removes all entries from cache.
func (c *MemoryCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data = make(map[string]*cacheEntry)
	if c.debug {
		logging.Infof("[DNS-CACHE] Cache cleared")
	}
}

// Get retrieves cached A/AAAA records.
func (c *MemoryHostCache) Get(hostname string) ([]string, bool, bool) {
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
func (c *MemoryHostCache) Set(hostname string, addresses []string, ttl time.Duration) {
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
func (c *MemoryHostCache) SetNegative(hostname string, ttl time.Duration) {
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
func (c *MemoryHostCache) Remove(hostname string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.data, hostname)
}

// Clear removes all entries from host cache.
func (c *MemoryHostCache) Clear() {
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

type legacyCacheState struct {
	mu          sync.Mutex
	entries     map[string]*Entry
	negativeTTL time.Duration
	debugCache  bool
	debugLookup bool
}

var legacyCache = legacyCacheState{entries: make(map[string]*Entry), negativeTTL: time.Hour}

// SetDebugCache enables or disables DNS cache debug logging.
func SetDebugCache(enabled bool) {
	legacyCache.debugCache = enabled
	if enabled {
		logging.Infof("[DNS-CACHE] Debug logging enabled")
	}
}

// SetDebugLookup enables or disables DNS lookup debug logging.
func SetDebugLookup(enabled bool) {
	legacyCache.debugLookup = enabled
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
	legacyCache.negativeTTL = ttl
}

// GetDebugCache returns the current debug cache setting.
func GetDebugCache() bool {
	return legacyCache.debugCache
}

// GetDebugLookup returns the current debug lookup setting.
func GetDebugLookup() bool {
	return legacyCache.debugLookup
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
	legacyCache.mu.Lock()
	defer legacyCache.mu.Unlock()
	entry := legacyCache.validEntry(queryType, domain, "SRV")
	if entry == nil || entry.negative {
		return nil, entry != nil
	}
	return entry.records, false
}

// GetAddresses returns cached A/AAAA records if still valid.
func GetAddresses(domain string) ([]string, bool) {
	legacyCache.mu.Lock()
	defer legacyCache.mu.Unlock()
	entry := legacyCache.validEntry("A", domain, "A")
	if entry == nil || entry.negative {
		return nil, entry != nil
	}
	return entry.addresses, false
}

// GetPTR returns cached PTR records if still valid.
func GetPTR(ipAddr string) ([]string, bool) {
	legacyCache.mu.Lock()
	defer legacyCache.mu.Unlock()
	entry := legacyCache.validEntry("PTR", ipAddr, "PTR")
	if entry == nil || entry.negative {
		return nil, entry != nil
	}
	return entry.ptrRecords, false
}

// validEntry requires c.mu to be held by the caller.
func (c *legacyCacheState) validEntry(queryType, name, label string) *Entry {
	entry, exists := c.entries[cacheKey(queryType, name)]
	if !exists {
		return nil
	}
	valid := entry.isValid()
	if c.debugCache {
		prefix := "Cache"
		if entry.negative {
			prefix = "Negative cache"
		}
		if valid {
			expiryIn := time.Until(entry.lastRefreshed.Add(entry.ttl))
			logging.Infof("[DNS-CACHE] %s hit (%s): %s (TTL: %v) %s", prefix, label, name, entry.ttl, formatExpiryDuration(expiryIn))
		} else {
			logging.Infof("[DNS-CACHE] %s expired (%s): %s (was TTL: %v)", prefix, label, name, entry.ttl)
		}
	}
	if !valid {
		return nil
	}
	return entry
}

// Set stores a DNS query result in the global cache with TTL.
func Set(queryType string, domain string, records []*net.SRV, addresses []string, ptrRecords []string, ttl time.Duration, negative bool) {
	legacyCache.mu.Lock()
	defer legacyCache.mu.Unlock()

	key := cacheKey(queryType, domain)
	legacyCache.entries[key] = &Entry{
		records:       records,
		addresses:     addresses,
		ptrRecords:    ptrRecords,
		ttl:           ttl,
		lastRefreshed: time.Now(),
		negative:      negative,
	}
	if legacyCache.debugCache {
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
	Set(queryType, domain, nil, nil, nil, legacyCache.negativeTTL, true)
}
