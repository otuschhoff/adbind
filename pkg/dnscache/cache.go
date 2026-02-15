// Package dnscache provides DNS caching and lookup functionality for Active Directory.
package dnscache

import (
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
)

// Entry represents a cached DNS query result with TTL support.
type Entry struct {
	records       []*net.SRV // For SRV queries
	addresses     []string   // For A/AAAA queries
	ptrRecords    []string   // For PTR queries
	ttl           time.Duration
	lastRefreshed time.Time
	negative      bool
}

var (
	// cacheMu protects all cache state
	cacheMu       sync.Mutex
	cache         = make(map[string]*Entry)
	negativeTTL   = time.Hour
	debugCache    bool
	debugLookup   bool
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

// Set stores a DNS query result in the cache with TTL.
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
