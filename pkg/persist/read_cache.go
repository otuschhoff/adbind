package persist

import (
	"bytes"
	"sync"
	"time"
)

const (
	readCacheMaxEntries   = 256
	readCacheMaxBytes     = 256 << 10
	readCacheMaxValue     = 16 << 10
	readCacheInitCap      = 32
	readCacheMaxMissing   = 256
	readCacheMaxMissKey   = 512
	readCacheMaxMissBytes = 32 << 10
)

type readCacheState uint8

const (
	readCacheMiss readCacheState = iota
	readCacheHit
	readCacheAbsent
)

type cachedRecord struct {
	expiry time.Time
	body   []byte
}

// storeReadCache is a small, bounded, revision-fenced cache of copied CBOR
// payloads and absent keys owned by one Store. Any Store mutation or Close
// clears it, and callers always unmarshal into their own output values rather
// than borrowing cached bytes.
type storeReadCache struct {
	mu        sync.RWMutex
	revision  uint64
	closed    bool
	bytes     int
	entries   map[string]cachedRecord
	missBytes int
	missing   map[string]struct{}
}

func (c *storeReadCache) lookup(revision uint64, key string) (cachedRecord, readCacheState) {
	if revision%2 != 0 {
		return cachedRecord{}, readCacheMiss
	}
	c.mu.RLock()
	if c.closed || c.revision != revision {
		c.mu.RUnlock()
		return cachedRecord{}, readCacheMiss
	}
	if len(c.entries) != 0 {
		if entry, ok := c.entries[key]; ok {
			c.mu.RUnlock()
			return entry, readCacheHit
		}
	}
	if len(c.missing) != 0 {
		if _, ok := c.missing[key]; ok {
			c.mu.RUnlock()
			return cachedRecord{}, readCacheAbsent
		}
	}
	c.mu.RUnlock()
	return cachedRecord{}, readCacheMiss
}

func (c *storeReadCache) put(revision uint64, key string, expiry time.Time, body []byte) {
	if revision%2 != 0 || len(body) > readCacheMaxValue || len(key) > readCacheMaxBytes-len(body) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || revision < c.revision {
		return
	}
	if c.revision != revision {
		c.resetRevisionLocked(revision)
	}
	copied := bytes.Clone(body)
	if c.entries == nil {
		c.entries = make(map[string]cachedRecord, readCacheInitCap)
	}
	if _, wasMissing := c.missing[key]; wasMissing {
		delete(c.missing, key)
		c.missBytes -= len(key)
	}
	entrySize := len(copied) + len(key)
	if existing, exists := c.entries[key]; exists {
		c.bytes -= len(existing.body) + len(key)
		if c.bytes+entrySize > readCacheMaxBytes {
			clear(c.entries)
			c.bytes = 0
		}
	} else if len(c.entries) >= readCacheMaxEntries || c.bytes+entrySize > readCacheMaxBytes {
		clear(c.entries)
		c.bytes = 0
	}
	c.entries[key] = cachedRecord{expiry: expiry, body: copied}
	c.bytes += entrySize
}

func (c *storeReadCache) putMissing(revision uint64, key string) {
	if revision%2 != 0 || len(key) > readCacheMaxMissKey {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || revision < c.revision {
		return
	}
	if c.revision != revision {
		c.resetRevisionLocked(revision)
	}
	if _, exists := c.entries[key]; exists {
		return
	}
	if c.missing == nil {
		c.missing = make(map[string]struct{}, readCacheInitCap)
	}
	if _, exists := c.missing[key]; exists {
		return
	}
	if len(c.missing) >= readCacheMaxMissing || c.missBytes+len(key) > readCacheMaxMissBytes {
		clear(c.missing)
		c.missBytes = 0
	}
	c.missing[key] = struct{}{}
	c.missBytes += len(key)
}

func (c *storeReadCache) resetRevisionLocked(revision uint64) {
	c.revision = revision
	clear(c.entries)
	c.bytes = 0
	clear(c.missing)
	c.missBytes = 0
}

func (c *storeReadCache) invalidate(closed bool) {
	c.mu.Lock()
	if closed {
		c.closed = true
	}
	clear(c.entries)
	c.bytes = 0
	clear(c.missing)
	c.missBytes = 0
	c.mu.Unlock()
}
