package persist

import (
	"sync"
	"time"
)

const (
	readCacheMaxEntries = 256
	readCacheMaxBytes   = 256 << 10
	readCacheMaxValue   = 16 << 10
)

type cachedRecord struct {
	expiry time.Time
	body   []byte
}

// storeReadCache is a small, bounded, revision-fenced cache of copied CBOR
// payloads owned by one Store. Any Store mutation or Close clears it, and
// callers always unmarshal into their own output values rather than borrowing
// cached bytes.
type storeReadCache struct {
	mu       sync.RWMutex
	revision uint64
	closed   bool
	bytes    int
	entries  map[string]cachedRecord
}

func (c *storeReadCache) get(revision uint64, key string) (cachedRecord, bool) {
	if revision%2 != 0 {
		return cachedRecord{}, false
	}
	c.mu.RLock()
	if c.closed || c.revision != revision || len(c.entries) == 0 {
		c.mu.RUnlock()
		return cachedRecord{}, false
	}
	entry, ok := c.entries[key]
	c.mu.RUnlock()
	return entry, ok
}

func (c *storeReadCache) put(revision uint64, key string, expiry time.Time, body []byte) {
	if revision%2 != 0 || len(body) > readCacheMaxValue {
		return
	}
	copied := append([]byte(nil), body...)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	if c.revision != revision {
		c.revision = revision
		c.bytes = 0
		clear(c.entries)
	}
	if c.entries == nil {
		c.entries = make(map[string]cachedRecord, 32)
	}
	if existing, exists := c.entries[key]; exists {
		c.bytes -= len(existing.body) + len(key)
	} else if len(c.entries) >= readCacheMaxEntries || c.bytes+len(copied)+len(key) > readCacheMaxBytes {
		clear(c.entries)
		c.bytes = 0
	}
	c.entries[key] = cachedRecord{expiry: expiry, body: copied}
	c.bytes += len(copied) + len(key)
}

func (c *storeReadCache) invalidate(closed bool) {
	c.mu.Lock()
	if closed {
		c.closed = true
	}
	clear(c.entries)
	c.bytes = 0
	c.mu.Unlock()
}
