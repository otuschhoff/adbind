package krb5

import (
	"github.com/otuschhoff/adbind/pkg/logging"
	"sync"

	"github.com/jcmturner/gokrb5/v8/client"
)

// memoryClientCache implements ClientCache using in-memory storage.
// It maintains a single cached Kerberos client with thread-safe access.
type memoryClientCache struct {
	mu     sync.Mutex
	client *client.Client
	key    string
	debug  bool
}

// NewMemoryClientCache creates a new in-memory Kerberos client cache.
func NewMemoryClientCache() ClientCache {
	return &memoryClientCache{}
}

// GetOrCreate retrieves a cached Kerberos client or creates a new one.
// If the cache key doesn't match or the client is nil, the creator function
// is called to build a new client.
func (c *memoryClientCache) GetOrCreate(cacheKey string, creator func() (*client.Client, error)) (*client.Client, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Check if we have a valid cached client with the same key
	if c.client != nil && c.key == cacheKey {
		if c.debug {
			logging.Infof("[KRB5-CACHE] Cache hit for key: %s", cacheKey)
		}
		return c.client, true, nil
	}

	if c.debug {
		logging.Infof("[KRB5-CACHE] Cache miss or key mismatch (was: %s, now: %s)", c.key, cacheKey)
	}

	// Create new client using the provided creator function
	newClient, err := creator()
	if err != nil {
		if c.debug {
			logging.Infof("[KRB5-CACHE] Failed to create client: %v", err)
		}
		return nil, false, err
	}

	// Update cache with new client and key
	c.client = newClient
	c.key = cacheKey

	if c.debug {
		logging.Infof("[KRB5-CACHE] Created and cached new client with key: %s", cacheKey)
	}

	return newClient, false, nil
}

// Clear removes all cached clients.
func (c *memoryClientCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.client = nil
	c.key = ""

	if c.debug {
		logging.Infof("[KRB5-CACHE] Cache cleared")
	}
}

// SetDebug enables/disables debug logging for cache operations.
func (c *memoryClientCache) SetDebug(enabled bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.debug = enabled
}
