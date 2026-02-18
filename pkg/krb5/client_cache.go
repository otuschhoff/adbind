package krb5

import (
	runtimedebug "runtime/debug"
	"sync"

	"github.com/otuschhoff/adbind/pkg/logging"

	"github.com/jcmturner/gokrb5/v8/client"
)

// memoryClientCache implements ClientCache using in-memory storage.
// It maintains a single cached Kerberos client with thread-safe access.
type memoryClientCache struct {
	mu      sync.Mutex
	clients map[string]*client.Client
	debug   bool
}

// NewMemoryClientCache creates a new in-memory Kerberos client cache.
func NewMemoryClientCache() ClientCache {
	return &memoryClientCache{
		clients: make(map[string]*client.Client),
	}
}

// GetOrCreate retrieves a cached Kerberos client or creates a new one.
// If the cache key doesn't match or the client is nil, the creator function
// is called to build a new client.
func (c *memoryClientCache) GetOrCreate(cacheKey string, creator func() (*client.Client, error)) (*client.Client, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Check if we have a valid cached client with the same key
	if cached, ok := c.clients[cacheKey]; ok && cached != nil {
		if c.debug {
			logging.Infof("[KRB5-CACHE] Cache hit for key: %s", cacheKey)
			logging.Infof("[KRB5-CACHE] Backtrace for cache hit key %s:\n%s", cacheKey, string(runtimedebug.Stack()))
		}
		return cached, true, nil
	}

	if c.debug {
		logging.Infof("[KRB5-CACHE] Cache miss for key: %s", cacheKey)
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
	c.clients[cacheKey] = newClient

	if c.debug {
		logging.Infof("[KRB5-CACHE] Created and cached new client with key: %s", cacheKey)
	}

	return newClient, false, nil
}

// Clear removes all cached clients.
func (c *memoryClientCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()

	for key := range c.clients {
		delete(c.clients, key)
	}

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
