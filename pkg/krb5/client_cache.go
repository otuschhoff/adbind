package krb5

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/gokrb5/v8/client"
	"github.com/otuschhoff/gokrb5/v8/credentials"
)

var ErrClientCapacity = errors.New("kerberos client capacity exhausted")

var ErrClientExpired = errors.New("Kerberos client credentials expired")

var errRetryClientAcquire = errors.New("retry Kerberos client acquisition")

type ClientCacheOptions struct {
	MaxClients int
	TTL        time.Duration
	Now        func() time.Time
}

type cachedClient struct {
	value               *client.Client
	identity            string
	spns                map[string]bool
	control             *clientControl
	operation           chan struct{}
	refs                int
	retired, destroying bool
	expires, used       time.Time
}

type clientCreation struct {
	done     chan struct{}
	cancel   context.CancelFunc
	waiters  int
	complete bool
	entry    *cachedClient
	err      error
}

type ClientLease struct {
	Client   *client.Client
	cache    *memoryClientCache
	entry    *cachedClient
	once     sync.Once
	released atomic.Bool
}

func (lease *ClientLease) Release() {
	if lease != nil {
		lease.once.Do(func() { lease.released.Store(true); lease.cache.release(lease.entry) })
	}
}

type clientControl struct {
	transport *leasedKDCTransport
	snapshot  *credentials.CCache
	expires   time.Time
}

func (lease *ClientLease) Use(ctx context.Context, operation func(*client.Client) error) error {
	if lease == nil || ctx == nil || operation == nil {
		return fmt.Errorf("invalid Kerberos client operation")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	lease.cache.mu.Lock()
	if lease.released.Load() || lease.entry.destroying {
		lease.cache.mu.Unlock()
		return context.Canceled
	}
	lease.entry.refs++
	lease.cache.mu.Unlock()
	defer lease.cache.release(lease.entry)
	select {
	case lease.entry.operation <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-lease.entry.operation }()
	if err := ctx.Err(); err != nil {
		return err
	}
	if control := lease.entry.control; control != nil && control.transport != nil {
		control.transport.setContext(ctx)
		defer control.transport.clearContext()
	}
	return operation(lease.Client)
}

type memoryClientCache struct {
	mu               sync.Mutex
	entries          map[string]*cachedClient
	live             map[*cachedClient]bool
	pending          map[string]*clientCreation
	legacy           map[*client.Client]*ClientLease
	maxClients       int
	ttl              time.Duration
	now              func() time.Time
	generation       uint64
	generationCtx    context.Context
	generationCancel context.CancelFunc
	lifecycle        context.Context
	stop             context.CancelFunc
	changed          chan struct{}
	workerDone       chan struct{}
	closed, debug    bool
}

// NewMemoryClientCache creates a new in-memory Kerberos client cache.
func NewMemoryClientCache() ClientCache {
	cache, _ := NewMemoryClientCacheWithOptions(ClientCacheOptions{})
	return cache
}

func NewMemoryClientCacheWithOptions(options ClientCacheOptions) (ClientCache, error) {
	if options.MaxClients == 0 {
		options.MaxClients = 16
	}
	if options.TTL == 0 {
		options.TTL = 15 * time.Minute
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.MaxClients < 1 || options.MaxClients > 1024 || options.TTL < time.Second || options.TTL > 24*time.Hour {
		return nil, fmt.Errorf("invalid Kerberos client cache limits")
	}
	lifecycle, stop := context.WithCancel(context.Background())
	generation, cancel := context.WithCancel(lifecycle)
	cache := &memoryClientCache{entries: map[string]*cachedClient{}, live: map[*cachedClient]bool{}, pending: map[string]*clientCreation{}, legacy: map[*client.Client]*ClientLease{}, maxClients: options.MaxClients, ttl: options.TTL, now: options.Now, generationCtx: generation, generationCancel: cancel, lifecycle: lifecycle, stop: stop, changed: make(chan struct{}), workerDone: make(chan struct{})}
	go func() {
		defer close(cache.workerDone)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				cache.prune()
			case <-lifecycle.Done():
				return
			}
		}
	}()
	return cache, nil
}

// GetOrCreate retrieves a cached Kerberos client or creates a new one.
// If the cache key doesn't match or the client is nil, the creator function
// is called to build a new client.
func (c *memoryClientCache) GetOrCreate(cacheKey string, creator func() (*client.Client, error)) (*client.Client, bool, error) {
	lease, cached, err := c.Acquire(context.Background(), cacheKey, func(context.Context) (*client.Client, error) { return creator() })
	if err != nil || lease == nil {
		return nil, cached, err
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		lease.Release()
		return nil, false, context.Canceled
	}
	prior := c.legacy[lease.Client]
	if prior == nil {
		c.legacy[lease.Client] = lease
	}
	c.mu.Unlock()
	if prior != nil {
		lease.Release()
	}
	return lease.Client, cached, nil
}

func (c *memoryClientCache) Acquire(ctx context.Context, key string, creator func(context.Context) (*client.Client, error)) (*ClientLease, bool, error) {
	if creator == nil {
		return nil, false, fmt.Errorf("missing Kerberos client factory")
	}
	return c.acquire(ctx, key, func(ctx context.Context) (*client.Client, *clientControl, error) {
		value, err := creator(ctx)
		return value, nil, err
	})
}

func (c *memoryClientCache) acquire(ctx context.Context, key string, creator func(context.Context) (*client.Client, *clientControl, error)) (*ClientLease, bool, error) {
	return c.acquireForEpoch(ctx, key, nil, creator)
}

func (c *memoryClientCache) acquireEpoch(ctx context.Context, key string, epoch uint64, creator func(context.Context) (*client.Client, *clientControl, error)) (*ClientLease, bool, error) {
	return c.acquireForEpoch(ctx, key, &epoch, creator)
}

func (c *memoryClientCache) acquireForEpoch(ctx context.Context, key string, epoch *uint64, creator func(context.Context) (*client.Client, *clientControl, error)) (*ClientLease, bool, error) {
	for {
		lease, cached, err := c.acquireOnce(ctx, key, epoch, creator)
		if err == errRetryClientAcquire {
			continue
		}
		return lease, cached, err
	}
}

func (c *memoryClientCache) acquireOnce(ctx context.Context, key string, epoch *uint64, creator func(context.Context) (*client.Client, *clientControl, error)) (*ClientLease, bool, error) {
	if ctx == nil {
		return nil, false, fmt.Errorf("Kerberos context is nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if key == "" || len(key) > 4096 || creator == nil {
		return nil, false, fmt.Errorf("invalid Kerberos client cache request")
	}
	c.prune()
	c.mu.Lock()
	if c.closed || (epoch != nil && c.generation != *epoch) {
		c.mu.Unlock()
		return nil, false, context.Canceled
	}
	if entry := c.entries[key]; entry != nil && !entry.retired {
		entry.refs++
		entry.used = c.now()
		c.mu.Unlock()
		return &ClientLease{Client: entry.value, cache: c, entry: entry}, true, nil
	}
	flightKey := fmt.Sprintf("%d:%s", c.generation, key)
	creation := c.pending[flightKey]
	if creation != nil && creation.waiters == 0 {
		done := creation.done
		c.mu.Unlock()
		select {
		case <-done:
			return nil, false, errRetryClientAcquire
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
	shared := creation != nil
	if creation == nil {
		if len(c.live)+len(c.pending) >= c.maxClients {
			var victimKey string
			var victim *cachedClient
			for candidateKey, entry := range c.entries {
				if entry.refs == 0 && (victim == nil || entry.used.Before(victim.used)) {
					victimKey, victim = candidateKey, entry
				}
			}
			if victim == nil {
				c.mu.Unlock()
				return nil, false, ErrClientCapacity
			}
			delete(c.entries, victimKey)
			victim.retired = true
			c.mu.Unlock()
			c.destroy(victim)
			return nil, false, errRetryClientAcquire
		}
		work, cancel := context.WithTimeout(c.generationCtx, 5*time.Second)
		creation = &clientCreation{done: make(chan struct{}), cancel: cancel}
		c.pending[flightKey] = creation
		generation := c.generation
		go c.create(work, generation, key, flightKey, creation, creator)
	}
	creation.waiters++
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		c.mu.Lock()
		creation.waiters--
		entry := creation.entry
		if !creation.complete && creation.waiters == 0 {
			creation.cancel()
		}
		c.mu.Unlock()
		if entry != nil {
			c.release(entry)
		}
		return nil, false, ctx.Err()
	case <-creation.done:
		if err := ctx.Err(); err != nil {
			if creation.entry != nil {
				c.release(creation.entry)
			}
			return nil, false, err
		}
		if creation.err != nil {
			return nil, false, creation.err
		}
		if creation.entry == nil {
			return nil, shared, nil
		}
		return &ClientLease{Client: creation.entry.value, cache: c, entry: creation.entry}, shared, nil
	}
}

func (c *memoryClientCache) create(ctx context.Context, generation uint64, key, flightKey string, creation *clientCreation, creator func(context.Context) (*client.Client, *clientControl, error)) {
	defer creation.cancel()
	value, control, err := func() (value *client.Client, control *clientControl, err error) {
		defer func() {
			if recover() != nil {
				err = fmt.Errorf("Kerberos client factory panicked")
			}
		}()
		return creator(ctx)
	}()
	c.mu.Lock()
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && control != nil && !control.expires.IsZero() && !c.now().Before(control.expires) {
		err = ErrClientExpired
	}
	if err == nil && (c.closed || c.generation != generation || creation.waiters == 0) {
		err = context.Canceled
	}
	if err != nil && value != nil {
		c.mu.Unlock()
		value.Destroy()
		if control != nil && control.snapshot != nil {
			eraseCredentialExport(control.snapshot)
		}
		c.mu.Lock()
		value = nil
	}
	if err == nil && value != nil {
		entry := &cachedClient{value: value, identity: key, spns: map[string]bool{}, control: control, operation: make(chan struct{}, 1), refs: creation.waiters, expires: c.now().Add(c.ttl), used: c.now()}
		if control != nil && !control.expires.IsZero() && control.expires.Before(entry.expires) {
			entry.expires = control.expires
		}
		c.entries[key], c.live[entry] = entry, true
		creation.entry = entry
	}
	creation.err, creation.complete = err, true
	delete(c.pending, flightKey)
	close(creation.done)
	c.notifyLocked()
	c.mu.Unlock()
}

func (c *memoryClientCache) release(entry *cachedClient) {
	c.mu.Lock()
	entry.refs--
	destroy := entry.retired && entry.refs == 0
	c.notifyLocked()
	c.mu.Unlock()
	if destroy {
		c.destroy(entry)
	}
}

func (c *memoryClientCache) borrowExisting(value *client.Client) (*ClientLease, error) {
	c.prune()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, context.Canceled
	}
	for _, entry := range c.entries {
		if entry.value == value && !entry.retired {
			entry.refs++
			entry.used = c.now()
			return &ClientLease{Client: value, cache: c, entry: entry}, nil
		}
	}
	return nil, fmt.Errorf("Kerberos client is not a fresh managed resource")
}

func (c *memoryClientCache) destroy(entry *cachedClient) {
	c.mu.Lock()
	if entry.destroying || entry.refs != 0 || !entry.retired {
		c.mu.Unlock()
		return
	}
	entry.destroying = true
	c.mu.Unlock()
	entry.value.Destroy()
	if entry.control != nil && entry.control.snapshot != nil {
		eraseCredentialExport(entry.control.snapshot)
	}
	c.mu.Lock()
	delete(c.live, entry)
	c.notifyLocked()
	c.mu.Unlock()
}

func (c *memoryClientCache) prune() {
	c.mu.Lock()
	var expired []*cachedClient
	for key, entry := range c.entries {
		if !c.now().Before(entry.expires) {
			delete(c.entries, key)
			entry.retired = true
			expired = append(expired, entry)
		}
	}
	c.mu.Unlock()
	for _, entry := range expired {
		c.destroy(entry)
	}
}

func (c *memoryClientCache) notifyLocked() { close(c.changed); c.changed = make(chan struct{}) }

// Clear removes all cached clients.
func (c *memoryClientCache) Clear() {
	c.mu.Lock()
	c.generationCancel()
	c.generation++
	c.generationCtx, c.generationCancel = context.WithCancel(c.lifecycle)
	var retired []*cachedClient
	for key, entry := range c.entries {
		delete(c.entries, key)
		entry.retired = true
		retired = append(retired, entry)
	}
	c.mu.Unlock()
	for _, entry := range retired {
		c.destroy(entry)
	}
}

func (c *memoryClientCache) Close(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("Kerberos context is nil")
	}
	c.mu.Lock()
	c.closed = true
	c.stop()
	legacy := c.legacy
	c.legacy = map[*client.Client]*ClientLease{}
	c.mu.Unlock()
	c.Clear()
	for _, lease := range legacy {
		lease.Release()
	}
	for {
		c.mu.Lock()
		finished := len(c.live) == 0 && len(c.pending) == 0
		changed := c.changed
		c.mu.Unlock()
		if finished {
			select {
			case <-c.workerDone:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// SetDebug enables/disables debug logging for cache operations.
func (c *memoryClientCache) SetDebug(enabled bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.debug = enabled
}
