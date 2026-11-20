package credential

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/operationbudget"
	"github.com/otuschhoff/gokrb5/v8/client"
	"github.com/otuschhoff/gokrb5/v8/credentials"
)

var ErrClientCapacity = errors.New("kerberos client capacity exhausted")

var (
	ErrClientExpired  = errors.New("kerberos client credentials expired")
	ErrTicketCapacity = errors.New("kerberos service ticket capacity exhausted")
)

var errRetryClientAcquire = errors.New("retry Kerberos client acquisition")

const defaultClientTimeout = 5 * time.Second

type ClientCacheOptions struct {
	MaxClients int
	TTL        time.Duration
	Now        func() time.Time
}

type cachedClient struct {
	value               *client.Client
	identity            string
	spns                map[string]bool
	control             *Control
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
	timeout  time.Duration
	timedOut bool
	entry    *cachedClient
	err      error
}

type Lease struct {
	Client   *client.Client
	cache    *Cache
	entry    *cachedClient
	once     sync.Once
	released atomic.Bool
}

func (lease *Lease) Release() {
	if lease != nil {
		lease.once.Do(func() { lease.released.Store(true); lease.cache.release(lease.entry) })
	}
}

type Control struct {
	Transport Transport
	Snapshot  *credentials.CCache
	Expires   time.Time
}

// Use serializes a Kerberos operation under the caller's scoped budget or the
// legacy finite default. Cache close cancels both queued and active uses.
func (lease *Lease) Use(ctx context.Context, operation func(*client.Client) error) error {
	if lease == nil || ctx == nil || operation == nil {
		return fmt.Errorf("invalid Kerberos client operation")
	}
	ctx, cancel := context.WithTimeout(ctx, operationbudget.Timeout(ctx, defaultClientTimeout))
	defer cancel()
	lease.cache.mu.Lock()
	if lease.released.Load() || lease.entry.destroying || lease.cache.closed {
		lease.cache.mu.Unlock()
		return context.Canceled
	}
	if !lease.cache.now().Before(lease.entry.expires) {
		lease.cache.mu.Unlock()
		return ErrClientExpired
	}
	lease.entry.refs++
	lease.cache.mu.Unlock()
	defer lease.cache.release(lease.entry)
	canceled := make(chan struct{})
	stop := context.AfterFunc(lease.cache.lifecycle, func() {
		defer close(canceled)
		cancel()
	})
	defer func() {
		if !stop() {
			<-canceled
		}
	}()
	select {
	case lease.entry.operation <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-lease.entry.operation }()
	if err := ctx.Err(); err != nil {
		return err
	}
	lease.cache.mu.Lock()
	expired := !lease.cache.now().Before(lease.entry.expires)
	lease.cache.mu.Unlock()
	if expired {
		return ErrClientExpired
	}
	if control := lease.entry.control; control != nil && control.Transport != nil {
		control.Transport.SetContext(ctx)
		defer control.Transport.ClearContext()
	}
	return operation(lease.Client)
}

type Cache struct {
	mu               sync.Mutex
	entries          map[string]*cachedClient
	live             map[*cachedClient]bool
	pending          map[string]*clientCreation
	legacy           map[*client.Client]*Lease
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
	workerStarted    bool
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
	cache := &Cache{entries: map[string]*cachedClient{}, live: map[*cachedClient]bool{}, pending: map[string]*clientCreation{}, legacy: map[*client.Client]*Lease{}, maxClients: options.MaxClients, ttl: options.TTL, now: options.Now, generationCtx: generation, generationCancel: cancel, lifecycle: lifecycle, stop: stop, changed: make(chan struct{}), workerDone: make(chan struct{})}
	return cache, nil
}

// GetOrCreate retrieves a cached Kerberos client or creates a new one.
// If the cache key doesn't match or the client is nil, the creator function
// is called to build a new client.
func (c *Cache) GetOrCreate(cacheKey string, creator func() (*client.Client, error)) (*client.Client, bool, error) {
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

func (c *Cache) Acquire(ctx context.Context, key string, creator func(context.Context) (*client.Client, error)) (*Lease, bool, error) {
	if creator == nil {
		return nil, false, fmt.Errorf("missing Kerberos client factory")
	}
	return c.AcquireControlled(ctx, key, func(ctx context.Context) (*client.Client, *Control, error) {
		value, err := creator(ctx)
		return value, nil, err
	})
}

func (c *Cache) AcquireControlled(ctx context.Context, key string, creator func(context.Context) (*client.Client, *Control, error)) (*Lease, bool, error) {
	return c.acquireForEpoch(ctx, key, nil, creator)
}

func (c *Cache) AcquireEpoch(ctx context.Context, key string, epoch uint64, creator func(context.Context) (*client.Client, *Control, error)) (*Lease, bool, error) {
	return c.acquireForEpoch(ctx, key, &epoch, creator)
}

func (c *Cache) acquireForEpoch(ctx context.Context, key string, epoch *uint64, creator func(context.Context) (*client.Client, *Control, error)) (*Lease, bool, error) {
	for {
		lease, cached, err := c.acquireOnce(ctx, key, epoch, creator)
		if errors.Is(err, errRetryClientAcquire) {
			continue
		}
		return lease, cached, err
	}
}

func (c *Cache) acquireOnce(ctx context.Context, key string, epoch *uint64, creator func(context.Context) (*client.Client, *Control, error)) (*Lease, bool, error) {
	if ctx == nil {
		return nil, false, fmt.Errorf("kerberos context is nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if key == "" || len(key) > 4096 || creator == nil {
		return nil, false, fmt.Errorf("invalid Kerberos client cache request")
	}
	c.Prune()
	c.mu.Lock()
	if c.closed || (epoch != nil && c.generation != *epoch) {
		c.mu.Unlock()
		return nil, false, context.Canceled
	}
	c.startWorkerLocked()
	if entry := c.entries[key]; entry != nil && !entry.retired {
		entry.refs++
		entry.used = c.now()
		c.mu.Unlock()
		return &Lease{Client: entry.value, cache: c, entry: entry}, true, nil
	}
	flightKey := fmt.Sprintf("%d:%s", c.generation, key)
	timeout := operationbudget.Timeout(ctx, defaultClientTimeout)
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
		// Copy only the profile, not the initiating waiter's deadline or cancellation.
		work, cancel := context.WithTimeout(c.generationCtx, timeout)
		work = operationbudget.Copy(work, ctx)
		creation = &clientCreation{done: make(chan struct{}), cancel: cancel, timeout: timeout}
		c.pending[flightKey] = creation
		generation := c.generation
		go c.create(work, generation, key, flightKey, creation, creator)
	}
	creation.waiters++
	c.mu.Unlock()
	return c.awaitCreation(ctx, creation, shared)
}

func (c *Cache) awaitCreation(ctx context.Context, creation *clientCreation, shared bool) (*Lease, bool, error) {
	select {
	case <-ctx.Done():
		c.leaveCreation(creation)
		return nil, false, ctx.Err()
	case <-creation.done:
	}
	if err := ctx.Err(); err != nil {
		if creation.entry != nil {
			c.release(creation.entry)
		}
		return nil, false, err
	}
	// A larger profile can replace a timed-out producer, not an actual provider rejection.
	if creation.timedOut && operationbudget.Timeout(ctx, defaultClientTimeout) > creation.timeout {
		return nil, false, errRetryClientAcquire
	}
	if creation.err != nil {
		return nil, false, creation.err
	}
	if creation.entry == nil {
		return nil, shared, nil
	}
	return &Lease{Client: creation.entry.value, cache: c, entry: creation.entry}, shared, nil
}

func (c *Cache) leaveCreation(creation *clientCreation) {
	c.mu.Lock()
	creation.waiters--
	entry := creation.entry
	last := !creation.complete && creation.waiters == 0
	if last {
		creation.cancel()
	}
	c.mu.Unlock()
	if entry != nil {
		c.release(entry)
	}
	if last {
		<-creation.done
	}
}

func (c *Cache) create(ctx context.Context, generation uint64, key, flightKey string, creation *clientCreation, creator func(context.Context) (*client.Client, *Control, error)) {
	defer creation.cancel()
	value, control, err := func() (value *client.Client, control *Control, err error) {
		defer func() {
			if recover() != nil {
				err = fmt.Errorf("kerberos client factory panicked")
			}
		}()
		return creator(ctx)
	}()
	c.mu.Lock()
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && control != nil && !control.Expires.IsZero() && !c.now().Before(control.Expires) {
		err = ErrClientExpired
	}
	stale := c.closed || c.generation != generation || creation.waiters == 0
	if err == nil && stale {
		err = context.Canceled
	}
	if err != nil && value != nil {
		c.mu.Unlock()
		value.Destroy()
		if control != nil && control.Snapshot != nil {
			EraseCredentialExport(control.Snapshot)
		}
		c.mu.Lock()
		value = nil
	}
	if err == nil && value != nil {
		entry := &cachedClient{value: value, identity: key, spns: map[string]bool{}, control: control, operation: make(chan struct{}, 1), refs: creation.waiters, expires: c.now().Add(c.ttl), used: c.now()}
		if control != nil && !control.Expires.IsZero() && control.Expires.Before(entry.expires) {
			entry.expires = control.Expires
		}
		c.entries[key], c.live[entry] = entry, true
		creation.entry = entry
	}
	creation.err, creation.complete = err, true
	creation.timedOut = !c.closed && c.generation == generation &&
		errors.Is(ctx.Err(), context.DeadlineExceeded) && errors.Is(err, context.DeadlineExceeded)
	creation.cancel()
	delete(c.pending, flightKey)
	close(creation.done)
	c.notifyLocked()
	c.mu.Unlock()
}

func (c *Cache) release(entry *cachedClient) {
	c.mu.Lock()
	entry.refs--
	destroy := entry.retired && entry.refs == 0
	c.notifyLocked()
	c.mu.Unlock()
	if destroy {
		c.destroy(entry)
	}
}

func (c *Cache) BorrowExisting(value *client.Client) (*Lease, error) {
	c.Prune()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, context.Canceled
	}
	for _, entry := range c.entries {
		if entry.value == value && !entry.retired {
			entry.refs++
			entry.used = c.now()
			return &Lease{Client: value, cache: c, entry: entry}, nil
		}
	}
	return nil, fmt.Errorf("kerberos client is not a fresh managed resource")
}

func (c *Cache) destroy(entry *cachedClient) {
	c.mu.Lock()
	if entry.destroying || entry.refs != 0 || !entry.retired {
		c.mu.Unlock()
		return
	}
	entry.destroying = true
	c.mu.Unlock()
	entry.value.Destroy()
	if entry.control != nil && entry.control.Snapshot != nil {
		EraseCredentialExport(entry.control.Snapshot)
	}
	c.mu.Lock()
	delete(c.live, entry)
	c.notifyLocked()
	c.mu.Unlock()
}

func (c *Cache) Prune() {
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

func (c *Cache) notifyLocked() { close(c.changed); c.changed = make(chan struct{}) }

// Clear removes all cached clients.
func (c *Cache) Clear() {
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

func (c *Cache) Close(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("kerberos context is nil")
	}
	c.mu.Lock()
	if !c.workerStarted {
		c.workerStarted = true
		close(c.workerDone)
	}
	c.closed = true
	c.stop()
	legacy := c.legacy
	c.legacy = map[*client.Client]*Lease{}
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
			default:
			}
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
func (c *Cache) SetDebug(enabled bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.debug = enabled
}

type Transport interface {
	SetContext(context.Context)
	ClearContext()
}

type ClientCache interface {
	Acquire(context.Context, string, func(context.Context) (*client.Client, error)) (*Lease, bool, error)
	Close(context.Context) error
	GetOrCreate(string, func() (*client.Client, error)) (*client.Client, bool, error)
	Clear()
	SetDebug(bool)
}

func (c *Cache) startWorkerLocked() {
	if c.workerStarted {
		return
	}
	c.workerStarted = true
	cache := c
	go func() {
		defer close(cache.workerDone)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				cache.Prune()
			case <-cache.lifecycle.Done():
				return
			}
		}
	}()
}

func (c *Cache) Epoch() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.generation
}

func (c *Cache) WorkerDone() <-chan struct{} { return c.workerDone }

func (c *Cache) PendingWaiters() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	count := 0
	for _, creation := range c.pending {
		count += creation.waiters
	}
	return count
}

func (lease *Lease) Identity() string { return lease.entry.identity }

func (lease *Lease) Released() bool { return lease.released.Load() }

func (lease *Lease) Retain() (*Lease, error) {
	lease.cache.mu.Lock()
	defer lease.cache.mu.Unlock()
	if lease.released.Load() || lease.entry.destroying || lease.cache.closed {
		return nil, context.Canceled
	}
	lease.entry.refs++
	return &Lease{Client: lease.Client, cache: lease.cache, entry: lease.entry}, nil
}

func (lease *Lease) ReserveSPN(identity string, limit int) error {
	if !lease.entry.spns[identity] && len(lease.entry.spns) >= limit {
		return ErrTicketCapacity
	}
	lease.entry.spns[identity] = true
	return nil
}
