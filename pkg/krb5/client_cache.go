package krb5

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/credentials"
)

// ErrClientCapacity indicates that the cache is full and has no idle client to evict.
var ErrClientCapacity = errors.New("kerberos client capacity exhausted")

var (
	// ErrClientExpired indicates that the client can no longer be used.
	ErrClientExpired = kerberos.ErrExpired
	// errTicketCapacity indicates that the client cannot reserve another service ticket slot.
	errTicketCapacity = errors.New("kerberos service ticket capacity exhausted")
)

var errRetryClientAcquire = errors.New("retry Kerberos client acquisition")

const (
	defaultClientTimeout = 5 * time.Second
	defaultMaxClients    = 16
	defaultClientTTL     = 15 * time.Minute
	maxAllowedClients    = 1024
	minClientTTL         = time.Second
	maxClientTTL         = 24 * time.Hour
)

// ClientCacheOptions configures the client limit, lifetime, and clock.
// Zero values select the defaults.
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

// ClientLease holds a reference to a cached Kerberos client until Release is called.
type ClientLease struct {
	Client   *client.Client
	cache    *MemoryClientCache
	entry    *cachedClient
	once     sync.Once
	released atomic.Bool
}

// Release drops the lease's reference. Calling it again has no effect.
func (lease *ClientLease) Release() {
	if lease != nil && lease.cache != nil {
		lease.once.Do(func() { lease.released.Store(true); lease.cache.release(lease.entry) })
	}
}

// clientControl associates a client with its transport, credential snapshot, and expiry.
type clientControl struct {
	transport clientTransport
	snapshot  *credentials.CCache
	expires   time.Time
}

// Use serializes a Kerberos operation under the caller's scoped budget or the
// legacy finite default. MemoryClientCache close cancels both queued and active uses.
func (lease *ClientLease) Use(ctx context.Context, operation func(*client.Client) error) error {
	if lease == nil || lease.cache == nil || lease.entry == nil || ctx == nil || operation == nil {
		return errors.New("invalid Kerberos client operation")
	}
	ctx, cancel := context.WithTimeout(ctx, defaultClientTimeout)
	defer cancel()
	lease.cache.mu.Lock()
	if lease.released.Load() || lease.entry.destroying || lease.cache.closed {
		lease.cache.mu.Unlock()
		return context.Canceled
	}
	now, err := lease.cache.clockNow()
	if err != nil {
		lease.cache.mu.Unlock()
		return err
	}
	if !now.Before(lease.entry.expires) {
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
		return ctx.Err() //nolint:wrapcheck // Preserve the exact context error for callers.
	}
	defer func() { <-lease.entry.operation }()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr //nolint:wrapcheck // Preserve the exact context error for callers.
	}
	lease.cache.mu.Lock()
	now, err = lease.cache.clockNow()
	expired := err == nil && !now.Before(lease.entry.expires)
	lease.cache.mu.Unlock()
	if err != nil {
		return err
	}
	if expired {
		return ErrClientExpired
	}
	if control := lease.entry.control; control != nil && control.transport != nil {
		control.transport.SetContext(ctx)
		defer control.transport.ClearContext()
	}
	return operation(lease.Client)
}

// MemoryClientCache manages Kerberos clients and their lifetimes across concurrent leases.
type MemoryClientCache struct {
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
	workerErr        error
	closed, debug    bool
	workerStarted    bool
}

//nolint:nonamedreturns // Recover a clock panic as an error.
func (c *MemoryClientCache) clockNow() (now time.Time, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("kerberos cache clock panicked: %v", recovered)
		}
	}()
	return c.now(), nil
}

// NewMemoryClientCache creates a Kerberos client cache with default limits.
func NewMemoryClientCache() *MemoryClientCache {
	return newMemoryClientCache(ClientCacheOptions{
		MaxClients: defaultMaxClients,
		TTL:        defaultClientTTL,
		Now:        time.Now,
	})
}

// NewMemoryClientCacheWithOptions creates an in-memory cache with validated limits.
func NewMemoryClientCacheWithOptions(options ClientCacheOptions) (*MemoryClientCache, error) {
	if options.MaxClients == 0 {
		options.MaxClients = defaultMaxClients
	}
	if options.TTL == 0 {
		options.TTL = defaultClientTTL
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.MaxClients < 1 || options.MaxClients > maxAllowedClients || options.TTL < minClientTTL || options.TTL > maxClientTTL {
		return nil, errors.New("initialize Kerberos client cache: invalid Kerberos client cache limits")
	}
	return newMemoryClientCache(options), nil
}

func newMemoryClientCache(options ClientCacheOptions) *MemoryClientCache {
	lifecycle, stop := context.WithCancel(context.Background())
	generation, cancel := context.WithCancel(lifecycle)
	return &MemoryClientCache{
		entries:          map[string]*cachedClient{},
		live:             map[*cachedClient]bool{},
		pending:          map[string]*clientCreation{},
		legacy:           map[*client.Client]*ClientLease{},
		maxClients:       options.MaxClients,
		ttl:              options.TTL,
		now:              options.Now,
		generationCtx:    generation,
		generationCancel: cancel,
		lifecycle:        lifecycle,
		stop:             stop,
		changed:          make(chan struct{}),
		workerDone:       make(chan struct{}),
	}
}

// GetOrCreate retrieves a cached Kerberos client or creates a new one.
// If the cache key doesn't match or the client is nil, the creator function
// is called to build a new client.
func (c *MemoryClientCache) GetOrCreate(cacheKey string, creator func() (*client.Client, error)) (*client.Client, bool, error) {
	if c == nil {
		return nil, false, errors.New("kerberos client cache is nil")
	}
	if creator == nil {
		return nil, false, errors.New("missing Kerberos client factory")
	}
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

// Acquire leases a client for key, calling creator if needed. The boolean
// reports whether a cached client or an existing creation was used.
func (c *MemoryClientCache) Acquire(ctx context.Context, key string, creator func(context.Context) (*client.Client, error)) (*ClientLease, bool, error) {
	if creator == nil {
		return nil, false, errors.New("missing Kerberos client factory")
	}
	return c.acquireControlled(ctx, key, func(ctx context.Context) (*client.Client, *clientControl, error) {
		value, err := creator(ctx)
		return value, nil, err
	})
}

// acquireControlled is like Acquire but lets the factory attach a clientControl.
func (c *MemoryClientCache) acquireControlled(ctx context.Context, key string, creator func(context.Context) (*client.Client, *clientControl, error)) (*ClientLease, bool, error) {
	return c.acquireForEpoch(ctx, key, nil, creator)
}

// acquireAtEpoch is like acquireControlled but rejects an outdated cache generation.
func (c *MemoryClientCache) acquireAtEpoch(ctx context.Context, key string, epoch uint64, creator func(context.Context) (*client.Client, *clientControl, error)) (*ClientLease, bool, error) {
	return c.acquireForEpoch(ctx, key, &epoch, creator)
}

func (c *MemoryClientCache) acquireForEpoch(ctx context.Context, key string, epoch *uint64, creator func(context.Context) (*client.Client, *clientControl, error)) (*ClientLease, bool, error) {
	for {
		lease, cached, err := c.acquireOnce(ctx, key, epoch, creator)
		if errors.Is(err, errRetryClientAcquire) {
			continue
		}
		return lease, cached, err
	}
}

//nolint:gocognit // Admission coordinates cache failure, capacity, and shared creation.
func (c *MemoryClientCache) acquireOnce(ctx context.Context, key string, epoch *uint64, creator func(context.Context) (*client.Client, *clientControl, error)) (*ClientLease, bool, error) {
	if ctx == nil {
		return nil, false, errors.New("kerberos context is nil")
	}
	if err := validateAcquireRequest(ctx, key, creator); err != nil {
		return nil, false, err
	}
	c.Prune()
	c.mu.Lock()
	if c.workerErr != nil {
		err := c.workerErr
		c.mu.Unlock()
		return nil, false, err
	}
	if c.closed || (epoch != nil && c.generation != *epoch) {
		c.mu.Unlock()
		return nil, false, context.Canceled
	}
	c.startWorkerLocked()
	if entry := c.entries[key]; entry != nil && !entry.retired {
		now, err := c.clockNow()
		if err != nil {
			c.mu.Unlock()
			return nil, false, err
		}
		entry.refs++
		entry.used = now
		c.mu.Unlock()
		return &ClientLease{Client: entry.value, cache: c, entry: entry}, true, nil
	}
	flightKey := fmt.Sprintf("%d:%s", c.generation, key)
	creation := c.pending[flightKey]
	if creation != nil && creation.waiters == 0 {
		done := creation.done
		c.mu.Unlock()
		return nil, false, awaitAbandonedCreation(ctx, done)
	}
	if creation == nil && len(c.live)+len(c.pending) >= c.maxClients {
		victim := c.retireIdleLRULocked()
		c.mu.Unlock()
		if victim == nil {
			return nil, false, ErrClientCapacity
		}
		c.destroy(victim)
		return nil, false, errRetryClientAcquire
	}
	shared := creation != nil
	if creation == nil {
		// Scope producer work to the cache generation, not to an individual waiter.
		work, cancel := context.WithTimeout(c.generationCtx, defaultClientTimeout)
		creation = &clientCreation{done: make(chan struct{}), cancel: cancel}
		c.pending[flightKey] = creation
		generation := c.generation
		go c.create(work, generation, key, flightKey, creation, creator)
	}
	creation.waiters++
	c.mu.Unlock()
	return c.awaitCreation(ctx, creation, shared)
}

func awaitAbandonedCreation(ctx context.Context, done <-chan struct{}) error {
	select {
	case <-done:
		return errRetryClientAcquire
	case <-ctx.Done():
		return ctx.Err() //nolint:wrapcheck // Preserve the exact context error for callers.
	}
}

func validateAcquireRequest(ctx context.Context, key string, creator func(context.Context) (*client.Client, *clientControl, error)) error {
	if err := ctx.Err(); err != nil {
		return err //nolint:wrapcheck // Preserve the exact context error for callers.
	}
	if key == "" || len(key) > 4096 || creator == nil {
		return errors.New("invalid Kerberos client cache request")
	}
	return nil
}

// retireIdleLRULocked removes the least recently used idle entry from lookup.
// It remains live until the caller destroys it outside the lock.
func (c *MemoryClientCache) retireIdleLRULocked() *cachedClient {
	var victimKey string
	var victim *cachedClient
	for key, entry := range c.entries {
		if entry.refs == 0 && (victim == nil || entry.used.Before(victim.used)) {
			victimKey, victim = key, entry
		}
	}
	if victim != nil {
		delete(c.entries, victimKey)
		victim.retired = true
	}
	return victim
}

func (c *MemoryClientCache) awaitCreation(ctx context.Context, creation *clientCreation, shared bool) (*ClientLease, bool, error) {
	select {
	case <-ctx.Done():
		c.leaveCreation(creation)
		return nil, false, ctx.Err() //nolint:wrapcheck // Preserve the exact context error for callers.
	case <-creation.done:
	}
	if err := ctx.Err(); err != nil {
		if creation.entry != nil {
			c.release(creation.entry)
		}
		return nil, false, err //nolint:wrapcheck // Preserve the exact context error for callers.
	}
	if creation.err != nil {
		return nil, false, creation.err
	}
	if creation.entry == nil {
		return nil, shared, nil
	}
	return &ClientLease{Client: creation.entry.value, cache: c, entry: creation.entry}, shared, nil
}

func (c *MemoryClientCache) leaveCreation(creation *clientCreation) {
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

func (c *MemoryClientCache) create(ctx context.Context, generation uint64, key, flightKey string, creation *clientCreation, creator func(context.Context) (*client.Client, *clientControl, error)) {
	defer creation.cancel()
	value, control, err := callClientFactory(ctx, creator)
	var now time.Time
	c.mu.Lock()
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && value != nil {
		now, err = c.clockNow()
	}
	if err == nil {
		err = c.creationErrorLocked(generation, creation, control, now)
	}
	if err != nil && value != nil {
		c.mu.Unlock()
		destroyClient(value, control)
		c.mu.Lock()
		value = nil
	}
	if err == nil && value != nil {
		creation.entry = c.storeClientLocked(key, value, control, creation.waiters, now)
	}
	creation.err, creation.complete = err, true
	creation.cancel()
	delete(c.pending, flightKey)
	close(creation.done)
	c.notifyLocked()
	c.mu.Unlock()
}

func callClientFactory(ctx context.Context, creator func(context.Context) (*client.Client, *clientControl, error)) (*client.Client, *clientControl, error) {
	var value *client.Client
	var control *clientControl
	var err error
	func() {
		defer func() {
			if recover() != nil {
				err = errors.New("kerberos client factory panicked")
			}
		}()
		value, control, err = creator(ctx)
	}()
	return value, control, err
}

func (c *MemoryClientCache) creationErrorLocked(generation uint64, creation *clientCreation, control *clientControl, now time.Time) error {
	if c.workerErr != nil {
		return c.workerErr
	}
	if control != nil && !control.expires.IsZero() && !now.Before(control.expires) {
		return ErrClientExpired
	}
	if c.closed || c.generation != generation || creation.waiters == 0 {
		return context.Canceled
	}
	return nil
}

func (c *MemoryClientCache) storeClientLocked(key string, value *client.Client, control *clientControl, refs int, now time.Time) *cachedClient {
	entry := &cachedClient{
		value:     value,
		identity:  key,
		spns:      map[string]bool{},
		control:   control,
		operation: make(chan struct{}, 1),
		refs:      refs,
		expires:   now.Add(c.ttl),
		used:      now,
	}
	if control != nil && !control.expires.IsZero() && control.expires.Before(entry.expires) {
		entry.expires = control.expires
	}
	c.entries[key], c.live[entry] = entry, true
	return entry
}

func (c *MemoryClientCache) release(entry *cachedClient) {
	c.mu.Lock()
	entry.refs--
	destroy := entry.retired && entry.refs == 0
	c.notifyLocked()
	c.mu.Unlock()
	if destroy {
		c.destroy(entry)
	}
}

// BorrowExisting leases value if it is still a fresh client managed by the cache.
func (c *MemoryClientCache) BorrowExisting(value *client.Client) (*ClientLease, error) {
	c.Prune()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, context.Canceled
	}
	if c.workerErr != nil {
		return nil, c.workerErr
	}
	for _, entry := range c.entries {
		if entry.value == value && !entry.retired {
			now, err := c.clockNow()
			if err != nil {
				return nil, err
			}
			entry.refs++
			entry.used = now
			return &ClientLease{Client: value, cache: c, entry: entry}, nil
		}
	}
	return nil, errors.New("kerberos client is not a fresh managed resource")
}

func (c *MemoryClientCache) destroy(entry *cachedClient) {
	c.mu.Lock()
	if entry.destroying || entry.refs != 0 || !entry.retired {
		c.mu.Unlock()
		return
	}
	entry.destroying = true
	c.mu.Unlock()
	destroyClient(entry.value, entry.control)
	c.mu.Lock()
	delete(c.live, entry)
	c.notifyLocked()
	c.mu.Unlock()
}

func destroyClient(value *client.Client, control *clientControl) {
	value.Destroy()
	if control != nil && control.snapshot != nil {
		eraseCredentialExport(control.snapshot)
	}
}

// Prune retires expired entries, destroying them once no leases remain.
// Clock failures are reported by subsequent acquisitions and Close.
func (c *MemoryClientCache) Prune() {
	var expired []*cachedClient
	func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.workerErr != nil || len(c.entries) == 0 {
			return
		}
		now, err := c.clockNow()
		if err != nil {
			if c.workerErr == nil {
				c.workerErr = fmt.Errorf("kerberos cache pruning failed: %w", err)
				c.notifyLocked()
			}
			return
		}
		for key, entry := range c.entries {
			if !now.Before(entry.expires) {
				delete(c.entries, key)
				entry.retired = true
				expired = append(expired, entry)
			}
		}
	}()
	for _, entry := range expired {
		c.destroy(entry)
	}
}

func (c *MemoryClientCache) notifyLocked() { close(c.changed); c.changed = make(chan struct{}) }

// Clear removes all cached clients.
func (c *MemoryClientCache) Clear() {
	c.mu.Lock()
	c.generationCancel()
	c.generation++
	c.generationCtx, c.generationCancel = context.WithCancel(c.lifecycle)
	retired := make([]*cachedClient, 0, len(c.entries))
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

// Close cancels cache work and waits for the worker and resources to drain,
// bounded by ctx. Callers must still release their leases.
func (c *MemoryClientCache) Close(ctx context.Context) error {
	if ctx == nil {
		return errors.New("kerberos context is nil")
	}
	c.mu.Lock()
	if !c.workerStarted {
		c.workerStarted = true
		close(c.workerDone)
	}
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
				return c.workerFailure()
			default:
			}
			select {
			case <-c.workerDone:
				return c.workerFailure()
			case <-ctx.Done():
				return c.closeContextError(ctx)
			}
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return c.closeContextError(ctx)
		}
	}
}

func (c *MemoryClientCache) workerFailure() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.workerErr
}

func (c *MemoryClientCache) closeContextError(ctx context.Context) error {
	if err := c.workerFailure(); err != nil {
		return errors.Join(err, ctx.Err())
	}
	return ctx.Err() //nolint:wrapcheck // Preserve the exact context error for callers.
}

// SetDebug enables/disables debug logging for cache operations.
func (c *MemoryClientCache) SetDebug(enabled bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.debug = enabled
}

// clientTransport lets a lease scope its client's transport to the current operation.
type clientTransport interface {
	SetContext(context.Context)
	ClearContext()
}

func (c *MemoryClientCache) startWorkerLocked() {
	if c.workerStarted {
		return
	}
	c.workerStarted = true
	cache := c
	go func() {
		defer close(cache.workerDone)
		defer func() {
			if recovered := recover(); recovered != nil {
				cache.mu.Lock()
				cache.workerErr = fmt.Errorf("kerberos cache pruning worker panicked: %v", recovered)
				cache.notifyLocked()
				cache.mu.Unlock()
			}
		}()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				cache.Prune()
				if cache.workerFailure() != nil {
					return
				}
			case <-cache.lifecycle.Done():
				return
			}
		}
	}()
}

// Epoch returns the current cache generation, which advances on Clear.
func (c *MemoryClientCache) Epoch() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.generation
}

// WorkerDone returns a channel closed when the pruning worker stops, or when
// the cache closes without having started the worker.
func (c *MemoryClientCache) WorkerDone() <-chan struct{} { return c.workerDone }

// PendingWaiters returns the total number of waiters on in-flight creations.
func (c *MemoryClientCache) PendingWaiters() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	count := 0
	for _, creation := range c.pending {
		count += creation.waiters
	}
	return count
}

// Identity returns the cache key associated with the leased client.
func (lease *ClientLease) Identity() string { return lease.entry.identity }

// Released reports whether Release has marked this lease as released.
func (lease *ClientLease) Released() bool { return lease.released.Load() }

// Retain takes another reference to the client, which must be released separately.
func (lease *ClientLease) Retain() (*ClientLease, error) {
	lease.cache.mu.Lock()
	defer lease.cache.mu.Unlock()
	if lease.released.Load() || lease.entry.destroying || lease.cache.closed {
		return nil, context.Canceled
	}
	lease.entry.refs++
	return &ClientLease{Client: lease.Client, cache: lease.cache, entry: lease.entry}, nil
}

// ReserveSPN records a service identity against the ticket limit. It must be
// called within Use so access is serialized with other operations on the client.
func (lease *ClientLease) ReserveSPN(identity string, limit int) error {
	if !lease.entry.spns[identity] && len(lease.entry.spns) >= limit {
		return errTicketCapacity
	}
	lease.entry.spns[identity] = true
	return nil
}

func (c *MemoryClientCache) acquire(ctx context.Context, key string, creator func(context.Context) (*client.Client, *clientControl, error)) (*ClientLease, error) {
	lease, _, err := c.acquireControlled(ctx, key, creator)
	if err != nil {
		return lease, fmt.Errorf("acquire managed Kerberos client: %w", err)
	}
	return lease, nil
}

func (c *MemoryClientCache) acquireEpoch(ctx context.Context, key string, epoch uint64, creator func(context.Context) (*client.Client, *clientControl, error)) (*ClientLease, bool, error) {
	lease, cached, err := c.acquireAtEpoch(ctx, key, epoch, creator)
	if err != nil {
		return lease, cached, fmt.Errorf("acquire managed Kerberos client for current epoch: %w", err)
	}
	return lease, cached, nil
}

func (c *MemoryClientCache) borrowExisting(value *client.Client) (*ClientLease, error) {
	lease, err := c.BorrowExisting(value)
	if err != nil {
		return lease, fmt.Errorf("borrow cached Kerberos client: %w", err)
	}
	return lease, nil
}
func (c *MemoryClientCache) prune() { c.Prune() }
