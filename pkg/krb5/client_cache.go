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

var (
	// ErrClientCapacity indicates that the cache is full and has no idle client to evict.
	ErrClientCapacity = errors.New("kerberos client capacity exhausted")
	// ErrClientExpired indicates that the client can no longer be used.
	ErrClientExpired = kerberos.ErrExpired
	// errTicketCapacity indicates that the client cannot reserve another service ticket slot.
	errTicketCapacity = errors.New("kerberos service ticket capacity exhausted")

	errRetryClientAcquire = errors.New("retry Kerberos client acquisition")
	errNilCache           = errors.New("kerberos client cache is nil")
	errNilContext         = errors.New("kerberos context is nil")
	errMissingFactory     = errors.New("missing Kerberos client factory")
	errInvalidOperation   = errors.New("invalid Kerberos client operation")
	errInvalidRequest     = errors.New("invalid Kerberos client cache request")
	errInvalidLease       = errors.New("invalid Kerberos client lease")
	errInvalidSPN         = errors.New("invalid Kerberos service reservation")
	errUnmanagedClient    = errors.New("kerberos client is not a fresh managed resource")
)

const (
	defaultClientTimeout = 5 * time.Second
	defaultMaxClients    = 16
	defaultClientTTL     = 15 * time.Minute
	minAllowedClients    = 1
	maxAllowedClients    = 1024
	minClientTTL         = time.Second
	maxClientTTL         = 24 * time.Hour
	maxCacheKeyLen       = 4096
	defaultPruneInterval = time.Second
)

// ClientCacheOptions configures the client limit, lifetime, and clock.
// Zero values select the defaults.
type ClientCacheOptions struct {
	MaxClients int
	TTL        time.Duration
	Now        func() time.Time
}

type flightKey struct {
	generation uint64
	key        string
}

type cachedClient struct {
	value      *client.Client
	identity   string
	spnMu      sync.Mutex
	spns       map[string]struct{}
	control    *clientControl
	operation  chan struct{}
	refs       int
	retired    bool
	destroying bool
	expires    time.Time
	used       time.Time
}

type clientCreation struct {
	done     chan struct{}
	cancel   context.CancelFunc
	waiters  int
	budget   time.Duration
	deadline time.Time
	entry    *cachedClient
	err      error
	complete bool
	timedOut bool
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
	if lease != nil && lease.cache != nil && lease.cache.lifecycle != nil && lease.entry != nil {
		lease.once.Do(func() {
			lease.released.Store(true)
			lease.cache.release(lease.entry)
		})
	}
}

// clientControl associates a client with its transport, credential snapshot, and expiry.
type clientControl struct {
	transport clientTransport
	snapshot  *credentials.CCache
	expires   time.Time
}

func (lease *ClientLease) acquireRef() error {
	lease.cache.mu.Lock()
	defer lease.cache.mu.Unlock()
	if err := lease.checkUsableLocked(); err != nil {
		return err
	}
	lease.entry.refs++
	return nil
}

func (lease *ClientLease) checkUsableLocked() error {
	if lease.cache.workerErr != nil {
		return lease.cache.workerErr
	}
	if lease.released.Load() || lease.entry.destroying || lease.cache.closed {
		return context.Canceled
	}
	now, err := lease.cache.clockNow()
	if err != nil {
		return err
	}
	if !now.Before(lease.entry.expires) {
		return ErrClientExpired
	}
	return nil
}

// Use serializes a Kerberos operation bounded by ctx (or defaultClientTimeout
// when ctx has no deadline). MemoryClientCache close cancels both queued and
// active uses.
func (lease *ClientLease) Use(ctx context.Context, operation func(*client.Client) error) error {
	if lease == nil || lease.cache == nil || lease.cache.lifecycle == nil || lease.entry == nil || ctx == nil || operation == nil {
		return errInvalidOperation
	}
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		ctx, cancel = context.WithCancel(ctx)
	} else {
		ctx, cancel = context.WithTimeout(ctx, defaultClientTimeout)
	}
	defer cancel()
	if err := lease.acquireRef(); err != nil {
		return err
	}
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
	err := lease.checkUsableLocked()
	lease.cache.mu.Unlock()
	if err != nil {
		return err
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
	byClient         map[*client.Client]*cachedClient
	live             map[*cachedClient]struct{}
	pending          map[flightKey]*clientCreation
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
	closed           bool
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
	if options.MaxClients < minAllowedClients || options.MaxClients > maxAllowedClients || options.TTL < minClientTTL || options.TTL > maxClientTTL {
		return nil, errors.New("initialize Kerberos client cache: invalid Kerberos client cache limits")
	}
	return newMemoryClientCache(options), nil
}

func newMemoryClientCache(options ClientCacheOptions) *MemoryClientCache {
	lifecycle, stop := context.WithCancel(context.Background())
	generation, cancel := context.WithCancel(lifecycle)
	return &MemoryClientCache{
		entries:          map[string]*cachedClient{},
		byClient:         map[*client.Client]*cachedClient{},
		live:             map[*cachedClient]struct{}{},
		pending:          map[flightKey]*clientCreation{},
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
	if c == nil || c.lifecycle == nil {
		return nil, false, errNilCache
	}
	if creator == nil {
		return nil, false, errMissingFactory
	}
	lease, cached, err := c.Acquire(context.Background(), cacheKey, func(context.Context) (*client.Client, error) { return creator() })
	if err != nil || lease == nil {
		return nil, cached, err
	}
	c.mu.Lock()
	if c.closed || lease.entry.retired {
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
	if c == nil || c.lifecycle == nil {
		return nil, false, errNilCache
	}
	if creator == nil {
		return nil, false, errMissingFactory
	}
	return c.acquireForEpoch(ctx, key, nil, func(ctx context.Context) (*client.Client, *clientControl, error) {
		value, err := creator(ctx)
		return value, nil, err
	})
}

func (c *MemoryClientCache) acquireForEpoch(ctx context.Context, key string, epoch *uint64, creator func(context.Context) (*client.Client, *clientControl, error)) (*ClientLease, bool, error) {
	if c == nil || c.lifecycle == nil {
		return nil, false, errNilCache
	}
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
		return nil, false, errNilContext
	}
	if err := validateAcquireRequest(ctx, key, creator); err != nil {
		return nil, false, err
	}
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
		if !now.Before(entry.expires) {
			legacy := c.retireEntryLocked(key, entry)
			c.mu.Unlock()
			legacy.Release()
			c.destroy(entry)
			return nil, false, errRetryClientAcquire
		}
		entry.refs++
		entry.used = now
		c.mu.Unlock()
		return &ClientLease{Client: entry.value, cache: c, entry: entry}, true, nil
	}
	fkey := flightKey{generation: c.generation, key: key}
	creation := c.pending[fkey]
	if creation != nil && creation.waiters == 0 {
		done := creation.done
		c.mu.Unlock()
		select {
		case <-done:
			return nil, false, errRetryClientAcquire
		case <-ctx.Done():
			return nil, false, ctx.Err() //nolint:wrapcheck // Preserve the exact context error for callers.
		}
	}
	if creation == nil && len(c.live)+len(c.pending) >= c.maxClients {
		expired, expiredLegacy, reclaimable, err := c.retireExpiredLocked()
		if err != nil {
			c.mu.Unlock()
			return nil, false, err
		}
		if reclaimable {
			c.mu.Unlock()
			c.finishRetiredBatch(expired, expiredLegacy)
			return nil, false, errRetryClientAcquire
		}
		victim := c.retireIdleLRULocked()
		c.mu.Unlock()
		c.finishRetiredBatch(expired, expiredLegacy)
		if victim == nil {
			return nil, false, ErrClientCapacity
		}
		c.destroy(victim)
		return nil, false, errRetryClientAcquire
	}
	shared := creation != nil
	if creation == nil {
		// Scope producer work to the cache generation, not to an individual waiter.
		var work context.Context
		var cancel context.CancelFunc
		var workDeadline time.Time
		budget := defaultClientTimeout
		if deadline, ok := ctx.Deadline(); ok {
			work, cancel = context.WithDeadline(c.generationCtx, deadline)
			workDeadline = deadline
			budget = time.Until(deadline)
		} else {
			work, cancel = context.WithTimeout(c.generationCtx, defaultClientTimeout)
			workDeadline, _ = work.Deadline()
		}
		creation = &clientCreation{done: make(chan struct{}), cancel: cancel, budget: budget, deadline: workDeadline}
		c.pending[fkey] = creation
		generation := c.generation
		go c.create(work, generation, key, fkey, creation, creator)
	}
	creation.waiters++
	c.mu.Unlock()
	return c.awaitCreation(ctx, creation, shared)
}

func validateAcquireRequest(ctx context.Context, key string, creator func(context.Context) (*client.Client, *clientControl, error)) error {
	if err := ctx.Err(); err != nil {
		return err //nolint:wrapcheck // Preserve the exact context error for callers.
	}
	if key == "" || len(key) > maxCacheKeyLen || creator == nil {
		return errInvalidRequest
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
		c.retireEntryLocked(victimKey, victim)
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
	if creation.timedOut {
		deadline, hasDeadline := ctx.Deadline()
		if (hasDeadline && deadline.After(creation.deadline)) || (!hasDeadline && creation.budget < defaultClientTimeout) {
			return nil, false, errRetryClientAcquire
		}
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
	if !creation.complete && creation.waiters == 0 {
		creation.cancel()
	}
	c.mu.Unlock()
	if entry != nil {
		c.release(entry)
	}
}

func (c *MemoryClientCache) create(ctx context.Context, generation uint64, key string, fkey flightKey, creation *clientCreation, creator func(context.Context) (*client.Client, *clientControl, error)) {
	defer creation.cancel()
	locked := false
	defer func() {
		if recover() != nil {
			if !locked {
				c.mu.Lock()
				locked = true
			}
			c.completeCreationLocked(fkey, creation, errors.New("kerberos client creation panicked"))
		}
		if locked {
			c.mu.Unlock()
		}
	}()
	value, control, err := callClientFactory(ctx, creator)
	c.mu.Lock()
	locked = true
	now, err := c.validateCreatedLocked(ctx, generation, creation, value, control, err)
	if err != nil && value != nil {
		locked = false
		c.mu.Unlock()
		destroyClient(value, control)
		c.mu.Lock()
		locked = true
		value = nil
	}
	if err == nil && value != nil {
		creation.entry = c.storeClientLocked(key, value, control, creation.waiters, now)
	}
	creation.timedOut = !c.closed && c.generation == generation &&
		errors.Is(ctx.Err(), context.DeadlineExceeded) && errors.Is(err, context.DeadlineExceeded)
	c.completeCreationLocked(fkey, creation, err)
	locked = false
	c.mu.Unlock()
}

func (c *MemoryClientCache) validateCreatedLocked(ctx context.Context, generation uint64, creation *clientCreation, value *client.Client, control *clientControl, err error) (time.Time, error) {
	if err == nil {
		err = ctx.Err()
	}
	var now time.Time
	if err == nil && value != nil {
		now, err = c.clockNow()
	}
	if err == nil {
		err = c.creationErrorLocked(generation, creation, control, now)
	}
	return now, err
}

func (c *MemoryClientCache) completeCreationLocked(fkey flightKey, creation *clientCreation, err error) {
	if creation.complete {
		return
	}
	creation.err = err
	creation.complete = true
	creation.cancel()
	delete(c.pending, fkey)
	close(creation.done)
	c.notifyLocked()
}

//nolint:nonamedreturns // Recover a factory panic as an error.
func callClientFactory(ctx context.Context, creator func(context.Context) (*client.Client, *clientControl, error)) (value *client.Client, control *clientControl, err error) {
	defer func() {
		if recover() != nil {
			value = nil
			control = nil
			err = errors.New("kerberos client factory panicked")
		}
	}()
	return creator(ctx)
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
		spns:      map[string]struct{}{},
		control:   control,
		operation: make(chan struct{}, 1),
		refs:      refs,
		expires:   now.Add(c.ttl),
		used:      now,
	}
	if control != nil && !control.expires.IsZero() && control.expires.Before(entry.expires) {
		entry.expires = control.expires
	}
	c.entries[key] = entry
	c.byClient[value] = entry
	c.live[entry] = struct{}{}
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
	if c == nil || c.lifecycle == nil {
		return nil, errNilCache
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, context.Canceled
	}
	if c.workerErr != nil {
		err := c.workerErr
		c.mu.Unlock()
		return nil, err
	}
	entry := c.byClient[value]
	if entry == nil || entry.retired {
		c.mu.Unlock()
		return nil, errUnmanagedClient
	}
	now, err := c.clockNow()
	if err != nil {
		c.mu.Unlock()
		return nil, err
	}
	if !now.Before(entry.expires) {
		legacy := c.retireEntryLocked(entry.identity, entry)
		c.mu.Unlock()
		legacy.Release()
		c.destroy(entry)
		return nil, errUnmanagedClient
	}
	entry.refs++
	entry.used = now
	c.mu.Unlock()
	return &ClientLease{Client: value, cache: c, entry: entry}, nil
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
	if value != nil {
		func() {
			defer func() { _ = recover() }()
			value.Destroy()
		}()
	}
	if control != nil && control.snapshot != nil {
		func() {
			defer func() { _ = recover() }()
			eraseCredentialExport(control.snapshot)
		}()
	}
}

func (c *MemoryClientCache) retireEntryLocked(key string, entry *cachedClient) *ClientLease {
	delete(c.entries, key)
	if c.byClient[entry.value] == entry {
		delete(c.byClient, entry.value)
	}
	entry.retired = true
	legacy := c.legacy[entry.value]
	if legacy != nil && legacy.entry == entry {
		delete(c.legacy, entry.value)
		return legacy
	}
	return nil
}

func (c *MemoryClientCache) finishRetiredBatch(entries []*cachedClient, legacies []*ClientLease) {
	for _, legacy := range legacies {
		legacy.Release()
	}
	for _, entry := range entries {
		c.destroy(entry)
	}
}

func (c *MemoryClientCache) retireExpiredLocked() ([]*cachedClient, []*ClientLease, bool, error) {
	if len(c.entries) == 0 {
		return nil, nil, false, nil
	}
	now, err := c.clockNow()
	if err != nil {
		return nil, nil, false, err
	}
	var expired []*cachedClient
	var legacies []*ClientLease
	reclaimable := false
	for key, entry := range c.entries {
		if now.Before(entry.expires) {
			continue
		}
		legacy := c.retireEntryLocked(key, entry)
		expired = append(expired, entry)
		if legacy != nil {
			legacies = append(legacies, legacy)
		}
		if entry.refs == 0 || (legacy != nil && entry.refs <= 1) {
			reclaimable = true
		}
	}
	return expired, legacies, reclaimable, nil
}

// Prune retires expired entries, destroying them once no leases remain.
// Clock failures are reported by subsequent acquisitions and Close.
func (c *MemoryClientCache) Prune() {
	if c == nil || c.lifecycle == nil {
		return
	}
	var expired []*cachedClient
	var legacies []*ClientLease
	func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.workerErr != nil || len(c.entries) == 0 {
			return
		}
		var err error
		expired, legacies, _, err = c.retireExpiredLocked()
		if err != nil && c.workerErr == nil {
			c.workerErr = fmt.Errorf("kerberos cache pruning failed: %w", err)
			c.notifyLocked()
		}
	}()
	c.finishRetiredBatch(expired, legacies)
}

func (c *MemoryClientCache) notifyLocked() {
	if !c.closed {
		return
	}
	close(c.changed)
	c.changed = make(chan struct{})
}

func (c *MemoryClientCache) retireAllLocked() ([]*cachedClient, []*ClientLease) {
	retired := make([]*cachedClient, 0, len(c.entries))
	var legacies []*ClientLease
	for key, entry := range c.entries {
		if legacy := c.retireEntryLocked(key, entry); legacy != nil {
			legacies = append(legacies, legacy)
		}
		retired = append(retired, entry)
	}
	return retired, legacies
}

// Clear removes all cached clients.
func (c *MemoryClientCache) Clear() {
	if c == nil || c.lifecycle == nil {
		return
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.generationCancel()
	c.generation++
	c.generationCtx, c.generationCancel = context.WithCancel(c.lifecycle)
	retired, legacies := c.retireAllLocked()
	c.mu.Unlock()
	c.finishRetiredBatch(retired, legacies)
}

// Close cancels cache work and waits for the worker and resources to drain,
// bounded by ctx. Callers must still release their leases.
func (c *MemoryClientCache) Close(ctx context.Context) error {
	if c == nil || c.lifecycle == nil {
		return errNilCache
	}
	if ctx == nil {
		return errNilContext
	}
	c.mu.Lock()
	alreadyClosed := c.closed
	if !c.workerStarted {
		c.workerStarted = true
		close(c.workerDone)
	}
	c.closed = true
	var retired []*cachedClient
	var legacies []*ClientLease
	var legacy map[*client.Client]*ClientLease
	if !alreadyClosed {
		c.stop()
		c.generationCancel()
		c.generation++
		retired, legacies = c.retireAllLocked()
		legacy = c.legacy
		c.legacy = nil
	}
	c.mu.Unlock()
	if !alreadyClosed {
		c.finishRetiredBatch(retired, legacies)
		for _, lease := range legacy {
			lease.Release()
		}
	}
	for {
		c.mu.Lock()
		finished := len(c.live) == 0 && len(c.pending) == 0
		changed := c.changed
		c.mu.Unlock()
		if finished {
			return c.waitWorkerDone(ctx)
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return c.closeContextError(ctx)
		}
	}
}

func (c *MemoryClientCache) waitWorkerDone(ctx context.Context) error {
	// Prefer a completed worker outcome over a simultaneously expired ctx.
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

// SetDebug is retained for compatibility.
func (c *MemoryClientCache) SetDebug(bool) {}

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
	go func() {
		defer close(c.workerDone)
		defer func() {
			if recovered := recover(); recovered != nil {
				c.mu.Lock()
				c.workerErr = fmt.Errorf("kerberos cache pruning worker panicked: %v", recovered)
				c.notifyLocked()
				c.mu.Unlock()
			}
		}()
		ticker := time.NewTicker(defaultPruneInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				c.Prune()
				if c.workerFailure() != nil {
					return
				}
			case <-c.lifecycle.Done():
				return
			}
		}
	}()
}

// Epoch returns the current cache generation, which advances on Clear.
func (c *MemoryClientCache) Epoch() uint64 {
	if c == nil || c.lifecycle == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.generation
}

// WorkerDone returns a channel closed when the pruning worker stops, or when
// the cache closes without having started the worker.
func (c *MemoryClientCache) WorkerDone() <-chan struct{} {
	if c == nil || c.lifecycle == nil {
		return nil
	}
	return c.workerDone
}

// PendingWaiters returns the total number of waiters on in-flight creations.
func (c *MemoryClientCache) PendingWaiters() int {
	if c == nil || c.lifecycle == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	count := 0
	for _, creation := range c.pending {
		count += creation.waiters
	}
	return count
}

// Identity returns the cache key associated with the leased client.
func (lease *ClientLease) Identity() string {
	if lease == nil || lease.entry == nil {
		return ""
	}
	return lease.entry.identity
}

// Released reports whether Release has marked this lease as released.
func (lease *ClientLease) Released() bool {
	if lease == nil {
		return true
	}
	return lease.released.Load()
}

// Retain takes another reference to the client, which must be released separately.
func (lease *ClientLease) Retain() (*ClientLease, error) {
	if lease == nil || lease.cache == nil || lease.cache.lifecycle == nil || lease.entry == nil {
		return nil, errInvalidLease
	}
	lease.cache.mu.Lock()
	defer lease.cache.mu.Unlock()
	if lease.cache.workerErr != nil {
		return nil, lease.cache.workerErr
	}
	if lease.released.Load() || lease.entry.destroying || lease.cache.closed {
		return nil, context.Canceled
	}
	lease.entry.refs++
	return &ClientLease{Client: lease.Client, cache: lease.cache, entry: lease.entry}, nil
}

// ReserveSPN records a service identity against the ticket limit.
func (lease *ClientLease) ReserveSPN(identity string, limit int) error {
	if lease == nil || lease.entry == nil || identity == "" {
		return errInvalidSPN
	}
	if limit <= 0 {
		return errTicketCapacity
	}
	lease.entry.spnMu.Lock()
	defer lease.entry.spnMu.Unlock()
	if lease.entry.spns == nil {
		lease.entry.spns = map[string]struct{}{}
	}
	if _, ok := lease.entry.spns[identity]; !ok && len(lease.entry.spns) >= limit {
		return errTicketCapacity
	}
	lease.entry.spns[identity] = struct{}{}
	return nil
}

func (c *MemoryClientCache) acquire(ctx context.Context, key string, creator func(context.Context) (*client.Client, *clientControl, error)) (*ClientLease, error) {
	lease, _, err := c.acquireForEpoch(ctx, key, nil, creator)
	if err != nil {
		return lease, fmt.Errorf("acquire managed Kerberos client: %w", err)
	}
	return lease, nil
}

func (c *MemoryClientCache) acquireEpoch(ctx context.Context, key string, epoch uint64, creator func(context.Context) (*client.Client, *clientControl, error)) (*ClientLease, bool, error) {
	lease, cached, err := c.acquireForEpoch(ctx, key, &epoch, creator)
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
