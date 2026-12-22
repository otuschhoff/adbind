package credential

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/operationbudget"
	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/credentials"
)

var (
	// ErrClientCapacity indicates that the cache is full and has no idle client to evict.
	ErrClientCapacity = errors.New("kerberos client capacity exhausted")
	// ErrClientExpired indicates that the client can no longer be used.
	ErrClientExpired = errors.New("kerberos client credentials expired")
	// ErrTicketCapacity indicates that the client cannot reserve another service ticket slot.
	ErrTicketCapacity = errors.New("kerberos service ticket capacity exhausted")
)

var errRetryClientAcquire = errors.New("retry Kerberos client acquisition")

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
	spns       map[string]struct{}
	control    *Control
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
	timeout  time.Duration
	entry    *cachedClient
	err      error
	complete bool
	timedOut bool
}

// Lease holds a reference to a cached Kerberos client until Release is called.
type Lease struct {
	Client   *client.Client
	cache    *Cache
	entry    *cachedClient
	once     sync.Once
	released atomic.Bool
}

// Release drops the lease's reference. Calling it again has no effect.
func (lease *Lease) Release() {
	if lease != nil && lease.cache != nil && lease.entry != nil {
		lease.once.Do(func() {
			lease.released.Store(true)
			lease.cache.release(lease.entry)
		})
	}
}

// Control associates a client with its transport, credential snapshot, and expiry.
type Control struct {
	Transport Transport
	Snapshot  *credentials.CCache
	Expires   time.Time
}

func (lease *Lease) acquireRef(checkExpiry bool) (time.Time, error) {
	lease.cache.mu.Lock()
	defer lease.cache.mu.Unlock()
	if lease.cache.workerErr != nil {
		return time.Time{}, lease.cache.workerErr
	}
	if lease.released.Load() || lease.entry.destroying || lease.cache.closed {
		return time.Time{}, context.Canceled
	}
	now, err := lease.cache.clockNow()
	if err != nil {
		return time.Time{}, err
	}
	if checkExpiry && !now.Before(lease.entry.expires) {
		return time.Time{}, ErrClientExpired
	}
	lease.entry.refs++
	return now, nil
}

// Use serializes a Kerberos operation under the caller's scoped budget or the
// legacy finite default. Cache close cancels both queued and active uses.
func (lease *Lease) Use(ctx context.Context, operation func(*client.Client) error) error {
	if lease == nil || lease.cache == nil || lease.entry == nil || ctx == nil || operation == nil {
		return errors.New("invalid Kerberos client operation")
	}
	ctx, cancel := context.WithTimeout(ctx, operationbudget.Timeout(ctx, defaultClientTimeout))
	defer cancel()
	if _, err := lease.acquireRef(true); err != nil {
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
		return fmt.Errorf("wait for Kerberos lease slot: %w", ctx.Err())
	}
	defer func() { <-lease.entry.operation }()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("use Kerberos lease: %w", ctxErr)
	}
	lease.cache.mu.Lock()
	now, err := lease.cache.clockNow()
	expired := err == nil && !now.Before(lease.entry.expires)
	lease.cache.mu.Unlock()
	if err != nil {
		return err
	}
	if expired {
		return ErrClientExpired
	}
	if control := lease.entry.control; control != nil && control.Transport != nil {
		control.Transport.SetContext(ctx)
		defer control.Transport.ClearContext()
	}
	return operation(lease.Client)
}

// Cache manages Kerberos clients and their lifetimes across concurrent leases.
type Cache struct {
	mu               sync.Mutex
	entries          map[string]*cachedClient
	live             map[*cachedClient]struct{}
	pending          map[flightKey]*clientCreation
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
	workerErr        error
	closed           bool
	workerStarted    bool
}

//nolint:nonamedreturns // Recover a clock panic as an error.
func (c *Cache) clockNow() (now time.Time, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("kerberos cache clock panicked: %v", recovered)
		}
	}()
	return c.now(), nil
}

// NewMemoryClientCache creates a new in-memory Kerberos client cache.
//
//nolint:ireturn // Keep the existing ClientCache constructor signature for compatibility.
func NewMemoryClientCache() ClientCache {
	return newMemoryClientCache(ClientCacheOptions{
		MaxClients: defaultMaxClients,
		TTL:        defaultClientTTL,
		Now:        time.Now,
	})
}

// NewMemoryClientCacheWithOptions creates an in-memory cache with validated limits.
//
//nolint:ireturn // Keep the existing ClientCache constructor signature for compatibility.
func NewMemoryClientCacheWithOptions(options ClientCacheOptions) (ClientCache, error) {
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
		return nil, errors.New("invalid Kerberos client cache limits")
	}
	return newMemoryClientCache(options), nil
}

func newMemoryClientCache(options ClientCacheOptions) *Cache {
	lifecycle, stop := context.WithCancel(context.Background())
	generation, cancel := context.WithCancel(lifecycle)
	return &Cache{
		entries:          map[string]*cachedClient{},
		live:             map[*cachedClient]struct{}{},
		pending:          map[flightKey]*clientCreation{},
		legacy:           map[*client.Client]*Lease{},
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
func (c *Cache) GetOrCreate(cacheKey string, creator func() (*client.Client, error)) (*client.Client, bool, error) {
	if creator == nil {
		return nil, false, errors.New("missing Kerberos client factory")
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
func (c *Cache) Acquire(ctx context.Context, key string, creator func(context.Context) (*client.Client, error)) (*Lease, bool, error) {
	if creator == nil {
		return nil, false, errors.New("missing Kerberos client factory")
	}
	return c.AcquireControlled(ctx, key, func(ctx context.Context) (*client.Client, *Control, error) {
		value, err := creator(ctx)
		return value, nil, err
	})
}

// AcquireControlled is like Acquire but lets the factory attach a Control.
func (c *Cache) AcquireControlled(ctx context.Context, key string, creator func(context.Context) (*client.Client, *Control, error)) (*Lease, bool, error) {
	return c.acquireForEpoch(ctx, key, nil, creator)
}

// AcquireEpoch is like AcquireControlled but rejects an outdated cache generation.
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

//nolint:gocognit // Admission coordinates cache failure, capacity, and shared creation.
func (c *Cache) acquireOnce(ctx context.Context, key string, epoch *uint64, creator func(context.Context) (*client.Client, *Control, error)) (*Lease, bool, error) {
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
			delete(c.entries, key)
			entry.retired = true
			legacy := c.detachLegacyLocked(entry)
			c.mu.Unlock()
			c.finishRetired(entry, legacy)
			return nil, false, errRetryClientAcquire
		}
		entry.refs++
		entry.used = now
		c.mu.Unlock()
		return &Lease{Client: entry.value, cache: c, entry: entry}, true, nil
	}
	fkey := flightKey{generation: c.generation, key: key}
	timeout := operationbudget.Timeout(ctx, defaultClientTimeout)
	creation := c.pending[fkey]
	if creation != nil && creation.waiters == 0 {
		done := creation.done
		c.mu.Unlock()
		select {
		case <-done:
			return nil, false, errRetryClientAcquire
		case <-ctx.Done():
			return nil, false, fmt.Errorf("wait for abandoned Kerberos creation: %w", ctx.Err())
		}
	}
	if creation == nil && len(c.live)+len(c.pending) >= c.maxClients {
		expired, expiredLegacy, err := c.retireExpiredLocked()
		if err != nil {
			c.mu.Unlock()
			return nil, false, err
		}
		if len(expired) > 0 {
			c.mu.Unlock()
			c.finishRetiredBatch(expired, expiredLegacy)
			return nil, false, errRetryClientAcquire
		}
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
		// Copy only the profile, not the initiating waiter's deadline or cancellation.
		work, cancel := context.WithTimeout(c.generationCtx, timeout)
		work = operationbudget.Copy(work, ctx)
		creation = &clientCreation{done: make(chan struct{}), cancel: cancel, timeout: timeout}
		c.pending[fkey] = creation
		generation := c.generation
		go c.create(work, generation, key, fkey, creation, creator)
	}
	creation.waiters++
	c.mu.Unlock()
	return c.awaitCreation(ctx, creation, shared)
}

func validateAcquireRequest(ctx context.Context, key string, creator func(context.Context) (*client.Client, *Control, error)) error {
	if ctx == nil {
		return errors.New("kerberos context is nil")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("validate Kerberos cache acquire: %w", err)
	}
	if key == "" || len(key) > maxCacheKeyLen || creator == nil {
		return errors.New("invalid Kerberos client cache request")
	}
	return nil
}

// retireIdleLRULocked removes the least recently used idle entry from lookup.
// It remains live until the caller destroys it outside the lock.
func (c *Cache) retireIdleLRULocked() *cachedClient {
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

func (c *Cache) awaitCreation(ctx context.Context, creation *clientCreation, shared bool) (*Lease, bool, error) {
	select {
	case <-ctx.Done():
		c.leaveCreation(creation)
		return nil, false, fmt.Errorf("wait for Kerberos client creation: %w", ctx.Err())
	case <-creation.done:
	}
	if err := ctx.Err(); err != nil {
		if creation.entry != nil {
			c.release(creation.entry)
		}
		return nil, false, fmt.Errorf("complete Kerberos client creation: %w", err)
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

func (c *Cache) create(ctx context.Context, generation uint64, key string, fkey flightKey, creation *clientCreation, creator func(context.Context) (*client.Client, *Control, error)) {
	defer creation.cancel()
	defer func() {
		if recovered := recover(); recovered != nil {
			c.mu.Lock()
			if !creation.complete {
				creation.err = errors.New("kerberos client creation panicked")
				creation.complete = true
				delete(c.pending, fkey)
				close(creation.done)
				c.notifyLocked()
			}
			c.mu.Unlock()
		}
	}()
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
	creation.err = err
	creation.complete = true
	creation.timedOut = !c.closed && c.generation == generation &&
		errors.Is(ctx.Err(), context.DeadlineExceeded) && errors.Is(err, context.DeadlineExceeded)
	creation.cancel()
	delete(c.pending, fkey)
	close(creation.done)
	c.notifyLocked()
	c.mu.Unlock()
}

//nolint:nonamedreturns // Recover a factory panic as an error.
func callClientFactory(ctx context.Context, creator func(context.Context) (*client.Client, *Control, error)) (value *client.Client, control *Control, err error) {
	defer func() {
		if recover() != nil {
			value = nil
			control = nil
			err = errors.New("kerberos client factory panicked")
		}
	}()
	return creator(ctx)
}

func (c *Cache) creationErrorLocked(generation uint64, creation *clientCreation, control *Control, now time.Time) error {
	if c.workerErr != nil {
		return c.workerErr
	}
	if control != nil && !control.Expires.IsZero() && !now.Before(control.Expires) {
		return ErrClientExpired
	}
	if c.closed || c.generation != generation || creation.waiters == 0 {
		return context.Canceled
	}
	return nil
}

func (c *Cache) storeClientLocked(key string, value *client.Client, control *Control, refs int, now time.Time) *cachedClient {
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
	if control != nil && !control.Expires.IsZero() && control.Expires.Before(entry.expires) {
		entry.expires = control.Expires
	}
	c.entries[key] = entry
	c.live[entry] = struct{}{}
	return entry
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

// BorrowExisting leases value if it is still a fresh client managed by the cache.
func (c *Cache) BorrowExisting(value *client.Client) (*Lease, error) {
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
	for key, entry := range c.entries {
		if entry.value != value || entry.retired {
			continue
		}
		now, err := c.clockNow()
		if err != nil {
			c.mu.Unlock()
			return nil, err
		}
		if !now.Before(entry.expires) {
			delete(c.entries, key)
			entry.retired = true
			legacy := c.detachLegacyLocked(entry)
			c.mu.Unlock()
			c.finishRetired(entry, legacy)
			return nil, errors.New("kerberos client is not a fresh managed resource")
		}
		entry.refs++
		entry.used = now
		c.mu.Unlock()
		return &Lease{Client: value, cache: c, entry: entry}, nil
	}
	c.mu.Unlock()
	return nil, errors.New("kerberos client is not a fresh managed resource")
}

func (c *Cache) destroy(entry *cachedClient) {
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

func destroyClient(value *client.Client, control *Control) {
	if value != nil {
		func() {
			defer func() { _ = recover() }()
			value.Destroy()
		}()
	}
	if control != nil && control.Snapshot != nil {
		func() {
			defer func() { _ = recover() }()
			EraseCredentialExport(control.Snapshot)
		}()
	}
}

func (c *Cache) detachLegacyLocked(entry *cachedClient) *Lease {
	legacy := c.legacy[entry.value]
	if legacy != nil && legacy.entry == entry {
		delete(c.legacy, entry.value)
		return legacy
	}
	return nil
}

func (c *Cache) finishRetired(entry *cachedClient, legacy *Lease) {
	if legacy != nil {
		legacy.Release()
	}
	c.destroy(entry)
}

func (c *Cache) finishRetiredBatch(entries []*cachedClient, legacies []*Lease) {
	for _, legacy := range legacies {
		legacy.Release()
	}
	for _, entry := range entries {
		c.destroy(entry)
	}
}

func (c *Cache) retireExpiredLocked() ([]*cachedClient, []*Lease, error) {
	if len(c.entries) == 0 {
		return nil, nil, nil
	}
	now, err := c.clockNow()
	if err != nil {
		return nil, nil, err
	}
	var expired []*cachedClient
	var legacies []*Lease
	for key, entry := range c.entries {
		if !now.Before(entry.expires) {
			delete(c.entries, key)
			entry.retired = true
			expired = append(expired, entry)
			if legacy := c.detachLegacyLocked(entry); legacy != nil {
				legacies = append(legacies, legacy)
			}
		}
	}
	return expired, legacies, nil
}

// Prune retires expired entries, destroying them once no leases remain.
// Clock failures are reported by subsequent acquisitions and Close.
func (c *Cache) Prune() {
	var expired []*cachedClient
	var legacies []*Lease
	func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.workerErr != nil || len(c.entries) == 0 {
			return
		}
		var err error
		expired, legacies, err = c.retireExpiredLocked()
		if err != nil && c.workerErr == nil {
			c.workerErr = fmt.Errorf("kerberos cache pruning failed: %w", err)
			c.notifyLocked()
		}
	}()
	c.finishRetiredBatch(expired, legacies)
}

func (c *Cache) notifyLocked() {
	if !c.closed {
		return
	}
	close(c.changed)
	c.changed = make(chan struct{})
}

// Clear removes all cached clients.
func (c *Cache) Clear() {
	c.mu.Lock()
	c.generationCancel()
	c.generation++
	c.generationCtx, c.generationCancel = context.WithCancel(c.lifecycle)
	retired := make([]*cachedClient, 0, len(c.entries))
	var legacies []*Lease
	for key, entry := range c.entries {
		delete(c.entries, key)
		entry.retired = true
		retired = append(retired, entry)
		if legacy := c.detachLegacyLocked(entry); legacy != nil {
			legacies = append(legacies, legacy)
		}
	}
	c.mu.Unlock()
	c.finishRetiredBatch(retired, legacies)
}

// Close cancels cache work and waits for the worker and resources to drain,
// bounded by ctx. Callers must still release their leases.
func (c *Cache) Close(ctx context.Context) error {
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
	c.legacy = nil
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
		select {
		case <-changed:
		case <-ctx.Done():
			return c.closeContextError(ctx)
		}
	}
}

func (c *Cache) workerFailure() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.workerErr
}

func (c *Cache) closeContextError(ctx context.Context) error {
	if err := c.workerFailure(); err != nil {
		return errors.Join(err, ctx.Err())
	}
	return ctx.Err() //nolint:wrapcheck // Preserve the exact context error for callers.
}

// SetDebug is retained for ClientCache compatibility.
func (c *Cache) SetDebug(bool) {}

// Transport lets a lease scope its client's transport to the current operation.
type Transport interface {
	SetContext(context.Context)
	ClearContext()
}

// ClientCache exposes lease-based acquisition and legacy cache operations.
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
func (c *Cache) Epoch() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.generation
}

// WorkerDone returns a channel closed when the pruning worker stops, or when
// the cache closes without having started the worker.
func (c *Cache) WorkerDone() <-chan struct{} { return c.workerDone }

// PendingWaiters returns the total number of waiters on in-flight creations.
func (c *Cache) PendingWaiters() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	count := 0
	for _, creation := range c.pending {
		count += creation.waiters
	}
	return count
}

// Identity returns the cache key associated with the leased client.
func (lease *Lease) Identity() string {
	if lease == nil || lease.entry == nil {
		return ""
	}
	return lease.entry.identity
}

// Released reports whether Release has marked this lease as released.
func (lease *Lease) Released() bool {
	if lease == nil {
		return true
	}
	return lease.released.Load()
}

// MarshalInitialTGT serializes the original AS snapshot on a retained lease.
// The caller must guarantee password provenance and clear the returned bytes.
func (lease *Lease) MarshalInitialTGT() ([]byte, time.Time, error) {
	if lease == nil || lease.cache == nil || lease.entry == nil {
		return nil, time.Time{}, errors.New("invalid Kerberos client lease")
	}
	now, err := lease.acquireRef(false)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer lease.cache.release(lease.entry)

	control := lease.entry.control
	if control == nil || control.Snapshot == nil || len(control.Snapshot.GetEntries()) != 1 {
		return nil, time.Time{}, errors.New("original TGT snapshot unavailable")
	}
	offset, _ := control.Snapshot.KDCTimeOffset()
	expires := control.Expires
	if offset > 0 {
		expires = expires.Add(-offset)
	}
	if !now.Before(expires) {
		return nil, time.Time{}, ErrClientExpired
	}
	data, err := control.Snapshot.Marshal()
	return data, expires, err //nolint:wrapcheck // Public boundary redacts backend errors.
}

// Retain takes another reference to the client, which must be released separately.
func (lease *Lease) Retain() (*Lease, error) {
	if lease == nil || lease.cache == nil || lease.entry == nil {
		return nil, errors.New("invalid Kerberos client lease")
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
	return &Lease{Client: lease.Client, cache: lease.cache, entry: lease.entry}, nil
}

// ReserveSPN records a service identity against the ticket limit. It must be
// called within Use so access is serialized with other operations on the client.
func (lease *Lease) ReserveSPN(identity string, limit int) error {
	if lease == nil || lease.entry == nil || identity == "" {
		return errors.New("invalid Kerberos service reservation")
	}
	if limit <= 0 {
		return ErrTicketCapacity
	}
	if _, ok := lease.entry.spns[identity]; !ok && len(lease.entry.spns) >= limit {
		return ErrTicketCapacity
	}
	lease.entry.spns[identity] = struct{}{}
	return nil
}
