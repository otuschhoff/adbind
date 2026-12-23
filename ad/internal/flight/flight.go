// Package flight owns cancellable, joinable shared work. It has no import-time
// effects; the zero Group is ready to use and starts workers only on Do.
package flight

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/operationbudget"
	"github.com/otuschhoff/adbind/ad/observe"
)

// Timeout preserves the legacy total budget for shared discovery work.
const Timeout = 5 * time.Second

// ErrClosed indicates that the owner no longer admits work.
var ErrClosed = errors.New("shared work owner closed")

// ErrCapacity indicates that the owner cannot admit another distinct key.
var ErrCapacity = errors.New("shared work capacity exhausted")

type call struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	shared  bool
	result  any
	err     error
}

// Group must not be copied after first use. Calls with equal keys share work
// only within this owner. An operation context is never its lifetime context.
type Group struct {
	mu      sync.Mutex
	pending map[string]*call
	active  map[*call]struct{}
	closed  bool
	drained chan struct{}
	hooks   observe.Hooks
	timeout time.Duration
	limit   int
}

// New creates a shared work owner with the default producer budget.
func New(hooks observe.Hooks) *Group {
	return &Group{hooks: hooks}
}

// NewWithTimeout selects an explicit private producer budget. Existing New
// and zero-value owners preserve the legacy Timeout.
func NewWithTimeout(hooks observe.Hooks, timeout time.Duration) *Group {
	return &Group{hooks: hooks, timeout: timeout}
}

// NewWithTimeoutAndLimit bounds distinct active workers while allowing callers
// to join work already in flight.
func NewWithTimeoutAndLimit(hooks observe.Hooks, timeout time.Duration, limit int) *Group {
	return &Group{hooks: hooks, timeout: timeout, limit: limit}
}

func (group *Group) initialize() {
	if group.drained == nil {
		group.drained = make(chan struct{})
		group.pending = make(map[string]*call)
		group.active = make(map[*call]struct{})
	}
}

// Snapshot returns the counts of pending lookups and their waiters, respectively.
func (group *Group) Snapshot() (int, int) {
	if group == nil {
		return 0, 0
	}
	group.mu.Lock()
	defer group.mu.Unlock()
	var waiters int
	for _, current := range group.pending {
		waiters += current.waiters
	}
	return len(group.pending), waiters
}

func (group *Group) acquireCall(ctx context.Context, key string, timeout time.Duration, fn func(context.Context) (any, error)) (*call, error) {
	group.mu.Lock()
	defer group.mu.Unlock()
	group.initialize()
	if group.closed {
		return nil, ErrClosed
	}
	current := group.pending[key]
	if current == nil {
		if group.limit > 0 && len(group.active) >= group.limit {
			return nil, ErrCapacity
		}
		workerCtx, cancel := context.WithTimeout(context.Background(), timeout)
		workerCtx = operationbudget.Copy(workerCtx, ctx)
		workerCtx = observe.WithScope(workerCtx, observe.ScopeFromContext(ctx))
		current = &call{done: make(chan struct{}), cancel: cancel}
		group.pending[key] = current
		group.active[current] = struct{}{}
		go group.run(workerCtx, key, current, fn)
	} else {
		current.shared = true
	}
	current.waiters++
	return current, nil
}

// Do preserves last-waiter cancellation and waits for that worker to finish.
// fn must honor cancellation; Close can report a drain timeout but cannot
// forcibly terminate an uncooperative function. The bool records sharing.
//
//nolint:revive // Preserve the established singleflight-style result order.
func (group *Group) Do(ctx context.Context, key string, fn func(context.Context) (any, error)) (any, error, bool) {
	if group == nil {
		return nil, ErrClosed, false
	}
	if ctx == nil {
		return nil, errors.New("shared work requires context"), false
	}
	if fn == nil {
		return nil, errors.New("shared work requires callback"), false
	}
	if err := ctx.Err(); err != nil {
		return nil, err, false //nolint:wrapcheck // Preserve the caller's exact context error.
	}
	timeout := group.timeout
	if timeout == 0 {
		timeout = operationbudget.Timeout(ctx, Timeout)
	}
	if operationbudget.Timeout(ctx, 0) > 0 {
		key += "\x00" + strconv.FormatInt(int64(timeout), 10)
	}
	current, err := group.acquireCall(ctx, key, timeout, fn)
	if err != nil {
		return nil, err, false
	}

	var result any
	select {
	case <-ctx.Done():
		err = ctx.Err()
	case <-current.done:
		result, err = current.result, current.err
	}
	group.mu.Lock()
	current.waiters--
	shared := current.shared
	last := current.waiters == 0
	if last {
		if group.pending[key] == current {
			delete(group.pending, key)
		}
		current.cancel()
	}
	group.mu.Unlock()
	if last {
		<-current.done
	}
	return result, err, shared
}

func (group *Group) run(ctx context.Context, key string, current *call, fn func(context.Context) (any, error)) {
	started := time.Now()
	defer func() {
		current.cancel()
		group.mu.Lock()
		// Evict completed work from pending atomically with closing done so
		// post-completion callers never join a finished or timed-out call.
		if group.pending[key] == current {
			delete(group.pending, key)
		}
		delete(group.active, current)
		// A returned waiter must already be drainable with an expired context.
		close(current.done)
		if group.closed && len(group.active) == 0 {
			close(group.drained)
		}
		group.mu.Unlock()
	}()
	defer func() {
		if recovered := recover(); recovered != nil {
			current.result = nil
			current.err = fmt.Errorf("shared work worker panicked: %v", recovered)
		}
		group.hooks.Completed(ctx, "shared_work", started, current.err)
	}()
	current.result, current.err = fn(ctx)
}

// Close permanently stops admission, cancels all owned work and joins it.
// A canceled cleanup context still stops admission; a later Close may finish
// the drain. Fully drained owners return nil even with an expired context.
func (group *Group) Close(ctx context.Context) error {
	if group == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	group.mu.Lock()
	group.initialize()
	if !group.closed {
		group.closed = true
		for current := range group.active {
			current.cancel()
		}
		if len(group.active) == 0 {
			close(group.drained)
		}
	}
	drained := group.drained
	group.mu.Unlock()
	select {
	case <-drained:
		return nil
	default:
	}
	select {
	case <-drained:
		return nil
	case <-ctx.Done():
		return ctx.Err() //nolint:wrapcheck // Preserve the cleanup context's exact error.
	}
}
