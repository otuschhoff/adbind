package netutil

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

const flightTimeout = 5 * time.Second

var errFlightsClosed = errors.New("shared work owner closed")

type flightCall struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	shared  bool
	result  any
	err     error
}

// Flights coalesces daemon work by key. Its zero value is ready to use.
// It must not be copied after first use.
type Flights struct {
	mu      sync.Mutex
	pending map[string]*flightCall
	active  map[*flightCall]struct{}
	closed  bool
	drained chan struct{}
}

func (f *Flights) initialize() {
	if f.drained == nil {
		f.drained = make(chan struct{})
		f.pending = make(map[string]*flightCall)
		f.active = make(map[*flightCall]struct{})
	}
}

// Snapshot counts pending keys and their current waiters.
func (f *Flights) Snapshot() (int, int) {
	if f == nil {
		return 0, 0
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var waiters int
	for _, current := range f.pending {
		waiters += current.waiters
	}
	return len(f.pending), waiters
}

// Do joins work for key. Only the last waiter cancels and joins the producer.
// The producer must honor its context, which has an independent finite budget.
//
//nolint:revive // Preserve the established singleflight-style result order.
func (f *Flights) Do(ctx context.Context, key string, fn func(context.Context) (any, error)) (any, error, bool) {
	if f == nil {
		return nil, errors.New("shared work owner is nil"), false
	}
	if ctx == nil {
		return nil, errors.New("shared work requires context"), false
	}
	if fn == nil {
		return nil, errors.New("shared work requires function"), false
	}
	if err := ctx.Err(); err != nil {
		return nil, err, false //nolint:wrapcheck // Preserve the caller's exact context error.
	}
	f.mu.Lock()
	f.initialize()
	if f.closed {
		f.mu.Unlock()
		return nil, errFlightsClosed, false
	}
	current := f.pending[key]
	if current == nil {
		workerCtx, cancel := context.WithTimeout(context.Background(), flightTimeout)
		current = &flightCall{done: make(chan struct{}), cancel: cancel}
		f.pending[key] = current
		f.active[current] = struct{}{}
		go f.run(workerCtx, key, current, fn)
	} else {
		current.shared = true
	}
	current.waiters++
	f.mu.Unlock()

	var result any
	var err error
	select {
	case <-ctx.Done():
		err = ctx.Err()
	case <-current.done:
		result, err = current.result, current.err
	}
	f.mu.Lock()
	current.waiters--
	shared := current.shared
	last := current.waiters == 0
	if last {
		if f.pending[key] == current {
			delete(f.pending, key)
		}
		current.cancel()
	}
	f.mu.Unlock()
	if last {
		<-current.done
	}
	return result, err, shared
}

func (f *Flights) run(ctx context.Context, key string, current *flightCall, fn func(context.Context) (any, error)) {
	defer func() {
		if recovered := recover(); recovered != nil {
			current.result = nil
			current.err = fmt.Errorf("shared work worker panicked: %v", recovered)
		}
		current.cancel()
		f.mu.Lock()
		if f.pending[key] == current {
			delete(f.pending, key)
		}
		delete(f.active, current)
		close(current.done)
		if f.closed && len(f.active) == 0 {
			close(f.drained)
		}
		f.mu.Unlock()
	}()
	current.result, current.err = fn(ctx)
}

// Close stops admission, cancels owned producers, and waits for them to exit.
// An expired context bounds the wait but does not reopen admission.
func (f *Flights) Close(ctx context.Context) error {
	if f == nil {
		return nil
	}
	if ctx == nil {
		return errors.New("shared work close requires context")
	}
	f.mu.Lock()
	f.initialize()
	if !f.closed {
		f.closed = true
		for current := range f.active {
			current.cancel()
		}
		if len(f.active) == 0 {
			close(f.drained)
		}
	}
	drained := f.drained
	f.mu.Unlock()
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
