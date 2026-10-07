package netutil

import (
	"context"
	"sync"
	"time"
)

type flight struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	shared  bool
	result  any
	err     error
}

type Flights struct {
	mu      sync.Mutex
	pending map[string]*flight
}

func (flights *Flights) Snapshot() (lookups, waiters int) {
	flights.mu.Lock()
	defer flights.mu.Unlock()
	for _, flight := range flights.pending {
		lookups++
		waiters += flight.waiters
	}
	return lookups, waiters
}

func (flights *Flights) Do(ctx context.Context, key string, fn func(context.Context) (any, error)) (any, error, bool) {
	if err := ctx.Err(); err != nil {
		return nil, err, false
	}
	flights.mu.Lock()
	if flights.pending == nil {
		flights.pending = make(map[string]*flight)
	}
	current := flights.pending[key]
	if current == nil {
		workerCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		current = &flight{done: make(chan struct{}), cancel: cancel}
		flights.pending[key] = current
		go func() {
			defer cancel()
			current.result, current.err = fn(workerCtx)
			close(current.done)
		}()
	} else {
		current.shared = true
	}
	current.waiters++
	flights.mu.Unlock()

	var result any
	var err error
	select {
	case <-ctx.Done():
		err = ctx.Err()
	case <-current.done:
		result, err = current.result, current.err
	}
	flights.mu.Lock()
	current.waiters--
	shared := current.shared
	last := current.waiters == 0
	if last {
		delete(flights.pending, key)
		current.cancel()
	}
	flights.mu.Unlock()
	if last {
		<-current.done
	}
	return result, err, shared
}
