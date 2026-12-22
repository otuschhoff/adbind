// Package shutdown coordinates one-time daemon drains without owning resources.
package shutdown

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// Drain publishes one cleanup result to all waiters. Construct it with New.
type Drain struct {
	once sync.Once
	done chan struct{}
	err  error
}

// New returns an idle drain. Do not copy it after first use.
func New() Drain {
	return Drain{done: make(chan struct{})}
}

// Done closes after cleanup returns and its result is available.
func (d *Drain) Done() <-chan struct{} {
	if d == nil {
		return nil
	}
	return d.done
}

// Wait runs stop synchronously and cleanup asynchronously on the first call,
// even if ctx is already canceled. Each call waits independently. It returns
// true with the cleanup result, or false with the wait error.
// If both are ready, either may be returned. Panics in stop or cleanup are
// recovered and recorded as errors without deadlocking waiters.
func (d *Drain) Wait(ctx context.Context, stop func(), cleanup func() error) (bool, error) {
	if d == nil || d.done == nil {
		return false, errors.New("shutdown drain is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	d.once.Do(func() {
		stopErr := runStopSafe(stop)
		go func() {
			defer close(d.done)
			defer func() {
				if recovered := recover(); recovered != nil {
					d.err = errors.Join(d.err, fmt.Errorf("shutdown cleanup panicked: %v", recovered))
				}
			}()
			d.err = stopErr
			if cleanup != nil {
				d.err = errors.Join(d.err, cleanup())
			}
		}()
	})
	select {
	case <-d.done:
		return true, d.err
	case <-ctx.Done():
		return false, ctx.Err() //nolint:wrapcheck // The adapter adds its existing wait error message.
	}
}

func runStopSafe(stop func()) (err error) {
	if stop == nil {
		return nil
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("shutdown stop panicked: %v", recovered)
		}
	}()
	stop()
	return nil
}
