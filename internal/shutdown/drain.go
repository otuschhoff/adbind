// Package shutdown coordinates one-time daemon drains without owning resources.
package shutdown

import (
	"context"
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
func (d *Drain) Done() <-chan struct{} { return d.done }

// Wait runs stop synchronously and cleanup asynchronously on the first call,
// even if ctx is already canceled. Each call waits independently. It returns
// true with the cleanup result, or false with the wait error.
// If both are ready, either may be returned.
func (d *Drain) Wait(ctx context.Context, stop func(), cleanup func() error) (bool, error) {
	d.once.Do(func() {
		stop()
		go func() {
			d.err = cleanup()
			close(d.done)
		}()
	})
	select {
	case <-d.done:
		return true, d.err
	case <-ctx.Done():
		return false, ctx.Err() //nolint:wrapcheck // The adapter adds its existing wait error message.
	}
}
