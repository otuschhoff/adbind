package shutdown

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestDrainWaitersShareCleanupButNotDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := New()
		release := make(chan struct{})
		var stops, cleanups int
		stop := func() { stops++ }
		cleanup := func() error {
			cleanups++
			<-release
			return context.Canceled // A cleanup error can look like a wait error.
		}

		canceled, cancel := context.WithCancel(t.Context())
		cancel()
		completed, err := d.Wait(canceled, stop, cleanup)
		if !errors.Is(err, context.Canceled) || completed || stops != 1 {
			t.Errorf("first wait = (%v, %t), stop count = %d", err, completed, stops)
		}

		rejoined := make(chan struct{})
		go func() {
			defer close(rejoined)
			joined, joinErr := d.Wait(t.Context(), stop, cleanup)
			if !errors.Is(joinErr, context.Canceled) || !joined {
				t.Errorf("rejoined wait = (%v, %t), want cleanup error", joinErr, joined)
			}
		}()
		deadline, cancelDeadline := context.WithTimeout(t.Context(), time.Second)
		defer cancelDeadline()
		completed, err = d.Wait(deadline, stop, cleanup)
		if !errors.Is(err, context.DeadlineExceeded) || completed {
			t.Errorf("bounded wait = (%v, %t), want deadline", err, completed)
		}
		select {
		case <-d.Done():
			t.Error("waiter deadlines published completion before cleanup returned")
		default:
		}
		close(release)
		<-rejoined
		completed, err = d.Wait(t.Context(), stop, cleanup)
		if !errors.Is(err, context.Canceled) || !completed || stops != 1 || cleanups != 1 {
			t.Errorf("final wait = (%v, %t), stops=%d cleanups=%d", err, completed, stops, cleanups)
		}
	})
}
