package netutil

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type drainTestListener struct {
	close func() error
}

func (listener drainTestListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (listener drainTestListener) Addr() net.Addr            { return &net.TCPAddr{} }
func (listener drainTestListener) Close() error              { return listener.close() }

func TestListenerDrainConcurrentClosePreservesCauses(t *testing.T) {
	cause := errors.New("owned listener close failure")
	for _, closeErr := range []error{nil, cause, net.ErrClosed, fmt.Errorf("already stopped: %w", net.ErrClosed)} {
		t.Run(fmt.Sprint(closeErr), func(t *testing.T) {
			work := NewWork(Limits{ShutdownTimeout: time.Second})
			var drain ListenerDrain
			var serving sync.WaitGroup
			serving.Add(1)
			var closes, releases atomic.Int32
			var release sync.Once
			listener := drainTestListener{close: func() error {
				if work.Context.Err() == nil {
					t.Error("listener closed before work cancellation")
				}
				closes.Add(1)
				serving.Done()
				return closeErr
			}}
			const callers = 8
			results := make(chan error, callers)
			for range callers {
				go func() {
					results <- drain.Close(work, &serving, nil, listener, func() {
						release.Do(func() { releases.Add(1) })
					})
				}()
			}
			for range callers {
				select {
				case err := <-results:
					if errors.Is(closeErr, cause) {
						if !errors.Is(err, cause) {
							t.Fatal("close cause lost", err)
						}
					} else if err != nil {
						t.Fatal("already-closed socket became a shutdown failure", err)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("concurrent drain stuck")
				}
			}
			wantRelease := int32(1)
			if errors.Is(closeErr, cause) {
				wantRelease = 0
			}
			if closes.Load() != 1 || releases.Load() != wantRelease || !work.Admission().Stopped {
				t.Fatal("shutdown ownership changed", closes.Load(), releases.Load(), work.Admission())
			}
		})
	}
}

func TestListenerDrainTimeoutRejoinsWithoutHidingCloseFailure(t *testing.T) {
	cause := errors.New("listener close failure")
	for _, closeErr := range []error{nil, cause} {
		t.Run(fmt.Sprint(closeErr), func(t *testing.T) {
			work := NewWork(Limits{ShutdownTimeout: time.Millisecond})
			if !work.Acquire(1) {
				t.Fatal("worker setup failed")
			}
			held := true
			t.Cleanup(func() {
				if held {
					work.Release(1)
				}
				if err := work.Wait(); err != nil {
					t.Error(err)
				}
			})
			var drain ListenerDrain
			var serving sync.WaitGroup
			var release sync.Once
			released, closed := 0, 0
			unregister := func() { release.Do(func() { released++ }) }
			listener := drainTestListener{close: func() error { closed++; return closeErr }}
			err := drain.Close(work, &serving, nil, listener, unregister)
			if err == nil || !strings.Contains(err.Error(), "shutdown exceeded") || released != 0 || closed != 1 ||
				(closeErr != nil && !errors.Is(err, cause)) {
				t.Fatal("timeout/close cause lost or ownership released", err, released, closed)
			}
			work.Release(1)
			held = false
			select {
			case <-work.done:
			case <-time.After(3 * time.Second):
				t.Fatal("late worker did not leave the work owner")
			}
			err = drain.Close(work, &serving, nil, listener, unregister)
			if closeErr != nil {
				if !errors.Is(err, cause) || strings.Contains(err.Error(), "shutdown exceeded") || released != 0 {
					t.Fatal("rejoin hid a permanent close failure", err, released)
				}
			} else if err != nil || released != 1 {
				t.Fatal("late completion could not release its owner", err, released)
			}
			if closed != 1 {
				t.Fatal("rejoin closed listeners twice")
			}
		})
	}
}

func TestListenerDrainRecoversClosePanic(t *testing.T) {
	work := NewWork(Limits{ShutdownTimeout: time.Second})
	var drain ListenerDrain
	panicking := drainTestListener{close: func() error { panic("synthetic close panic") }}
	err := drain.Close(work, nil, nil, panicking, nil)
	if err == nil || !strings.Contains(err.Error(), "close listener panicked") {
		t.Fatalf("drain.Close(panicking) = %v, want recovered panic error", err)
	}
}
