//go:build !windows

package reconfigure

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/identityquery"
)

func TestIdentityQueryLeasePinsAndCancelsRetiredGeneration(t *testing.T) {
	first, second := new(identityquery.Service), new(identityquery.Service)
	var version atomic.Uint32
	var closed atomic.Int32
	var prepares int
	manager := New(func(context.Context, *config.Config) (Candidate, error) {
		prepares++
		queries := second
		if prepares == 1 {
			queries = first
		}
		return Candidate{Handler: &testHandler{}, Queries: queries, Close: func() error {
			closed.Add(1)
			return nil
		}}, nil
	})
	release := make(chan struct{})
	var once sync.Once
	t.Cleanup(func() {
		once.Do(func() { close(release) })
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := manager.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	if err := manager.Reload(t.Context(), testSource(&version), false); err != nil {
		t.Fatal(err)
	}
	entered, retired, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- manager.WithIdentityQueries(t.Context(), func(ctx context.Context, service *identityquery.Service) error {
			if service != first {
				t.Error("borrowed wrong identity generation")
			}
			close(entered)
			<-ctx.Done()
			close(retired)
			<-release
			return nil
		})
	}()
	<-entered
	version.Add(1)
	if err := manager.Reload(t.Context(), testSource(&version), true); err != nil {
		t.Fatal(err)
	}
	select {
	case <-retired:
	case <-time.After(time.Second):
		t.Fatal("generation retirement did not cancel native query")
	}
	if closed.Load() != 0 || manager.Status().Retired != 1 {
		t.Fatal("retired generation closed while query retained its lease")
	}
	if err := manager.WithIdentityQueries(t.Context(), func(_ context.Context, service *identityquery.Service) error {
		if service != second {
			t.Error("new query borrowed retired generation")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	once.Do(func() { close(release) })
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("retired query returned success: %v", err)
	}
}

func TestIdentityQueryLeaseRefusesUnavailableAndInvalidReads(t *testing.T) {
	manager := New(func(context.Context, *config.Config) (Candidate, error) {
		return Candidate{Handler: &testHandler{}}, nil
	})
	t.Cleanup(func() {
		if err := manager.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	var version atomic.Uint32
	if err := manager.Reload(t.Context(), testSource(&version), false); err != nil {
		t.Fatal(err)
	}
	if err := manager.WithIdentityQueries(t.Context(), nil); identityquery.CodeOf(err) != identityquery.InvalidRequest {
		t.Fatal("nil identity query callback accepted", err)
	}
	called := false
	if err := manager.WithIdentityQueries(t.Context(), func(context.Context, *identityquery.Service) error {
		called = true
		return nil
	}); identityquery.CodeOf(err) != identityquery.Unavailable || called {
		t.Fatal("unavailable generation reported identity success", err, called)
	}
}
