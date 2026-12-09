package credential

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/operationbudget"
	"github.com/otuschhoff/gokrb5/v9/client"
	krbconfig "github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/keytab"
)

func TestCredentialProducerBudget(t *testing.T) {
	for _, mode := range []string{"same profile", "larger profile", "provider failure", "generation clear", "owner close"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				testCredentialProducerBudget(t, mode)
			})
		})
	}
}

type budgetTransport struct{ ctx context.Context }

func (transport *budgetTransport) SetContext(ctx context.Context) { transport.ctx = ctx }
func (transport *budgetTransport) ClearContext()                  { transport.ctx = nil }

func TestCredentialLeaseBudgetAndRevocation(t *testing.T) {
	for _, mode := range []string{"default", "earlier caller", "owner close"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				testCredentialLeaseBudget(t, mode)
			})
		})
	}
}

func testCredentialLeaseBudget(t *testing.T, mode string) {
	cache, ok := NewMemoryClientCache().(*Cache)
	if !ok {
		t.Fatal("expected concrete memory cache")
	}
	defer func() {
		if err := cache.Close(t.Context()); err != nil {
			t.Error(err)
		}
	}()
	transport := &budgetTransport{}
	lease, _, err := cache.AcquireControlled(t.Context(), "key", func(context.Context) (*client.Client, *Control, error) {
		value, clientErr := client.NewWithKeytab("fixture", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
		if clientErr != nil {
			return nil, nil, clientErr
		}
		return value, &Control{Transport: transport}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()

	ctx := operationbudget.With(t.Context(), 30*time.Second)
	if mode == "default" {
		ctx = t.Context()
	}
	if mode == "earlier caller" {
		short, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		ctx = short
	}
	start := time.Now()
	entered := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- lease.Use(ctx, func(*client.Client) error {
			close(entered)
			<-transport.ctx.Done()
			return transport.ctx.Err()
		})
	}()
	<-entered
	if mode == "owner close" {
		lease.Release()
		if closeErr := cache.Close(t.Context()); closeErr != nil || transport.ctx != nil {
			t.Fatalf("close did not drain transport: context installed=%t, err=%v", transport.ctx != nil, closeErr)
		}
	}
	err = <-done
	switch mode {
	case "owner close":
		if !errors.Is(err, context.Canceled) || time.Since(start) != 0 {
			t.Fatalf("revocation: err=%v, elapsed=%v", err, time.Since(start))
		}
	default:
		want := 5 * time.Second
		if mode == "earlier caller" {
			want = time.Second
		}
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != want {
			t.Fatalf("deadline: err=%v, elapsed=%v, want %v", err, time.Since(start), want)
		}
	}
	if transport.ctx != nil {
		t.Fatal("lease returned without clearing the transport")
	}
}

func testCredentialProducerBudget(t *testing.T, mode string) {
	cache, ok := NewMemoryClientCache().(*Cache)
	if !ok {
		t.Fatal("expected concrete memory cache")
	}
	defer func() {
		if err := cache.Close(t.Context()); err != nil {
			t.Error(err)
		}
	}()
	start := time.Now()
	short, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if mode == "same profile" {
		short = operationbudget.With(short, 30*time.Second)
	}
	long := operationbudget.With(t.Context(), 30*time.Second)
	epoch := cache.Epoch()
	rejected := errors.New("provider rejected acquisition")
	var budgets []time.Duration
	var completed int
	factory := func(work context.Context) (*client.Client, *Control, error) {
		defer func() { completed++ }()
		budgets = append(budgets, operationbudget.Timeout(work, defaultClientTimeout))
		if mode == "provider failure" {
			time.Sleep(2 * time.Second)
			return nil, nil, rejected
		}
		timer := time.NewTimer(6 * time.Second)
		defer timer.Stop()
		select {
		case <-work.Done():
			return nil, nil, work.Err()
		case <-timer.C:
			value, clientErr := client.NewWithKeytab("fixture", "EXAMPLE.TEST", keytab.New(), krbconfig.New())
			return value, nil, clientErr
		}
	}
	first, second := make(chan error, 1), make(chan error, 1)
	acquire := func(ctx context.Context, done chan<- error) {
		lease, _, err := cache.AcquireEpoch(ctx, "key", epoch, factory)
		lease.Release()
		done <- err
	}
	go acquire(short, first)
	synctest.Wait()
	go acquire(long, second)
	synctest.Wait()
	if cache.PendingWaiters() != 2 {
		t.Fatal("callers did not coalesce on one producer")
	}
	switch mode {
	case "generation clear":
		cache.Clear()
	case "owner close":
		if err := cache.Close(t.Context()); err != nil || completed != 1 {
			t.Fatalf("close did not join producer: completed %d, error %v", completed, err)
		}
	}
	firstErr, secondErr := <-first, <-second
	switch mode {
	case "generation clear", "owner close":
		if !errors.Is(firstErr, context.Canceled) || !errors.Is(secondErr, context.Canceled) || completed != 1 {
			t.Fatalf("revocation: first=%v second=%v completed=%d", firstErr, secondErr, completed)
		}
		return
	case "provider failure":
		if !errors.Is(firstErr, context.DeadlineExceeded) || !errors.Is(secondErr, rejected) || completed != 1 {
			t.Fatalf("rejection: first=%v second=%v completed=%d", firstErr, secondErr, completed)
		}
		return
	}
	if !errors.Is(firstErr, context.DeadlineExceeded) || secondErr != nil {
		t.Fatalf("waiter deadlines: first=%v second=%v", firstErr, secondErr)
	}
	if mode == "same profile" {
		if completed != 1 || !slices.Equal(budgets, []time.Duration{30 * time.Second}) || time.Since(start) != 6*time.Second {
			t.Fatalf("shared profile: completed %d, budgets %v, elapsed %v", completed, budgets, time.Since(start))
		}
	} else if completed != 2 || !slices.Equal(budgets, []time.Duration{5 * time.Second, 30 * time.Second}) || time.Since(start) != 11*time.Second {
		t.Fatalf("larger profile: completed %d, budgets %v, elapsed %v", completed, budgets, time.Since(start))
	}
}
