package dnswire

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestSharedBudgetReservesControlWithoutMultiplyingCapacity(t *testing.T) {
	budget := NewSharedBudget(3)
	first, err := budget.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	second, err := budget.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer first()
	defer second()
	waiting, cancel := context.WithCancel(t.Context())
	waiting = WithBudget(waiting, budget)
	defer cancel()
	data := make(chan error, 1)
	go func() {
		release, acquireErr := budget.Acquire(waiting)
		if release != nil {
			release()
		}
		data <- acquireErr
	}()
	control := WithControl(t.Context(), budget, nil)
	if AttemptBudget(control, NewBudget(99)) != budget {
		t.Fatal("shared budget lost")
	}
	release, err := budget.Acquire(control)
	if err != nil || budget.Active() != 3 {
		t.Fatal("reserved control slot lost", err, budget.Active())
	}
	defer release()
	select {
	case err := <-data:
		t.Fatal("data consumed reserved slot", err)
	default:
	}
	cancel()
	if err := <-data; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if budget.Active() != 3 {
		t.Fatal("canceled admission leaked capacity", budget.Active())
	}
}

func TestControlTTLHintsAreBoundedConcurrentAndPrivate(t *testing.T) {
	hints := &TTLHints{}
	if _, set := hints.Minimum(); set {
		t.Fatal("constructed hints are not empty")
	}
	ctx := WithControl(t.Context(), NewSharedBudget(4), hints)
	var workers sync.WaitGroup
	for _, ttl := range []uint32{900, 60, 12, 300} {
		workers.Go(func() {
			noteTTL(ctx, &dnsmessage.Message{Answers: []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Class: dnsmessage.ClassINET, TTL: ttl},
			}}})
		})
	}
	workers.Wait()
	if ttl, set := hints.Minimum(); !set || ttl != 12*time.Second {
		t.Fatal(ttl, set)
	}
	noteTTL(ctx, &dnsmessage.Message{Authorities: []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Class: dnsmessage.ClassINET, TTL: 30},
		Body:   &dnsmessage.SOAResource{MinTTL: 0},
	}}})
	if ttl, set := hints.Minimum(); !set || ttl != 0 {
		t.Fatal("zero negative TTL lost", ttl, set)
	}
	noteTTL(context.Background(), &dnsmessage.Message{})
	fresh := &TTLHints{}
	if _, set := fresh.Minimum(); set {
		t.Fatal("hints shared across refreshes")
	}
}

func TestSharedSingleAttemptAndElapsedContext(t *testing.T) {
	budget := NewSharedBudget(1)
	release, err := budget.Acquire(WithControl(t.Context(), budget, nil))
	if err != nil {
		t.Fatal(err)
	}
	if budget.Active() != 1 {
		t.Fatal(budget.Active())
	}
	release()
	next, err := budget.Acquire(t.Context())
	if err != nil {
		t.Fatal("single-slot data unavailable", err)
	}
	next()
	expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if !errors.Is(ContextError(expired), context.DeadlineExceeded) {
		t.Fatal(ContextError(expired))
	}
}
