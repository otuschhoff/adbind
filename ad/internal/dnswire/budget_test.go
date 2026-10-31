package dnswire

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestBudgetAdmissionAndCanceledAcquisition(t *testing.T) {
	budget := NewBudget(1)
	release, err := budget.Acquire(t.Context())
	if err != nil || budget.Active() != 1 {
		t.Fatal(err, budget.Active())
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := budget.Acquire(canceled); !errors.Is(err, context.Canceled) || budget.Active() != 1 {
		t.Fatal("canceled waiter acquired capacity", err, budget.Active())
	}
	waiting, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	acquired := make(chan func(), 1)
	go func() {
		next, err := budget.Acquire(waiting)
		if err != nil {
			acquired <- nil
			return
		}
		acquired <- next
	}()
	release()
	select {
	case next := <-acquired:
		if next == nil || budget.Active() != 1 {
			t.Fatal("waiting admission failed", budget.Active())
		}
		next()
	case <-waiting.Done():
		t.Fatal(waiting.Err())
	}
	if budget.Active() != 0 {
		t.Fatal("slot leaked", budget.Active())
	}
}
