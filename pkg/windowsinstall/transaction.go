package windowsinstall

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Undo compensates one successfully or partially applied transaction action.
type Undo func(context.Context) error

// Action is a named mutation; Apply must return undo even after a partial mutation.
type Action struct {
	Name  string
	Apply func(context.Context) (Undo, error)
}

// Transaction applies bounded installation actions with reverse-order rollback.
type Transaction struct {
	Actions         []Action
	Verify          func(context.Context) error
	RollbackTimeout time.Duration
	AfterMutation   func(string) error
}

// RollbackError reports an installation failure and any incomplete compensation.
type RollbackError struct {
	Cause    error
	Failures []error
}

func (e *RollbackError) Error() string {
	return fmt.Sprintf("installation failed: %v; rollback incomplete: %v", e.Cause, errors.Join(e.Failures...))
}

func (e *RollbackError) Unwrap() []error {
	return append([]error{e.Cause}, e.Failures...)
}

// Run validates, applies, and verifies the transaction, rolling back on failure.
func (t Transaction) Run(ctx context.Context) error {
	if t.Verify == nil || len(t.Actions) == 0 || len(t.Actions) > 64 ||
		t.RollbackTimeout < 0 || t.RollbackTimeout > time.Minute {
		return errors.New("invalid installation transaction")
	}
	seen := make(map[string]bool)
	for _, action := range t.Actions {
		if action.Name == "" || action.Apply == nil || seen[action.Name] {
			return errors.New("transaction actions require unique names and implementations")
		}
		seen[action.Name] = true
	}
	var undos []struct {
		name string
		undo Undo
	}
	rollback := func(cause error) error {
		timeout := t.RollbackTimeout
		if timeout == 0 {
			timeout = 30 * time.Second
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		defer cancel()
		var failures []error
		for _, undo := range slices.Backward(undos) {
			if err := undo.undo(cleanup); err != nil {
				failures = append(failures, fmt.Errorf("undo %s: %w", undo.name, err))
			}
		}
		if len(failures) != 0 {
			return &RollbackError{Cause: cause, Failures: failures}
		}
		return cause
	}
	for _, action := range t.Actions {
		if err := ctx.Err(); err != nil {
			return rollback(err)
		}
		undo, err := action.Apply(ctx)
		if undo != nil {
			undos = append(undos, struct {
				name string
				undo Undo
			}{action.Name, undo})
		}
		if err != nil {
			return rollback(fmt.Errorf("installation stage %s: %w", action.Name, err))
		}
		if undo == nil {
			return rollback(fmt.Errorf("installation stage %s did not provide rollback", action.Name))
		}
		if t.AfterMutation != nil {
			if err := t.AfterMutation(action.Name); err != nil {
				return rollback(fmt.Errorf("after %s: %w", action.Name, err))
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return rollback(err)
	}
	if err := t.Verify(ctx); err != nil {
		return rollback(fmt.Errorf("installation verification: %w", err))
	}
	return nil
}
