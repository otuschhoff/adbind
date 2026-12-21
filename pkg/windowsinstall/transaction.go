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

const (
	maxTransactionActions  = 64
	maxRollbackTimeout     = time.Minute
	defaultRollbackTimeout = 30 * time.Second
)

// RollbackError reports an installation failure and any incomplete compensation.
type RollbackError struct {
	Cause    error
	Failures []error
}

func (e *RollbackError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("installation failed: %v; rollback incomplete: %v", e.Cause, errors.Join(e.Failures...))
}

func (e *RollbackError) Unwrap() []error {
	if e == nil {
		return nil
	}
	return append([]error{e.Cause}, e.Failures...)
}

// Run validates, applies, and verifies the transaction, rolling back on failure.
func (t Transaction) Run(ctx context.Context) error {
	if ctx == nil {
		return errors.New("installation transaction requires a context")
	}
	if err := t.validate(); err != nil {
		return err
	}
	undos := make([]namedUndo, 0, len(t.Actions))
	rollback := func(cause error) error { return t.rollback(ctx, undos, cause) }
	for _, action := range t.Actions {
		if err := ctx.Err(); err != nil {
			return rollback(err)
		}
		undo, err := t.apply(ctx, action)
		if undo != nil {
			undos = append(undos, namedUndo{name: action.Name, undo: undo})
		}
		if err != nil {
			return rollback(err)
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

type namedUndo struct {
	name string
	undo Undo
}

func (t Transaction) validate() error {
	if t.Verify == nil || len(t.Actions) == 0 || len(t.Actions) > maxTransactionActions ||
		t.RollbackTimeout < 0 || t.RollbackTimeout > maxRollbackTimeout {
		return errors.New("invalid installation transaction")
	}
	seen := make(map[string]bool, len(t.Actions))
	for _, action := range t.Actions {
		if action.Name == "" || action.Apply == nil || seen[action.Name] {
			return errors.New("transaction actions require unique names and implementations")
		}
		seen[action.Name] = true
	}
	return nil
}

func (t Transaction) apply(ctx context.Context, action Action) (Undo, error) {
	undo, err := action.Apply(ctx)
	if err != nil {
		return undo, fmt.Errorf("installation stage %s: %w", action.Name, err)
	}
	if undo == nil {
		return nil, fmt.Errorf("installation stage %s did not provide rollback", action.Name)
	}
	if t.AfterMutation != nil {
		if err := t.AfterMutation(action.Name); err != nil {
			return undo, fmt.Errorf("after %s: %w", action.Name, err)
		}
	}
	return undo, nil
}

func (t Transaction) rollback(ctx context.Context, undos []namedUndo, cause error) error {
	timeout := t.RollbackTimeout
	if timeout == 0 {
		timeout = defaultRollbackTimeout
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
