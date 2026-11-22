package netutil

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/otuschhoff/adbind/ad/readrace"
)

// HedgeResult records how many attempts started and, on success, the winning
// value, which belongs to the caller.
type HedgeResult[T any] struct {
	Value    T
	Attempts int
}

// ErrReadAttemptTimeout marks cancellation caused by a read attempt's own deadline.
var ErrReadAttemptTimeout = errors.New("read attempt deadline exceeded")

// Hedge launches at most two admitted attempts, joining cancellation before
// returning. Discard owns every result other than the successful winner.
func Hedge[T any](ctx context.Context, next func() (func(context.Context) (T, error), bool), delay time.Duration,
	retryable func(error) bool, discard func(T),
) (HedgeResult[T], error) {
	result, err := readrace.Hedge(ctx, next, delay, retryable, discard)
	outcome := HedgeResult[T]{Value: result.Value, Attempts: result.Attempts}
	if err != nil {
		return outcome, fmt.Errorf("complete hedged read: %w", err)
	}
	return outcome, nil
}
