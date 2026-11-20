package netutil

import (
	"context"
	"errors"
	"time"

	"github.com/otuschhoff/adbind/ad/readrace"
)

type HedgeResult[T any] struct {
	Value    T
	Attempts int
}

var ErrReadAttemptTimeout = errors.New("read attempt deadline exceeded")

// Hedge launches at most two admitted attempts, joining cancellation before
// returning. Discard owns every result other than the successful winner.
func Hedge[T any](ctx context.Context, next func() (func(context.Context) (T, error), bool), delay time.Duration,
	retryable func(error) bool, discard func(T),
) (HedgeResult[T], error) {
	result, err := readrace.Hedge(ctx, next, delay, retryable, discard)
	return HedgeResult[T]{Value: result.Value, Attempts: result.Attempts}, err
}
