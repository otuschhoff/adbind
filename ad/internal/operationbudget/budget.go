// Package operationbudget carries an explicitly selected SDK operation budget.
package operationbudget

import (
	"context"
	"time"
)

type key struct{}

func With(ctx context.Context, timeout time.Duration) context.Context {
	return context.WithValue(ctx, key{}, timeout)
}

func Timeout(ctx context.Context, fallback time.Duration) time.Duration {
	if timeout, ok := ctx.Value(key{}).(time.Duration); ok {
		return timeout
	}
	return fallback
}

func Copy(dst, src context.Context) context.Context {
	if timeout, ok := src.Value(key{}).(time.Duration); ok {
		return With(dst, timeout)
	}
	return dst
}
