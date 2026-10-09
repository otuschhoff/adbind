//go:build !windows

package main

import "context"

func controlContext() (context.Context, context.CancelFunc) {
	return context.Background(), func() {}
}
