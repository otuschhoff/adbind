// Package conn contains operation-owned transport cancellation.
package conn

import (
	"context"
	"io"
	"sync"
)

// CloseOnCancel closes a transport when ctx ends. The returned cleanup either
// prevents the callback or joins it, and is safe to repeat. A nil ctx or
// transport returns a no-op cleanup. Transport close is best-effort; the
// operation remains responsible for its I/O error and normal close. An
// uncooperative Close remains visible to the operation's drain owner.
func CloseOnCancel(ctx context.Context, transport io.Closer) func() {
	if ctx == nil || transport == nil {
		return func() {}
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		_ = transport.Close()
	})
	var once sync.Once
	return func() {
		once.Do(func() {
			if !stop() {
				<-done
			}
		})
	}
}
