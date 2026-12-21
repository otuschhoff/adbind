// Package diagsignal owns signal handling for diagnostic commands.
package diagsignal

import (
	"context"
	"os"
	"os/signal"
	"runtime"
	"syscall"
)

// Run restores prior signal handling before canceling the command, so a
// subsequent signal can still terminate a command stuck in noncancelable I/O.
func Run(command func(context.Context) int) int {
	if command == nil {
		return 1
	}
	signals := []os.Signal{os.Interrupt}
	if runtime.GOOS != "windows" {
		signals = append(signals, syscall.SIGTERM)
	}

	root := context.Background()
	notified, stop := signal.NotifyContext(root, signals...)
	ctx, cancel := context.WithCancelCause(root)
	finished := make(chan struct{})
	joined := make(chan struct{})
	go func() {
		defer close(joined)
		var cause error
		select {
		case <-notified.Done():
			cause = context.Cause(notified)
		case <-finished:
		}
		stop()
		cancel(cause)
	}()
	defer func() {
		close(finished)
		<-joined
	}()

	return command(ctx)
}
