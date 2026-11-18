package main

import (
	"context"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/spf13/cobra"
)

func runSignalDiagnostic(cmd *cobra.Command) int {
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

		// Restore signal handling before the command can observe cancellation.
		stop()
		cancel(cause)
	}()
	defer func() {
		close(finished)
		<-joined
	}()

	return diagnosticExitCode(ctx, cmd)
}
