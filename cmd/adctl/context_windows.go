package main

import (
	"context"
	"os"
	"os/signal"
)

func controlContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt)
}
