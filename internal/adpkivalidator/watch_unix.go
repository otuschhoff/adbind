//go:build !windows

package adpkivalidator

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
)

func startPlatformEventWatcher(
	ctx context.Context,
	cfg EventWatchConfig,
	logger *slog.Logger,
	wake func(),
) (bool, func(), error) {
	if strings.EqualFold(strings.TrimSpace(cfg.Enabled), modeTrue) {
		return false, nil, errors.New("poll.event_watch.enabled=true requires Windows Event Log (EvtSubscribe); on Linux use SIGUSR1 wake-up with poll.event_watch.enabled=auto or false")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	if wake == nil {
		wake = func() {}
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGUSR1)

	watchCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				logger.Error("recovered panic in SIGUSR1 wake watcher", "panic", recovered)
			}
		}()
		for {
			select {
			case <-watchCtx.Done():
				return
			case <-sigCh:
				logger.Info("received SIGUSR1; triggering immediate validation cycle")
				wake()
			}
		}
	})

	stop := func() {
		signal.Stop(sigCh)
		cancel()
		wg.Wait()
	}
	return false, stop, nil
}
