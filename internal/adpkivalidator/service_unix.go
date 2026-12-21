//go:build !windows

package adpkivalidator

import (
	"context"
	"log/slog"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/coreos/go-systemd/v22/daemon"
	"github.com/spf13/cobra"
)

func isNativeServiceSession() (bool, error) {
	return isRunningUnderSystemd(), nil
}

func newPlatformServiceCmd(_ *string, _ *string) *cobra.Command {
	return nil
}

func runDaemonPlatform(ctx context.Context, cfg Config, logger *slog.Logger, _ string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	sigCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	logger.Info("starting adpki-validator daemon",
		"poll_interval", cfg.Poll.Interval,
		"templates", cfg.Policy.Templates,
		"dry_run", cfg.Policy.DryRun,
		"systemd", isRunningUnderSystemd(),
	)

	daemonRunner := NewDaemon(cfg, logger)
	stopWatchdog := startSystemdLifecycle(sigCtx, logger, daemonRunner.LastProgress)
	defer stopWatchdog()

	err := daemonRunner.Run(sigCtx)
	_, _ = daemon.SdNotify(false, daemon.SdNotifyStopping)
	logger.Info("adpki-validator daemon stopped")
	return err
}

func startSystemdLifecycle(ctx context.Context, logger *slog.Logger, lastProgress func() time.Time) func() {
	if _, err := daemon.SdNotify(false, daemon.SdNotifyReady); err != nil {
		logger.Debug("systemd READY notification failed", "err", err)
	}

	interval, err := daemon.SdWatchdogEnabled(false)
	if err != nil || interval <= 0 {
		return func() {}
	}

	wdCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() {
		runSystemdWatchdog(wdCtx, interval, logger, lastProgress)
	})
	return func() {
		cancel()
		wg.Wait()
	}
}

func runSystemdWatchdog(ctx context.Context, interval time.Duration, logger *slog.Logger, lastProgress func() time.Time) {
	defer func() {
		if recovered := recover(); recovered != nil {
			logger.Error("recovered panic in systemd watchdog goroutine", "panic", recovered)
		}
	}()
	ticker := time.NewTicker(max(interval/2, time.Second))
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if lastProgress == nil || time.Since(lastProgress()) < interval {
				_, _ = daemon.SdNotify(false, daemon.SdNotifyWatchdog)
			}
		}
	}
}
