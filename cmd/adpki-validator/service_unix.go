//go:build !windows

package main

import (
	"context"
	"log/slog"
	"os/signal"
	"syscall"
)

func runDaemonPlatform(ctx context.Context, cfg Config, logger *slog.Logger, _ string) error {
	sigCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	logger.Info("starting adpki-validator daemon",
		"poll_interval", cfg.Poll.Interval,
		"templates", cfg.Policy.Templates,
		"dry_run", cfg.Policy.DryRun,
	)
	daemon := NewDaemon(cfg, logger)
	err := daemon.Run(sigCtx)
	logger.Info("adpki-validator daemon stopped")
	return err
}
