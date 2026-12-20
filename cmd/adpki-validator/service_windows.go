//go:build windows

package main

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"

	"golang.org/x/sys/windows/svc"
)

type windowsValidatorService struct {
	cfg    Config
	logger *slog.Logger
}

func (s *windowsValidatorService) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- NewDaemon(s.cfg, s.logger).Run(ctx)
	}()

	status <- svc.Status{State: svc.Running, Accepts: accepted}

	for {
		select {
		case change := <-req:
			switch change.Cmd {
			case svc.Interrogate:
				status <- change.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			}
		case err := <-done:
			if err != nil {
				s.logger.Error("validator daemon exited with error", "err", err)
				return false, 1
			}
			return false, 0
		}
	}
}

func runDaemonPlatform(ctx context.Context, cfg Config, logger *slog.Logger, serviceName string) error {
	isSvc, err := svc.IsWindowsService()
	if err != nil {
		return fmt.Errorf("detect windows service session: %w", err)
	}
	if isSvc {
		name := cmp.Or(serviceName, defaultWindowsServiceName)
		if err := svc.Run(name, &windowsValidatorService{cfg: cfg, logger: logger}); err != nil {
			return fmt.Errorf("run windows service %q: %w", name, err)
		}
		return nil
	}

	sigCtx, stop := signal.NotifyContext(ctx, os.Interrupt)
	defer stop()

	logger.Info("starting adpki-validator daemon (foreground)",
		"poll_interval", cfg.Poll.Interval,
		"templates", cfg.Policy.Templates,
		"dry_run", cfg.Policy.DryRun,
	)
	daemon := NewDaemon(cfg, logger)
	err = daemon.Run(sigCtx)
	logger.Info("adpki-validator daemon stopped")
	return err
}
