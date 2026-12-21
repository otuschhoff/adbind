//go:build windows

package adpkivalidator

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	windowsServiceStopTimeout  = 15 * time.Second
	windowsServicePollInterval = 250 * time.Millisecond
	windowsServiceStopWaitHint = 5000 // milliseconds reported to SCM during StopPending
)

func isNativeServiceSession() (bool, error) {
	isSvc, err := svc.IsWindowsService()
	if err != nil {
		return false, fmt.Errorf("detect windows service session: %w", err)
	}
	return isSvc, nil
}

func newPlatformServiceCmd(configPath *string, serviceName *string) *cobra.Command {
	svcCmd := &cobra.Command{
		Use:   "service",
		Short: "Install, uninstall, start, or stop the native Windows Service",
	}

	svcCmd.AddCommand(
		&cobra.Command{
			Use:   "install",
			Short: "Register adpki-validator as a Windows Service and Event Log source",
			RunE: func(cmd *cobra.Command, _ []string) error {
				return installWindowsService(*serviceName, *configPath, cmd.OutOrStdout())
			},
		},
		&cobra.Command{
			Use:   "uninstall",
			Short: "Remove the adpki-validator Windows Service and Event Log source",
			RunE: func(cmd *cobra.Command, _ []string) error {
				return uninstallWindowsService(*serviceName, cmd.OutOrStdout())
			},
		},
		&cobra.Command{
			Use:   "start",
			Short: "Start the registered adpki-validator Windows Service",
			RunE: func(cmd *cobra.Command, _ []string) error {
				return controlWindowsService(cmd.Context(), *serviceName, true, cmd.OutOrStdout())
			},
		},
		&cobra.Command{
			Use:   "stop",
			Short: "Stop the running adpki-validator Windows Service",
			RunE: func(cmd *cobra.Command, _ []string) error {
				return controlWindowsService(cmd.Context(), *serviceName, false, cmd.OutOrStdout())
			},
		},
	)
	return svcCmd
}

func installWindowsService(serviceName, configPath string, out io.Writer) error {
	if strings.TrimSpace(configPath) == "" {
		return errors.New("--config is required for service install")
	}
	absConfig, err := filepath.Abs(configPath)
	if err != nil {
		return fmt.Errorf("resolve config path: %w", err)
	}
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable path: %w", err)
	}
	name := cmp.Or(strings.TrimSpace(serviceName), defaultServiceName)

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect Windows Service Control Manager: %w", err)
	}
	defer func() { _ = m.Disconnect() }()

	if existing, openErr := m.OpenService(name); openErr == nil {
		_ = existing.Close()
		return fmt.Errorf("windows service %q already exists", name)
	}

	s, err := m.CreateService(name, exePath, mgr.Config{
		DisplayName: "AD PKI SPN-to-SAN Validator",
		Description: "Validates pending AD CS certificate requests against Active Directory computer SPNs.",
		StartType:   mgr.StartAutomatic,
	}, "--config", absConfig, "--service-name", name)
	if err != nil {
		return fmt.Errorf("create windows service %q: %w", name, err)
	}
	defer func() { _ = s.Close() }()

	if elErr := eventlog.InstallAsEventCreate(name, eventlog.Error|eventlog.Warning|eventlog.Info); elErr != nil {
		// Ignore if the Event Log source already exists from a prior install.
		if !strings.Contains(strings.ToLower(elErr.Error()), "already exists") {
			_ = s.Delete()
			return fmt.Errorf("register Windows Event Log source %q: %w", name, elErr)
		}
	}

	_, _ = fmt.Fprintf(out, "Installed Windows service %q (binary=%s config=%s)\n", name, exePath, absConfig)
	return nil
}

func withWindowsService(serviceName string, fn func(name string, s *mgr.Service) error) error {
	name := cmp.Or(strings.TrimSpace(serviceName), defaultServiceName)
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect Windows Service Control Manager: %w", err)
	}
	defer func() { _ = m.Disconnect() }()

	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("open windows service %q: %w", name, err)
	}
	defer func() { _ = s.Close() }()
	return fn(name, s)
}

func uninstallWindowsService(serviceName string, out io.Writer) error {
	return withWindowsService(serviceName, func(name string, s *mgr.Service) error {
		if err := s.Delete(); err != nil {
			return fmt.Errorf("delete windows service %q: %w", name, err)
		}
		_ = eventlog.Remove(name)
		_, _ = fmt.Fprintf(out, "Removed Windows service %q\n", name)
		return nil
	})
}

func controlWindowsService(ctx context.Context, serviceName string, start bool, out io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	return withWindowsService(serviceName, func(name string, s *mgr.Service) error {
		if start {
			if startErr := s.Start(); startErr != nil {
				return fmt.Errorf("start windows service %q: %w", name, startErr)
			}
			_, _ = fmt.Fprintf(out, "Started Windows service %q\n", name)
			return nil
		}
		if err := stopWindowsService(ctx, name, s); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(out, "Stopped Windows service %q\n", name)
		return nil
	})
}

func stopWindowsService(ctx context.Context, name string, s *mgr.Service) error {
	status, err := s.Control(svc.Stop)
	if err != nil {
		return fmt.Errorf("stop windows service %q: %w", name, err)
	}
	deadline := time.Now().Add(windowsServiceStopTimeout)
	for status.State != svc.Stopped && time.Now().Before(deadline) {
		timer := time.NewTimer(windowsServicePollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("canceled waiting for windows service %q to stop: %w", name, ctx.Err())
		case <-timer.C:
		}
		if status, err = s.Query(); err != nil {
			return fmt.Errorf("query windows service %q: %w", name, err)
		}
	}
	if status.State != svc.Stopped {
		return fmt.Errorf("timed out after %s waiting for windows service %q to stop (state=%d)", windowsServiceStopTimeout, name, status.State)
	}
	return nil
}

type windowsValidatorService struct {
	cfg    Config
	logger *slog.Logger
}

func (s *windowsValidatorService) runProtected(ctx context.Context, done chan<- error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			s.logger.Error("recovered panic in windows validator service", "panic", recovered)
			done <- fmt.Errorf("validator service panicked: %v", recovered)
		}
	}()
	done <- NewDaemon(s.cfg, s.logger).Run(ctx)
}

func (s *windowsValidatorService) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go s.runProtected(ctx, done)

	status <- svc.Status{State: svc.Running, Accepts: accepted}

	for {
		select {
		case change := <-req:
			switch change.Cmd { //nolint:exhaustive // Only Interrogate, Stop, and Shutdown are accepted by this service.
			case svc.Interrogate:
				status <- change.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, CheckPoint: 1, WaitHint: windowsServiceStopWaitHint}
				cancel()
				s.awaitShutdown(done, status)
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

func (s *windowsValidatorService) awaitShutdown(done <-chan error, status chan<- svc.Status) {
	stopTimer := time.NewTimer(windowsServiceStopTimeout)
	defer stopTimer.Stop()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for cp := uint32(2); ; cp++ {
		select {
		case stopErr := <-done:
			if stopErr != nil {
				s.logger.Error("validator daemon exited with error on stop", "err", stopErr)
			}
			return
		case <-tick.C:
			status <- svc.Status{State: svc.StopPending, CheckPoint: cp, WaitHint: windowsServiceStopWaitHint}
		case <-stopTimer.C:
			s.logger.Error("timed out waiting for validator daemon shutdown", "timeout", windowsServiceStopTimeout)
			return
		}
	}
}

func runDaemonPlatform(ctx context.Context, cfg Config, logger *slog.Logger, serviceName string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	isSvc, err := svc.IsWindowsService()
	if err != nil {
		return fmt.Errorf("detect windows service session: %w", err)
	}
	if isSvc {
		name := cmp.Or(serviceName, defaultServiceName)
		if runErr := svc.Run(name, &windowsValidatorService{cfg: cfg, logger: logger}); runErr != nil {
			return fmt.Errorf("run windows service %q: %w", name, runErr)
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
