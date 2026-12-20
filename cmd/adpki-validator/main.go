package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

func main() {
	if err := newRootCmd().Execute(); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "adpki-validator: %v\n", err)
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	var configPath string
	var serviceName string
	var once bool
	var dryRun bool
	var logLevel string
	var logFormat string

	cmd := &cobra.Command{
		Use:   "adpki-validator",
		Short: "Standalone AD CS SPN-to-SAN certificate request validator daemon",
		Long: "Polls pending AD CS certificate requests via MS-CSRA, verifies that every requested " +
			"Subject CN and DNS SAN matches the requesting computer account's Active Directory " +
			"dNSHostName and servicePrincipalName attributes, and approves or denies requests automatically.",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(configPath) == "" {
				return errors.New("--config is required")
			}
			cfg, err := LoadConfig(configPath)
			if err != nil {
				return err
			}
			if dryRun {
				cfg.Policy.DryRun = true
			}
			if strings.TrimSpace(logLevel) != "" {
				cfg.Logging.Level = strings.ToLower(strings.TrimSpace(logLevel))
			}
			if strings.TrimSpace(logFormat) != "" {
				cfg.Logging.Format = strings.ToLower(strings.TrimSpace(logFormat))
			}

			logger, err := newLogger(cfg.Logging, cmd.ErrOrStderr())
			if err != nil {
				return err
			}

			if once {
				_, runErr := NewDaemon(cfg, logger).RunOnce(cmd.Context())
				return runErr
			}
			return runDaemonPlatform(cmd.Context(), cfg, logger, serviceName)
		},
	}

	pf := cmd.PersistentFlags()
	pf.StringVarP(&configPath, "config", "c", "", "Path to adpki-validator YAML configuration file")
	cmd.Flags().BoolVar(&once, "once", false, "Process the current pending queue once and exit")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Evaluate pending requests and log decisions without approving or denying")
	cmd.Flags().StringVar(&logLevel, "log-level", "", "Override logging.level (debug, info, warn, error)")
	cmd.Flags().StringVar(&logFormat, "log-format", "", "Override logging.format (text, json)")
	cmd.Flags().StringVar(&serviceName, "service-name", defaultWindowsServiceName, "Windows SCM service name (Windows only)")

	cmd.AddCommand(newValidateConfigCmd(&configPath))
	return cmd
}

func newValidateConfigCmd(configPath *string) *cobra.Command {
	return &cobra.Command{
		Use:   "validate-config",
		Short: "Parse and validate the YAML configuration file without connecting to AD or AD CS",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(*configPath) == "" {
				return errors.New("--config is required")
			}
			cfg, err := LoadConfig(*configPath)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Configuration valid: templates=%v allowed_domains=%v poll_interval=%s dry_run=%t\n",
				cfg.Policy.Templates, cfg.Policy.AllowedDomains, cfg.Poll.Interval, cfg.Policy.DryRun)
			return nil
		},
	}
}

func newLogger(cfg LoggingConfig, w io.Writer) (*slog.Logger, error) {
	var lvl slog.Level
	switch strings.ToLower(strings.TrimSpace(cfg.Level)) {
	case "", "info":
		lvl = slog.LevelInfo
	case "debug":
		lvl = slog.LevelDebug
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		return nil, fmt.Errorf("unsupported logging.level %q (want debug, info, warn, or error)", cfg.Level)
	}

	opts := &slog.HandlerOptions{Level: lvl}
	switch strings.ToLower(strings.TrimSpace(cfg.Format)) {
	case "", "text":
		return slog.New(slog.NewTextHandler(w, opts)), nil
	case "json":
		return slog.New(slog.NewJSONHandler(w, opts)), nil
	default:
		return nil, fmt.Errorf("unsupported logging.format %q (want text or json)", cfg.Format)
	}
}

// Keep context import used across build tags.
var _ = context.Background
