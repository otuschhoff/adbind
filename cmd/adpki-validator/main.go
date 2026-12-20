package main

import (
	"context"
	"errors"
	"fmt"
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
			return runRootCmd(cmd, configPath, serviceName, once, dryRun, logLevel, logFormat)
		},
	}

	pf := cmd.PersistentFlags()
	pf.StringVarP(&configPath, "config", "c", "", "Path to adpki-validator YAML configuration file")
	pf.StringVar(&serviceName, "service-name", defaultServiceName, "Windows SCM service name (Windows only)")
	cmd.Flags().BoolVar(&once, "once", false, "Process the current pending queue once and exit")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Evaluate pending requests and log decisions without approving or denying")
	cmd.Flags().StringVar(&logLevel, "log-level", "", "Override logging.level (debug, info, warn, error)")
	cmd.Flags().StringVar(&logFormat, "log-format", "", "Override logging.format (text, json)")

	cmd.AddCommand(newValidateConfigCmd(&configPath))
	if svcCmd := newPlatformServiceCmd(&configPath, &serviceName); svcCmd != nil {
		cmd.AddCommand(svcCmd)
	}
	return cmd
}

func runRootCmd(cmd *cobra.Command, configPath, serviceName string, once, dryRun bool, logLevel, logFormat string) error {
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

	runningAsService, err := isNativeServiceSession()
	if err != nil {
		return err
	}
	logger, closeLogger, err := newValidatorLogger(cfg.Logging, cmd.ErrOrStderr(), runningAsService)
	if err != nil {
		return err
	}
	defer func() { _ = closeLogger() }()

	if once {
		_, runErr := NewDaemon(cfg, logger).RunOnce(cmd.Context())
		return runErr
	}
	return runDaemonPlatform(cmd.Context(), cfg, logger, serviceName)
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

// Keep context import used across build tags.
var _ = context.Background
