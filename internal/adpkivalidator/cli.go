package adpkivalidator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

// Main executes the adpki-validator CLI and returns the process exit code.
//
//nolint:nonamedreturns // Named return lets deferred panic recovery set exitCode = 1.
func Main() (exitCode int) {
	defer func() {
		if recovered := recover(); recovered != nil {
			_, _ = fmt.Fprintf(os.Stderr, "adpki-validator: unexpected panic: %v\n", recovered)
			exitCode = 1
		}
	}()
	if err := newRootCmd().Execute(); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "adpki-validator: %v\n", err)
		exitCode = 1
	}
	return exitCode
}

type rootFlags struct {
	configPath     string
	serviceName    string
	once           bool
	dryRun         bool
	logLevel       string
	logFormat      string
	credSource     string
	domain         string
	keytab         string
	ccache         string
	principal      string
	caHost         string
	caName         string
	templates      []string
	allowedDomains []string
}

func newRootCmd() *cobra.Command {
	var flags rootFlags

	cmd := &cobra.Command{
		Use:   "adpki-validator",
		Short: "Standalone AD CS SPN-to-SAN certificate request validator daemon",
		Long: "Polls pending AD CS certificate requests via MS-CSRA, verifies that every requested " +
			"Subject CN and DNS SAN matches the requesting computer account's Active Directory " +
			"dNSHostName and servicePrincipalName attributes, and approves or denies requests automatically.",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runRootCmd(cmd, flags)
		},
	}

	pf := cmd.PersistentFlags()
	pf.StringVarP(&flags.configPath, "config", "c", "", "Path to adpki-validator YAML configuration file (optional if --template is supplied)")
	pf.StringVar(&flags.serviceName, "service-name", defaultServiceName, "Windows SCM service name (Windows only)")
	cmd.Flags().BoolVar(&flags.once, "once", false, "Process the current pending queue once and exit")
	cmd.Flags().BoolVar(&flags.dryRun, "dry-run", false, "Evaluate pending requests and log decisions without approving or denying")
	cmd.Flags().StringVar(&flags.logLevel, "log-level", "", "Override logging.level (debug, info, warn, error)")
	cmd.Flags().StringVar(&flags.logFormat, "log-format", "", "Override logging.format (text, json)")
	cmd.Flags().StringVar(&flags.credSource, "cred-source", "", "Override ad.source (auto, sspi, keytab, ccache)")
	cmd.Flags().StringVar(&flags.domain, "domain", "", "Override ad.domain (auto-discovered from joined host if omitted)")
	cmd.Flags().StringVar(&flags.keytab, "keytab", "", "Override ad.keytab path")
	cmd.Flags().StringVar(&flags.ccache, "ccache", "", "Override ad.ccache path")
	cmd.Flags().StringVar(&flags.principal, "principal", "", "Override ad.principal (user@REALM)")
	cmd.Flags().StringVar(&flags.caHost, "ca-host", "", "Override ca.host (auto-discovered from AD if omitted)")
	cmd.Flags().StringVar(&flags.caName, "ca-name", "", "Override ca.name (auto-discovered from AD if omitted)")
	cmd.Flags().StringArrayVarP(&flags.templates, "template", "t", nil, "Certificate template CN or OID to validate (repeatable)")
	cmd.Flags().StringArrayVar(&flags.allowedDomains, "allowed-domain", nil, "Allowed DNS domain or <joinedDomain> (repeatable; defaults to joined AD domain)")

	cmd.AddCommand(newValidateConfigCmd(&flags.configPath))
	if svcCmd := newPlatformServiceCmd(&flags.configPath, &flags.serviceName); svcCmd != nil {
		cmd.AddCommand(svcCmd)
	}
	return cmd
}

func loadAndApplyFlags(flags rootFlags) (Config, error) {
	var cfg Config
	if strings.TrimSpace(flags.configPath) != "" {
		loaded, err := LoadConfig(flags.configPath)
		if err != nil {
			return Config{}, err
		}
		cfg = loaded
	} else if len(flags.templates) == 0 {
		return Config{}, errors.New("either --config or at least one --template is required")
	}

	applyFlagOverrides(&cfg, flags)
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func applyFlagOverrides(cfg *Config, flags rootFlags) {
	if flags.dryRun {
		cfg.Policy.DryRun = true
	}
	if v := strings.TrimSpace(flags.logLevel); v != "" {
		cfg.Logging.Level = strings.ToLower(v)
	}
	if v := strings.TrimSpace(flags.logFormat); v != "" {
		cfg.Logging.Format = strings.ToLower(v)
	}
	if v := strings.TrimSpace(flags.credSource); v != "" {
		cfg.AD.Source = strings.ToLower(v)
	}
	if v := strings.TrimSpace(flags.domain); v != "" {
		cfg.AD.Domain = v
	}
	if v := strings.TrimSpace(flags.keytab); v != "" {
		cfg.AD.Keytab = v
	}
	if v := strings.TrimSpace(flags.ccache); v != "" {
		cfg.AD.CCache = v
	}
	if v := strings.TrimSpace(flags.principal); v != "" {
		cfg.AD.Principal = v
	}
	if v := strings.TrimSpace(flags.caHost); v != "" {
		cfg.CA.Host = v
	}
	if v := strings.TrimSpace(flags.caName); v != "" {
		cfg.CA.Name = v
	}
	if len(flags.templates) > 0 {
		cfg.Policy.Templates = append([]string(nil), flags.templates...)
	}
	if len(flags.allowedDomains) > 0 {
		cfg.Policy.AllowedDomains = append([]string(nil), flags.allowedDomains...)
	}
}

func runRootCmd(cmd *cobra.Command, flags rootFlags) error {
	cfg, err := loadAndApplyFlags(flags)
	if err != nil {
		return err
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

	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	if flags.once {
		_, runErr := NewDaemon(cfg, logger).RunOnce(ctx)
		return runErr
	}
	return runDaemonPlatform(ctx, cfg, logger, flags.serviceName)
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
