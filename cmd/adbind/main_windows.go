package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
	"github.com/spf13/cobra"
	"golang.org/x/sys/windows"
)

var version = "v0.1.0+dev"

func main() {
	cmd := newWindowsCommand()
	if err := cmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func newWindowsCommand() *cobra.Command {
	var configPath, stateDir string
	var platformCheck, service bool
	cmd := &cobra.Command{
		Use: "adbind", Short: "Windows Active Directory proxy (platform qualification only)",
		Version: version, SilenceUsage: true, SilenceErrors: true, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if service {
				return errors.New("Windows SCM execution is not implemented (W13); --service is unsupported")
			}
			if !platformCheck {
				return fmt.Errorf("%w; W02 provides only explicit --platform-check foreground qualification", config.ErrRuntimeUnsupported)
			}
			paths, err := windowsplatform.DefaultPaths()
			if err != nil {
				return err
			}
			if configPath == "" {
				configPath = paths.Config
			}
			if stateDir == "" {
				stateDir = paths.StateDir
			}
			cfg, err := config.LoadConfigPlan(configPath)
			if err != nil {
				return err
			}
			if cfg.Profile() != config.WindowsProxyProfile {
				return errors.New("Windows foreground qualification requires windows_proxy")
			}
			if cfg.Kerberos.Keytab == "" {
				cfg.Kerberos.Keytab = paths.Keytab
			}
			if cfg.Logging == nil {
				cfg.Logging = &config.LoggingConfig{}
			}
			if cfg.Logging.File.Path == "" {
				cfg.Logging.File.Path = paths.LogFile
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer stop()
			// SSH/launcher processes can pass an inherited Ctrl+C ignore flag.
			control := windows.NewLazySystemDLL("kernel32.dll").NewProc("SetConsoleCtrlHandler")
			if ok, _, err := control.Call(0, 0); ok == 0 {
				return fmt.Errorf("enable foreground console interrupts: %w", err)
			}
			return runPlatformCheck(ctx, stateDir, cfg, cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&configPath, "config", "", "Absolute config path (default: ProgramData known folder/adbind/config.yaml)")
	cmd.Flags().StringVar(&stateDir, "state-dir", "", "Absolute private state directory (default: ProgramData known folder/adbind/state)")
	cmd.Flags().BoolVar(&platformCheck, "platform-check", false, "Qualify foreground platform lifecycle only; no proxy listeners, AD or configured log sinks")
	cmd.Flags().BoolVar(&service, "service", false, "SCM execution (not implemented)")
	return cmd
}

func runPlatformCheck(ctx context.Context, stateDir string, cfg *config.Config, output io.Writer) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := cfg.ValidatePlan(); err != nil {
		return err
	}
	settings, err := cfg.EffectiveWindowsSettings()
	if err != nil {
		return err
	}
	owner, err := windowsplatform.OpenState(stateDir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, owner.Close()) }()
	if _, err := fmt.Fprintf(output, "W02 platform-check running: readiness=unavailable; state=%s; keytab=%s\nNo proxy listeners, AD operations, or configured log sinks are active. Ctrl+C stops this qualification process.\n", stateDir, settings.KeytabPath); err != nil {
		return err
	}
	<-ctx.Done()
	started := time.Now()
	if err := owner.Close(); err != nil {
		return fmt.Errorf("foreground state drain failed: %w", err)
	}
	if elapsed := time.Since(started); elapsed > cfg.ServiceLimits.WithDefaults().ShutdownTimeout {
		return fmt.Errorf("foreground drain exceeded shutdown budget: %s", elapsed)
	}
	_, err = fmt.Fprintln(output, "W02 platform-check stopped; state handles released")
	return err
}
