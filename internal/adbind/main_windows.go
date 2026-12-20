package adbind

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
	"github.com/otuschhoff/adbind/pkg/windowsinstall"
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
	"github.com/otuschhoff/adbind/pkg/windowsservice"
)

// Main executes the Windows adbind proxy service CLI with the linked release version.
func Main(version string) int {
	logger := logging.NewStartupLogger(false)
	defer logger.DrainStartup()
	cmd := newWindowsCommand(logger, version)
	if err := cmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	return 0
}

func newWindowsCommand(appLogger *logging.Logger, version string) *cobra.Command {
	var configPath, stateDir, name string
	var platformCheck, service bool
	var verifyCredentials bool
	var acknowledgeRace, acknowledgeCache bool
	var generation uint64
	cmd := &cobra.Command{
		Use: "adbind", Short: "Windows Active Directory proxy service",
		Version: version, SilenceUsage: true, SilenceErrors: true, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requireWindowsSCM(service); err != nil {
				return err
			}
			installed := windowsservice.InstalledOptions{
				Name: name, StateDirectory: stateDir, Generation: generation, VerifyCredentials: verifyCredentials,
				StartupLogger:           appLogger,
				AcknowledgeAuthRaceRisk: acknowledgeRace, AcknowledgePasswordCacheRisk: acknowledgeCache,
			}
			if service && !platformCheck {
				opts, factory, err := managedWindowsServicePlan(appLogger, configPath, installed)
				if err != nil {
					return err
				}
				return windowsservice.RunSCM(opts, factory)
			}
			paths, err := windowsplatform.DefaultPaths()
			if err != nil {
				return fmt.Errorf("resolve default adbind paths: %w", err)
			}
			configPath = cmp.Or(configPath, paths.Config)
			stateDir = cmp.Or(stateDir, paths.StateDir)
			cfg, err := loadWindowsCommandPlan(appLogger, configPath, paths)
			if err != nil {
				return err
			}
			if service {
				return runQualification(cmd.Context(), appLogger, stateDir, cfg, cmd.OutOrStdout(), name, true)
			}
			installed.StateDirectory = stateDir
			return runWindowsForegroundCommand(appLogger, cmd, configPath, paths, cfg, installed, platformCheck)
		},
	}
	cmd.Flags().StringVar(&configPath, "config", "", "Absolute config path (default: ProgramData known folder/adbind/config.yaml)")
	cmd.Flags().StringVar(&stateDir, "state-dir", "", "Absolute private state directory (default: ProgramData known folder/adbind/state)")
	cmd.Flags().BoolVar(&platformCheck, "platform-check", false, "Qualify foreground platform lifecycle only; no proxy listeners, AD or configured log sinks")
	cmd.Flags().BoolVar(&service, "service", false, "SCM execution of a transactionally provisioned installation")
	cmd.Flags().StringVar(&name, "name", "adbind", "Service/control instance name (foreground instances need distinct names and state)")
	cmd.Flags().Uint64Var(&generation, "generation", 0, "Managed installation generation (set by enable)")
	cmd.Flags().BoolVar(&verifyCredentials, "verify-credentials", false, "Require actual-identity TGT and protected LDAP validation before running (set by enable)")
	cmd.Flags().BoolVar(&acknowledgeRace, "acknowledge-auth-race-risk", false, "Acknowledge multi-DC password submissions when foreground auth racing is configured")
	cmd.Flags().BoolVar(&acknowledgeCache, "acknowledge-password-cache-risk", false, "Acknowledge in-memory credential retention and bounded stale offline acceptance when configured")
	return cmd
}

func requireWindowsSCM(service bool) error {
	if !service {
		return nil
	}
	native, err := windowsservice.IsService()
	if err != nil || !native {
		return errors.Join(errors.New("--service requires an SCM-launched process"), err)
	}
	return nil
}

func runWindowsForegroundCommand(
	appLogger *logging.Logger, cmd *cobra.Command,
	configPath string,
	paths windowsplatform.Paths,
	cfg *config.Config,
	installed windowsservice.InstalledOptions,
	platformCheck bool,
) error {
	return withWindowsForeground(cmd.Context(), installed.Generation, func(ctx context.Context) error {
		if platformCheck {
			return runQualification(ctx, appLogger, installed.StateDirectory, cfg, cmd.OutOrStdout(), installed.Name, false)
		}
		source := func(logger *logging.Logger) reconfigure.Source {
			return windowsservice.ForegroundSource(logger, configPath, func(candidate *config.Config) {
				applyWindowsCommandDefaults(candidate, paths)
			})
		}
		return windowsservice.RunProxyForeground(ctx, source, installed)
	})
}

func managedWindowsServicePlan(appLogger *logging.Logger, configPath string, installed windowsservice.InstalledOptions) (windowsservice.Options, windowsservice.Factory, error) {
	cfg, sid, err := windowsinstall.ManagedServiceConfig(
		appLogger, installed.Name,
		configPath,
		installed.StateDirectory,
		installed.Generation,
	)
	if err != nil {
		return windowsservice.Options{}, nil, fmt.Errorf("load managed service config: %w", err)
	}
	opts := windowsservice.Options{
		Name: installed.Name, StateDirectory: installed.StateDirectory, Logger: appLogger,
		StartTimeout: 30 * time.Second, ShutdownTimeout: cfg.ServiceLimits.WithDefaults().ShutdownTimeout,
	}
	factory := func(ctx context.Context) (windowsservice.Engine, error) {
		engine, err := windowsservice.PrepareInstalled(ctx, cfg, windowsservice.InstalledOptions{
			Name: installed.Name, StateDirectory: installed.StateDirectory, ServiceSID: sid,
			Generation: installed.Generation, VerifyCredentials: installed.VerifyCredentials, StartupLogger: appLogger,
		})
		if err != nil {
			return nil, fmt.Errorf("prepare installed windows proxy: %w", err)
		}
		return engine, nil
	}
	return opts, factory, nil
}

func loadWindowsCommandPlan(appLogger *logging.Logger, configPath string, paths windowsplatform.Paths) (*config.Config, error) {
	cfg, err := config.LoadConfigPlan(appLogger, configPath)
	if err != nil {
		return nil, fmt.Errorf("load Windows command config: %w", err)
	}
	if cfg.Profile() != config.WindowsProxyProfile {
		return nil, errors.New("foreground qualification on Windows requires windows_proxy")
	}
	applyWindowsCommandDefaults(cfg, paths)
	return cfg, nil
}

func applyWindowsCommandDefaults(cfg *config.Config, paths windowsplatform.Paths) {
	if cfg.Kerberos.Keytab == "" {
		cfg.Kerberos.Keytab = paths.Keytab
	}
	if cfg.Logging == nil {
		cfg.Logging = &config.LoggingConfig{}
	}
	if cfg.Logging.File.Path == "" {
		cfg.Logging.File.Path = paths.LogFile
	}
}

func withWindowsForeground(parent context.Context, generation uint64, run func(context.Context) error) error {
	if generation != 0 {
		return errors.New("--generation is reserved for managed SCM execution")
	}
	ctx, stop := signal.NotifyContext(parent, os.Interrupt)
	defer stop()
	// SSH/launcher processes can pass an inherited Ctrl+C ignore flag.
	control := windows.NewLazySystemDLL("kernel32.dll").NewProc("SetConsoleCtrlHandler")
	if ok, _, err := control.Call(0, 0); ok == 0 {
		return fmt.Errorf("enable foreground console interrupts: %w", err)
	}
	return run(ctx)
}

func runPlatformCheck(ctx context.Context, stateDir string, cfg *config.Config, output io.Writer) error {
	return runQualification(ctx, nil, stateDir, cfg, output, "adbind", false)
}

type qualificationEngine struct {
	done chan error
}

func (*qualificationEngine) Snapshot() windowsservice.Report { return windowsservice.Report{} }
func (e *qualificationEngine) Done() <-chan error            { return e.done }
func (*qualificationEngine) Close(context.Context) error     { return nil }

func runQualification(ctx context.Context, startup *logging.Logger, stateDir string, cfg *config.Config, output io.Writer, name string, service bool) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("start platform qualification: %w", ctxErr)
	}
	if cfgValidatePlanErr := cfg.ValidatePlan(); cfgValidatePlanErr != nil {
		return fmt.Errorf("validate qualification plan: %w", cfgValidatePlanErr)
	}
	settings, err := cfg.EffectiveWindowsSettings()
	if err != nil {
		return fmt.Errorf("resolve qualification settings: %w", err)
	}
	opts := windowsservice.Options{Name: name, StateDirectory: stateDir, Logger: startup, ShutdownTimeout: cfg.ServiceLimits.WithDefaults().ShutdownTimeout}
	factory := func(context.Context) (windowsservice.Engine, error) {
		if !service {
			if _, fprintfErr := fmt.Fprintf(output, "W02 platform-check running: readiness=unavailable; state=%s; keytab=%s\nNo proxy listeners, AD operations, or configured log sinks are active. Ctrl+C or authenticated service stop ends qualification.\n", stateDir, settings.KeytabPath); fprintfErr != nil {
				return nil, fmt.Errorf("write platform qualification status: %w", fprintfErr)
			}
		}
		return &qualificationEngine{done: make(chan error)}, nil
	}
	if service {
		if err := windowsservice.RunSCM(opts, factory); err != nil {
			return fmt.Errorf("run SCM platform qualification: %w", err)
		}
		return nil
	}
	if windowsserviceRunForegroundErr := windowsservice.RunForeground(ctx, opts, factory); windowsserviceRunForegroundErr != nil {
		return fmt.Errorf("run foreground platform qualification: %w", windowsserviceRunForegroundErr)
	}
	if _, err := fmt.Fprintln(output, "W02 platform-check stopped; state handles released"); err != nil {
		return fmt.Errorf("write platform qualification shutdown status: %w", err)
	}
	return nil
}
