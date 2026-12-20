//go:build !windows

package adbind

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
)

func validateLinuxRuntimeArgs(cfg *config.Config, opts linuxRuntimeOptions, template ldapclient.Config, logDuration, logStats bool) error {
	if template.AllowAnonymousRootBind {
		return errors.New("--ldap-anonymous-root-bind is unsupported in the shared runtime; a protected generation must positively authenticate")
	}
	if !cfg.WinbindEnabled() && (logDuration || logStats || opts.RecordSocketDirectory != "" || opts.DebugSocket || opts.DebugRequests) {
		return errors.New("winbind debug, recording and statistics flags require winbind.enabled: true")
	}
	return nil
}

func makeLinuxRuntimeFactory(
	path string,
	override func(*config.Config),
	checkRisk func(*config.Config) error,
	runtimeSource *reconfigure.Source,
	template ldapclient.Config,
	bootstrap domain.BootstrapOptions,
	logDuration, logStats bool,
	statsInterval time.Duration,
) func(*linuxEngine) reconfigure.Prepare {
	return func(engine *linuxEngine) reconfigure.Prepare {
		*runtimeSource = checkedLinuxRuntimeSource(reconfigure.LinuxFileSource(engine.logger, path, override, func() any {
			return runtimeTopology(engine.routing)
		}), checkRisk)
		if bootstrap.DebugDCRouter {
			engine.routing.SetDCRouterDebug(true)
		}
		bootstrap.Resolver = engine.resolver
		bootstrap.Routing = engine.routing
		template.Metrics = engine.metrics
		bootstrap.Metrics = engine.metrics
		template.CacheWriter.Health = engine.persistenceHealth
		template.CacheWriter.State = engine.ldapCache
		bootstrap.CacheWriter = template.CacheWriter
		template.Records = &engine.records
		bootstrap.Records = template.Records
		return generationFactory(engine.logger, template, bootstrap, nil, engine.host, logDuration, logStats, statsInterval,
			engine.state, engine.infrastructureReadiness, &engine.enumeration)
	}
}

func loadInitialLinuxSnapshot(
	ctx context.Context,
	appLogger *logging.Logger,
	path string,
	cfg *config.Config,
	override func(*config.Config),
	checkRisk func(*config.Config) error,
) (reconfigure.Source, *config.Config, error) {
	startupSource := checkedLinuxRuntimeSource(reconfigure.LinuxFileSource(appLogger, path, override, func() any {
		return runtimeTopology(nil)
	}), checkRisk)
	initial, err := startupSource(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("validate Linux runtime input: %w", err)
	}
	if snapshotErr := cfg.ValidateReload(initial.Config); snapshotErr != nil {
		return nil, nil, fmt.Errorf("validate initial reload snapshot: %w", snapshotErr)
	}
	return startupSource, initial.Config, nil
}

type linuxRuntimeInvocation struct {
	appLogger     *logging.Logger
	cmd           *cobra.Command
	path          string
	cfg           *config.Config
	opts          linuxRuntimeOptions
	template      ldapclient.Config
	bootstrap     domain.BootstrapOptions
	spn           string
	fallback      string
	authRace      bool
	passwordCache bool
	logDuration   bool
	logStats      bool
	statsInterval time.Duration
}

func runLinuxRuntime(inv linuxRuntimeInvocation) (err error) {
	path, err := filepath.Abs(inv.path)
	if err != nil {
		return fmt.Errorf("resolve daemon configuration path: %w", err)
	}
	inv.opts.ConfigPath = path
	inv.opts.StartupLogger = inv.appLogger
	if valErr := validateLinuxRuntimeArgs(inv.cfg, inv.opts, inv.template, inv.logDuration, inv.logStats); valErr != nil {
		return valErr
	}
	override := linuxRuntimeOverrides(inv.spn, inv.fallback, inv.opts.Logger.MirrorFilePath)
	override(inv.cfg)
	settings, err := inv.cfg.EffectiveLinuxSettings()
	if err != nil {
		return fmt.Errorf("resolve Linux runtime settings: %w", err)
	}
	checkRisk := linuxRuntimeRiskCheck(inv.authRace, inv.passwordCache)
	if checkRiskErr := checkRisk(inv.cfg); checkRiskErr != nil {
		return checkRiskErr
	}
	parentCtx := context.Background()
	if inv.cmd != nil && inv.cmd.Context() != nil {
		parentCtx = inv.cmd.Context()
	}
	runCtx, stopSignals := signal.NotifyContext(parentCtx, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	runtimeSource, loadedCfg, err := loadInitialLinuxSnapshot(runCtx, inv.appLogger, path, inv.cfg, override, checkRisk)
	if err != nil {
		return err
	}
	cfg := loadedCfg
	inv.bootstrap.DNSBootstrapFallback = cfg.DNSCache.DNSFallback
	inv.bootstrap.ExternalInfrastructure = true
	inv.opts.Source = func(ctx context.Context) (reconfigure.Snapshot, error) { return runtimeSource(ctx) }
	inv.opts.Factory = makeLinuxRuntimeFactory(path, override, checkRisk, &runtimeSource, inv.template, inv.bootstrap, inv.logDuration, inv.logStats, inv.statsInterval)
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	reload := make(chan struct{}, 1)
	inv.opts.Reload = reload
	engine, err := startLinuxEngine(runCtx, cfg, inv.opts)
	if err != nil {
		return err
	}
	defer func() {
		drain, cancel := context.WithTimeout(context.WithoutCancel(runCtx), cfg.ServiceLimits.WithDefaults().ShutdownTimeout)
		defer cancel()
		err = errors.Join(err, engine.Close(drain))
	}()
	engine.logger.Infof("Linux effective policy: winbind=%t native_winbind=%t sssd_nss=%t nslcd=%t userdb=%t ldap=%t; state=%s",
		settings.WinbindEnabled, cfg.NativeWinbindEnabled(), cfg.SSSDNSSEnabled(), cfg.NSLCDEnabled(), cfg.UserDBEnabled(), settings.Proxy.LDAP.Enabled, engine.state)
	return waitLinuxRuntime(runCtx, engine, hup, reload)
}

func linuxRuntimeOverrides(spn, fallback, mirror string) func(*config.Config) {
	fallback = strings.TrimSpace(fallback)
	return func(next *config.Config) {
		if next.Kerberos != nil && spn != "" {
			next.Kerberos.ServiceSPN = spn
		}
		if fallback != "" {
			next.DNSCache.DNSFallback = fallback
		}
		if mirror == "" {
			return
		}
		if next.Logging == nil {
			next.Logging = &config.LoggingConfig{}
		}
		enabled := true
		next.Logging.File.Enabled, next.Logging.File.Path = &enabled, mirror
	}
}

func linuxRuntimeRiskCheck(authRace, passwordCache bool) func(*config.Config) error {
	return func(cfg *config.Config) error {
		settings, err := cfg.EffectiveLinuxSettings()
		if err != nil {
			return fmt.Errorf("resolve Linux settings for risk checks: %w", err)
		}
		if settings.Proxy.LDAP.Enabled {
			return settings.Proxy.CheckRiskAcknowledgments(authRace, passwordCache)
		}
		return nil
	}
}

func checkedLinuxRuntimeSource(source reconfigure.Source, checkRisk func(*config.Config) error) reconfigure.Source {
	return func(ctx context.Context) (reconfigure.Snapshot, error) {
		snapshot, err := source(ctx)
		if err != nil {
			return reconfigure.Snapshot{}, err
		}
		if err := checkRisk(snapshot.Config); err != nil {
			return reconfigure.Snapshot{}, err
		}
		if err := snapshot.Config.RequireSupportedRuntime(); err != nil {
			return reconfigure.Snapshot{}, fmt.Errorf("check reload runtime support: %w", err)
		}
		return snapshot, nil
	}
}

func waitLinuxRuntime(runCtx context.Context, engine *linuxEngine, hup <-chan os.Signal, reload chan<- struct{}) error {
	for {
		select {
		case <-runCtx.Done():
			return nil
		case <-engine.ctx.Done():
			return linuxRuntimeExitError(runCtx, engine.socketDone)
		case <-hup:
			select {
			case reload <- struct{}{}:
			default:
			}
		}
	}
}

func linuxRuntimeExitError(runCtx context.Context, socketDone <-chan error) error {
	select {
	case socketErr := <-socketDone:
		if socketErr != nil {
			return fmt.Errorf("identity query listener terminated: %w", socketErr)
		}
	default:
	}
	if runCtx.Err() == nil {
		return errors.New("linux runtime terminated unexpectedly")
	}
	return nil
}
