//go:build !windows

package main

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
	"github.com/otuschhoff/adbind/pkg/reconfigure"
)

func runLinuxRuntime(cmd *cobra.Command, path string, cfg *config.Config, opts linuxRuntimeOptions,
	template ldapclient.Config, bootstrap domain.BootstrapOptions, spn, fallback string,
	authRace, passwordCache, logDuration, logStats bool, statsInterval time.Duration,
) (err error) {
	path, err = filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve daemon configuration path: %w", err)
	}
	opts.ConfigPath = path
	if template.AllowAnonymousRootBind {
		return errors.New("--ldap-anonymous-root-bind is unsupported in the shared runtime; a protected generation must positively authenticate")
	}
	if !cfg.WinbindEnabled() && (logDuration || logStats || opts.RecordSocketDirectory != "" || opts.DebugSocket || opts.DebugRequests) {
		return errors.New("winbind debug, recording and statistics flags require winbind.enabled: true")
	}
	override := func(next *config.Config) {
		if next.Kerberos != nil && spn != "" {
			next.Kerberos.ServiceSPN = spn
		}
		if strings.TrimSpace(fallback) != "" {
			next.DNSCache.DNSFallback = strings.TrimSpace(fallback)
		}
		if opts.Logger.MirrorFilePath != "" {
			if next.Logging == nil {
				next.Logging = &config.LoggingConfig{}
			}
			enabled := true
			next.Logging.File.Enabled, next.Logging.File.Path = &enabled, opts.Logger.MirrorFilePath
		}
	}
	override(cfg)
	settings, err := cfg.EffectiveLinuxSettings()
	if err != nil {
		return fmt.Errorf("resolve Linux runtime settings: %w", err)
	}
	checkRisk := func(cfg *config.Config) error {
		riskSettings, settingsErr := cfg.EffectiveLinuxSettings()
		if settingsErr != nil {
			return fmt.Errorf("resolve Linux settings for risk checks: %w", settingsErr)
		}
		if riskSettings.Proxy.LDAP.Enabled {
			return riskSettings.Proxy.CheckRiskAcknowledgments(authRace, passwordCache)
		}
		return nil
	}
	if checkRiskErr := checkRisk(cfg); checkRiskErr != nil {
		return checkRiskErr
	}
	runCtx, stopSignals := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	fileSource := reconfigure.LinuxFileSource(path, override, runtimeTopology)
	opts.Source = func(ctx context.Context) (reconfigure.Snapshot, error) {
		snapshot, fileSourceErr := fileSource(ctx)
		if fileSourceErr != nil {
			return reconfigure.Snapshot{}, fileSourceErr
		}
		if checkRiskErr := checkRisk(snapshot.Config); checkRiskErr != nil {
			return reconfigure.Snapshot{}, checkRiskErr
		}
		if supportErr := snapshot.Config.RequireSupportedRuntime(); supportErr != nil {
			return reconfigure.Snapshot{}, fmt.Errorf("check reload runtime support: %w", supportErr)
		}
		return snapshot, nil
	}
	initial, err := opts.Source(runCtx)
	if err != nil {
		return fmt.Errorf("Linux runtime input validation: %w", err)
	}
	if snapshotErr := cfg.ValidateReload(initial.Config); snapshotErr != nil {
		return fmt.Errorf("validate initial reload snapshot: %w", snapshotErr)
	}
	cfg = initial.Config
	bootstrap.DNSBootstrapFallback = cfg.DNSCache.DNSFallback
	bootstrap.ExternalInfrastructure = true
	opts.Factory = func(engine *linuxEngine) reconfigure.Prepare {
		return generationFactory(template, bootstrap, nil, engine.host, logDuration, logStats, statsInterval,
			engine.state, engine.infrastructureReadiness)
	}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	reload := make(chan struct{}, 1)
	opts.Reload = reload
	engine, err := startLinuxEngine(runCtx, cfg, opts)
	if err != nil {
		return err
	}
	defer func() {
		drain, cancel := context.WithTimeout(context.Background(), cfg.ServiceLimits.WithDefaults().ShutdownTimeout)
		defer cancel()
		err = errors.Join(err, engine.Close(drain))
	}()
	engine.logger.Infof("Linux effective policy: winbind=%t native_winbind=%t sssd_nss=%t nslcd=%t userdb=%t ldap=%t; state=%s",
		settings.WinbindEnabled, cfg.NativeWinbindEnabled(), cfg.SSSDNSSEnabled(), cfg.NSLCDEnabled(), cfg.UserDBEnabled(), settings.Proxy.LDAP.Enabled, engine.state)
	for {
		select {
		case <-runCtx.Done():
			return nil
		case <-engine.ctx.Done():
			select {
			case socketErr := <-engine.socketDone:
				if socketErr != nil {
					return fmt.Errorf("identity query listener terminated: %w", socketErr)
				}
			default:
			}
			if runCtx.Err() == nil {
				return errors.New("Linux runtime terminated unexpectedly")
			}
			return nil
		case <-hup:
			select {
			case reload <- struct{}{}:
			default:
			}
		}
	}
}
