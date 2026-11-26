//go:build !windows

// Package main runs the adbind Active Directory integration service.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/pprof"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/hostconfig"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
	"github.com/otuschhoff/adbind/pkg/server"
	"github.com/otuschhoff/adbind/pkg/stats"
)

var version = "v0.8.5+dev"

func main() {
	if err := newLinuxCommand().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func configureLegacyProfiling(logger *logging.Logger, addr string, blockRate, mutexFraction int) string {
	if addr == "" {
		addr = "127.0.0.1:6060"
	}
	if blockRate > 0 {
		runtime.SetBlockProfileRate(blockRate)
		logger.Infof("pprof block profiling enabled (rate=%d)", blockRate)
	}
	if mutexFraction > 0 {
		runtime.SetMutexProfileFraction(mutexFraction)
		logger.Infof("pprof mutex profiling enabled (fraction=%d)", mutexFraction)
	}
	return addr
}

func profilerHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /debug/pprof/", pprof.Index)
	mux.HandleFunc("GET /debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("GET /debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("GET /debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("GET /debug/pprof/trace", pprof.Trace)
	return mux
}

func initializeLegacyCache(logger *logging.Logger, flushLDAP, flushDNS bool) bool {
	store, err := persist.InitializeGlobal("")
	if err != nil {
		logger.Warnf("Persistent cache disabled: %v", err)
		return false
	}
	logger.Infof("Persistent cache enabled at %s", store.Dir())
	if flushLDAP {
		flushLegacyLDAPCache(logger, store)
	}
	if flushDNS {
		if err := dns.FlushPersistentCaches(store); err != nil {
			logger.Warnf("Failed to flush DNS cache at startup: %v", err)
		} else {
			logger.Infof("Flushed DNS cache at startup")
		}
	}
	return true
}

func flushLegacyLDAPCache(logger *logging.Logger, store *persist.Store) {
	if err := ldapcache.FlushAll(); err != nil {
		logger.Warnf("Failed to flush LDAP cache at startup: %v", err)
	} else {
		logger.Infof("Flushed LDAP object cache at startup")
	}
	if err := store.DeletePrefix("domain:idx:"); err != nil {
		logger.Warnf("Failed to flush domain index cache at startup: %v", err)
	} else {
		logger.Infof("Flushed domain index cache at startup")
	}
}

func configureLegacyLDAPKerberos(logger *logging.Logger, ldapConfig *ldapclient.Config, cfg *config.Config, spn string) {
	kerberos := cfg.Kerberos
	if kerberos == nil {
		return
	}
	if spn != "" {
		kerberos.ServiceSPN = spn
	}
	ldapConfig.KerberosKeytab = kerberos.Keytab
	ldapConfig.KerberosPrincipal = kerberos.Principal
	ldapConfig.JoinIdentity = kerberos.JoinIdentity
	ldapConfig.KerberosServiceSPN = kerberos.ServiceSPN
	ldapConfig.KerberosKDCOverride = kerberos.KDCOverride
	ldapConfig.KerberosKrbtgtKDCOverride = kerberos.KrbtgtKDCOverride
	logger.Infof("Using Kerberos authentication with principal: %s", kerberos.Principal)
	if kerberos.ServiceSPN != "" {
		logger.Infof("Using GSSAPI service SPN override: %s", kerberos.ServiceSPN)
	}
	if kerberos.KDCOverride != "" {
		logger.Infof("Using Kerberos KDC override: %s", kerberos.KDCOverride)
	}
	if kerberos.KrbtgtKDCOverride != "" {
		logger.Infof("Using Kerberos krbtgt KDC override: %s", kerberos.KrbtgtKDCOverride)
	}
}

func restoreLegacyHostConfiguration(ctx context.Context, owner *hostconfig.Manager, logger *logging.Logger, reloadSSH bool) {
	if owner == nil {
		return
	}
	if err := owner.Close(); err != nil {
		logger.Warnf("Host restore conflict; journal retained and external edits preserved: %v", err)
		return
	}
	if reloadSSH {
		if err := hostconfig.ValidateAndReloadSSH(ctx); err != nil {
			logger.Warnf("Restored SSH configuration reload failed: %v", err)
		}
	}
}

func newLinuxCommand() *cobra.Command {
	var (
		configPath           string
		debugKrb5            bool
		debugGSSAPI          bool
		debugGSSAPISPN       bool
		debugLDAP            bool
		debugSocket          bool
		debugSockRq          bool
		debugDNSCache        bool
		debugDNSLookups      bool
		debugDNSMgr          bool
		debugDCRouter        bool
		debugLDAPCache       bool
		debugKrb5Cache       bool
		anonymousRootBind    bool
		gssapiSPN            string
		pprofEnabled         bool
		pprofAddr            string
		pprofBlockRate       int
		pprofMutexFrac       int
		observeAddr          string
		logFile              string
		logFileAutoSuffix    bool
		noLDAPAutoRefresh    bool
		flushLDAPCache       bool
		flushDNSCache        bool
		flushCache           bool
		logCallDuration      bool
		logCallStats         bool
		logCallStatsIntvl    int
		logDCStats           bool
		logDCStatsIntvl      int
		dnsFallback          string
		recordSocketDir      string
		hostConfigDryRun     bool
		checkConfig          bool
		stateDirectory       string
		ackAuthRace          bool
		ackPasswordCache     bool
		printLDAPCertificate bool
		renewLDAPCertificate bool
	)

	rootCmd := &cobra.Command{
		Use:           "adbind",
		Short:         "Active Directory winbindd protocol handler",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       version,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) (runErr error) {
			if checkConfig {
				var incompatible string
				cmd.Flags().Visit(func(flag *pflag.Flag) {
					if incompatible == "" && flag.Name != "config" && flag.Name != "check-config" {
						incompatible = flag.Name
					}
				})
				if incompatible != "" {
					return fmt.Errorf("--%s cannot be combined with --check-config; configure the policy in YAML", incompatible)
				}
				if err := cmd.Context().Err(); err != nil {
					return fmt.Errorf("%w", err)
				}
				return checkLinuxProxyConfig(configPath, cmd.OutOrStdout())
			}
			if hostConfigDryRun && (printLDAPCertificate || renewLDAPCertificate) {
				return errors.New("--host-config-dry-run cannot be combined with certificate management")
			}
			if printLDAPCertificate || renewLDAPCertificate {
				return manageLinuxLDAPCertificate(cmd, configPath, stateDirectory, renewLDAPCertificate)
			}
			if hostConfigDryRun {
				if err := cmd.Context().Err(); err != nil {
					return fmt.Errorf("%w", err)
				}
				return previewHostConfig(configPath, cmd.OutOrStdout())
			}
			cfg, err := config.LoadConfig(configPath)
			if err != nil {
				return fmt.Errorf("failed to load configuration: %w", err)
			}
			if cfg.HasLinuxRuntimeOptions() || cmd.Flags().Changed("state-directory") {
				if logFile != "" {
					logFile, err = filepath.Abs(logFile)
					if err != nil {
						return fmt.Errorf("resolve log file path: %w", err)
					}
				}
				return runLinuxRuntime(cmd, configPath, cfg, linuxRuntimeOptions{
					StateDirectory: stateDirectory, ObserveAddress: observeAddr, RecordSocketDirectory: recordSocketDir,
					Logger: logging.Options{
						Debug: debugKrb5 || debugKrb5Cache || debugGSSAPI || debugGSSAPISPN || debugLDAP ||
							debugLDAPCache || debugSocket || debugSockRq || debugDNSCache || debugDNSLookups || debugDNSMgr || debugDCRouter,
						MirrorFilePath: logFile, AutoSuffixFile: logFileAutoSuffix,
					},
					DebugSocket: debugSocket, DebugRequests: debugSockRq, DebugLDAPCache: debugLDAPCache,
					FlushLDAP: flushCache || flushLDAPCache, FlushDNS: flushCache || flushDNSCache,
					Profiler: pprofEnabled, ProfilerAddress: pprofAddr, ProfilerBlockRate: pprofBlockRate, ProfilerMutexFraction: pprofMutexFrac,
					LogDCStats: logDCStats, DCStatsInterval: time.Duration(logDCStatsIntvl) * time.Second,
				}, ldapclient.Config{
					DebugKrb5: debugKrb5, DebugKrb5Cache: debugKrb5Cache, DebugGSSAPI: debugGSSAPI,
					DebugGSSAPISPNCandidates: debugGSSAPISPN, DebugLDAP: debugLDAP, DebugDNSCache: debugDNSCache,
					DebugDNSLookups: debugDNSLookups, AllowAnonymousRootBind: anonymousRootBind,
				},
					domain.BootstrapOptions{
						DebugLDAP: debugLDAP, DebugKrb5: debugKrb5, DebugKrb5Cache: debugKrb5Cache,
						DebugGSSAPI: debugGSSAPI, DebugGSSAPISPN: debugGSSAPISPN, DebugDNSCache: debugDNSCache,
						DebugDNSLookups: debugDNSLookups, DebugDNSMgr: debugDNSMgr, DebugDCRouter: debugDCRouter,
						PollInterval: time.Minute, NoLDAPAutoRefresh: noLDAPAutoRefresh,
					},
					gssapiSPN, dnsFallback, ackAuthRace, ackPasswordCache, logCallDuration, logCallStats, time.Duration(logCallStatsIntvl)*time.Second)
			}
			defer func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if defaultServiceShutdownErr := krb5.DefaultService().Shutdown(ctx); defaultServiceShutdownErr != nil {
					log.Printf("Kerberos resource drain failed: %v", defaultServiceShutdownErr)
				}
			}()
			if flushCache {
				flushLDAPCache = true
				flushDNSCache = true
			}

			// Initialize logger with debug flag
			debugEnabled := debugKrb5 || debugKrb5Cache || debugGSSAPI || debugGSSAPISPN || debugLDAP || debugLDAPCache || debugSocket || debugSockRq || debugDNSCache || debugDNSLookups || debugDNSMgr || debugDCRouter
			if loggingInitWithOptionsErr := logging.InitWithOptions(logging.Options{
				Debug:          debugEnabled,
				MirrorFilePath: logFile,
				AutoSuffixFile: logFileAutoSuffix,
			}); loggingInitWithOptionsErr != nil {
				return fmt.Errorf("initialize logging: %w", loggingInitWithOptionsErr)
			}
			logger := logging.Default()
			defer func() { runErr = errors.Join(runErr, logger.Close()) }()
			if mirrorPath := logger.MirrorFilePath(); mirrorPath != "" {
				logger.Infof("Log mirroring enabled: %s", mirrorPath)
			}
			ldapcache.SetDebug(debugLDAPCache)

			if pprofEnabled {
				addr := configureLegacyProfiling(logger, pprofAddr, pprofBlockRate, pprofMutexFrac)
				listener, statsListenLoopbackErr := stats.ListenLoopback(addr)
				if statsListenLoopbackErr != nil {
					return fmt.Errorf("pprof listener: %w", statsListenLoopbackErr)
				}
				profiler := &http.Server{Handler: profilerHandler(), ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192}
				defer func() {
					if closeErr := profiler.Close(); closeErr != nil {
						logger.Warnf("Profiler close failed: %v", closeErr)
					}
				}()
				go func() {
					if serveErr := profiler.Serve(listener); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
						logger.Warnf("Profiler stopped unexpectedly: %v", serveErr)
					}
				}()
				logger.Infof("pprof enabled on http://%s/debug/pprof/", addr)
			}

			logger.Infof("Loading configuration from: %s", configPath)
			if cfg.Kerberos != nil && gssapiSPN != "" {
				cfg.Kerberos.ServiceSPN = gssapiSPN
			}

			if cfgValidateErr := cfg.Validate(); cfgValidateErr != nil {
				return fmt.Errorf("invalid configuration: %w", cfgValidateErr)
			}
			runCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stopSignals()

			effectiveDNSFallback := strings.TrimSpace(dnsFallback)
			if effectiveDNSFallback == "" {
				effectiveDNSFallback = strings.TrimSpace(cfg.DNSCache.DNSFallback)
			}

			if initializeLegacyCache(logger, flushLDAPCache, flushDNSCache) {
				defer func() {
					if persistCloseGlobalErr := persist.CloseGlobal(); persistCloseGlobalErr != nil {
						logger.Warnf("Persistent cache close failed: %v", persistCloseGlobalErr)
					}
				}()
			}

			statsStop := make(chan struct{})
			defer close(statsStop)
			go stats.StartPeriodicStatsLogger(statsStop)
			if logDCStats {
				go stats.StartPeriodicDCStatsLoggerWithInterval(time.Duration(logDCStatsIntvl)*time.Second, statsStop)
			}

			logger.Infof("Starting adbind version %s", version)
			if cfg.Domain.NameAuto || cfg.Domain.Name == "" {
				logger.Infof("Domain: %s", cfg.Domain.DNSDomain)
			} else {
				logger.Infof("Domain: %s (%s)", cfg.Domain.Name, cfg.Domain.DNSDomain)
			}
			logger.Infof("Socket path: %s", cfg.SocketPath)

			listener, usingSystemd, err := server.SystemdListener()
			if err != nil {
				return fmt.Errorf("failed to get systemd listener: %w", err)
			}

			if !usingSystemd {
				if _, statErr := os.Stat(cfg.SocketPath); statErr != nil && !os.IsNotExist(statErr) {
					return fmt.Errorf("failed to check socket path: %w", statErr)
				}
			}

			ldapConfig := ldapclient.Config{
				Server:                   cfg.LDAP.Server,
				BindDN:                   cfg.LDAP.BindDN,
				BindPassword:             cfg.LDAP.BindPassword,
				BaseDN:                   cfg.LDAP.BaseDN,
				HomeDirBasePath:          cfg.LDAP.HomeDirBase,
				UseTLS:                   cfg.LDAP.UseTLS,
				TLSCAFile:                cfg.LDAP.TLSCAFile,
				TLSRevocation:            cfg.LDAP.TLSRevocation,
				Protection:               cfg.LDAP.Protection,
				Trust:                    cfg.LDAPTrust(),
				Domain:                   cfg.Domain.Name,
				DNSDomain:                cfg.Domain.DNSDomain,
				PageSize:                 cfg.LDAP.PageSize,
				NegativeDNSCacheTTL:      time.Duration(cfg.DNSCache.NegativeTTLMins) * time.Minute,
				DNSFallbackWait:          time.Duration(cfg.DNSCache.DNSFallbackWaitMS) * time.Millisecond,
				DebugKrb5:                debugKrb5,
				DebugKrb5Cache:           debugKrb5Cache,
				DebugGSSAPI:              debugGSSAPI,
				DebugGSSAPISPNCandidates: debugGSSAPISPN,
				DebugLDAP:                debugLDAP,
				DebugDNSCache:            debugDNSCache,
				DebugDNSLookups:          debugDNSLookups,
				AllowAnonymousRootBind:   anonymousRootBind,
			}
			bootstrapOptions := domain.BootstrapOptions{
				DebugLDAP:              debugLDAP,
				DebugKrb5:              debugKrb5,
				DebugKrb5Cache:         debugKrb5Cache,
				DebugGSSAPI:            debugGSSAPI,
				DebugGSSAPISPN:         debugGSSAPISPN,
				DebugDNSCache:          debugDNSCache,
				DebugDNSLookups:        debugDNSLookups,
				DebugDNSMgr:            debugDNSMgr,
				DebugDCRouter:          debugDCRouter,
				PollInterval:           1 * time.Minute,
				NoLDAPAutoRefresh:      noLDAPAutoRefresh,
				DNSBootstrapFallback:   effectiveDNSFallback,
				ExternalInfrastructure: true,
			}
			var hostOwner *hostconfig.Manager
			if cfg.HostIntegration.Enabled() {
				hostOwner, err = hostconfig.Open(cfg.HostIntegration.WithDefaults().StateDir)
				if err != nil {
					return fmt.Errorf("open host integration state: %w", err)
				}
				defer func() {
					if hostOwnerCloseErr := hostOwner.Close(); hostOwnerCloseErr != nil {
						logger.Warnf("Host ownership restore failed; administrator changes preserved: %v", hostOwnerCloseErr)
					}
				}()
			}
			var infrastructure *domain.Infrastructure
			manager := reconfigure.New(func(ctx context.Context, next *config.Config) (reconfigure.Candidate, error) {
				return runtimeFactory(ldapConfig, bootstrapOptions, infrastructure, hostOwner, logCallDuration, logCallStats, time.Duration(logCallStatsIntvl)*time.Second)(ctx, next)
			})
			defer func() {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				if managerCloseErr := manager.Close(ctx); managerCloseErr != nil {
					logger.Warnf("Generation owner close failed: %v", managerCloseErr)
				}
			}()
			infrastructure, err = domain.StartInfrastructureWithForwarders(cfg, bootstrapOptions, domain.InfrastructureForwarders{DNS: manager.ForwardDNS, Kerberos: manager.ForwardKRB})
			if err != nil {
				return fmt.Errorf("start domain infrastructure: %w", err)
			}
			defer func() {
				if infrastructureCloseErr := infrastructure.Close(); infrastructureCloseErr != nil {
					logger.Warnf("Infrastructure drain failed: %v", infrastructureCloseErr)
				}
			}()

			deferredHandler := server.NewDeferredHandler()
			var srv *server.Server
			if usingSystemd {
				srv, err = server.NewServerWithListenerAndLimits(cfg.SocketPath, deferredHandler, listener, cfg.ServiceLimits)
			} else {
				srv, err = server.NewServerWithLimits(cfg.SocketPath, deferredHandler, cfg.ServiceLimits)
			}
			if err != nil {
				return fmt.Errorf("failed to create server: %w", err)
			}
			stopSocket := func() {
				if stopErr := srv.Stop(); stopErr != nil {
					logger.Warnf("Winbind socket stop failed: %v", stopErr)
				}
			}
			defer stopSocket()
			srv.SetDebugSocketSetup(debugSocket)
			srv.SetDebugSocketRequests(debugSockRq)
			if srvSetRecordSocketDirErr := srv.SetRecordSocketDir(recordSocketDir); srvSetRecordSocketDirErr != nil {
				return fmt.Errorf("failed to initialize socket recording: %w", srvSetRecordSocketDirErr)
			}
			if strings.TrimSpace(recordSocketDir) != "" {
				logger.Infof("Socket conversation recording enabled: %s", recordSocketDir)
			}

			if debugDNSCache {
				logger.Info("DNS cache debugging enabled")
			}
			if debugKrb5Cache {
				logger.Info("Kerberos cache debugging enabled")
			}
			if debugLDAPCache {
				logger.Info("LDAP cache debugging enabled")
			}

			configureLegacyLDAPKerberos(logger, &ldapConfig, cfg, gssapiSPN)

			errCh := make(chan error, 1)
			go func() {
				errCh <- srv.Start()
			}()

			select {
			case serverErr := <-errCh:
				return fmt.Errorf("server error: %w", serverErr)
			default:
			}

			source := reconfigure.FileSource(configPath, func(next *config.Config) {
				if next.Kerberos != nil && gssapiSPN != "" {
					next.Kerberos.ServiceSPN = gssapiSPN
				}
			}, runtimeTopology)
			deferredHandler.SetHandler(manager)
			if observeAddr != "" {
				stop, statsStartObserverErr := stats.StartObserver(runCtx, observeAddr, func() stats.Observation {
					status := manager.Status()
					admission := srv.Admission()
					live := runCtx.Err() == nil && !status.Closed && !admission.Stopped
					return stats.Observation{Live: live, Ready: live && manager.Ready(), Generation: status.Generation, Retired: status.Retired, Preparing: status.Preparing, ReloadFailed: status.LastError != "", Admission: admission}
				})
				if statsStartObserverErr != nil {
					return fmt.Errorf("observability listener: %w", statsStartObserverErr)
				}
				defer func() {
					if stopErr := stop(); stopErr != nil {
						logger.Warnf("Observer stop failed: %v", stopErr)
					}
				}()
			}
			reloadCtx, cancelReload := context.WithCancel(runCtx)
			var reloadDone chan struct{}
			defer func() {
				cancelReload()
				if reloadDone != nil {
					<-reloadDone
				}
				stopSocket()
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				if managerCloseErr := manager.Close(ctx); managerCloseErr != nil {
					logger.Warnf("Generation drain failed: %v", managerCloseErr)
				}
				restoreLegacyHostConfiguration(ctx, hostOwner, logger, cfg.HostIntegration.SSH)
			}()
			discoveryCtx, cancelDiscovery := context.WithTimeout(runCtx, 5*time.Second)
			if dcrouterDiscoverDomainContextErr := dcrouter.DiscoverDomainContext(discoveryCtx, cfg.Domain.DNSDomain); dcrouterDiscoverDomainContextErr != nil {
				logger.Warnf("Bootstrap discovery failed; retaining restored topology: %v", dcrouterDiscoverDomainContextErr)
			}
			cancelDiscovery()
			for attempt := 0; attempt < 3; attempt++ {
				err = manager.Reload(runCtx, source, attempt > 0)
				if !errors.Is(err, reconfigure.ErrChanged) {
					break
				}
			}
			if err != nil {
				return fmt.Errorf("initial generation failed validation: %w", err)
			}
			hup := make(chan os.Signal, 1)
			signal.Notify(hup, syscall.SIGHUP)
			defer signal.Stop(hup)
			reload := make(chan struct{}, 1)
			signalDone := make(chan struct{})
			go func() {
				defer close(signalDone)
				for {
					select {
					case <-reloadCtx.Done():
						return
					case <-hup:
						select {
						case reload <- struct{}{}:
						default:
						}
					}
				}
			}()
			reloadDone = make(chan struct{})
			go func() {
				defer close(reloadDone)
				manager.Run(reloadCtx, source, reload, func(status reconfigure.Status, err error) {
					if err != nil {
						logger.Warnf("Reload rejected; validated generation %d retained: %v", status.Generation, err)
					} else {
						logger.Infof("Published validated generation %d", status.Generation)
					}
				})
			}()
			logger.Infof("Server started with validated generation %d; SIGHUP reload enabled", manager.Status().Generation)
			select {
			case <-runCtx.Done():
				logger.Info("Shutting down...")
				cancelReload()
				<-signalDone
				return nil
			case err := <-errCh:
				cancelReload()
				<-signalDone
				if err != nil {
					return fmt.Errorf("server error: %w", err)
				}
				return nil
			}
		},
	}

	rootCmd.Flags().StringVar(&configPath, "config", "config.yaml", "Path to configuration file")
	rootCmd.Flags().BoolVar(&checkConfig, "check-config", false, "Validate Linux policy and print non-secret JSON; no domain discovery, runtime or credential-file access")
	rootCmd.Flags().StringVar(&stateDirectory, "state-directory", "/var/lib/adbind", "Private absolute Linux instance directory; explicitly setting this selects the shared runtime")
	rootCmd.Flags().BoolVar(&ackAuthRace, "acknowledge-auth-race-risk", false, "Acknowledge opted-in LDAP Bind racing risks; does not change winbind/PAM authentication")
	rootCmd.Flags().BoolVar(&ackPasswordCache, "acknowledge-password-cache-risk", false, "Acknowledge opted-in LDAP password caching risks at startup and reload")
	rootCmd.Flags().BoolVar(&printLDAPCertificate, "print-ldap-certificate", false, "Print only the public LDAP certificate of a stopped Linux instance; no daemon startup")
	rootCmd.Flags().BoolVar(&renewLDAPCertificate, "renew-ldap-certificate", false, "Explicitly renew a stopped instance's generated LDAP identity and print its public certificate; update client pins")
	rootCmd.Flags().StringVar(&observeAddr, "observe-addr", "", "Loopback-only liveness, readiness and JSON metrics address (disabled by default)")
	rootCmd.Flags().BoolVar(&hostConfigDryRun, "host-config-dry-run", false, "Render explicit host-integration plans without listeners, writes or service reloads")
	rootCmd.Flags().BoolVar(&debugKrb5, "debug-krb5", false, "Log Kerberos exchange metadata (no keys or token payloads)")
	rootCmd.Flags().BoolVar(&debugKrb5Cache, "debug-krb5-cache", false, "Enable Kerberos cache hit/miss logging (client/TGT/TGS)")
	rootCmd.Flags().BoolVar(&debugGSSAPI, "debug-gssapi-auth", false, "Enable detailed GSSAPI auth logging (LDAP server/SPN/ticket)")
	rootCmd.Flags().BoolVar(&debugGSSAPISPN, "debug-gssapi-spn-candidates", false, "Log GSSAPI SPN candidates")
	rootCmd.Flags().BoolVar(&debugLDAP, "debug-ldap", false, "Record bounded LDAP timing/direction/length metadata (no payloads)")
	rootCmd.Flags().BoolVar(&debugLDAPCache, "debug-ldap-cache", false, "Enable LDAP cache read/write/miss logging")
	rootCmd.Flags().BoolVar(&noLDAPAutoRefresh, "no-ldap-auto-refresh", false, "Disable background LDAP object auto-refresh from DCs")
	rootCmd.Flags().BoolVar(&flushLDAPCache, "flush-ldap-cache", false, "Flush LDAP cache at startup")
	rootCmd.Flags().BoolVar(&flushDNSCache, "flush-dns-cache", false, "Flush DNS cache at startup")
	rootCmd.Flags().BoolVar(&flushCache, "flush-cache", false, "Flush all caches at startup")
	rootCmd.Flags().BoolVar(&logCallDuration, "log-call-duration", false, "Append call duration breakdown (total/cache/ldap) to response logs")
	rootCmd.Flags().BoolVar(&logCallStats, "log-wb-stats", false, "Periodically print per-command call count and avg durations (total/cache/ldap)")
	rootCmd.Flags().IntVar(&logCallStatsIntvl, "log-wb-stats-interval", 60, "Winbind stats print interval in seconds")
	rootCmd.Flags().BoolVar(&logDCStats, "log-dc-stats", false, "Periodically print per-DC operation stats (TCP/KRB/DNS/LDAP)")
	rootCmd.Flags().IntVar(&logDCStatsIntvl, "log-dc-stats-interval", 60, "DC stats print interval in seconds")
	rootCmd.Flags().BoolVar(&logCallStats, "log-call-stats", false, "Deprecated: use --log-wb-stats")
	_ = rootCmd.Flags().MarkDeprecated("log-call-stats", "use --log-wb-stats instead")
	rootCmd.Flags().IntVar(&logCallStatsIntvl, "log-call-stats-interval", 60, "Deprecated: use --log-wb-stats-interval")
	_ = rootCmd.Flags().MarkDeprecated("log-call-stats-interval", "use --log-wb-stats-interval instead")
	rootCmd.Flags().BoolVar(&debugSocket, "debug-socket-setup", false, "Enable verbose socket setup logging")
	rootCmd.Flags().BoolVar(&debugSockRq, "debug-socket-req", false, "Enable verbose socket request/response logging")
	rootCmd.Flags().StringVar(&recordSocketDir, "record-socket", "", "Record bounded socket metadata in a private directory (no payloads)")
	rootCmd.Flags().BoolVar(&debugDNSCache, "debug-dns-cache", false, "Enable DNS cache operation logging")
	rootCmd.Flags().BoolVar(&debugDNSLookups, "debug-dns-lookups", false, "Enable DNS lookup debug logging")
	rootCmd.Flags().BoolVar(&debugDNSMgr, "debug-dns-manager", false, "Enable DNS manager tier debugging")
	rootCmd.Flags().BoolVar(&debugDCRouter, "debug-dcrouter", false, "Enable DC router state and action logging")
	rootCmd.Flags().BoolVar(&anonymousRootBind, "ldap-anonymous-root-bind", false, "Allow anonymous LDAP bind override (root context only)")
	rootCmd.Flags().StringVar(&gssapiSPN, "gssapi-spn", "", "Override GSSAPI service SPN (e.g., ldap/host@REALM)")
	rootCmd.Flags().StringVar(&dnsFallback, "dns-fallback", "", "DNS bootstrap fallback server IP used when cache and /etc/resolv.conf are unusable")
	rootCmd.Flags().BoolVar(&pprofEnabled, "pprof", false, "Enable pprof HTTP endpoint on localhost")
	rootCmd.Flags().StringVar(&pprofAddr, "pprof-addr", "127.0.0.1:6060", "pprof listen address (localhost recommended)")
	rootCmd.Flags().IntVar(&pprofBlockRate, "pprof-block-rate", 0, "Enable block profiling with runtime.SetBlockProfileRate (0=disabled; e.g. 10000=10us)")
	rootCmd.Flags().IntVar(&pprofMutexFrac, "pprof-mutex-fraction", 0, "Enable mutex profiling with runtime.SetMutexProfileFraction (0=disabled; e.g. 5 profiles ~1/5 of contended mutex events)")
	rootCmd.Flags().StringVar(&logFile, "log-file", "", "Bounded JSON-lines mirror in a dedicated private directory (10 MiB, seven gzip archives)")
	rootCmd.Flags().BoolVar(&logFileAutoSuffix, "log-file-auto-suffix", false, "Auto-suffix --log-file with adbind start timestamp (YYYYMMDD-HHMMSS)")

	return rootCmd
}
