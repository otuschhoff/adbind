//go:build !windows

// Package adbind runs the adbind Active Directory integration service.
package adbind

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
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
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
	"github.com/otuschhoff/adbind/pkg/server"
	"github.com/otuschhoff/adbind/pkg/stats"
)

const (
	defaultProfilerAddr         = "127.0.0.1:6060"
	defaultStateDirectory       = "/var/lib/adbind"
	defaultStatsIntervalSeconds = 60
	legacyDiscoveryTimeout      = 5 * time.Second
	legacyShutdownTimeout       = 5 * time.Second
	legacyDrainTimeout          = 20 * time.Second
	legacyReloadAttempts        = 3
	domainIndexCachePrefix      = "domain:idx:"
	maxConfigReadBytes          = 1 << 20
)

// Main executes the non-Windows adbind daemon CLI with the linked release version.
//
//nolint:nonamedreturns // Named return lets deferred panic recovery set exitCode = 1.
func Main(version string) (exitCode int) {
	logger := logging.NewStartupLogger(false)
	defer func() {
		if recovered := recover(); recovered != nil {
			fmt.Fprintf(os.Stderr, "Error: unexpected panic: %v\n", recovered)
			exitCode = 1
		}
		logger.DrainStartup()
	}()
	if err := newLinuxCommand(logger, version).ExecuteContext(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		exitCode = 1
	}
	return exitCode
}

func configureLegacyProfiling(logger *logging.Logger, addr string, blockRate, mutexFraction int) string {
	if addr == "" {
		addr = defaultProfilerAddr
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

func newProfilerServer() *http.Server {
	return &http.Server{
		Handler:           profilerHandler(),
		ReadHeaderTimeout: profilerHeaderTimeout,
		ReadTimeout:       profilerReadTimeout,
		WriteTimeout:      profilerWriteTimeout,
		IdleTimeout:       profilerIdleTimeout,
		MaxHeaderBytes:    profilerMaxHeaderBytes,
	}
}

func initializeLegacyCache(logger *logging.Logger, flushLDAP, flushDNS bool, writer ldapcache.Writer) bool {
	store, err := writer.State.Persistence().Open("", persist.WithHealth(writer.Health))
	if err != nil {
		logger.Warnf("Persistent cache disabled: %v", err)
		return false
	}
	logger.Infof("Persistent cache enabled at %s", store.Dir())
	if flushLDAP {
		flushLegacyLDAPCache(logger, store, writer)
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

func flushLegacyLDAPCache(logger *logging.Logger, store *persist.Store, writer ldapcache.Writer) {
	if err := writer.FlushAll(); err != nil {
		logger.Warnf("Failed to flush LDAP cache at startup: %v", err)
	} else {
		logger.Infof("Flushed LDAP object cache at startup")
	}
	if err := store.DeletePrefix(domainIndexCachePrefix); err != nil {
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

type linuxCommandOptions struct {
	logger *logging.Logger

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
	version              string
}

func newLinuxCommand(appLogger *logging.Logger, version string) *cobra.Command {
	opts := &linuxCommandOptions{logger: appLogger, version: version}
	rootCmd := &cobra.Command{
		Use:           "adbind",
		Short:         "Active Directory winbindd protocol handler",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       version,
		Args:          cobra.NoArgs,
		RunE:          opts.run,
	}
	flags := rootCmd.Flags()
	flags.StringVar(&opts.configPath, "config", "config.yaml", "Path to configuration file")
	flags.BoolVar(&opts.checkConfig, "check-config", false, "Validate Linux policy and print non-secret JSON; no domain discovery, runtime or credential-file access")
	flags.StringVar(&opts.stateDirectory, "state-directory", defaultStateDirectory, "Private absolute Linux instance directory; explicitly setting this selects the shared runtime")
	flags.BoolVar(&opts.ackAuthRace, "acknowledge-auth-race-risk", false, "Acknowledge opted-in LDAP Bind racing risks; does not change winbind/PAM authentication")
	flags.BoolVar(&opts.ackPasswordCache, "acknowledge-password-cache-risk", false, "Acknowledge opted-in LDAP password caching risks at startup and reload")
	flags.BoolVar(&opts.printLDAPCertificate, "print-ldap-certificate", false, "Print only the public LDAP certificate of a stopped Linux instance; no daemon startup")
	flags.BoolVar(&opts.renewLDAPCertificate, "renew-ldap-certificate", false, "Explicitly renew a stopped instance's generated LDAP identity and print its public certificate; update client pins")
	flags.StringVar(&opts.observeAddr, "observe-addr", "", "Loopback-only liveness, readiness and JSON metrics address (disabled by default)")
	flags.BoolVar(&opts.hostConfigDryRun, "host-config-dry-run", false, "Render explicit host-integration plans without listeners, writes or service reloads")
	flags.BoolVar(&opts.noLDAPAutoRefresh, "no-ldap-auto-refresh", false, "Disable background LDAP object auto-refresh from DCs")
	flags.BoolVar(&opts.flushLDAPCache, "flush-ldap-cache", false, "Flush LDAP cache at startup")
	flags.BoolVar(&opts.flushDNSCache, "flush-dns-cache", false, "Flush DNS cache at startup")
	flags.BoolVar(&opts.flushCache, "flush-cache", false, "Flush all caches at startup")
	flags.BoolVar(&opts.anonymousRootBind, "ldap-anonymous-root-bind", false, "Allow anonymous LDAP bind override (root context only)")
	flags.StringVar(&opts.gssapiSPN, "gssapi-spn", "", "Override GSSAPI service SPN (e.g., ldap/host@REALM)")
	flags.StringVar(&opts.dnsFallback, "dns-fallback", "", "DNS bootstrap fallback server IP used when cache and /etc/resolv.conf are unusable")
	flags.StringVar(&opts.logFile, "log-file", "", "Bounded JSON-lines mirror in a dedicated private directory (10 MiB, seven gzip archives)")
	flags.BoolVar(&opts.logFileAutoSuffix, "log-file-auto-suffix", false, "Auto-suffix --log-file with adbind start timestamp (YYYYMMDD-HHMMSS)")
	opts.registerDiagnosticFlags(flags)
	return rootCmd
}

func (opts *linuxCommandOptions) registerDiagnosticFlags(flags *pflag.FlagSet) {
	flags.BoolVar(&opts.debugKrb5, "debug-krb5", false, "Log Kerberos exchange metadata (no keys or token payloads)")
	flags.BoolVar(&opts.debugKrb5Cache, "debug-krb5-cache", false, "Enable Kerberos cache hit/miss logging (client/TGT/TGS)")
	flags.BoolVar(&opts.debugGSSAPI, "debug-gssapi-auth", false, "Enable detailed GSSAPI auth logging (LDAP server/SPN/ticket)")
	flags.BoolVar(&opts.debugGSSAPISPN, "debug-gssapi-spn-candidates", false, "Log GSSAPI SPN candidates")
	flags.BoolVar(&opts.debugLDAP, "debug-ldap", false, "Record bounded LDAP timing/direction/length metadata (no payloads)")
	flags.BoolVar(&opts.debugLDAPCache, "debug-ldap-cache", false, "Enable LDAP cache read/write/miss logging")
	flags.BoolVar(&opts.logCallDuration, "log-call-duration", false, "Append call duration breakdown (total/cache/ldap) to response logs")
	flags.BoolVar(&opts.logCallStats, "log-wb-stats", false, "Periodically print per-command call count and avg durations (total/cache/ldap)")
	flags.IntVar(&opts.logCallStatsIntvl, "log-wb-stats-interval", defaultStatsIntervalSeconds, "Winbind stats print interval in seconds")
	flags.BoolVar(&opts.logDCStats, "log-dc-stats", false, "Periodically print per-DC operation stats (TCP/KRB/DNS/LDAP)")
	flags.IntVar(&opts.logDCStatsIntvl, "log-dc-stats-interval", defaultStatsIntervalSeconds, "DC stats print interval in seconds")
	flags.BoolVar(&opts.logCallStats, "log-call-stats", false, "Deprecated: use --log-wb-stats")
	_ = flags.MarkDeprecated("log-call-stats", "use --log-wb-stats instead")
	flags.IntVar(&opts.logCallStatsIntvl, "log-call-stats-interval", defaultStatsIntervalSeconds, "Deprecated: use --log-wb-stats-interval")
	_ = flags.MarkDeprecated("log-call-stats-interval", "use --log-wb-stats-interval instead")
	flags.BoolVar(&opts.debugSocket, "debug-socket-setup", false, "Enable verbose socket setup logging")
	flags.BoolVar(&opts.debugSockRq, "debug-socket-req", false, "Enable verbose socket request/response logging")
	flags.StringVar(&opts.recordSocketDir, "record-socket", "", "Record bounded socket metadata in a private directory (no payloads)")
	flags.BoolVar(&opts.debugDNSCache, "debug-dns-cache", false, "Enable DNS cache operation logging")
	flags.BoolVar(&opts.debugDNSLookups, "debug-dns-lookups", false, "Enable DNS lookup debug logging")
	flags.BoolVar(&opts.debugDNSMgr, "debug-dns-manager", false, "Enable DNS manager tier debugging")
	flags.BoolVar(&opts.debugDCRouter, "debug-dcrouter", false, "Enable DC router state and action logging")
	flags.BoolVar(&opts.pprofEnabled, "pprof", false, "Enable pprof HTTP endpoint on localhost")
	flags.StringVar(&opts.pprofAddr, "pprof-addr", defaultProfilerAddr, "pprof listen address (localhost recommended)")
	flags.IntVar(&opts.pprofBlockRate, "pprof-block-rate", 0, "Enable block profiling with runtime.SetBlockProfileRate (0=disabled; e.g. 10000=10us)")
	flags.IntVar(&opts.pprofMutexFrac, "pprof-mutex-fraction", 0, "Enable mutex profiling with runtime.SetMutexProfileFraction (0=disabled; e.g. 5 profiles ~1/5 of contended mutex events)")
}

func (opts *linuxCommandOptions) run(cmd *cobra.Command, _ []string) error {
	if opts.checkConfig {
		return checkLinuxCommandConfig(opts.logger, cmd, opts.configPath)
	}
	if opts.hostConfigDryRun && (opts.printLDAPCertificate || opts.renewLDAPCertificate) {
		return errors.New("--host-config-dry-run cannot be combined with certificate management")
	}
	if opts.printLDAPCertificate || opts.renewLDAPCertificate {
		return manageLinuxLDAPCertificate(opts.logger, cmd, opts.configPath, opts.stateDirectory, opts.renewLDAPCertificate)
	}
	if opts.hostConfigDryRun {
		if ctx := cmd.Context(); ctx != nil {
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("%w", err)
			}
		}
		return previewHostConfig(opts.logger, opts.configPath, cmd.OutOrStdout())
	}
	cfg, err := config.LoadConfig(opts.logger, opts.configPath)
	if err != nil {
		return fmt.Errorf("failed to load configuration: %w", err)
	}
	if cfg.HasLinuxRuntimeOptions() || cmd.Flags().Changed("state-directory") {
		return opts.runSharedRuntime(cmd, cfg)
	}
	return opts.runLegacy(cmd.Context(), cfg)
}

func checkLinuxCommandConfig(appLogger *logging.Logger, cmd *cobra.Command, configPath string) error {
	var incompatible string
	cmd.Flags().Visit(func(flag *pflag.Flag) {
		if incompatible == "" && flag.Name != "config" && flag.Name != "check-config" {
			incompatible = flag.Name
		}
	})
	if incompatible != "" {
		return fmt.Errorf("--%s cannot be combined with --check-config; configure the policy in YAML", incompatible)
	}
	if ctx := cmd.Context(); ctx != nil {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("%w", err)
		}
	}
	return checkLinuxProxyConfig(appLogger, configPath, cmd.OutOrStdout())
}

func (opts *linuxCommandOptions) runSharedRuntime(cmd *cobra.Command, cfg *config.Config) error {
	if opts.logFile != "" {
		var err error
		opts.logFile, err = filepath.Abs(opts.logFile)
		if err != nil {
			return fmt.Errorf("resolve log file path: %w", err)
		}
	}
	return runLinuxRuntime(linuxRuntimeInvocation{
		appLogger: opts.logger,
		cmd:       cmd,
		path:      opts.configPath,
		cfg:       cfg,
		opts: linuxRuntimeOptions{
			StateDirectory:        opts.stateDirectory,
			ObserveAddress:        opts.observeAddr,
			RecordSocketDirectory: opts.recordSocketDir,
			Logger: logging.Options{
				Debug:          opts.legacyDebugEnabled(),
				MirrorFilePath: opts.logFile,
				AutoSuffixFile: opts.logFileAutoSuffix,
			},
			DebugSocket:           opts.debugSocket,
			DebugRequests:         opts.debugSockRq,
			DebugLDAPCache:        opts.debugLDAPCache,
			FlushLDAP:             opts.flushCache || opts.flushLDAPCache,
			FlushDNS:              opts.flushCache || opts.flushDNSCache,
			Profiler:              opts.pprofEnabled,
			ProfilerAddress:       opts.pprofAddr,
			ProfilerBlockRate:     opts.pprofBlockRate,
			ProfilerMutexFraction: opts.pprofMutexFrac,
			LogDCStats:            opts.logDCStats,
			DCStatsInterval:       time.Duration(opts.logDCStatsIntvl) * time.Second,
		},
		template: ldapclient.Config{
			DebugKrb5:                opts.debugKrb5,
			DebugKrb5Cache:           opts.debugKrb5Cache,
			DebugGSSAPI:              opts.debugGSSAPI,
			DebugGSSAPISPNCandidates: opts.debugGSSAPISPN,
			DebugLDAP:                opts.debugLDAP,
			DebugDNSCache:            opts.debugDNSCache,
			DebugDNSLookups:          opts.debugDNSLookups,
			AllowAnonymousRootBind:   opts.anonymousRootBind,
		},
		bootstrap: domain.BootstrapOptions{
			DebugLDAP:         opts.debugLDAP,
			DebugKrb5:         opts.debugKrb5,
			DebugKrb5Cache:    opts.debugKrb5Cache,
			DebugGSSAPI:       opts.debugGSSAPI,
			DebugGSSAPISPN:    opts.debugGSSAPISPN,
			DebugDNSCache:     opts.debugDNSCache,
			DebugDNSLookups:   opts.debugDNSLookups,
			DebugDNSMgr:       opts.debugDNSMgr,
			DebugDCRouter:     opts.debugDCRouter,
			PollInterval:      time.Minute,
			NoLDAPAutoRefresh: opts.noLDAPAutoRefresh,
		},
		spn:           opts.gssapiSPN,
		fallback:      opts.dnsFallback,
		authRace:      opts.ackAuthRace,
		passwordCache: opts.ackPasswordCache,
		logDuration:   opts.logCallDuration,
		logStats:      opts.logCallStats,
		statsInterval: time.Duration(opts.logCallStatsIntvl) * time.Second,
	})
}

func (opts *linuxCommandOptions) legacyDebugEnabled() bool {
	return opts.debugKrb5 || opts.debugKrb5Cache || opts.debugGSSAPI || opts.debugGSSAPISPN ||
		opts.debugLDAP || opts.debugLDAPCache || opts.debugSocket || opts.debugSockRq ||
		opts.debugDNSCache || opts.debugDNSLookups || opts.debugDNSMgr || opts.debugDCRouter
}

func (opts *linuxCommandOptions) runLegacy(parentCtx context.Context, cfg *config.Config) (runErr error) {
	if opts.flushCache {
		opts.flushLDAPCache = true
		opts.flushDNSCache = true
	}

	logger, err := logging.NewLoggerWithOptions(logging.Options{
		Debug:          opts.legacyDebugEnabled(),
		MirrorFilePath: opts.logFile,
		AutoSuffixFile: opts.logFileAutoSuffix,
	})
	if err != nil {
		return fmt.Errorf("initialize logging: %w", err)
	}
	defer func() { runErr = errors.Join(runErr, logger.Close()) }()
	if mirrorPath := logger.MirrorFilePath(); mirrorPath != "" {
		logger.Infof("Log mirroring enabled: %s", mirrorPath)
	}
	stores := persist.NewOwner(logger)
	cacheState := ldapcache.NewState(logger, stores)
	cacheState.SetDebug(opts.debugLDAPCache)

	if opts.pprofEnabled {
		stop, profErr := opts.startLegacyProfiler(logger)
		if profErr != nil {
			return profErr
		}
		defer stop()
	}
	logger.Infof("Loading configuration from: %s", opts.configPath)
	if cfg.Kerberos != nil && opts.gssapiSPN != "" {
		cfg.Kerberos.ServiceSPN = opts.gssapiSPN
	}
	if cfgValidateErr := cfg.Validate(); cfgValidateErr != nil {
		return fmt.Errorf("invalid configuration: %w", cfgValidateErr)
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	runCtx, stopSignals := signal.NotifyContext(parentCtx, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	effectiveDNSFallback := strings.TrimSpace(opts.dnsFallback)
	if effectiveDNSFallback == "" {
		effectiveDNSFallback = strings.TrimSpace(cfg.DNSCache.DNSFallback)
	}

	health := persist.NewHealthTracker(logger)
	writer := ldapcache.Writer{State: cacheState, Health: health}
	if initializeLegacyCache(logger, opts.flushLDAPCache, opts.flushDNSCache, writer) {
		defer closeLegacyCache(logger, stores)
	}

	statsStop := make(chan struct{})
	defer close(statsStop)
	metrics := stats.NewCollector(logger, health, stores.Active)
	go metrics.StartPeriodicStatsLogger(statsStop)
	if opts.logDCStats {
		go metrics.StartPeriodicDCStatsLoggerWithInterval(time.Duration(opts.logDCStatsIntvl)*time.Second, statsStop)
	}

	logLegacyStartup(cfg, logger, opts.version)
	return opts.runLegacyDomain(runCtx, cfg, logger, effectiveDNSFallback, metrics, writer)
}

func shutdownLegacyKerberos(owner *krb5.Owner) {
	ctx, cancel := context.WithTimeout(context.Background(), legacyShutdownTimeout)
	defer cancel()
	if err := owner.Service().Shutdown(ctx); err != nil {
		log.Printf("Kerberos resource drain failed: %v", err)
	}
}

func closeLegacyCache(logger *logging.Logger, stores *persist.Owner) {
	if err := stores.Close(); err != nil {
		logger.Warnf("Persistent cache close failed: %v", err)
	}
}

func logLegacyStartup(cfg *config.Config, logger *logging.Logger, version string) {
	logger.Infof("Starting adbind version %s", version)
	if cfg.Domain.NameAuto || cfg.Domain.Name == "" {
		logger.Infof("Domain: %s", cfg.Domain.DNSDomain)
	} else {
		logger.Infof("Domain: %s (%s)", cfg.Domain.Name, cfg.Domain.DNSDomain)
	}
	logger.Infof("Socket path: %s", cfg.SocketPath)
}

func (opts *linuxCommandOptions) startLegacyProfiler(logger *logging.Logger) (func(), error) {
	addr := configureLegacyProfiling(logger, opts.pprofAddr, opts.pprofBlockRate, opts.pprofMutexFrac)
	listener, statsListenLoopbackErr := stats.ListenLoopback(addr)
	if statsListenLoopbackErr != nil {
		return nil, fmt.Errorf("pprof listener: %w", statsListenLoopbackErr)
	}
	profiler := newProfilerServer()
	stop := func() {
		if closeErr := profiler.Close(); closeErr != nil {
			logger.Warnf("Profiler close failed: %v", closeErr)
		}
	}
	go func() {
		if serveErr := profiler.Serve(listener); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			logger.Warnf("Profiler stopped unexpectedly: %v", serveErr)
		}
	}()
	logger.Infof("pprof enabled on http://%s/debug/pprof/", addr)
	return stop, nil
}

func legacySystemdListener(socketPath string) (net.Listener, bool, error) {
	listener, usingSystemd, err := server.SystemdListener()
	if err != nil {
		return nil, false, fmt.Errorf("failed to get systemd listener: %w", err)
	}

	if !usingSystemd {
		if _, statErr := os.Stat(socketPath); statErr != nil && !os.IsNotExist(statErr) {
			return nil, false, fmt.Errorf("failed to check socket path: %w", statErr)
		}
	}
	return listener, usingSystemd, nil
}

func (opts *linuxCommandOptions) legacyDomainConfigs(
	cfg *config.Config,
	routing *dcrouter.Owner,
	metrics *stats.Collector,
	writer ldapcache.Writer,
	kerberos *krb5.Owner,
	records *logging.RecordRegistry,
	effectiveDNSFallback string,
) (ldapclient.Config, domain.BootstrapOptions) {
	ldapConfig := ldapclient.Config{
		Routing:                  routing,
		LoopGuard:                routing.LoopGuard(),
		Metrics:                  metrics,
		CacheWriter:              writer,
		KerberosOwner:            kerberos,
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
		DebugKrb5:                opts.debugKrb5,
		DebugKrb5Cache:           opts.debugKrb5Cache,
		DebugGSSAPI:              opts.debugGSSAPI,
		DebugGSSAPISPNCandidates: opts.debugGSSAPISPN,
		DebugLDAP:                opts.debugLDAP,
		Records:                  records,
		DebugDNSCache:            opts.debugDNSCache,
		DebugDNSLookups:          opts.debugDNSLookups,
		AllowAnonymousRootBind:   opts.anonymousRootBind,
	}
	bootstrapOptions := domain.BootstrapOptions{
		Routing:                routing,
		Metrics:                metrics,
		CacheWriter:            writer,
		KerberosOwner:          kerberos,
		DebugLDAP:              opts.debugLDAP,
		Records:                records,
		DebugKrb5:              opts.debugKrb5,
		DebugKrb5Cache:         opts.debugKrb5Cache,
		DebugGSSAPI:            opts.debugGSSAPI,
		DebugGSSAPISPN:         opts.debugGSSAPISPN,
		DebugDNSCache:          opts.debugDNSCache,
		DebugDNSLookups:        opts.debugDNSLookups,
		DebugDNSMgr:            opts.debugDNSMgr,
		DebugDCRouter:          opts.debugDCRouter,
		PollInterval:           1 * time.Minute,
		NoLDAPAutoRefresh:      opts.noLDAPAutoRefresh,
		DNSBootstrapFallback:   effectiveDNSFallback,
		ExternalInfrastructure: true,
	}
	return ldapConfig, bootstrapOptions
}

func (opts *linuxCommandOptions) runLegacyDomain(runCtx context.Context, cfg *config.Config, logger *logging.Logger, effectiveDNSFallback string, metrics *stats.Collector, writer ldapcache.Writer) error {
	listener, usingSystemd, err := legacySystemdListener(cfg.SocketPath)
	if err != nil {
		return err
	}
	records := new(logging.RecordRegistry)
	routing := dcrouter.NewOwnerWithLoopGuard(logger, new(netutil.LoopGuard))
	routing.SetDCRouterDebug(opts.debugDCRouter)
	defer routing.BindPersistence(writer.State.Persistence())()
	kerberos := krb5.NewOwnerWithPersistence(logger, writer.State.Persistence(), nil, krb5.RoutingTopology{Routing: routing})
	defer shutdownLegacyKerberos(kerberos)
	ldapConfig, bootstrapOptions := opts.legacyDomainConfigs(cfg, routing, metrics, writer, kerberos, records, effectiveDNSFallback)
	bootstrapOptions.Observe = sdkObserveHooks(logger)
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
	var requestCounters stats.RequestCounters
	manager := reconfigure.New(func(ctx context.Context, next *config.Config) (reconfigure.Candidate, error) {
		return runtimeFactory(logger, ldapConfig, bootstrapOptions, infrastructure, hostOwner, opts.logCallDuration, opts.logCallStats, time.Duration(opts.logCallStatsIntvl)*time.Second)(ctx, next)
	}, reconfigure.WithRequestCounters(&requestCounters))
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), legacyDrainTimeout)
		defer cancel()
		if managerCloseErr := manager.Close(ctx); managerCloseErr != nil {
			logger.Warnf("Generation owner close failed: %v", managerCloseErr)
		}
	}()
	infrastructure, err = domain.StartInfrastructureWithForwarders(logger, cfg, bootstrapOptions, domain.InfrastructureForwarders{DNS: manager.ForwardDNS, Kerberos: manager.ForwardKRB})
	if err != nil {
		return fmt.Errorf("start domain infrastructure: %w", err)
	}
	bootstrapOptions.Resolver = infrastructure.Resolver
	ldapConfig.Resolver = infrastructure.Resolver
	defer func() {
		if infrastructureCloseErr := infrastructure.Close(); infrastructureCloseErr != nil {
			logger.Warnf("Infrastructure drain failed: %v", infrastructureCloseErr)
		}
	}()

	return opts.runLegacyWinbind(runCtx, cfg, logger, hostOwner, manager, listener, usingSystemd, &ldapConfig, &requestCounters)
}

func (opts *linuxCommandOptions) runLegacyWinbind(runCtx context.Context, cfg *config.Config, logger *logging.Logger, hostOwner *hostconfig.Manager, manager *reconfigure.Manager, listener net.Listener, usingSystemd bool, ldapConfig *ldapclient.Config, requests *stats.RequestCounters) error {
	deferredHandler := server.NewDeferredHandler(requests)
	var srv *server.Server
	var err error
	if usingSystemd {
		srv, err = server.NewServerWithListenerAndLimits(logger, cfg.SocketPath, deferredHandler, listener, cfg.ServiceLimits, requests)
	} else {
		srv, err = server.NewServerWithLimits(logger, cfg.SocketPath, deferredHandler, cfg.ServiceLimits, requests)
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
	srv.SetDebugSocketSetup(opts.debugSocket)
	srv.SetDebugSocketRequests(opts.debugSockRq)
	if srvSetRecordSocketDirErr := srv.SetRecordSocketDir(opts.recordSocketDir, ldapConfig.Records); srvSetRecordSocketDirErr != nil {
		return fmt.Errorf("failed to initialize socket recording: %w", srvSetRecordSocketDirErr)
	}
	if strings.TrimSpace(opts.recordSocketDir) != "" {
		logger.Infof("Socket conversation recording enabled: %s", opts.recordSocketDir)
	}

	opts.logLegacyCacheDebugging(logger)

	configureLegacyLDAPKerberos(logger, ldapConfig, cfg, opts.gssapiSPN)

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Start()
	}()

	select {
	case serverErr := <-errCh:
		return fmt.Errorf("server error: %w", serverErr)
	default:
	}
	source := reconfigure.FileSource(logger, opts.configPath, func(next *config.Config) {
		if next.Kerberos != nil && opts.gssapiSPN != "" {
			next.Kerberos.ServiceSPN = opts.gssapiSPN
		}
	}, func() any { return runtimeTopology(ldapConfig.Routing) })
	deferredHandler.SetHandler(manager)
	if opts.observeAddr != "" {
		stop, statsStartObserverErr := startLegacyObserver(runCtx, opts.observeAddr, manager, srv, requests, ldapConfig.Metrics)
		if statsStartObserverErr != nil {
			return statsStartObserverErr
		}
		defer stopLegacyObserver(logger, stop)
	}
	return runLegacyReconciliation(runCtx, cfg, logger, hostOwner, manager, source, stopSocket, errCh, ldapConfig)
}

func (opts *linuxCommandOptions) logLegacyCacheDebugging(logger *logging.Logger) {
	if opts.debugDNSCache {
		logger.Info("DNS cache debugging enabled")
	}
	if opts.debugKrb5Cache {
		logger.Info("Kerberos cache debugging enabled")
	}
	if opts.debugLDAPCache {
		logger.Info("LDAP cache debugging enabled")
	}
}

func startLegacyObserver(runCtx context.Context, observeAddr string, manager *reconfigure.Manager, srv *server.Server, requests *stats.RequestCounters, metrics *stats.Collector) (func() error, error) {
	stop, err := metrics.StartObserver(runCtx, observeAddr, requests, func() stats.Observation {
		status := manager.Status()
		admission := srv.Admission()
		live := runCtx.Err() == nil && !status.Closed && !admission.Stopped
		return stats.Observation{Live: live, Ready: live && manager.Ready(), Generation: status.Generation, Retired: status.Retired, Preparing: status.Preparing, ReloadFailed: status.LastError != "", Admission: admission}
	})
	if err != nil {
		return nil, fmt.Errorf("observability listener: %w", err)
	}
	return stop, nil
}

func stopLegacyObserver(logger *logging.Logger, stop func() error) {
	if err := stop(); err != nil {
		logger.Warnf("Observer stop failed: %v", err)
	}
}

func runLegacyReconciliation(runCtx context.Context, cfg *config.Config, logger *logging.Logger, hostOwner *hostconfig.Manager, manager *reconfigure.Manager, source reconfigure.Source, stopSocket func(), errCh <-chan error, ldapConfig *ldapclient.Config) error {
	reloadCtx, cancelReload := context.WithCancel(runCtx)
	var reloadDone chan struct{}
	defer func() {
		cancelReload()
		if reloadDone != nil {
			<-reloadDone
		}
		stopSocket()
		ctx, cancel := context.WithTimeout(context.Background(), legacyDrainTimeout)
		defer cancel()
		if managerCloseErr := manager.Close(ctx); managerCloseErr != nil {
			logger.Warnf("Generation drain failed: %v", managerCloseErr)
		}
		restoreLegacyHostConfiguration(ctx, hostOwner, logger, cfg.HostIntegration.SSH)
	}()
	if err := loadLegacyGeneration(runCtx, cfg, logger, manager, source, ldapConfig); err != nil {
		return err
	}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	reload := make(chan struct{}, 1)
	signalDone := make(chan struct{})
	go relayLegacyReloads(reloadCtx, hup, reload, signalDone)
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
}

func relayLegacyReloads(ctx context.Context, hup <-chan os.Signal, reload chan<- struct{}, done chan<- struct{}) {
	defer close(done)
	for {
		select {
		case <-ctx.Done():
			return
		case <-hup:
			select {
			case reload <- struct{}{}:
			default:
			}
		}
	}
}

func loadLegacyGeneration(runCtx context.Context, cfg *config.Config, logger *logging.Logger, manager *reconfigure.Manager, source reconfigure.Source, ldapConfig *ldapclient.Config) error {
	discoveryCtx, cancelDiscovery := context.WithTimeout(runCtx, legacyDiscoveryTimeout)
	if dcrouterDiscoverDomainContextErr := ldapConfig.Routing.DiscoverDomainContext(discoveryCtx, cfg.Domain.DNSDomain, ldapConfig.Resolver); dcrouterDiscoverDomainContextErr != nil {
		logger.Warnf("Bootstrap discovery failed; retaining restored topology: %v", dcrouterDiscoverDomainContextErr)
	}
	cancelDiscovery()
	var err error
	for attempt := range legacyReloadAttempts {
		err = manager.Reload(runCtx, source, attempt > 0)
		if !errors.Is(err, reconfigure.ErrChanged) {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("initial generation failed validation: %w", err)
	}
	return nil
}
