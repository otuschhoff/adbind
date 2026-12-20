//go:build !windows

package adbind

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/adbind/internal/proxywiring"
	"github.com/otuschhoff/adbind/internal/shutdown"
	"github.com/otuschhoff/adbind/pkg/automount"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/hostconfig"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapproxy"
	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/proxylisteners"
	"github.com/otuschhoff/adbind/pkg/queryaccess"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
	"github.com/otuschhoff/adbind/pkg/server"
	"github.com/otuschhoff/adbind/pkg/sssdifp"
	"github.com/otuschhoff/adbind/pkg/stats"
)

const (
	linuxAuthorityTimeout         = 10 * time.Second
	linuxInspectionTimeout        = 100 * time.Millisecond
	maxLinuxReloadDiagnosticBytes = 1024
	profilerHeaderTimeout         = 2 * time.Second
	profilerReadTimeout           = 5 * time.Second
	profilerWriteTimeout          = 60 * time.Second
	profilerIdleTimeout           = 5 * time.Second
	profilerMaxHeaderBytes        = 8192
)

type linuxRuntimeOptions struct {
	StartupLogger                                         *logging.Logger
	Routing                                               *dcrouter.Owner
	StateDirectory, ObserveAddress, RecordSocketDirectory string
	Source                                                reconfigure.Source
	Factory                                               func(*linuxEngine) reconfigure.Prepare
	Reload                                                <-chan struct{}
	Logger                                                logging.Options
	Listeners                                             listeners.Options
	DebugSocket, DebugRequests, DebugLDAPCache            bool
	FlushLDAP, FlushDNS                                   bool
	Profiler                                              bool
	ProfilerAddress                                       string
	ProfilerBlockRate, ProfilerMutexFraction              int
	LogDCStats                                            bool
	DCStatsInterval                                       time.Duration
	Automount                                             func(context.Context) (automount.WorkerBackend, error)
	ConfigPath                                            string
	InfoPipeBusSocket                                     string
}

type linuxRuntimeSnapshot struct {
	StateDirectory  string                         `json:"state_directory"`
	Readiness       string                         `json:"readiness"`
	DirectoryReady  bool                           `json:"directory_ready"`
	WinbindEnabled  bool                           `json:"winbind_enabled"`
	WinbindBound    bool                           `json:"winbind_bound"`
	SocketActivated bool                           `json:"socket_activated"`
	ShutdownOverrun bool                           `json:"shutdown_overrun"`
	Policy          config.LinuxSettings           `json:"policy"`
	Listeners       listeners.Health               `json:"listeners"`
	DCs             []dcrouter.HealthSnapshot      `json:"dcs"`
	Logging         logging.Health                 `json:"logging"`
	LDAP            *ldapproxy.Metrics             `json:"ldap,omitempty"`
	Generation      uint64                         `json:"generation"`
	Retired         int                            `json:"retired_generations"`
	Preparing       bool                           `json:"preparing"`
	ReloadError     string                         `json:"reload_error,omitempty"`
	Automount       *automount.WorkerStatus        `json:"automount,omitempty"`
	IdentityQueries []server.QueryEndpointStatus   `json:"identity_queries"`
	Enumeration     identityquery.EnumerationStats `json:"enumeration"`
	InfoPipe        *sssdifp.Status                `json:"infopipe,omitempty"`
}

type linuxEngine struct {
	cfg               *config.Config
	settings          config.LinuxSettings
	state             string
	ctx               context.Context
	cancel            context.CancelFunc
	lock              *os.File
	logger            *logging.Logger
	sdkHooks          observe.Hooks
	stores            *persist.Owner
	routing           *dcrouter.Owner
	releaseTopology   func()
	resolver          *dns.CachingResolver
	persistenceHealth *persist.HealthTracker
	ldapCache         *ldapcache.State
	records           logging.RecordRegistry
	host              *hostconfig.Manager
	manager           *reconfigure.Manager
	requestCounters   stats.RequestCounters
	metrics           *stats.Collector
	enumeration       identityquery.EnumerationAccounting
	proxy             *proxylisteners.Service
	winbind           *server.Server
	queries           *server.QueryEndpoints
	queryWork         *netutil.Work
	infopipe          *sssdifp.Service
	activated         bool
	activations       map[string]net.Listener
	bound             atomic.Bool
	overrun           atomic.Bool
	watchDone         chan struct{}
	watching          bool
	observer          func() error
	profiler          *http.Server
	socketDone        chan error
	shutdown          shutdown.Drain
	background        []<-chan struct{}
	automount         *automount.Worker
}

func startLinuxEngine(ctx context.Context, cfg *config.Config, opts linuxRuntimeOptions) (_ *linuxEngine, err error) {
	settings, err := resolveLinuxEngineSettings(ctx, cfg, opts)
	if err != nil {
		return nil, err
	}
	engine := &linuxEngine{
		cfg: cfg.Snapshot(), settings: settings, state: opts.StateDirectory,
		watchDone: make(chan struct{}), shutdown: shutdown.New(), socketDone: make(chan error, 1),
	}
	engine.ctx, engine.cancel = context.WithCancel(ctx)
	defer func() {
		if err != nil {
			drain, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.ServiceLimits.WithDefaults().ShutdownTimeout)
			defer cancel()
			err = errors.Join(err, engine.Close(drain))
		}
	}()
	if err = engine.bindRuntime(cfg, settings, opts); err != nil {
		return nil, err
	}
	engine.persistenceHealth = persist.NewHealthTracker(engine.logger)
	engine.stores = persist.NewOwner(engine.logger)
	engine.routing = opts.Routing
	if engine.routing == nil {
		engine.routing = dcrouter.NewOwnerWithLoopGuard(engine.logger, new(netutil.LoopGuard))
	}
	engine.ldapCache = ldapcache.NewState(engine.logger, engine.stores)
	engine.metrics = stats.NewCollector(engine.logger, engine.persistenceHealth, engine.stores.Active)
	if err = engine.openPersistentCache(); err != nil {
		return nil, err
	}
	if err = engine.configureRuntimeCaches(cfg, opts); err != nil {
		return nil, err
	}
	if err = engine.openHostIntegration(cfg); err != nil {
		return nil, err
	}
	if err = engine.publishPendingGeneration(cfg, opts); err != nil {
		return nil, err
	}
	if err = engine.startQueryListeners(cfg, settings, opts); err != nil {
		return nil, err
	}
	if err = engine.startRuntimeServices(opts); err != nil {
		return nil, err
	}
	engine.watchGenerations(cfg, opts)
	engine.logger.Info("Linux runtime running; readiness is independent of process and listener state")
	return engine, nil
}

func resolveLinuxEngineSettings(ctx context.Context, cfg *config.Config, opts linuxRuntimeOptions) (config.LinuxSettings, error) {
	if ctx == nil || cfg == nil || opts.Source == nil || opts.Factory == nil {
		return config.LinuxSettings{}, errors.New("the Linux runtime requires configuration, lifecycle, source and generation factory")
	}
	if cfg.Profile() != config.LinuxWinbindProfile {
		return config.LinuxSettings{}, config.ErrRuntimeUnsupported
	}
	if supportErr := cfg.RequireSupportedRuntime(); supportErr != nil {
		return config.LinuxSettings{}, fmt.Errorf("check Linux runtime support: %w", supportErr)
	}
	if validationErr := cfg.Validate(); validationErr != nil {
		return config.LinuxSettings{}, fmt.Errorf("validate Linux runtime configuration: %w", validationErr)
	}
	if cfg.AutomountSyncEnabled() && opts.Automount == nil {
		check, cancel := context.WithTimeout(ctx, linuxAuthorityTimeout)
		authorityErr := automount.CheckRuntimeAuthority(check)
		cancel()
		if authorityErr != nil {
			return config.LinuxSettings{}, fmt.Errorf("verify automount runtime authority: %w", authorityErr)
		}
	}
	settings, err := cfg.EffectiveLinuxSettings()
	if err != nil {
		return config.LinuxSettings{}, fmt.Errorf("resolve Linux engine settings: %w", err)
	}
	if err := validateLinuxEndpointAvailability(settings); err != nil {
		return config.LinuxSettings{}, err
	}
	if validateLinuxHostListenersErr := validateLinuxHostListeners(cfg, settings); validateLinuxHostListenersErr != nil {
		return config.LinuxSettings{}, validateLinuxHostListenersErr
	}
	return settings, nil
}

func validateLinuxEndpointAvailability(settings config.LinuxSettings) error {
	for _, endpoint := range settings.IdentityQueries {
		if endpoint.Enabled && !endpoint.CodecAvailable {
			return fmt.Errorf("identity query endpoint %s unavailable: %s; keep new endpoints disabled", endpoint.Name, endpoint.RuntimeGate)
		}
		if settings.InfoPipe != nil && !config.InfoPipeRuntimeAvailable() {
			return errors.New("InfoPipe server is qualified only on Linux amd64")
		}
	}
	return nil
}

func (engine *linuxEngine) bindRuntime(cfg *config.Config, settings config.LinuxSettings, opts linuxRuntimeOptions) error {
	if err := engine.acquireActivations(cfg.IdentityQueries == nil); err != nil {
		return err
	}
	engine.activated = len(engine.activations) != 0
	var err error
	engine.logger, err = settings.Proxy.Logging.NewLogger(opts.StartupLogger, opts.Logger)
	if err != nil {
		return fmt.Errorf("initialize Linux engine logger: %w", err)
	}
	engine.sdkHooks = sdkObserveHooks(engine.logger)
	return nil
}

func (engine *linuxEngine) openPersistentCache() error {
	cacheDirectory := filepath.Join(engine.state, "db")
	if privateLinuxDirectoryErr := privateLinuxDirectory(cacheDirectory); privateLinuxDirectoryErr != nil {
		return privateLinuxDirectoryErr
	}
	cachePath := filepath.Join(cacheDirectory, persist.CacheFilename)
	if _, lstatErr := os.Lstat(cachePath); lstatErr == nil {
		file, openErr := netutil.OpenPrivateInput(cachePath)
		if openErr != nil {
			return fmt.Errorf("verify existing persistent cache file: %w", openErr)
		}
		if closeErr := file.Close(); closeErr != nil {
			return fmt.Errorf("close persistent cache verification handle: %w", closeErr)
		}
	} else if !errors.Is(lstatErr, os.ErrNotExist) {
		return fmt.Errorf("stat persistent cache file: %w", lstatErr)
	}
	_, err := engine.stores.Open(cacheDirectory, persist.WithHealth(engine.persistenceHealth))
	if err != nil {
		return fmt.Errorf("initialize Linux persistent cache: %w", err)
	}
	return nil
}

func (engine *linuxEngine) configureRuntimeCaches(cfg *config.Config, opts linuxRuntimeOptions) error {
	engine.ldapCache.SetDebug(opts.DebugLDAPCache)
	cachePolicy, err := cfg.CacheLimits.LDAPPolicy()
	if err != nil {
		return fmt.Errorf("resolve Linux LDAP cache limits: %w", err)
	}
	if policyErr := engine.ldapCache.ConfigurePolicy(cachePolicy); policyErr != nil {
		return fmt.Errorf("configure Linux LDAP cache policy: %w", policyErr)
	}
	dnsLimits, limitsErr := dns.NewCacheLimits(cfg.CacheLimits.DNSMaxEntries, cfg.CacheLimits.DNSMaxBytes)
	if limitsErr != nil {
		return fmt.Errorf("configure Linux DNS cache limits: %w", limitsErr)
	}
	engine.resolver = dns.NewResolverWithOptions(engine.logger, dns.ResolverOptions{
		LoopGuard:            engine.routing.LoopGuard(),
		Metrics:              engine.metrics,
		Persistence:          engine.stores,
		CacheLimits:          dnsLimits,
		PrimaryDomain:        cfg.Domain.DNSDomain,
		Topology:             engine.routing.DNSProvider(cfg.Domain.DNSDomain),
		BootstrapFallbackDNS: cfg.DNSCache.DNSFallback, NegativeTTL: time.Duration(cfg.DNSCache.NegativeTTLMins) * time.Minute,
		FallbackWait: time.Duration(cfg.DNSCache.DNSFallbackWaitMS) * time.Millisecond,
	})
	engine.releaseTopology = engine.routing.BindPersistence(engine.stores)
	if dcrouterRestoreStateFromPersistErr := engine.routing.RestoreStateFromPersist(engine.stores, engine.resolver); dcrouterRestoreStateFromPersistErr != nil {
		return fmt.Errorf("restore instance topology: %w", dcrouterRestoreStateFromPersistErr)
	}
	if opts.FlushLDAP {
		if flushErr := (ldapcache.Writer{State: engine.ldapCache, Health: engine.persistenceHealth}).FlushAll(); flushErr != nil {
			return fmt.Errorf("flush Linux LDAP cache: %w", flushErr)
		}
		if indexesErr := engine.stores.Active().DeletePrefix("domain:idx:"); indexesErr != nil {
			return fmt.Errorf("flush Linux domain indexes: %w", indexesErr)
		}
	}
	if opts.FlushDNS {
		if flushErr := dns.FlushPersistentCaches(engine.stores.Active()); flushErr != nil {
			return fmt.Errorf("flush Linux persistent DNS cache: %w", flushErr)
		}
	}
	return nil
}

func (engine *linuxEngine) openHostIntegration(cfg *config.Config) error {
	if cfg.HostIntegration.Enabled() {
		var err error
		engine.host, err = hostconfig.Open(cfg.HostIntegration.WithDefaults().StateDir)
		if err != nil {
			return fmt.Errorf("open Linux host integration state: %w", err)
		}
	}
	return nil
}

func (engine *linuxEngine) publishPendingGeneration(cfg *config.Config, opts linuxRuntimeOptions) error {
	initial := true
	var prepare reconfigure.Prepare
	engine.manager = reconfigure.NewLinux(func(ctx context.Context, next *config.Config) (reconfigure.Candidate, error) {
		if initial {
			return engine.pendingGeneration(next)
		}
		candidate, prepareErr := prepare(ctx, next)
		if prepareErr != nil {
			return candidate, prepareErr
		}
		engine.addGenerationLogging(&candidate)
		return candidate, nil
	}, reconfigure.WithRequestCounters(&engine.requestCounters))
	if err := engine.startAutomount(cfg, opts); err != nil {
		return err
	}
	forwarders := proxywiring.Forwarders(engine.manager, engine.routing.LoopGuard(), engine.state)
	var err error
	engine.proxy, err = proxylisteners.Start(engine.ctx, engine.logger, cfg, forwarders, opts.Listeners)
	if err != nil {
		return fmt.Errorf("start Linux proxy listeners: %w", err)
	}
	prepare = opts.Factory(engine)
	if prepare == nil {
		return errors.New("the Linux generation factory returned no preparer")
	}
	inputs, err := opts.Source(engine.ctx)
	if err != nil {
		return fmt.Errorf("load initial linux generation inputs: %w", err)
	}
	if cfgValidateReloadErr := cfg.ValidateReload(inputs.Config); cfgValidateReloadErr != nil {
		return fmt.Errorf("validate initial linux generation inputs: %w", cfgValidateReloadErr)
	}
	pending := reconfigure.Snapshot{Config: cfg.Snapshot(), RestartFingerprint: inputs.RestartFingerprint}
	if managerReloadErr := engine.manager.Reload(engine.ctx, func(context.Context) (reconfigure.Snapshot, error) { return pending, nil }, false); managerReloadErr != nil {
		return fmt.Errorf("publish pending linux generation: %w", managerReloadErr)
	}
	initial = false
	return nil
}

func (engine *linuxEngine) addGenerationLogging(candidate *reconfigure.Candidate) {
	commit := candidate.Commit
	revision := engine.manager.Status().Generation + 1
	candidate.Commit = func(ctx context.Context) error {
		if commit != nil {
			if commitErr := commit(ctx); commitErr != nil {
				return commitErr
			}
		}
		return engine.logger.SetGeneration(revision)
	}
}

func (engine *linuxEngine) startAutomount(cfg *config.Config, opts linuxRuntimeOptions) error {
	if cfg.AutomountSyncEnabled() {
		open := opts.Automount
		if open == nil {
			open = func(ctx context.Context) (automount.WorkerBackend, error) {
				return automount.OpenReconciler(ctx, automount.LifecycleDependencies{})
			}
		}
		paths := []string{engine.state}
		if opts.ConfigPath != "" {
			paths = append(paths, opts.ConfigPath)
		}
		var err error
		engine.automount, err = automount.StartWorker(engine.ctx, automount.WorkerDependencies{
			Open: open, Borrow: engine.manager.BorrowAutomount, Changes: engine.manager.AutomountChanges, ProtectedPaths: paths,
		})
		if err != nil {
			return fmt.Errorf("start Linux automount worker: %w", err)
		}
	}
	return nil
}

func (engine *linuxEngine) startRuntimeServices(opts linuxRuntimeOptions) error {
	if infoPipeErr := engine.startInfoPipe(opts.InfoPipeBusSocket); infoPipeErr != nil {
		return infoPipeErr
	}
	if opts.ObserveAddress != "" {
		var err error
		engine.observer, err = engine.metrics.StartObserver(engine.ctx, opts.ObserveAddress, &engine.requestCounters, engine.observation)
		if err != nil {
			return fmt.Errorf("start linux runtime observer: %w", err)
		}
	}
	if opts.Profiler {
		if profilerErr := engine.startProfiler(opts); profilerErr != nil {
			return profilerErr
		}
	}
	if opts.LogDCStats {
		done := make(chan struct{})
		engine.background = append(engine.background, done)
		go func() {
			defer close(done)
			engine.metrics.StartPeriodicDCStatsLoggerWithInterval(opts.DCStatsInterval, engine.ctx.Done())
		}()
	}
	statsDone := make(chan struct{})
	engine.background = append(engine.background, statsDone)
	go func() {
		defer close(statsDone)
		engine.metrics.StartPeriodicStatsLogger(engine.ctx.Done())
	}()
	return nil
}

func (engine *linuxEngine) watchGenerations(cfg *config.Config, opts linuxRuntimeOptions) {
	engine.watching = true
	go func() {
		defer close(engine.watchDone)
		discovery, cancel := context.WithTimeout(engine.ctx, cfg.ServiceLimits.WithDefaults().RequestTimeout)
		if err := engine.routing.DiscoverDomainContext(discovery, cfg.Domain.DNSDomain, engine.resolver); err != nil && engine.ctx.Err() == nil {
			engine.logger.Warn("Domain discovery unavailable; local listeners remain running with degraded readiness")
		}
		cancel()
		if err := engine.manager.Reload(engine.ctx, opts.Source, false); err != nil && engine.ctx.Err() == nil {
			engine.logger.Warn("Protected generation preparation failed; pending generation remains unavailable")
		}
		engine.manager.Run(engine.ctx, opts.Source, opts.Reload, func(_ reconfigure.Status, err error) {
			severity, outcome := logging.SevInfo, "published"
			if err != nil {
				severity, outcome = logging.SevWarn, "rejected"
			}
			_ = engine.logger.Emit(logging.Event{
				ID: logging.EventLegacy, Severity: severity,
				Component: "linux.reconfigure", Outcome: outcome, Message: "generation reconciliation completed",
			})
		})
	}()
}

func (engine *linuxEngine) startInfoPipe(socket string) error {
	settings := engine.settings.InfoPipe
	if settings == nil {
		return nil
	}
	if socket == "" {
		socket = "/run/dbus/system_bus_socket"
	}
	policy, err := engine.settings.QueryAccess.Policy(queryaccess.InfoPipe)
	if err != nil {
		return fmt.Errorf("resolve infopipe access policy: %w", err)
	}
	engine.infopipe, err = sssdifp.Start(engine.ctx, sssdifp.Options{
		RequestCounters: &engine.requestCounters,
		Socket:          socket, Profile: settings.Profile,
		Borrow: engine.manager.WithIdentityQueries, Policy: policy, Limits: settings.Limits, Work: engine.queryWork,
	})
	if err != nil {
		return fmt.Errorf("start linux infopipe responder: %w", err)
	}
	done := make(chan struct{})
	engine.background = append(engine.background, done)
	go func() {
		defer close(done)
		<-engine.infopipe.Done()
		if engine.ctx.Err() == nil {
			engine.logger.Error("Linux InfoPipe bus connection terminated unexpectedly")
		}
		engine.cancel()
	}()
	return nil
}

func (engine *linuxEngine) startProfiler(opts linuxRuntimeOptions) error {
	listener, err := stats.ListenLoopback(opts.ProfilerAddress)
	if err != nil {
		return fmt.Errorf("listen for linux runtime profiling: %w", err)
	}
	engine.profiler = &http.Server{
		Handler: profilerHandler(), ReadHeaderTimeout: profilerHeaderTimeout,
		ReadTimeout: profilerReadTimeout, WriteTimeout: profilerWriteTimeout, IdleTimeout: profilerIdleTimeout, MaxHeaderBytes: profilerMaxHeaderBytes,
	}
	if opts.ProfilerBlockRate > 0 {
		runtime.SetBlockProfileRate(opts.ProfilerBlockRate)
	}
	if opts.ProfilerMutexFraction > 0 {
		runtime.SetMutexProfileFraction(opts.ProfilerMutexFraction)
	}
	done := make(chan struct{})
	engine.background = append(engine.background, done)
	go func() {
		defer close(done)
		if err := engine.profiler.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			engine.logger.Error("Linux profiling listener terminated unexpectedly")
			engine.cancel()
		}
	}()
	return nil
}

func (engine *linuxEngine) pendingGeneration(cfg *config.Config) (reconfigure.Candidate, error) {
	candidate := reconfigure.Candidate{
		ForwardDNS: func(context.Context, []byte) ([]byte, error) {
			return nil, errors.New("protected generation unavailable")
		},
		ForwardKRB: func(context.Context, []byte, string) ([]byte, string, string, error) {
			return nil, "", "", errors.New("protected generation unavailable")
		},
		Ready:       func() bool { return false },
		ProxyHealth: func() ([]dcrouter.HealthSnapshot, *ldapproxy.Metrics) { return nil, nil },
	}
	if cfg.WinbindEnabled() {
		candidate.Handler = server.NewDeferredHandler(&engine.requestCounters)
	}
	if engine.settings.Proxy.LDAP.Enabled {
		var err error
		candidate.LDAP, err = ldapproxy.Prepare(engine.logger, engine.settings.Proxy.LDAP, engine.settings.Proxy.LDAPProxy,
			proxywiring.LDAPStateDirectory(engine.state), cfg.ServiceLimits)
		if err != nil {
			return reconfigure.Candidate{}, fmt.Errorf("prepare pending linux ldap proxy: %w", err)
		}
	}
	candidate.Retire = func() {
		if candidate.LDAP != nil {
			candidate.LDAP.Retire()
		}
	}
	candidate.Close = func() error { return nil }
	return candidate, nil
}

func validateLinuxHostListeners(cfg *config.Config, settings config.LinuxSettings) error {
	policy := cfg.HostIntegration
	complete := func(endpoint config.EffectiveListener, port int) bool {
		return endpoint.Enabled && endpoint.Address == "127.0.0.1" && endpoint.Port == port &&
			slices.Contains(endpoint.Transports, "tcp") && slices.Contains(endpoint.Transports, "udp")
	}
	if policy.Resolver && !complete(settings.Proxy.DNS, 53) || policy.Kerberos && !complete(settings.Proxy.Kerberos, 88) {
		return errors.New("host resolver/Kerberos integration requires enabled default loopback endpoints with both TCP and UDP")
	}
	return nil
}

func (engine *linuxEngine) infrastructureReadiness() (bool, bool) {
	health := engine.proxy.Snapshot()
	dnsReady, kerberosReady := engine.settings.Proxy.DNS.Enabled, engine.settings.Proxy.Kerberos.Enabled
	for _, endpoint := range health.Endpoints {
		if endpoint.Service == "dns" && endpoint.State != "bound" {
			dnsReady = false
		}
		if endpoint.Service == "kerberos" && endpoint.State != "bound" {
			kerberosReady = false
		}
	}
	return dnsReady, kerberosReady && engine.routing.GetDomainRouter(engine.cfg.Domain.DNSDomain).RouteHealth(dcrouter.DCRoleKRB).Status == dcrouter.HealthHealthy
}

func (engine *linuxEngine) Snapshot() linuxRuntimeSnapshot {
	status := engine.manager.Status()
	result := linuxRuntimeSnapshot{
		StateDirectory: engine.state, Readiness: "unavailable", Policy: engine.settings,
		WinbindEnabled: engine.settings.WinbindEnabled, WinbindBound: engine.settings.WinbindEnabled && engine.bound.Load(), SocketActivated: engine.activated,
		ShutdownOverrun: engine.overrun.Load(), Listeners: engine.proxy.Snapshot(), Logging: engine.logger.Health(),
		Generation: status.Generation, Retired: status.Retired, Preparing: status.Preparing,
	}
	if engine.queries != nil {
		result.IdentityQueries = engine.queries.Snapshot()
		result.Enumeration = engine.enumeration.Usage()
	}
	if engine.infopipe != nil {
		info := engine.infopipe.Snapshot()
		result.InfoPipe = &info
	}
	if engine.automount != nil {
		automountStatus := engine.automount.Snapshot()
		result.Automount = &automountStatus
	}
	result.ReloadError = linuxReloadDiagnostic(status.LastError)
	inspection, cancel := context.WithTimeout(context.Background(), linuxInspectionTimeout)
	defer cancel()
	if err := engine.manager.InspectProxy(inspection, func(cfg *config.Config, candidate reconfigure.Candidate, _ uint64) {
		if settings, err := cfg.EffectiveLinuxSettings(); err == nil {
			result.Policy = settings
		}
		result.DCs, result.LDAP = candidate.ProxyHealth()
		result.DirectoryReady = candidate.Ready() && (!cfg.LinuxLDAPProxyEnabled() || candidate.LDAP.HasBackend())
	}); err != nil && !errors.Is(err, reconfigure.ErrClosed) {
		result.ReloadError = "runtime_inspection_unavailable"
	}
	engine.updateReadiness(&result)
	return result
}

func (engine *linuxEngine) updateReadiness(result *linuxRuntimeSnapshot) {
	enabled, bound, roles := engine.listenerReadiness(result)
	if engine.ctx.Err() != nil || bound == 0 {
		return
	}
	result.Readiness = "degraded"
	healthy, local := bound == enabled, false
	if len(result.IdentityQueries) > 0 || engine.settings.InfoPipe != nil || engine.settings.Proxy.LDAP.Enabled {
		healthy = healthy && result.DirectoryReady
	}
	healthy = healthy && linuxDirectoryRolesReady(result, roles)
	for _, sink := range result.Logging.Sinks {
		healthy = healthy && sink.State == "healthy"
		local = local || sink.Local && sink.State == "healthy"
	}
	if healthy && local {
		result.Readiness = "ready"
	}
}

func linuxDirectoryRolesReady(result *linuxRuntimeSnapshot, roles map[dcrouter.DCRole]bool) bool {
	for _, dc := range result.DCs {
		if dc.Status != dcrouter.HealthHealthy {
			continue
		}
		for role := range roles {
			roles[role] = roles[role] || dc.Role&role != 0
		}
	}
	for _, ready := range roles {
		if !ready {
			return false
		}
	}
	return true
}

func (engine *linuxEngine) acquireActivations(legacyOnly bool) error {
	acquireGuard := func() error {
		var lockErr error
		engine.lock, lockErr = lockLinuxInstance(engine.state)
		return lockErr
	}
	engine.activations = make(map[string]net.Listener)
	if legacyOnly {
		listener, activated, err := server.SystemdListenerWithGuard(acquireGuard)
		if err != nil {
			return fmt.Errorf("acquire activated winbind listener: %w", err)
		}
		if !activated {
			return nil
		}
		engine.activations[config.LegacyQueryEndpoint] = listener
		if !engine.settings.WinbindEnabled || listener == nil || listener.Addr().String() != engine.settings.SocketPath {
			return errors.New("activated winbind socket is disabled or does not match socket_path")
		}
		return nil
	}
	expected := make(map[string]server.QueryActivation)
	for _, endpoint := range engine.settings.IdentityQueries {
		if endpoint.Enabled && endpoint.Legacy {
			expected[endpoint.Name] = server.QueryActivation{Path: endpoint.Path}
		} else if endpoint.Enabled && endpoint.ActivationName != "" {
			expected[endpoint.ActivationName] = server.QueryActivation{Path: endpoint.Path, Required: true}
		}
	}
	listeners, err := server.SystemdQueryListenersWithGuard(expected, false, acquireGuard)
	engine.activations = listeners
	if err != nil {
		return fmt.Errorf("acquire activated query listeners: %w", err)
	}
	return nil
}

func (engine *linuxEngine) listenerReadiness(result *linuxRuntimeSnapshot) (int, int, map[dcrouter.DCRole]bool) {
	enabled, bound := 0, 0
	roles := make(map[dcrouter.DCRole]bool)
	if engine.settings.InfoPipe != nil {
		enabled++
		if result.InfoPipe != nil && result.InfoPipe.Connected {
			bound++
		}
		roles[dcrouter.DCRoleLDAP] = false
	}
	for _, endpoint := range result.IdentityQueries {
		enabled++
		if endpoint.Bound {
			bound++
		}
		roles[dcrouter.DCRoleLDAP] = false
	}
	for _, endpoint := range result.Listeners.Endpoints {
		if endpoint.State == "disabled" {
			continue
		}
		enabled++
		if endpoint.State == "bound" {
			bound++
		}
		switch endpoint.Service {
		case "dns":
			roles[dcrouter.DCRoleDNS] = false
		case "kerberos":
			roles[dcrouter.DCRoleKRB] = false
		case "ldap":
			roles[dcrouter.DCRoleLDAP] = false
		}
	}
	return enabled, bound, roles
}

func (engine *linuxEngine) observation() stats.Observation {
	status := engine.Snapshot()
	result := stats.Observation{
		Live: engine.ctx.Err() == nil, Ready: status.Readiness == "ready",
		Generation: status.Generation, Retired: status.Retired, Preparing: status.Preparing,
		ReloadFailed: status.ReloadError != "", Runtime: status,
	}
	if engine.queryWork != nil {
		result.Admission = engine.queryWork.Admission()
	}
	return result
}

func (engine *linuxEngine) Close(ctx context.Context) error {
	if ctx == nil {
		return errors.New("linux shutdown requires a deadline context")
	}
	completed, err := engine.shutdown.Wait(ctx, engine.cancel, func() error { return engine.drainAndRelease(ctx) })
	if completed {
		return err //nolint:wrapcheck // Preserve the adapter's existing cleanup result.
	}
	engine.overrun.Store(true)
	return fmt.Errorf("linux runtime drain exceeded its shutdown budget: %w", err)
}

func (engine *linuxEngine) drainAndRelease(ctx context.Context) error {
	var wait sync.WaitGroup
	var mu sync.Mutex
	var closeErr error
	engine.startDrain(func(cleanup func() error) {
		wait.Go(func() {
			err := cleanup()
			mu.Lock()
			closeErr = errors.Join(closeErr, err)
			mu.Unlock()
		})
	})
	wait.Wait()
	return engine.releaseOwnership(ctx, closeErr)
}

func linuxReloadDiagnostic(message string) string {
	if message == "" {
		return ""
	}
	record, err := logging.EncodeEvent(logging.Event{ID: logging.EventLegacy, Severity: logging.SevWarn, Message: message})
	if err != nil {
		return "reload_diagnostic_unavailable"
	}
	if len(record.Event.Message) > maxLinuxReloadDiagnosticBytes {
		return record.Event.Message[:maxLinuxReloadDiagnosticBytes] + " [truncated]"
	}
	return record.Event.Message
}

func (engine *linuxEngine) startDrain(closeResource func(func() error)) {
	if engine.proxy != nil {
		closeResource(engine.proxy.Close)
	}
	for _, listener := range engine.activations {
		if listener != nil {
			closeResource(listener.Close)
		}
	}
	if engine.queries != nil {
		closeResource(engine.queries.Stop)
	}
	if engine.infopipe != nil {
		closeResource(func() error { return engine.infopipe.Close(context.Background()) })
	}
	if engine.queryWork != nil {
		closeResource(engine.queryWork.Wait)
	}
	if engine.winbind != nil {
		closeResource(engine.winbind.Stop)
	}
	if engine.manager != nil {
		closeResource(func() error { return engine.manager.Close(context.Background()) })
	}
	if engine.automount != nil {
		closeResource(func() error { return engine.automount.Close(context.Background()) })
	}
	if engine.observer != nil {
		closeResource(engine.observer)
	}
	if engine.profiler != nil {
		closeResource(engine.profiler.Close)
	}
	if engine.watching {
		closeResource(func() error { <-engine.watchDone; return nil })
	}
	for _, done := range engine.background {
		closeResource(func() error { <-done; return nil })
	}
}

func (engine *linuxEngine) releaseOwnership(ctx context.Context, closeErr error) error {
	if engine.host != nil {
		restoreErr := engine.host.Close()
		closeErr = errors.Join(closeErr, restoreErr)
		if restoreErr == nil && engine.cfg.HostIntegration.SSH {
			closeErr = errors.Join(closeErr, hostconfig.ValidateAndReloadSSH(ctx))
		}
	}
	if engine.releaseTopology != nil {
		engine.releaseTopology()
	}
	if engine.stores != nil {
		closeErr = errors.Join(closeErr, engine.stores.Close())
	}
	if engine.logger != nil {
		closeErr = errors.Join(closeErr, engine.logger.CloseContext(context.Background()))
	}
	if engine.lock != nil {
		closeErr = errors.Join(closeErr, engine.lock.Close())
	}
	return closeErr
}
