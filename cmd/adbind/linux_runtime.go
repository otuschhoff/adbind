//go:build !windows

package main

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
	"strconv"
	"sync"
	"sync/atomic"
	"time"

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
	"github.com/otuschhoff/adbind/pkg/nslcdquery"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/proxylisteners"
	"github.com/otuschhoff/adbind/pkg/queryaccess"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
	"github.com/otuschhoff/adbind/pkg/server"
	"github.com/otuschhoff/adbind/pkg/sssdautofs"
	"github.com/otuschhoff/adbind/pkg/sssdifp"
	"github.com/otuschhoff/adbind/pkg/sssdquery"
	"github.com/otuschhoff/adbind/pkg/sssdssh"
	"github.com/otuschhoff/adbind/pkg/sssdsudo"
	"github.com/otuschhoff/adbind/pkg/stats"
	"github.com/otuschhoff/adbind/pkg/userdbquery"
	"github.com/otuschhoff/adbind/pkg/winbindquery"
	"github.com/otuschhoff/adbind/pkg/wins"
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
	Logging         logging.LoggingHealth          `json:"logging"`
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
	cfg         *config.Config
	settings    config.LinuxSettings
	state       string
	ctx         context.Context
	cancel      context.CancelFunc
	lock        *os.File
	logger      *logging.Logger
	restore     func() error
	store       *persist.Store
	host        *hostconfig.Manager
	manager     *reconfigure.Manager
	proxy       *proxylisteners.Service
	winbind     *server.Server
	queries     *server.QueryEndpoints
	queryWork   *netutil.Work
	infopipe    *sssdifp.Service
	activated   bool
	activations map[string]net.Listener
	bound       atomic.Bool
	overrun     atomic.Bool
	watchDone   chan struct{}
	watching    bool
	observer    func() error
	profiler    *http.Server
	socketDone  chan error
	closeOnce   sync.Once
	closed      chan struct{}
	closeErr    error
	background  []<-chan struct{}
	automount   *automount.Worker
}

func startLinuxEngine(ctx context.Context, cfg *config.Config, opts linuxRuntimeOptions) (_ *linuxEngine, err error) {
	if ctx == nil || cfg == nil || opts.Source == nil || opts.Factory == nil {
		return nil, errors.New("Linux runtime requires configuration, lifecycle, source and generation factory")
	}
	if cfg.Profile() != config.LinuxWinbindProfile {
		return nil, config.ErrRuntimeUnsupported
	}
	if err := cfg.RequireSupportedRuntime(); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.AutomountSyncEnabled() && opts.Automount == nil {
		check, cancel := context.WithTimeout(ctx, linuxAuthorityTimeout)
		err := automount.CheckRuntimeAuthority(check)
		cancel()
		if err != nil {
			return nil, err
		}
	}
	settings, err := cfg.EffectiveLinuxSettings()
	if err != nil {
		return nil, err
	}
	for _, endpoint := range settings.IdentityQueries {
		if endpoint.Enabled && !endpoint.CodecAvailable {
			return nil, fmt.Errorf("identity query endpoint %s unavailable: %s; keep new endpoints disabled", endpoint.Name, endpoint.RuntimeGate)
		}
		if settings.InfoPipe != nil && !config.InfoPipeRuntimeAvailable() {
			return nil, errors.New("InfoPipe server is qualified only on Linux amd64")
		}
	}
	if err := validateLinuxHostListeners(cfg, settings); err != nil {
		return nil, err
	}
	engine := &linuxEngine{cfg: cfg.Snapshot(), settings: settings, state: opts.StateDirectory,
		watchDone: make(chan struct{}), closed: make(chan struct{}), socketDone: make(chan error, 1)}
	engine.ctx, engine.cancel = context.WithCancel(ctx)
	defer func() {
		if err != nil {
			drain, cancel := context.WithTimeout(context.Background(), cfg.ServiceLimits.WithDefaults().ShutdownTimeout)
			defer cancel()
			err = errors.Join(err, engine.Close(drain))
		}
	}()
	acquireGuard := func() error {
		var lockErr error
		engine.lock, lockErr = lockLinuxInstance(engine.state)
		return lockErr
	}
	engine.activations = make(map[string]net.Listener)
	if cfg.IdentityQueries == nil {
		listener, activated, activationErr := server.SystemdListenerWithGuard(acquireGuard)
		if activationErr != nil {
			return nil, activationErr
		}
		if activated {
			engine.activations[config.LegacyQueryEndpoint] = listener
			if !settings.WinbindEnabled || listener.Addr().String() != settings.SocketPath {
				return nil, errors.New("activated winbind socket is disabled or does not match socket_path")
			}
		}
	} else {
		expected := make(map[string]server.QueryActivation)
		for _, endpoint := range settings.IdentityQueries {
			if endpoint.Enabled && endpoint.Legacy {
				expected[endpoint.Name] = server.QueryActivation{Path: endpoint.Path}
			} else if endpoint.Enabled && endpoint.ActivationName != "" {
				expected[endpoint.ActivationName] = server.QueryActivation{Path: endpoint.Path, Required: true}
			}
		}
		engine.activations, err = server.SystemdQueryListenersWithGuard(expected, false, acquireGuard)
		if err != nil {
			return nil, err
		}
	}
	engine.activated = len(engine.activations) != 0
	engine.logger, err = settings.Proxy.Logging.NewLogger(opts.Logger)
	if err != nil {
		return nil, err
	}
	engine.restore, err = logging.BindDefault(engine.logger)
	if err != nil {
		return nil, err
	}
	if persist.Global() != nil {
		return nil, errors.New("persistent cache is already owned by another runtime")
	}
	cacheDirectory := filepath.Join(engine.state, "db")
	if err := privateLinuxDirectory(cacheDirectory); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(filepath.Join(cacheDirectory, "adbind.db")); err == nil {
		file, err := netutil.OpenPrivateInput(filepath.Join(cacheDirectory, "adbind.db"))
		if err != nil {
			return nil, err
		}
		if err := file.Close(); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	engine.store, err = persist.InitializeGlobal(cacheDirectory)
	if err != nil {
		return nil, err
	}
	ldapcache.SetDebug(opts.DebugLDAPCache)
	if err := ldapcache.ConfigurePolicy(ldapcache.Policy{TTL: time.Duration(cfg.CacheLimits.LDAPTTLSeconds) * time.Second,
		MaxEntries: cfg.CacheLimits.LDAPMaxEntries, MaxBytes: cfg.CacheLimits.LDAPMaxBytes, MaxRecordBytes: cfg.CacheLimits.LDAPMaxRecordBytes}); err != nil {
		return nil, err
	}
	if err := dns.ConfigureCacheLimits(cfg.CacheLimits.DNSMaxEntries, cfg.CacheLimits.DNSMaxBytes); err != nil {
		return nil, err
	}
	dns.InitializeGlobalResolver(dns.ResolverOptions{PrimaryDomain: cfg.Domain.DNSDomain,
		BootstrapFallbackDNS: cfg.DNSCache.DNSFallback, NegativeTTL: time.Duration(cfg.DNSCache.NegativeTTLMins) * time.Minute,
		FallbackWait: time.Duration(cfg.DNSCache.DNSFallbackWaitMS) * time.Millisecond})
	dns.SetTopologyDNSProvider(dcrouter.DNSProvider())
	if err := dcrouter.RestoreStateFromPersist(); err != nil {
		return nil, fmt.Errorf("restore instance topology: %w", err)
	}
	if opts.FlushLDAP {
		if err := ldapcache.FlushAll(); err != nil {
			return nil, err
		}
		if err := engine.store.DeletePrefix("domain:idx:"); err != nil {
			return nil, err
		}
	}
	if opts.FlushDNS {
		if err := dns.FlushPersistentCaches(engine.store); err != nil {
			return nil, err
		}
	}
	if cfg.HostIntegration.Enabled() {
		engine.host, err = hostconfig.Open(cfg.HostIntegration.WithDefaults().StateDir)
		if err != nil {
			return nil, err
		}
	}
	initial := true
	var prepare reconfigure.Prepare
	engine.manager = reconfigure.NewLinux(func(ctx context.Context, next *config.Config) (reconfigure.Candidate, error) {
		if initial {
			return engine.pendingGeneration(next)
		}
		candidate, err := prepare(ctx, next)
		if err != nil {
			return candidate, err
		}
		commit := candidate.Commit
		revision := engine.manager.Status().Generation + 1
		candidate.Commit = func(ctx context.Context) error {
			if commit != nil {
				if err := commit(ctx); err != nil {
					return err
				}
			}
			return engine.logger.SetGeneration(revision)
		}
		return candidate, nil
	})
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
		engine.automount, err = automount.StartWorker(engine.ctx, automount.WorkerDependencies{
			Open: open, Borrow: engine.manager.BorrowAutomount, Changes: engine.manager.AutomountChanges, ProtectedPaths: paths,
		})
		if err != nil {
			return nil, err
		}
	}
	forwarders := proxylisteners.Forwarders{DNS: engine.manager.ForwardDNS, Kerberos: engine.manager.ForwardKRB,
		LDAPStateDirectory: filepath.Join(engine.state, "ldap"), ServeLDAP: engine.manager.ServeLDAP}
	engine.proxy, err = proxylisteners.Start(engine.ctx, cfg, forwarders, opts.Listeners)
	if err != nil {
		return nil, err
	}
	prepare = opts.Factory(engine)
	if prepare == nil {
		return nil, errors.New("Linux generation factory returned no preparer")
	}
	inputs, err := opts.Source(engine.ctx)
	if err != nil {
		return nil, err
	}
	if err := cfg.ValidateReload(inputs.Config); err != nil {
		return nil, err
	}
	pending := reconfigure.Snapshot{Config: cfg.Snapshot(), RestartFingerprint: inputs.RestartFingerprint}
	if err := engine.manager.Reload(engine.ctx, func(context.Context) (reconfigure.Snapshot, error) { return pending, nil }, false); err != nil {
		return nil, err
	}
	initial = false
	if settings.WinbindEnabled {
		engine.winbind, err = server.NewServerWithLimits(settings.SocketPath, engine.manager, cfg.ServiceLimits)
		if err != nil {
			return nil, err
		}
		engine.winbind.SetDebugSocketSetup(opts.DebugSocket)
		engine.winbind.SetDebugSocketRequests(opts.DebugRequests)
		if err := engine.winbind.SetRecordSocketDir(opts.RecordSocketDirectory); err != nil {
			return nil, err
		}
	}
	var endpoints []server.QueryEndpoint
	for _, endpoint := range settings.IdentityQueries {
		if !endpoint.Enabled {
			continue
		}
		var adapter server.QueryAdapter
		var capabilities []string
		var access queryaccess.Policy
		enumeration := endpoint.Enumeration
		if endpoint.Legacy {
			adapter = engine.winbind.QueryAdapter()
		} else if endpoint.Kind == "sssd-sudo" {
			responder, err := sssdsudo.New(endpoint.Profile, engine.manager.WithIdentityQueries, endpoint.Limits)
			if err != nil {
				return nil, fmt.Errorf("identity query endpoint %s: %w", endpoint.Name, err)
			}
			adapter = server.QueryAdapter{ConnectionBytes: responder.ConnectionReservation(), Serve: responder.Serve}
			capabilities, err = sssdsudo.Capabilities(endpoint.Profile)
			if err != nil {
				return nil, err
			}
			access, err = settings.QueryAccess.Policy(queryaccess.Sudo)
			if err != nil {
				return nil, err
			}
		} else if endpoint.Kind == "sssd-ssh" {
			responder, err := sssdssh.New(endpoint.Profile, engine.manager.WithIdentityQueries, endpoint.Limits)
			if err != nil {
				return nil, fmt.Errorf("identity query endpoint %s: %w", endpoint.Name, err)
			}
			adapter = server.QueryAdapter{ConnectionBytes: responder.ConnectionReservation(), Serve: responder.Serve}
			capabilities, err = sssdssh.Capabilities(endpoint.Profile, endpoint.SSHUsers, endpoint.SSHHosts)
			if err != nil {
				return nil, err
			}
			access, err = settings.QueryAccess.Policy(queryaccess.SSH)
			if err != nil {
				return nil, err
			}
		} else if endpoint.Kind == "sssd-autofs" {
			responder, err := sssdautofs.New(endpoint.Profile, engine.manager.WithIdentityQueries, endpoint.Limits)
			if err != nil {
				return nil, fmt.Errorf("identity query endpoint %s: %w", endpoint.Name, err)
			}
			adapter = server.QueryAdapter{ConnectionBytes: responder.ConnectionReservation(), Serve: responder.Serve}
			capabilities, err = sssdautofs.Capabilities(endpoint.Profile)
			if err != nil {
				return nil, err
			}
		} else if endpoint.Kind == "userdb" {
			options := userdbquery.Options{Service: endpoint.Service, Enumeration: enumeration}
			responder, err := userdbquery.NewWithOptions(endpoint.Profile, engine.manager.WithIdentityQueries, endpoint.Limits, options)
			if err != nil {
				return nil, fmt.Errorf("identity query endpoint %s: %w", endpoint.Name, err)
			}
			adapter = server.QueryAdapter{ConnectionBytes: responder.ConnectionReservation(), Serve: responder.Serve}
			capabilities, err = userdbquery.OptionsCapabilities(endpoint.Profile, options)
			if err != nil {
				return nil, err
			}
		} else if endpoint.Kind == "nslcd" {
			options := nslcdquery.Options{Enumeration: enumeration, Netgroups: endpoint.Netgroups,
				Services: endpoint.Services, Hosts: endpoint.Hosts, Networks: endpoint.Networks}
			responder, err := nslcdquery.NewWithOptions(endpoint.Profile, engine.manager.WithIdentityQueries, endpoint.Limits, options)
			if err != nil {
				return nil, fmt.Errorf("identity query endpoint %s: %w", endpoint.Name, err)
			}
			adapter = server.QueryAdapter{ConnectionBytes: responder.ConnectionReservation(), Serve: responder.Serve}
			capabilities, err = nslcdquery.OptionsCapabilities(endpoint.Profile, options)
			if err != nil {
				return nil, err
			}
		} else if endpoint.Kind == "sssd-nss" {
			options := sssdquery.Options{Enumeration: enumeration, Netgroups: endpoint.Netgroups,
				Services: endpoint.Services, Hosts: endpoint.Hosts, Networks: endpoint.Networks, SubIDs: endpoint.SubIDs, Certificates: endpoint.Certificates}
			responder, err := sssdquery.NewWithOptions(endpoint.Profile, engine.manager.WithIdentityQueries, endpoint.Limits, options)
			if err != nil {
				return nil, fmt.Errorf("identity query endpoint %s: %w", endpoint.Name, err)
			}
			adapter = server.QueryAdapter{ConnectionBytes: responder.ConnectionReservation(), Serve: responder.Serve}
			capabilities, err = sssdquery.OptionsCapabilities(endpoint.Profile, options)
			if err != nil {
				return nil, err
			}
		} else {
			options := winbindquery.Options{Enumeration: enumeration}
			if endpoint.WINS {
				policy, err := cfg.EffectiveQueryWINS()
				if err != nil {
					return nil, err
				}
				provider, err := wins.ParseConfig(policy.Server, policy.AllowedReverseNetworks)
				if err != nil {
					return nil, err
				}
				options.WINS, err = wins.New(provider)
				if err != nil {
					return nil, err
				}
			}
			responder, err := winbindquery.NewWithOptions(endpoint.Profile, engine.manager.WithIdentityQueries, endpoint.Limits, options)
			if err != nil {
				return nil, fmt.Errorf("identity query endpoint %s: %w", endpoint.Name, err)
			}
			adapter = server.QueryAdapter{ConnectionBytes: responder.ConnectionReservation(), Serve: responder.Serve}
			capabilities, err = winbindquery.OptionsCapabilities(endpoint.Profile, options)
			if err != nil {
				return nil, err
			}
		}
		mode, err := strconv.ParseUint(endpoint.Mode, 8, 12)
		if err != nil {
			return nil, err
		}
		activationName := endpoint.ActivationName
		if endpoint.Legacy && engine.activations[endpoint.Name] != nil {
			activationName = endpoint.Name
		}
		endpoints = append(endpoints, server.QueryEndpoint{Name: endpoint.Name, Kind: endpoint.Kind,
			Profile: endpoint.Profile, Service: endpoint.Service, Path: endpoint.Path, Mode: os.FileMode(mode), UID: endpoint.UID, GID: endpoint.GID,
			ActivationName: activationName, Legacy: endpoint.Legacy, Limits: endpoint.Limits,
			Enumeration: enumeration, Netgroups: endpoint.Netgroups, Services: endpoint.Services, Hosts: endpoint.Hosts, Networks: endpoint.Networks, Automount: endpoint.Automount,
			SSHUsers: endpoint.SSHUsers, SSHHosts: endpoint.SSHHosts,
			Sudo:         endpoint.Sudo,
			SubIDs:       endpoint.SubIDs,
			Certificates: endpoint.Certificates,
			WINS:         endpoint.WINS,
			Capabilities: capabilities, Adapter: adapter, Access: access})
	}
	engine.queryWork = netutil.NewWork(cfg.ServiceLimits)
	if len(endpoints) > 0 {
		activated := engine.activations
		engine.activations = nil
		engine.queries, err = server.PrepareQueryEndpointsWithAdmission(endpoints, cfg.ServiceLimits, activated, engine.queryWork)
		if err != nil {
			return nil, err
		}
		engine.bound.Store(true)
		done := make(chan struct{})
		engine.background = append(engine.background, done)
		go func() {
			defer close(done)
			err := engine.queries.Run(engine.ctx)
			engine.bound.Store(false)
			engine.socketDone <- err
			engine.cancel()
		}()
	}
	if settings.InfoPipe != nil {
		socket := opts.InfoPipeBusSocket
		if socket == "" {
			socket = "/run/dbus/system_bus_socket"
		}
		policy, policyErr := settings.QueryAccess.Policy(queryaccess.InfoPipe)
		if policyErr != nil {
			return nil, policyErr
		}
		engine.infopipe, err = sssdifp.Start(engine.ctx, sssdifp.Options{Socket: socket, Profile: settings.InfoPipe.Profile,
			Borrow: engine.manager.WithIdentityQueries, Policy: policy, Limits: settings.InfoPipe.Limits, Work: engine.queryWork})
		if err != nil {
			return nil, err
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
	}
	if opts.ObserveAddress != "" {
		engine.observer, err = stats.StartObserver(engine.ctx, opts.ObserveAddress, engine.observation)
		if err != nil {
			return nil, err
		}
	}
	if opts.Profiler {
		listener, err := stats.ListenLoopback(opts.ProfilerAddress)
		if err != nil {
			return nil, err
		}
		engine.profiler = &http.Server{Handler: http.DefaultServeMux, ReadHeaderTimeout: profilerHeaderTimeout,
			ReadTimeout: profilerReadTimeout, WriteTimeout: profilerWriteTimeout, IdleTimeout: profilerIdleTimeout, MaxHeaderBytes: profilerMaxHeaderBytes}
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
	}
	if opts.LogDCStats {
		done := make(chan struct{})
		engine.background = append(engine.background, done)
		go func() {
			defer close(done)
			stats.StartPeriodicDCStatsLoggerWithInterval(opts.DCStatsInterval, engine.ctx.Done())
		}()
	}
	statsDone := make(chan struct{})
	engine.background = append(engine.background, statsDone)
	go func() {
		defer close(statsDone)
		stats.StartPeriodicStatsLogger(engine.ctx.Done())
	}()
	engine.watching = true
	go func() {
		defer close(engine.watchDone)
		discovery, cancel := context.WithTimeout(engine.ctx, cfg.ServiceLimits.WithDefaults().RequestTimeout)
		if err := dcrouter.DiscoverDomainContext(discovery, cfg.Domain.DNSDomain); err != nil && engine.ctx.Err() == nil {
			engine.logger.Warn("Domain discovery unavailable; local listeners remain running with degraded readiness")
		}
		cancel()
		if err := engine.manager.Reload(engine.ctx, opts.Source, false); err != nil && engine.ctx.Err() == nil {
			engine.logger.Warn("Protected generation preparation failed; pending generation remains unavailable")
		}
		engine.manager.Run(engine.ctx, opts.Source, opts.Reload, func(status reconfigure.Status, err error) {
			severity, outcome := logging.SevInfo, "published"
			if err != nil {
				severity, outcome = logging.SevWarn, "rejected"
			}
			_ = engine.logger.Emit(logging.Event{ID: logging.EventLegacy, Severity: severity,
				Component: "linux.reconfigure", Outcome: outcome, Message: "generation reconciliation completed"})
		})
	}()
	engine.logger.Info("Linux runtime running; readiness is independent of process and listener state")
	return engine, nil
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
		candidate.Handler = server.NewDeferredHandler()
	}
	if engine.settings.Proxy.LDAP.Enabled {
		var err error
		candidate.LDAP, err = ldapproxy.Prepare(engine.settings.Proxy.LDAP, engine.settings.Proxy.LDAPProxy,
			filepath.Join(engine.state, "ldap"), cfg.ServiceLimits)
		if err != nil {
			return reconfigure.Candidate{}, err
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
	return dnsReady, kerberosReady && dcrouter.GetDomainRouter(engine.cfg.Domain.DNSDomain).RouteHealth(dcrouter.DCRoleKRB).Status == dcrouter.HealthHealthy
}

func (engine *linuxEngine) Snapshot() linuxRuntimeSnapshot {
	status := engine.manager.Status()
	result := linuxRuntimeSnapshot{StateDirectory: engine.state, Readiness: "unavailable", Policy: engine.settings,
		WinbindEnabled: engine.settings.WinbindEnabled, WinbindBound: engine.settings.WinbindEnabled && engine.bound.Load(), SocketActivated: engine.activated,
		ShutdownOverrun: engine.overrun.Load(), Listeners: engine.proxy.Snapshot(), Logging: engine.logger.Health(),
		Generation: status.Generation, Retired: status.Retired, Preparing: status.Preparing}
	if engine.queries != nil {
		result.IdentityQueries = engine.queries.Snapshot()
		result.Enumeration = identityquery.EnumerationUsage()
	}
	if engine.infopipe != nil {
		info := engine.infopipe.Snapshot()
		result.InfoPipe = &info
	}
	if engine.automount != nil {
		automountStatus := engine.automount.Snapshot()
		result.Automount = &automountStatus
	}
	if status.LastError != "" {
		record, err := logging.EncodeEvent(logging.Event{ID: logging.EventLegacy, Severity: logging.SevWarn, Message: status.LastError})
		if err != nil {
			result.ReloadError = "reload_diagnostic_unavailable"
		} else {
			result.ReloadError = record.Event.Message
			if len(result.ReloadError) > maxLinuxReloadDiagnosticBytes {
				result.ReloadError = result.ReloadError[:maxLinuxReloadDiagnosticBytes] + " [truncated]"
			}
		}
	}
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
	if engine.ctx.Err() != nil || bound == 0 {
		return result
	}
	result.Readiness = "degraded"
	for _, dc := range result.DCs {
		if dc.Status == dcrouter.HealthHealthy {
			for role := range roles {
				roles[role] = roles[role] || dc.Role&role != 0
			}
		}
	}
	healthy, local := bound == enabled, false
	if len(result.IdentityQueries) > 0 || engine.settings.InfoPipe != nil || engine.settings.Proxy.LDAP.Enabled {
		healthy = healthy && result.DirectoryReady
	}
	for _, ready := range roles {
		healthy = healthy && ready
	}
	for _, sink := range result.Logging.Sinks {
		healthy = healthy && sink.State == "healthy"
		local = local || sink.Local && sink.State == "healthy"
	}
	if healthy && local {
		result.Readiness = "ready"
	}
	return result
}

func (engine *linuxEngine) observation() stats.Observation {
	status := engine.Snapshot()
	result := stats.Observation{Live: engine.ctx.Err() == nil, Ready: status.Readiness == "ready",
		Generation: status.Generation, Retired: status.Retired, Preparing: status.Preparing,
		ReloadFailed: status.ReloadError != "", Runtime: status}
	if engine.queryWork != nil {
		result.Admission = engine.queryWork.Admission()
	}
	return result
}

func (engine *linuxEngine) Close(ctx context.Context) error {
	if ctx == nil {
		return errors.New("Linux shutdown requires a deadline context")
	}
	engine.closeOnce.Do(func() {
		engine.cancel()
		go func() {
			defer close(engine.closed)
			var wait sync.WaitGroup
			var mu sync.Mutex
			closeResource := func(close func() error) {
				wait.Add(1)
				go func() {
					defer wait.Done()
					err := close()
					mu.Lock()
					engine.closeErr = errors.Join(engine.closeErr, err)
					mu.Unlock()
				}()
			}
			if engine.proxy != nil {
				closeResource(engine.proxy.Close)
			}
			for _, listener := range engine.activations {
				closeResource(listener.Close)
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
			wait.Wait()
			if engine.host != nil {
				restoreErr := engine.host.Close()
				engine.closeErr = errors.Join(engine.closeErr, restoreErr)
				if restoreErr == nil && engine.cfg.HostIntegration.SSH {
					engine.closeErr = errors.Join(engine.closeErr, hostconfig.ValidateAndReloadSSH(ctx))
				}
			}
			if engine.store != nil {
				engine.closeErr = errors.Join(engine.closeErr, persist.CloseGlobal())
			}
			if engine.restore != nil {
				engine.closeErr = errors.Join(engine.closeErr, engine.restore())
			}
			if engine.logger != nil {
				engine.closeErr = errors.Join(engine.closeErr, engine.logger.CloseContext(context.Background()))
			}
			if engine.lock != nil {
				engine.closeErr = errors.Join(engine.closeErr, engine.lock.Close())
			}
		}()
	})
	select {
	case <-engine.closed:
		return engine.closeErr
	case <-ctx.Done():
		engine.overrun.Store(true)
		return fmt.Errorf("Linux runtime drain exceeded its shutdown budget: %w", ctx.Err())
	}
}
