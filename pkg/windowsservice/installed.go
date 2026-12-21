// Package windowsservice runs and exposes bounded adbind service lifecycles on Windows.
package windowsservice

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/adbind/internal/proxywiring"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/proxygeneration"
	"github.com/otuschhoff/adbind/pkg/proxylisteners"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
	"github.com/otuschhoff/adbind/pkg/stats"
	"github.com/otuschhoff/gokrb5/v9/krberror"
	"github.com/otuschhoff/gokrb5/v9/messages"
)

// InstalledOptions identifies immutable installation inputs used to start the service engine.
type InstalledOptions struct {
	StartupLogger                    *logging.Logger
	Name, StateDirectory, ServiceSID string
	Generation                       uint64
	VerifyCredentials                bool
	AcknowledgeAuthRaceRisk          bool
	AcknowledgePasswordCacheRisk     bool
}

// PrepareInstalled accepts immutable, ownership-validated installation inputs.
// Managed changes remain transactions through service enable, not file polling.
func PrepareInstalled(ctx context.Context, cfg *config.Config, opts InstalledOptions) (*GenerationEngine, error) {
	if ctx == nil {
		return nil, errors.New("installed proxy requires a context")
	}
	if cfg == nil || cfg.Profile() != config.WindowsProxyProfile || opts.Generation == 0 || opts.ServiceSID == "" {
		return nil, errors.New("installed proxy requires a managed Windows identity and generation")
	}
	engine, err := prepareProxy(ctx, cfg, opts, nil)
	if err != nil {
		return nil, err
	}
	return engine, nil
}

func newInstalledProxyRouting(logger *logging.Logger, cfg *config.Config) (*dcrouter.Owner, *dns.CachingResolver, error) {
	dnsLimits, err := dns.NewCacheLimits(cfg.CacheLimits.DNSMaxEntries, cfg.CacheLimits.DNSMaxBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("configure installed DNS cache limits: %w", err)
	}
	routing := dcrouter.NewOwnerWithLoopGuard(logger, new(netutil.LoopGuard))
	resolver := dns.NewResolverWithOptions(logger, dns.ResolverOptions{
		LoopGuard:            routing.LoopGuard(),
		CacheLimits:          dnsLimits,
		PrimaryDomain:        cfg.Domain.DNSDomain,
		Topology:             routing.DNSProvider(cfg.Domain.DNSDomain),
		BootstrapFallbackDNS: cfg.DNSCache.DNSFallback,
		NegativeTTL:          time.Duration(cfg.DNSCache.NegativeTTLMins) * time.Minute,
		FallbackWait:         time.Duration(cfg.DNSCache.DNSFallbackWaitMS) * time.Millisecond,
	})
	return routing, resolver, nil
}

func initialInstalledProxySource(cfg *config.Config, logger *logging.Logger, sourceFor func(*logging.Logger) reconfigure.Source) (reconfigure.Source, error) {
	body, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("encode installed configuration for revision digest: %w", err)
	}
	initial := reconfigure.Snapshot{Config: cfg.Snapshot(), Fingerprint: sha256.Sum256(body)}
	clear(body)
	if sourceFor != nil {
		reload := sourceFor(logger)
		if reload == nil {
			return nil, errors.New("foreground proxy requires a reload source")
		}
		return reload, nil
	}
	return func(context.Context) (reconfigure.Snapshot, error) { return initial, nil }, nil
}

func prepareProxy(ctx context.Context, cfg *config.Config, opts InstalledOptions, sourceFor func(*logging.Logger) reconfigure.Source) (_ *GenerationEngine, err error) {
	cfg, settings, err := installedProxyConfig(opts.StartupLogger, cfg)
	if err != nil {
		return nil, err
	}
	loggerOptions := installedLoggingOptions(ctx, opts.Generation)
	loggerOptions.DisableConsole = opts.ServiceSID != ""
	if settings.Logging.EventLogEnabled {
		loggerOptions.EventLog = &logging.EventLogOptions{Source: opts.Name}
	}
	logger, err := settings.Logging.NewLogger(opts.StartupLogger, loggerOptions)
	if err != nil {
		return nil, fmt.Errorf("initialize installed proxy logger: %w", err)
	}
	defer func() {
		if err != nil {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), proxyCleanupTimeout)
			defer cancel()
			noticeErr := logger.Emit(logging.Event{
				ID: logging.EventLegacy, Severity: logging.SevError,
				Component: "service.provisioning", Outcome: "failed", ErrorCode: "managed_proxy_prepare_failed",
				Message: err.Error(),
			})
			err = errors.Join(err, noticeErr, logger.CloseContext(cleanup))
		}
	}()
	routing, resolver, err := newInstalledProxyRouting(logger, cfg)
	if err != nil {
		return nil, err
	}
	source, err := initialInstalledProxySource(cfg, logger, sourceFor)
	if err != nil {
		return nil, err
	}
	var reload reconfigure.Source
	if sourceFor != nil {
		reload = source
	}
	manager := newInstalledProxyManager(cfg, opts, logger, routing, resolver)
	defer func() {
		if err != nil {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), proxyCleanupTimeout)
			defer cancel()
			err = errors.Join(err, manager.Close(cleanup))
		}
	}()
	if reloadErr := manager.Reload(ctx, source, false); reloadErr != nil {
		return nil, fmt.Errorf("load initial installed proxy generation: %w", reloadErr)
	}
	proxy, err := startInstalledListeners(ctx, cfg, opts.StateDirectory, manager, logger, routing.LoopGuard())
	if err != nil {
		return nil, err
	}
	engine := newGenerationEngine(proxy, logger, manager, opts)
	engine.watch(reload)
	return engine, nil
}

func installedProxyConfig(appLogger *logging.Logger, cfg *config.Config) (*config.Config, config.WindowsSettings, error) {
	if err := cfg.RequireCredentialBackend(); err != nil {
		return nil, config.WindowsSettings{}, fmt.Errorf("check installed credential backend: %w", err)
	}
	if err := cfg.ValidatePlan(); err != nil {
		return nil, config.WindowsSettings{}, fmt.Errorf("validate installed proxy plan: %w", err)
	}
	settings, err := cfg.EffectiveWindowsSettings()
	if err != nil {
		return nil, config.WindowsSettings{}, fmt.Errorf("resolve installed proxy settings: %w", err)
	}
	if cfg.LDAPTrust() != nil {
		return cfg, settings, nil
	}
	trust, err := ldaptransport.NewTrust(appLogger, ldaptransport.Policy{
		Protection: settings.LDAPProxy.Protection,
		CAFile:     cfg.LDAP.TLSCAFile, Revocation: cfg.LDAP.TLSRevocation,
	})
	if err != nil {
		return nil, config.WindowsSettings{}, fmt.Errorf("initialize installed LDAP trust: %w", err)
	}
	return cfg.WithLDAPTrust(trust), settings, nil
}

func newInstalledProxyManager(cfg *config.Config, opts InstalledOptions, logger *logging.Logger, routing *dcrouter.Owner, resolver *dns.CachingResolver) *reconfigure.Manager {
	first := true
	writer := ldapcache.Writer{State: ldapcache.NewState(logger, nil), Health: persist.NewHealthTracker(logger)}
	var hooks observe.Hooks
	if logger != nil {
		hooks = observe.Hooks{Logger: logger.Slog()}
	}
	bootstrap := domain.BootstrapOptions{
		Logger: logger, Routing: routing, CacheWriter: writer, Resolver: resolver,
		Observe: hooks, ExternalInfrastructure: true,
	}
	var manager *reconfigure.Manager
	manager = reconfigure.NewProxy(func(ctx context.Context, candidate *config.Config) (reconfigure.Candidate, error) {
		if first {
			if validateReloadErr := cfg.ValidateReload(candidate); validateReloadErr != nil {
				return reconfigure.Candidate{}, fmt.Errorf("validate installed proxy reload: %w", validateReloadErr)
			}
		}
		verify := opts.VerifyCredentials || !first
		prepared, prepareGenerationErr := prepareProxyGeneration(ctx, candidate, opts.StateDirectory, verify, bootstrap)
		if prepareGenerationErr != nil {
			return prepared, prepareGenerationErr
		}
		first = false
		if opts.ServiceSID == "" {
			revision := manager.Status().Generation + 1
			prepared.Commit = func(ctx context.Context) error {
				if contextErr := ctx.Err(); contextErr != nil {
					return fmt.Errorf("before publishing logging generation: %w", contextErr)
				}
				return logger.SetGeneration(revision)
			}
		}
		return prepared, nil
	}, reconfigure.WithRequestCounters(&stats.RequestCounters{}))
	return manager
}

func startInstalledListeners(ctx context.Context, cfg *config.Config, stateDir string, manager *reconfigure.Manager, logger *logging.Logger, guard *netutil.LoopGuard) (*proxylisteners.Service, error) {
	forwarders := proxywiring.Forwarders(manager, guard, stateDir)
	forwarders.LDAPMetrics = func() *proxylisteners.LDAPMetrics {
		var metrics *proxylisteners.LDAPMetrics
		inspection, cancel := context.WithTimeout(context.Background(), proxyInspectTimeout)
		defer cancel()
		if inspectProxyErr := manager.InspectProxy(inspection, func(_ *config.Config, candidate reconfigure.Candidate, _ uint64) {
			_, metrics = candidate.ProxyHealth()
		}); inspectProxyErr != nil && !errors.Is(inspectProxyErr, reconfigure.ErrClosed) {
			diagnosticTo(logger, "proxy_metrics_inspection_failed")
		}
		return metrics
	}
	proxy, err := proxylisteners.Start(ctx, logger, cfg, forwarders, listeners.Options{
		Event: func(event listeners.Event) {
			severity := logging.SevWarn
			if event.Kind == "recovered" {
				severity = logging.SevInfo
			}
			_ = logger.Emit(logging.Event{
				ID: logging.EventListener, Severity: severity, Component: "listener." + event.Service,
				Endpoint: event.Address.String(), Outcome: event.Kind, Message: "configured listener changed state",
			})
		},
	})
	if err != nil {
		return nil, fmt.Errorf("start installed proxy listeners: %w", err)
	}
	return proxy, nil
}

func prepareProxyGeneration(ctx context.Context, cfg *config.Config, stateDirectory string, verify bool, bootstrap domain.BootstrapOptions) (_ reconfigure.Candidate, err error) {
	if credentialBackendErr := cfg.RequireCredentialBackend(); credentialBackendErr != nil {
		return reconfigure.Candidate{}, fmt.Errorf("check generation credential backend: %w", credentialBackendErr)
	}
	settings, err := cfg.EffectiveWindowsSettings()
	if err != nil {
		return reconfigure.Candidate{}, fmt.Errorf("resolve proxy generation settings: %w", err)
	}
	bootstrap.DNSBootstrapFallback = cfg.DNSCache.DNSFallback
	domainConfig, enabled := domain.BuildConfigFromApp(cfg, bootstrap)
	if !enabled {
		return reconfigure.Candidate{}, errors.New("proxy requires a resolved machine principal and keytab")
	}
	domainConfig.LDAPProxyReads = settings.LDAP.Enabled
	domainConfig.FollowDiscovery = true
	current, err := domain.New(bootstrap.Logger, domainConfig)
	if err != nil {
		return reconfigure.Candidate{}, fmt.Errorf("initialize proxy generation domain: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, current.Close())
		}
	}()
	if startErr := current.Start(ctx, domainConfig); startErr != nil {
		return reconfigure.Candidate{}, fmt.Errorf("start proxy generation domain: %w", startErr)
	}
	if verify {
		verification, cancel := context.WithTimeout(ctx, 18*time.Second)
		defer cancel()
		if err := current.VerifyMachineCredentials(verification); err != nil {
			return reconfigure.Candidate{}, &credentialFailure{stage: "acquire", code: credentialFailureCode(err), cause: err}
		}
		if err := current.WaitFor(verification, domain.TargetLDAPOnline); err != nil {
			return reconfigure.Candidate{}, errors.New("proxy identity could not complete a protected LDAP machine bind")
		}
	}
	candidate, wireErr := proxygeneration.Wire(bootstrap.Logger, cfg, current, stateDirectory, bootstrap.Routing)
	if wireErr != nil {
		return candidate, fmt.Errorf("wire installed proxy generation: %w", wireErr)
	}
	return candidate, nil
}

type credentialFailure struct {
	stage, code string
	cause       error
}

func (e *credentialFailure) Error() string {
	return fmt.Sprintf("machine TGT validation failed: stage=%s code=%s cause_type=%T", e.stage, e.code, e.cause)
}
func (e *credentialFailure) Unwrap() error { return e.cause }

func credentialFailureCode(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline_exceeded"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, kerberos.ErrCapacity):
		return "capacity_exhausted"
	case errors.Is(err, kerberos.ErrExpired):
		return "credential_expired"
	case errors.Is(err, kerberos.ErrUnavailable):
		return "credential_unavailable"
	}
	if protocol, ok := errors.AsType[messages.KRBError](err); ok {
		return fmt.Sprintf("kdc_error_%d", protocol.ErrorCode)
	}
	if transport, ok := errors.AsType[*net.OpError](err); ok {
		if errno, ok := errors.AsType[syscall.Errno](transport); ok {
			return fmt.Sprintf("network_os_error_%d", errno)
		}
		return "network_transport_failed"
	}
	text := strings.ToLower(err.Error())
	for _, pair := range []struct{ marker, code string }{
		{"access is denied", "input_access_denied"},
		{"permission denied", "input_access_denied"},
		{"private state", "input_acl_invalid"},
		{"failed to load keytab", "input_read_failed"},
		{"kdc_err_c_principal_unknown", "principal_unknown"},
		{"kdc_err_preauth_failed", "preauth_rejected"},
		{"kdc_err_etype_nosupp", "encryption_type_rejected"},
		{"krb_ap_err_skew", "clock_skew"},
		{"bad_integrity", "integrity_rejected"},
		{"no kdc available", "no_kdc_available"},
		{"no such host", "dns_resolution_failed"},
		{"cannot find", "input_not_found"},
		{"connection refused", "kdc_connection_refused"},
		{"i/o timeout", "kdc_timeout"},
		{"client capacity", "client_capacity"},
		{"capacity exhausted", "capacity_exhausted"},
		{"invalid keytab", "input_invalid"},
	} {
		if strings.Contains(text, pair.marker) {
			return pair.code
		}
	}
	switch {
	case errors.Is(err, krberror.ErrNetworking):
		return "kerberos_networking_failed"
	case errors.Is(err, krberror.ErrDecrypting):
		return "kerberos_decryption_failed"
	case errors.Is(err, krberror.ErrEncrypting):
		return "kerberos_encryption_failed"
	case errors.Is(err, krberror.ErrConfig):
		return "kerberos_configuration_failed"
	case errors.Is(err, krberror.ErrKDC):
		return "kerberos_kdc_failed"
	case errors.Is(err, krberror.ErrKRBMsg):
		return "kerberos_message_failed"
	}
	return "unclassified"
}
