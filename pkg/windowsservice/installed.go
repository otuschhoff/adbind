package windowsservice

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapproxy"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/proxylisteners"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
	"github.com/otuschhoff/gokrb5/v8/krberror"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"syscall"
)

type InstalledOptions struct {
	Name, StateDirectory, ServiceSID string
	Generation                       uint64
	VerifyCredentials                bool
	AcknowledgeAuthRaceRisk          bool
	AcknowledgePasswordCacheRisk     bool
}

// PrepareInstalled accepts immutable, ownership-validated installation inputs.
// Managed changes remain transactions through service enable, not file polling.
func PrepareInstalled(ctx context.Context, cfg *config.Config, opts InstalledOptions) (Engine, error) {
	if cfg == nil || cfg.Profile() != config.WindowsProxyProfile || opts.Generation == 0 || opts.ServiceSID == "" {
		return nil, errors.New("installed proxy requires a managed Windows identity and generation")
	}
	return prepareProxy(ctx, cfg, opts, nil)
}

func prepareProxy(ctx context.Context, cfg *config.Config, opts InstalledOptions, reload reconfigure.Source) (_ Engine, err error) {
	if err := cfg.RequireCredentialBackend(); err != nil {
		return nil, err
	}
	if err := cfg.ValidatePlan(); err != nil {
		return nil, err
	}
	settings, err := cfg.EffectiveWindowsSettings()
	if err != nil {
		return nil, err
	}
	if cfg.LDAPTrust() == nil {
		trust, err := ldaptransport.NewTrust(ldaptransport.Policy{Protection: settings.LDAPProxy.Protection,
			CAFile: cfg.LDAP.TLSCAFile, Revocation: cfg.LDAP.TLSRevocation})
		if err != nil {
			return nil, err
		}
		cfg = cfg.WithLDAPTrust(trust)
	}
	loggerOptions := installedLoggingOptions(ctx, opts.Generation)
	loggerOptions.DisableConsole = opts.ServiceSID != ""
	if settings.Logging.EventLogEnabled {
		loggerOptions.EventLog = &logging.EventLogOptions{Source: opts.Name}
	}
	logger, err := settings.Logging.NewLogger(loggerOptions)
	if err != nil {
		return nil, err
	}
	restore, err := logging.BindDefault(logger)
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		return nil, errors.Join(err, logger.CloseContext(cleanup))
	}
	defer func() {
		if err != nil {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			noticeErr := logger.Emit(logging.Event{ID: logging.EventLegacy, Severity: logging.SevError,
				Component: "service.provisioning", Outcome: "failed", ErrorCode: "managed_proxy_prepare_failed",
				Message: err.Error()})
			err = errors.Join(err, noticeErr, restore(), logger.CloseContext(cleanup))
		}
	}()
	if err := dns.ConfigureCacheLimits(cfg.CacheLimits.DNSMaxEntries, cfg.CacheLimits.DNSMaxBytes); err != nil {
		return nil, err
	}
	dns.InitializeGlobalResolver(dns.ResolverOptions{PrimaryDomain: cfg.Domain.DNSDomain,
		BootstrapFallbackDNS: cfg.DNSCache.DNSFallback,
		NegativeTTL:          time.Duration(cfg.DNSCache.NegativeTTLMins) * time.Minute,
		FallbackWait:         time.Duration(cfg.DNSCache.DNSFallbackWaitMS) * time.Millisecond})
	body, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	initial := reconfigure.Snapshot{Config: cfg.Snapshot(), Fingerprint: sha256.Sum256(body)}
	clear(body)
	source := reload
	if source == nil {
		source = func(context.Context) (reconfigure.Snapshot, error) { return initial, nil }
	}
	first := true
	var manager *reconfigure.Manager
	manager = reconfigure.NewProxy(func(ctx context.Context, candidate *config.Config) (reconfigure.Candidate, error) {
		if first {
			if err := cfg.ValidateReload(candidate); err != nil {
				return reconfigure.Candidate{}, err
			}
		}
		verify := opts.VerifyCredentials || !first
		prepared, err := prepareProxyGeneration(ctx, candidate, opts.StateDirectory, verify)
		if err == nil {
			first = false
			if opts.ServiceSID == "" {
				revision := manager.Status().Generation + 1
				prepared.Commit = func(ctx context.Context) error {
					if err := ctx.Err(); err != nil {
						return err
					}
					return logger.SetGeneration(revision)
				}
			}
		}
		return prepared, err
	})
	defer func() {
		if err != nil {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			err = errors.Join(err, manager.Close(cleanup))
		}
	}()
	if err := manager.Reload(ctx, source, false); err != nil {
		return nil, err
	}
	forwarders := proxylisteners.Forwarders{LDAPStateDirectory: filepath.Join(opts.StateDirectory, "ldap"),
		DNS: manager.ForwardDNS, Kerberos: manager.ForwardKRB, ServeLDAP: manager.ServeLDAP,
		LDAPMetrics: func() *proxylisteners.LDAPMetrics {
			var metrics *proxylisteners.LDAPMetrics
			inspection, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			if err := manager.InspectProxy(inspection, func(_ *config.Config, candidate reconfigure.Candidate, _ uint64) {
				_, metrics = candidate.ProxyHealth()
			}); err != nil && !errors.Is(err, reconfigure.ErrClosed) {
				diagnosticTo(logger, "proxy_metrics_inspection_failed")
			}
			return metrics
		}}
	proxy, err := proxylisteners.Start(ctx, cfg, forwarders, listeners.Options{
		Event: func(event listeners.Event) {
			severity := logging.SevWarn
			if event.Kind == "recovered" {
				severity = logging.SevInfo
			}
			_ = logger.Emit(logging.Event{ID: logging.EventListener, Severity: severity, Component: "listener." + event.Service,
				Endpoint: event.Address.String(), Outcome: event.Kind, Message: "configured listener changed state"})
		},
	})
	if err != nil {
		return nil, err
	}
	engine := newGenerationEngine(proxy, logger, manager, opts, restore)
	engine.watch(reload)
	return engine, nil
}

func prepareProxyGeneration(ctx context.Context, cfg *config.Config, stateDirectory string, verify bool) (_ reconfigure.Candidate, err error) {
	if err := cfg.RequireCredentialBackend(); err != nil {
		return reconfigure.Candidate{}, err
	}
	settings, err := cfg.EffectiveWindowsSettings()
	if err != nil {
		return reconfigure.Candidate{}, err
	}
	domainConfig, enabled := domain.BuildConfigFromApp(cfg, domain.BootstrapOptions{
		ExternalInfrastructure: true, DNSBootstrapFallback: cfg.DNSCache.DNSFallback})
	if !enabled {
		return reconfigure.Candidate{}, errors.New("proxy requires a resolved machine principal and keytab")
	}
	domainConfig.LDAPProxyReads = settings.LDAP.Enabled
	domainConfig.FollowDiscovery = true
	current, err := domain.New(domainConfig)
	if err != nil {
		return reconfigure.Candidate{}, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, current.Close())
		}
	}()
	if err := current.Start(ctx, domainConfig); err != nil {
		return reconfigure.Candidate{}, err
	}
	if verify {
		verification, cancel := context.WithTimeout(ctx, 18*time.Second)
		defer cancel()
		krbConfig := krb5.Config{Keytab: cfg.Kerberos.Keytab, Principal: cfg.Kerberos.Principal,
			DNSDomain: cfg.Domain.DNSDomain, ServiceSPN: cfg.Kerberos.ServiceSPN}
		service, err := krb5.NewMachineContextService(verification, cfg.CredentialBackend(), krbConfig, cfg.Kerberos.KDCOverride)
		if err != nil {
			return reconfigure.Candidate{}, err
		}
		lease, _, acquireErr := service.AcquireClient(verification, krbConfig, cfg.Kerberos.KDCOverride, false)
		if lease != nil {
			lease.Release()
		}
		cleanup, cleanupCancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		shutdownErr := service.Shutdown(cleanup)
		cleanupCancel()
		if err := errors.Join(acquireErr, shutdownErr); err != nil {
			stage := "acquire"
			if acquireErr == nil {
				stage = "shutdown"
			}
			return reconfigure.Candidate{}, &credentialFailure{stage: stage, code: credentialFailureCode(err), cause: err}
		}
		if err := current.WaitFor(verification, domain.TargetLDAPOnline); err != nil {
			return reconfigure.Candidate{}, errors.New("proxy identity could not complete a protected LDAP machine bind")
		}
	}
	resolver := dns.NewResolverWithOptions(dns.ResolverOptions{PrimaryDomain: cfg.Domain.DNSDomain,
		BootstrapFallbackDNS: cfg.DNSCache.DNSFallback,
		NegativeTTL:          time.Duration(cfg.DNSCache.NegativeTTLMins) * time.Minute,
		FallbackWait:         time.Duration(cfg.DNSCache.DNSFallbackWaitMS) * time.Millisecond})
	candidate := reconfigure.Candidate{
		ForwardDNS: func(ctx context.Context, body []byte) ([]byte, error) {
			controllers, err := current.GetDnsDCs()
			if err != nil {
				return nil, err
			}
			var addresses []string
			for _, controller := range controllers {
				for _, address := range controller.IPs {
					addresses = append(addresses, address.String())
				}
			}
			resolver.GetServerTierManager().SetDomainServers(cfg.Domain.DNSDomain, addresses)
			return dns.QueryWithResolver(ctx, resolver, body)
		},
		ForwardKRB: func(ctx context.Context, body []byte, transport string) ([]byte, string, string, error) {
			controllers, err := current.GetKrbDCs()
			if err != nil {
				return nil, "", "", err
			}
			var addresses []string
			for _, controller := range controllers {
				for _, address := range controller.IPs {
					addresses = append(addresses, net.JoinHostPort(address.String(), "88"))
				}
			}
			forward, err := krb5.SnapshotForwarder(map[string][]string{strings.ToUpper(cfg.Domain.DNSDomain): addresses})
			if err != nil {
				return nil, "", "", err
			}
			return forward(ctx, body, transport)
		}}
	var backend *ldapproxy.Backend
	if settings.LDAP.Enabled {
		policy := ldapcache.Policy{TTL: time.Duration(cfg.CacheLimits.LDAPTTLSeconds) * time.Second,
			MaxEntries: cfg.CacheLimits.LDAPMaxEntries, MaxBytes: cfg.CacheLimits.LDAPMaxBytes, MaxRecordBytes: cfg.CacheLimits.LDAPMaxRecordBytes}
		backend, err = ldapproxy.NewBackendWithCachePolicy(current, policy)
		if err != nil {
			return reconfigure.Candidate{}, err
		}
		candidate.LDAP, err = ldapproxy.PrepareWithBackend(settings.LDAP, settings.LDAPProxy, filepath.Join(stateDirectory, "ldap"), cfg.ServiceLimits, backend)
		if err != nil {
			backend.Close()
			return reconfigure.Candidate{}, err
		}
	}
	candidate.Retire = func() {
		if candidate.LDAP != nil {
			candidate.LDAP.Retire()
		}
	}
	candidate.Close = func() error {
		if backend != nil {
			backend.CloseAndDrain()
		}
		return current.Close()
	}
	candidate.ProxyHealth = func() ([]dcrouter.HealthSnapshot, *ldapproxy.Metrics) {
		var health []dcrouter.HealthSnapshot
		for _, role := range []dcrouter.DCRole{dcrouter.DCRoleDNS, dcrouter.DCRoleKRB, dcrouter.DCRoleLDAP} {
			health = append(health, current.RuntimeHealth(role))
		}
		return health, backend.Metrics()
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
	if errors.Is(err, context.DeadlineExceeded) {
		return "deadline_exceeded"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	var protocol messages.KRBError
	if errors.As(err, &protocol) {
		return fmt.Sprintf("kdc_error_%d", protocol.ErrorCode)
	}
	var transport *net.OpError
	if errors.As(err, &transport) {
		var errno syscall.Errno
		if errors.As(transport, &errno) {
			return fmt.Sprintf("network_os_error_%d", errno)
		}
		return "network_transport_failed"
	}
	text := strings.ToLower(err.Error())
	for _, pair := range []struct{ marker, code string }{
		{"access is denied", "input_access_denied"}, {"permission denied", "input_access_denied"},
		{"private state", "input_acl_invalid"}, {"failed to load keytab", "input_read_failed"},
		{"kdc_err_c_principal_unknown", "principal_unknown"}, {"kdc_err_preauth_failed", "preauth_rejected"},
		{"kdc_err_etype_nosupp", "encryption_type_rejected"}, {"krb_ap_err_skew", "clock_skew"},
		{"bad_integrity", "integrity_rejected"}, {"no kdc available", "no_kdc_available"},
		{"no such host", "dns_resolution_failed"}, {"cannot find", "input_not_found"},
		{"connection refused", "kdc_connection_refused"}, {"i/o timeout", "kdc_timeout"},
		{"client capacity", "client_capacity"}, {"capacity exhausted", "capacity_exhausted"},
		{"invalid keytab", "input_invalid"},
	} {
		if strings.Contains(text, pair.marker) {
			return pair.code
		}
	}
	var kerberos krberror.Krberror
	if errors.As(err, &kerberos) {
		switch kerberos.RootCause {
		case krberror.NetworkingError:
			return "kerberos_networking_failed"
		case krberror.DecryptingError:
			return "kerberos_decryption_failed"
		case krberror.EncryptingError:
			return "kerberos_encryption_failed"
		case krberror.ConfigError:
			return "kerberos_configuration_failed"
		case krberror.KDCError:
			return "kerberos_kdc_failed"
		case krberror.KRBMsgError:
			return "kerberos_message_failed"
		}
	}
	return "unclassified"
}
