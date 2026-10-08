package windowsservice

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/proxylisteners"
	"github.com/otuschhoff/gokrb5/v8/krberror"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"syscall"
)

type InstalledOptions struct {
	Name, StateDirectory, ServiceSID string
	Generation                       uint64
	VerifyCredentials                bool
}

type installedEngine struct {
	*ProxyEngine
	verified bool
	sid      string
}

func (e *installedEngine) Snapshot() Report {
	report := e.ProxyEngine.Snapshot()
	report.CredentialsVerified, report.ServiceSID = e.verified, e.sid
	return report
}

// PrepareInstalled prepares only the managed, explicitly provisioned Windows
// service. General foreground/reload bootstrap remains a separate integration.
func PrepareInstalled(ctx context.Context, cfg *config.Config, opts InstalledOptions) (_ Engine, err error) {
	if cfg == nil || cfg.Profile() != config.WindowsProxyProfile || opts.Generation == 0 || opts.ServiceSID == "" {
		return nil, errors.New("installed proxy requires a managed Windows identity and generation")
	}
	if err := cfg.ValidatePlan(); err != nil {
		return nil, err
	}
	settings, err := cfg.EffectiveWindowsSettings()
	if err != nil {
		return nil, err
	}
	trust, err := ldaptransport.NewTrust(ldaptransport.Policy{Protection: settings.LDAPProxy.Protection,
		CAFile: cfg.LDAP.TLSCAFile, Revocation: cfg.LDAP.TLSRevocation})
	if err != nil {
		return nil, err
	}
	cfg = cfg.WithLDAPTrust(trust)
	loggerOptions := installedLoggingOptions(ctx, opts.Generation)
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
	domainConfig, enabled := domain.BuildConfigFromApp(cfg, domain.BootstrapOptions{
		ExternalInfrastructure: true, DNSBootstrapFallback: cfg.DNSCache.DNSFallback})
	if !enabled {
		return nil, errors.New("installed proxy requires a resolved machine principal and keytab")
	}
	domainConfig.LDAPProxyReads = settings.LDAP.Enabled
	domainConfig.FollowDiscovery = true
	current, err := domain.New(domainConfig)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, current.Close())
		}
	}()
	if err := current.Start(ctx, domainConfig); err != nil {
		return nil, err
	}
	if opts.VerifyCredentials {
		verification, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		krbConfig := krb5.Config{Keytab: cfg.Kerberos.Keytab, Principal: cfg.Kerberos.Principal,
			DNSDomain: cfg.Domain.DNSDomain, ServiceSPN: cfg.Kerberos.ServiceSPN}
		service := krb5.NewContextService(verification, krbConfig, cfg.Kerberos.KDCOverride)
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
			return nil, &credentialFailure{stage: stage, code: credentialFailureCode(err), cause: err}
		}
		if err := current.WaitFor(verification, domain.TargetLDAPOnline); err != nil {
			return nil, errors.New("service identity could not complete a protected LDAP machine bind")
		}
	}
	resolver := dns.NewResolverWithOptions(dns.ResolverOptions{PrimaryDomain: cfg.Domain.DNSDomain,
		BootstrapFallbackDNS: cfg.DNSCache.DNSFallback,
		NegativeTTL:          time.Duration(cfg.DNSCache.NegativeTTLMins) * time.Minute,
		FallbackWait:         time.Duration(cfg.DNSCache.DNSFallbackWaitMS) * time.Millisecond})
	forwarders := proxylisteners.Forwarders{LDAPDomain: current, LDAPStateDirectory: filepath.Join(opts.StateDirectory, "ldap"),
		DNS: func(ctx context.Context, body []byte) ([]byte, error) {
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
		Kerberos: func(ctx context.Context, body []byte, transport string) ([]byte, string, string, error) {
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
	engine, err := NewProxyEngine(proxy, logger, func() uint64 { return opts.Generation }, current)
	if err != nil {
		return nil, errors.Join(err, proxy.Close())
	}
	engine.afterClose = restore
	return &installedEngine{ProxyEngine: engine, verified: opts.VerifyCredentials, sid: opts.ServiceSID}, nil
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
