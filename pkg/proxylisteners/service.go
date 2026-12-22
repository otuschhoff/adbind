// Package proxylisteners owns the supervised DNS, Kerberos, and LDAP proxy listeners.
package proxylisteners

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldapproxy"
	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

const (
	serviceDNS       = "dns"
	serviceKerberos  = "kerberos"
	serviceLDAP      = "ldap"
	eventKindRecover = "recovered"
)

// Forwarders supplies generation-aware DNS, Kerberos, and LDAP proxy behavior.
type Forwarders struct {
	LoopGuard          *netutil.LoopGuard
	DNS                func(context.Context, []byte) ([]byte, error)
	Kerberos           func(context.Context, []byte, string) ([]byte, string, string, error)
	LDAPStateDirectory string
	LDAPDomain         *domain.Domain
	ServeLDAP          func(net.Conn, *netutil.Work)
	LDAPMetrics        func() *LDAPMetrics
}

// Service owns a supervised proxy listener group and its optional LDAP backend.
type Service struct {
	supervisor  *listeners.Supervisor
	unregister  func()
	once        sync.Once
	backendOnce sync.Once
	backend     *ldapproxy.Backend
	metrics     func() *LDAPMetrics
}

// Snapshot returns the listener supervisor's current aggregate health.
func (s *Service) Snapshot() listeners.Health {
	if s == nil || s.supervisor == nil {
		return (*listeners.Supervisor)(nil).Snapshot()
	}
	return s.supervisor.Snapshot()
}

// Wait blocks until the listener supervisor stops and then releases owned resources.
func (s *Service) Wait() error {
	if s == nil || s.supervisor == nil {
		return nil
	}
	err := s.supervisor.Wait()
	s.releaseAfterWait(err)
	if err != nil {
		return fmt.Errorf("wait for proxy listeners: %w", err)
	}
	return nil
}

func (s *Service) closeBackend() {
	if s.backend != nil {
		s.backendOnce.Do(s.backend.Close)
	}
}

func (s *Service) releaseAfterWait(drainErr error) {
	s.closeBackend()
	if drainErr == nil && s.unregister != nil {
		s.once.Do(s.unregister)
	}
}

// Close stops the listener supervisor and releases owned resources.
func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	defer s.closeBackend()
	if s.supervisor != nil {
		if err := s.supervisor.Close(); err != nil {
			return fmt.Errorf("close proxy listeners: %w", err)
		}
	}
	if s.unregister != nil {
		s.once.Do(s.unregister)
	}
	return nil
}

func resolveStartSettings(cfg *config.Config, forwarders Forwarders) (config.ProxySettings, error) {
	if cfg == nil {
		return config.ProxySettings{}, errors.New("proxy listeners require configuration")
	}
	if err := cfg.ValidatePlan(); err != nil {
		return config.ProxySettings{}, fmt.Errorf("validate proxy listener plan: %w", err)
	}
	settings, err := cfg.EffectiveProxySettings()
	if err != nil {
		return config.ProxySettings{}, fmt.Errorf("resolve proxy listener settings: %w", err)
	}
	if (settings.DNS.Enabled && forwarders.DNS == nil) || (settings.Kerberos.Enabled && forwarders.Kerberos == nil) {
		return config.ProxySettings{}, errors.New("enabled proxy listeners require explicit generation-aware forwarders")
	}
	return settings, nil
}

// Start explicitly opts into independent DNS/Kerberos/LDAP ownership. Callers must
// supply generation-aware forwarders; this is not a Windows runtime bootstrap.
// LDAP forwarding and user Bind require an opted-in bounded protected domain.
func Start(ctx context.Context, appLogger *logging.Logger, cfg *config.Config, forwarders Forwarders, opts listeners.Options) (*Service, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	settings, err := resolveStartSettings(cfg, forwarders)
	if err != nil {
		return nil, err
	}
	ldapServer, backend, err := prepareLDAP(appLogger, cfg, settings.LDAP, settings.LDAPProxy, forwarders)
	owned := false
	defer func() {
		if backend != nil && !owned {
			backend.Close()
		}
	}()
	if err != nil {
		return nil, err
	}
	endpoints, excluded, err := proxyEndpoints(settings.DNS, settings.Kerberos, settings.LDAP)
	if err != nil {
		return nil, err
	}
	if validationErr := listeners.Validate(endpoints); validationErr != nil {
		return nil, fmt.Errorf("validate proxy listener endpoints: %w", validationErr)
	}
	unregister := forwarders.LoopGuard.Register(excluded)
	if opts.Event == nil {
		opts.Event = func(event listeners.Event) { logListenerEvent(appLogger, event) }
	}
	supervisor, err := listeners.Start(ctx, endpoints, proxyBinder(appLogger, cfg.ServiceLimits, forwarders, ldapServer), opts)
	if err != nil {
		unregister()
		return nil, fmt.Errorf("start proxy listener supervisor: %w", err)
	}
	service := &Service{supervisor: supervisor, unregister: unregister, backend: backend, metrics: forwarders.LDAPMetrics}
	owned = true
	// Failed drain is terminal and retains exclusion for any surviving work.
	go service.watchRelease(appLogger)
	return service, nil
}

func (s *Service) watchRelease(appLogger *logging.Logger) {
	defer func() {
		if recovered := recover(); recovered != nil && appLogger != nil {
			appLogger.Errorf("recovered panic in proxy listener waiter: %v", recovered)
		}
	}()
	s.releaseAfterWait(s.supervisor.Wait())
}

func logListenerEvent(appLogger *logging.Logger, event listeners.Event) {
	if appLogger == nil {
		return
	}
	severity := logging.SevWarn
	if event.Kind == eventKindRecover {
		severity = logging.SevInfo
	}
	nextRetry := "none"
	if !event.NextRetry.IsZero() {
		nextRetry = event.NextRetry.UTC().Format(time.RFC3339Nano)
	}
	_ = appLogger.Emit(logging.Event{
		ID: logging.EventListener, Severity: severity, Component: "listener." + event.Service,
		Endpoint: event.Address.String(), Outcome: event.Kind, ErrorCode: strconv.FormatUint(event.ErrorCode, 10),
		Message: fmt.Sprintf("transport=%s retries=%d next_retry=%s", event.Transport, event.RetryCount, nextRetry),
	})
}

func prepareLDAP(appLogger *logging.Logger, cfg *config.Config, listener config.EffectiveListener, settings config.EffectiveLDAPProxy, forwarders Forwarders) (*ldapproxy.Server, *ldapproxy.Backend, error) {
	if !listener.Enabled {
		return nil, nil, nil
	}
	backend, err := prepareLDAPBackend(appLogger, cfg, forwarders.LDAPDomain)
	if err != nil {
		return nil, backend, err
	}
	server, err := ldapproxy.PrepareWithBackend(appLogger, listener, settings, forwarders.LDAPStateDirectory, cfg.ServiceLimits, backend)
	if err != nil {
		return nil, backend, fmt.Errorf("prepare LDAP boundary: %w", err)
	}
	return server, backend, nil
}

func prepareLDAPBackend(appLogger *logging.Logger, cfg *config.Config, account *domain.Domain) (*ldapproxy.Backend, error) {
	if account == nil {
		return nil, nil
	}
	policy, err := cfg.CacheLimits.LDAPPolicy()
	if err != nil {
		return nil, fmt.Errorf("resolve LDAP listener cache policy: %w", err)
	}
	backend, err := ldapproxy.NewBackendWithCachePolicy(appLogger, account, policy)
	if err != nil {
		return backend, fmt.Errorf("initialize LDAP listener backend: %w", err)
	}
	return backend, nil
}

func proxyEndpoints(dnsListener, kerberos, ldap config.EffectiveListener) ([]listeners.Endpoint, []netip.AddrPort, error) {
	items := [...]struct {
		name string
		config.EffectiveListener
	}{{serviceDNS, dnsListener}, {serviceKerberos, kerberos}, {serviceLDAP, ldap}}
	endpoints := make([]listeners.Endpoint, 0, len(dnsListener.Transports)+len(kerberos.Transports)+len(ldap.Transports))
	excluded := make([]netip.AddrPort, 0, len(items))
	for _, item := range items {
		address, err := netip.ParseAddr(item.Address)
		if err != nil {
			return nil, nil, fmt.Errorf("parse %s listener address: %w", item.name, err)
		}
		if item.Port < 0 || item.Port > math.MaxUint16 {
			return nil, nil, fmt.Errorf("%s listener port outside uint16 range: %d", item.name, item.Port)
		}
		addr := netip.AddrPortFrom(address, uint16(item.Port))
		if item.Enabled {
			excluded = append(excluded, addr)
		}
		allowed := make([]netip.Prefix, 0, len(item.AllowedClients))
		for _, client := range item.AllowedClients {
			prefix, err := netip.ParsePrefix(client)
			if err != nil {
				return nil, nil, fmt.Errorf("parse %s listener client prefix: %w", item.name, err)
			}
			allowed = append(allowed, prefix)
		}
		for _, transport := range item.Transports {
			endpoints = append(endpoints, listeners.Endpoint{Service: item.name, Address: addr, Transport: transport, Enabled: item.Enabled, AllowedClients: allowed})
		}
	}
	return endpoints, excluded, nil
}

func proxyBinder(appLogger *logging.Logger, limits netutil.Limits, forwarders Forwarders, ldapServer *ldapproxy.Server) listeners.Binder {
	return func(ctx context.Context, endpoint listeners.Endpoint) (listeners.Bound, error) {
		switch endpoint.Service {
		case serviceDNS:
			bound, startErr := dns.StartResolverEndpoint(ctx, appLogger, endpoint, limits, forwarders.LoopGuard, forwarders.DNS)
			if startErr != nil {
				return nil, fmt.Errorf("bind DNS proxy endpoint: %w", startErr)
			}
			return bound, nil
		case serviceKerberos:
			bound, startErr := krb5.StartProxyEndpoint(ctx, appLogger, endpoint, limits, forwarders.LoopGuard, forwarders.Kerberos)
			if startErr != nil {
				return nil, fmt.Errorf("bind Kerberos proxy endpoint: %w", startErr)
			}
			return bound, nil
		case serviceLDAP:
			return bindLDAPEndpoint(ctx, endpoint, forwarders, ldapServer)
		default:
			return nil, errors.New("unsupported proxy listener service")
		}
	}
}

func bindLDAPEndpoint(ctx context.Context, endpoint listeners.Endpoint, forwarders Forwarders, ldapServer *ldapproxy.Server) (*ldapproxy.Endpoint, error) {
	if ldapServer == nil {
		return nil, errors.New("LDAP proxy server is not prepared")
	}
	serve := forwarders.ServeLDAP
	if serve == nil {
		serve = ldapServer.ServeConnection
	}
	bound, startErr := ldapServer.StartEndpointWithHandler(ctx, endpoint, forwarders.LoopGuard, serve)
	if startErr != nil {
		return nil, fmt.Errorf("bind LDAP proxy endpoint: %w", startErr)
	}
	return bound, nil
}
