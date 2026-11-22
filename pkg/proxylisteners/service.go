// Package proxylisteners owns the supervised DNS, Kerberos, and LDAP proxy listeners.
package proxylisteners

import (
	"context"
	"errors"
	"fmt"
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

// Forwarders supplies generation-aware DNS, Kerberos, and LDAP proxy behavior.
type Forwarders struct {
	DNS                func(context.Context, []byte) ([]byte, error)
	Kerberos           func(context.Context, []byte, string) ([]byte, string, string, error)
	LDAPStateDirectory string
	LDAPDomain         *domain.Domain
	ServeLDAP          func(net.Conn, *netutil.Work)
	LDAPMetrics        func() *LDAPMetrics
}

// Service owns a supervised proxy listener group and its optional LDAP backend.
type Service struct {
	supervisor *listeners.Supervisor
	unregister func()
	once       sync.Once
	backend    *ldapproxy.Backend
	metrics    func() *LDAPMetrics
}

// Snapshot returns the listener supervisor's current aggregate health.
func (s *Service) Snapshot() listeners.Health { return s.supervisor.Snapshot() }

// Wait blocks until the listener supervisor stops and then releases owned resources.
func (s *Service) Wait() error {
	err := s.supervisor.Wait()
	if s.backend != nil {
		s.backend.Close()
	}
	if err == nil {
		s.once.Do(s.unregister)
	}
	return err
}

// Close stops the listener supervisor and releases owned resources.
func (s *Service) Close() error {
	if s.backend != nil {
		s.backend.Close()
	}
	err := s.supervisor.Close()
	if err == nil {
		s.once.Do(s.unregister)
	}
	return err
}

// Start explicitly opts into independent DNS/Kerberos/LDAP ownership. Callers must
// supply generation-aware forwarders; this is not a Windows runtime bootstrap.
// LDAP forwarding and user Bind require an opted-in bounded protected domain.
func Start(ctx context.Context, cfg *config.Config, forwarders Forwarders, opts listeners.Options) (*Service, error) {
	if cfg == nil {
		return nil, errors.New("proxy listeners require configuration")
	}
	if err := cfg.ValidatePlan(); err != nil {
		return nil, fmt.Errorf("validate proxy listener plan: %w", err)
	}
	settings, err := cfg.EffectiveProxySettings()
	if err != nil {
		return nil, fmt.Errorf("resolve proxy listener settings: %w", err)
	}
	if (settings.DNS.Enabled && forwarders.DNS == nil) || (settings.Kerberos.Enabled && forwarders.Kerberos == nil) {
		return nil, errors.New("enabled proxy listeners require explicit generation-aware forwarders")
	}
	var ldapServer *ldapproxy.Server
	var backend *ldapproxy.Backend
	owned := false
	defer func() {
		if backend != nil && !owned {
			backend.Close()
		}
	}()
	if settings.LDAP.Enabled {
		if forwarders.LDAPDomain != nil {
			policy, policyErr := cfg.CacheLimits.LDAPPolicy()
			if policyErr != nil {
				return nil, fmt.Errorf("resolve LDAP listener cache policy: %w", policyErr)
			}
			backend, err = ldapproxy.NewBackendWithCachePolicy(forwarders.LDAPDomain, policy)
			if err != nil {
				return nil, fmt.Errorf("initialize LDAP listener backend: %w", err)
			}
		}
		ldapServer, err = ldapproxy.PrepareWithBackend(settings.LDAP, settings.LDAPProxy, forwarders.LDAPStateDirectory, cfg.ServiceLimits, backend)
		if err != nil {
			return nil, fmt.Errorf("prepare LDAP boundary: %w", err)
		}
	}
	var endpoints []listeners.Endpoint
	var excluded []netip.AddrPort
	for _, item := range []struct {
		name string
		config.EffectiveListener
	}{{"dns", settings.DNS}, {"kerberos", settings.Kerberos}, {"ldap", settings.LDAP}} {
		address, addressErr := netip.ParseAddr(item.Address)
		if addressErr != nil {
			return nil, fmt.Errorf("parse %s listener address: %w", item.name, addressErr)
		}
		addr := netip.AddrPortFrom(address, uint16(item.Port))
		if item.Enabled {
			excluded = append(excluded, addr)
		}
		var allowed []netip.Prefix
		for _, client := range item.AllowedClients {
			prefix, prefixErr := netip.ParsePrefix(client)
			if prefixErr != nil {
				return nil, fmt.Errorf("parse %s listener client prefix: %w", item.name, prefixErr)
			}
			allowed = append(allowed, prefix)
		}
		for _, transport := range item.Transports {
			endpoints = append(endpoints, listeners.Endpoint{Service: item.name, Address: addr, Transport: transport, Enabled: item.Enabled, AllowedClients: allowed})
		}
	}
	if validationErr := listeners.Validate(endpoints); validationErr != nil {
		return nil, fmt.Errorf("validate proxy listener endpoints: %w", validationErr)
	}
	unregister := netutil.RegisterLocalEndpoints(excluded)
	limits := cfg.ServiceLimits
	if opts.Event == nil {
		opts.Event = func(event listeners.Event) {
			severity := logging.SevWarn
			if event.Kind == "recovered" {
				severity = logging.SevInfo
			}
			_ = logging.Emit(logging.Event{
				ID: logging.EventListener, Severity: severity, Component: "listener." + event.Service,
				Endpoint: event.Address.String(), Outcome: event.Kind, ErrorCode: strconv.FormatUint(event.ErrorCode, 10),
				Message: fmt.Sprintf("transport=%s retries=%d next_retry=%s", event.Transport, event.RetryCount, event.NextRetry.UTC().Format(time.RFC3339Nano)),
			})
		}
	}
	bind := func(ctx context.Context, endpoint listeners.Endpoint) (listeners.Bound, error) {
		switch endpoint.Service {
		case "dns":
			bound, startErr := dns.StartResolverEndpoint(ctx, endpoint, limits, forwarders.DNS)
			if startErr != nil {
				return nil, fmt.Errorf("bind DNS proxy endpoint: %w", startErr)
			}
			return bound, nil
		case "kerberos":
			bound, startErr := krb5.StartProxyEndpoint(ctx, endpoint, limits, forwarders.Kerberos)
			if startErr != nil {
				return nil, fmt.Errorf("bind Kerberos proxy endpoint: %w", startErr)
			}
			return bound, nil
		case "ldap":
			serve := forwarders.ServeLDAP
			if serve == nil {
				serve = ldapServer.ServeConnection
			}
			bound, startErr := ldapServer.StartEndpointWithHandler(ctx, endpoint, serve)
			if startErr != nil {
				return nil, fmt.Errorf("bind LDAP proxy endpoint: %w", startErr)
			}
			return bound, nil
		default:
			return nil, errors.New("unsupported proxy listener service")
		}
	}
	supervisor, err := listeners.Start(ctx, endpoints, bind, opts)
	if err != nil {
		unregister()
		return nil, err
	}
	service := &Service{supervisor: supervisor, unregister: unregister, backend: backend, metrics: forwarders.LDAPMetrics}
	owned = true
	// Failed drain is terminal and retains exclusion for any surviving work.
	go service.Wait()
	return service, nil
}
