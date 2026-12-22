// Package proxygeneration wires forwarding and LDAP proxy resources to one runtime generation.
package proxygeneration

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/internal/serviceport"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/krb5"
	"github.com/otuschhoff/adbind/pkg/ldapproxy"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
)

// Wire transfers a started, protected domain to generation-owned forwarding,
// cache and authentication resources. On error the caller still owns the domain.
func Wire(appLogger *logging.Logger, cfg *config.Config, current *domain.Domain, stateDirectory string, routing *dcrouter.Owner) (reconfigure.Candidate, error) {
	if cfg == nil || current == nil {
		return reconfigure.Candidate{}, errors.New("proxy generation requires configuration and active domain")
	}
	settings, err := cfg.EffectiveProxySettings()
	if err != nil {
		return reconfigure.Candidate{}, fmt.Errorf("resolve proxy settings: %w", err)
	}
	resolver := dns.NewResolverWithOptions(appLogger, dns.ResolverOptions{
		LoopGuard:            routing.LoopGuard(),
		PrimaryDomain:        cfg.Domain.DNSDomain,
		BootstrapFallbackDNS: cfg.DNSCache.DNSFallback,
		NegativeTTL:          time.Duration(cfg.DNSCache.NegativeTTLMins) * time.Minute,
		FallbackWait:         time.Duration(cfg.DNSCache.DNSFallbackWaitMS) * time.Millisecond,
	})
	candidate := reconfigure.Candidate{
		ForwardDNS: dnsForwarder(appLogger, cfg, current, resolver),
		ForwardKRB: kerberosForwarder(cfg, current, krb5.NewOwner(appLogger, krb5.RoutingTopology{Routing: routing})),
	}
	var backend *ldapproxy.Backend
	if settings.LDAP.Enabled {
		candidate.LDAP, backend, err = wireLDAPProxy(appLogger, cfg, current, settings.LDAP, settings.LDAPProxy, stateDirectory)
		if err != nil {
			return reconfigure.Candidate{}, err
		}
	}
	candidate.Retire = func() {
		if candidate.LDAP != nil {
			candidate.LDAP.Retire()
		}
	}
	candidate.Close = func() (err error) {
		defer func() {
			err = errors.Join(err, current.Close())
		}()
		if backend != nil {
			backend.CloseAndDrain()
		}
		return nil
	}
	candidate.ProxyHealth = func() ([]dcrouter.HealthSnapshot, *ldapproxy.Metrics) {
		roles := [3]dcrouter.DCRole{dcrouter.DCRoleDNS, dcrouter.DCRoleKRB, dcrouter.DCRoleLDAP}
		health := make([]dcrouter.HealthSnapshot, 0, len(roles))
		for _, role := range roles {
			health = append(health, current.ProxyRuntimeHealth(role))
		}
		return health, backend.Metrics()
	}
	return candidate, nil
}

func wireLDAPProxy(
	appLogger *logging.Logger, cfg *config.Config, current *domain.Domain,
	listener config.EffectiveListener, proxyPolicy config.EffectiveLDAPProxy, stateDirectory string,
) (*ldapproxy.Server, *ldapproxy.Backend, error) {
	policy, err := cfg.CacheLimits.LDAPPolicy()
	if err != nil {
		return nil, nil, fmt.Errorf("resolve LDAP cache policy: %w", err)
	}
	backend, err := ldapproxy.NewBackendWithCachePolicy(appLogger, current, policy)
	if err != nil {
		return nil, nil, fmt.Errorf("create LDAP proxy backend: %w", err)
	}
	server, err := ldapproxy.PrepareWithBackend(appLogger, listener, proxyPolicy, filepath.Join(stateDirectory, "ldap"), cfg.ServiceLimits, backend)
	if err != nil {
		backend.Close()
		return nil, nil, fmt.Errorf("prepare LDAP proxy: %w", err)
	}
	return server, backend, nil
}

func dnsForwarder(
	appLogger *logging.Logger, cfg *config.Config, current *domain.Domain, resolver dns.Resolver,
) func(context.Context, []byte) ([]byte, error) {
	return func(ctx context.Context, body []byte) ([]byte, error) {
		controllers, err := current.GetDNSDCs()
		if err != nil {
			return nil, fmt.Errorf("get DNS controllers: %w", err)
		}
		addresses := make([]string, 0, len(controllers))
		for _, controller := range controllers {
			for _, address := range controller.IPs {
				addresses = append(addresses, address.String())
			}
		}
		if tiers := resolver.GetServerTierManager(); tiers != nil {
			tiers.SetDomainServers(cfg.Domain.DNSDomain, addresses)
		}
		return dns.QueryWithResolver(ctx, appLogger, resolver, body)
	}
}

func kerberosForwarder(
	cfg *config.Config, current *domain.Domain, kerberos *krb5.Owner,
) func(context.Context, []byte, string) ([]byte, string, string, error) {
	kerberosPort := strconv.Itoa(serviceport.Kerberos)
	realm := strings.ToUpper(cfg.Domain.DNSDomain)
	return func(ctx context.Context, body []byte, transport string) ([]byte, string, string, error) {
		controllers, err := current.GetKrbDCs()
		if err != nil {
			return nil, "", "", fmt.Errorf("get Kerberos controllers: %w", err)
		}
		addresses := make([]string, 0, len(controllers))
		for _, controller := range controllers {
			for _, address := range controller.IPs {
				addresses = append(addresses, net.JoinHostPort(address.String(), kerberosPort))
			}
		}
		forward, err := kerberos.SnapshotForwarder(map[string][]string{realm: addresses})
		if err != nil {
			return nil, "", "", fmt.Errorf("snapshot Kerberos forwarding routes: %w", err)
		}
		return forward(ctx, body, transport)
	}
}
