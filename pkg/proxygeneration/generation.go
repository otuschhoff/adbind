package proxygeneration

import (
	"context"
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
	"github.com/otuschhoff/adbind/pkg/reconfigure"
)

// Wire transfers a started, protected domain to generation-owned forwarding,
// cache and authentication resources. On error the caller still owns the domain.
func Wire(cfg *config.Config, current *domain.Domain, stateDirectory string) (reconfigure.Candidate, error) {
	settings, err := cfg.EffectiveProxySettings()
	if err != nil {
		return reconfigure.Candidate{}, err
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
		},
	}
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
			health = append(health, current.ProxyRuntimeHealth(role))
		}
		return health, backend.Metrics()
	}
	return candidate, nil
}
