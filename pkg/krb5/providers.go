package krb5

import (
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/domain/discovery"
)

// TopologyProvider exposes domain/DC topology needed by krb5.
// Default implementation is backed by dcrouter.
type TopologyProvider interface {
	KRBServersForDomain(domain string) []string
	KnownDomains() []string
}

// DiscoveryProvider exposes domain discovery needed by krb5 proxy flows.
// Default implementation is backed by pkg/domain/discovery.
type DiscoveryProvider interface {
	EnsureDomainDiscovered(domain string) error
}

type defaultTopologyProvider struct{}

// BeginKRBAttempt records a Kerberos endpoint attempt for routing health.
func (defaultTopologyProvider) BeginKRBAttempt(domain, endpoint string) (func(error), bool) {
	router := dcrouter.GetDomainRouter(domain)
	host := endpoint
	if address, port, err := net.SplitHostPort(endpoint); err == nil && port == "88" {
		host = address
	}
	attempt, ok := router.BeginAttempt(strings.ToLower(host), dcrouter.DCRoleKRB)
	return func(err error) { router.FinishAttempt(attempt, err) }, ok
}

func beginKRBAttempt(domain, endpoint string) (func(error), bool) {
	registry := &processDefaults.providers
	registry.mu.RLock()
	provider := registry.topology
	registry.mu.RUnlock()
	if health, ok := provider.(interface {
		BeginKRBAttempt(string, string) (func(error), bool)
	}); ok {
		return health.BeginKRBAttempt(domain, endpoint)
	}
	return func(error) {}, true
}

// KRBServersForDomain returns discovered Kerberos endpoints for domain.
func (defaultTopologyProvider) KRBServersForDomain(domain string) []string {
	return dcrouter.GetKRBServersForDomain(domain)
}

// KnownDomains returns domains represented in the discovered topology.
func (defaultTopologyProvider) KnownDomains() []string {
	return dcrouter.GetKnownDomains()
}

type defaultDiscoveryProvider struct{}

// EnsureDomainDiscovered refreshes discovery state for domain when needed.
func (defaultDiscoveryProvider) EnsureDomainDiscovered(domain string) error {
	if err := discovery.EnsureDomainDiscovered(domain); err != nil {
		return fmt.Errorf("refresh Kerberos domain discovery: %w", err)
	}
	return nil
}

type providerRegistry struct {
	mu        sync.RWMutex
	topology  TopologyProvider
	discovery DiscoveryProvider
}

// SetTopologyProvider overrides the topology provider used by krb5 package.
// Passing nil resets to the default dcrouter-backed provider.
func SetTopologyProvider(p TopologyProvider) {
	registry := &processDefaults.providers
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if p == nil {
		p = defaultTopologyProvider{}
	}
	registry.topology = p
}

// SetDiscoveryProvider overrides the discovery provider used by krb5 package.
// Passing nil resets to the default domain/discovery-backed provider.
func SetDiscoveryProvider(p DiscoveryProvider) {
	registry := &processDefaults.providers
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if p == nil {
		p = defaultDiscoveryProvider{}
	}
	registry.discovery = p
}

func krbServersForDomain(domain string) []string {
	registry := &processDefaults.providers
	registry.mu.RLock()
	p := registry.topology
	registry.mu.RUnlock()
	if p == nil {
		return nil
	}
	return p.KRBServersForDomain(domain)
}

func knownDomains() []string {
	registry := &processDefaults.providers
	registry.mu.RLock()
	p := registry.topology
	registry.mu.RUnlock()
	if p == nil {
		return nil
	}
	return p.KnownDomains()
}
