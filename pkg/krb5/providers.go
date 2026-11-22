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
	providerMu.RLock()
	provider := topologyProvider
	providerMu.RUnlock()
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

var (
	providerMu           sync.RWMutex
	topologyProvider     TopologyProvider  = defaultTopologyProvider{}
	discoveryProviderRef DiscoveryProvider = defaultDiscoveryProvider{}
)

// SetTopologyProvider overrides the topology provider used by krb5 package.
// Passing nil resets to the default dcrouter-backed provider.
func SetTopologyProvider(p TopologyProvider) {
	providerMu.Lock()
	defer providerMu.Unlock()
	if p == nil {
		topologyProvider = defaultTopologyProvider{}
		return
	}
	topologyProvider = p
}

// SetDiscoveryProvider overrides the discovery provider used by krb5 package.
// Passing nil resets to the default domain/discovery-backed provider.
func SetDiscoveryProvider(p DiscoveryProvider) {
	providerMu.Lock()
	defer providerMu.Unlock()
	if p == nil {
		discoveryProviderRef = defaultDiscoveryProvider{}
		return
	}
	discoveryProviderRef = p
}

func krbServersForDomain(domain string) []string {
	providerMu.RLock()
	p := topologyProvider
	providerMu.RUnlock()
	if p == nil {
		return nil
	}
	return p.KRBServersForDomain(domain)
}

func knownDomains() []string {
	providerMu.RLock()
	p := topologyProvider
	providerMu.RUnlock()
	if p == nil {
		return nil
	}
	return p.KnownDomains()
}

func ensureDiscovered(domain string) error {
	providerMu.RLock()
	p := discoveryProviderRef
	providerMu.RUnlock()
	if p == nil {
		return nil
	}
	if err := p.EnsureDomainDiscovered(domain); err != nil {
		return fmt.Errorf("ensure Kerberos domain discovery: %w", err)
	}
	return nil
}
