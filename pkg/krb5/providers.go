package krb5

import (
	"context"
	"net"
	"strings"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
)

// TopologyProvider exposes domain/DC topology needed by krb5.
// Default implementation is backed by dcrouter.
type TopologyProvider interface {
	KRBServersForDomain(domain string) []string
	KnownDomains() []string
}

type topology struct {
	provider TopologyProvider
	resolver srvResolver
}

type srvResolver interface {
	LookupSRV(context.Context, string) (string, []*net.SRV, error)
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

func (t topology) beginKRBAttempt(domain, endpoint string) (func(error), bool) {
	if t.provider == nil {
		return (defaultTopologyProvider{}).BeginKRBAttempt(domain, endpoint)
	}
	if health, ok := t.provider.(interface {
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

func (t topology) servers(domain string) []string {
	if t.provider == nil {
		return (defaultTopologyProvider{}).KRBServersForDomain(domain)
	}
	return t.provider.KRBServersForDomain(domain)
}

func (t topology) domains() []string {
	if t.provider == nil {
		return (defaultTopologyProvider{}).KnownDomains()
	}
	return t.provider.KnownDomains()
}
