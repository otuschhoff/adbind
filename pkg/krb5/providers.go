package krb5

import (
	"context"
	"net"
	"strconv"
	"strings"

	"github.com/otuschhoff/adbind/internal/serviceport"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

// TopologyProvider exposes domain/DC topology needed by krb5.
type TopologyProvider interface {
	KRBServersForDomain(domain string) []string
	KnownDomains() []string
}

type topology struct {
	guard    *netutil.LoopGuard
	provider TopologyProvider
	resolver srvResolver
}

type srvResolver interface {
	LookupSRV(context.Context, string) (string, []*net.SRV, error)
}

// RoutingTopology exposes the runtime's live topology to Kerberos.
type RoutingTopology struct {
	Routing *dcrouter.Owner
}

// LoopGuard returns the guard shared with discovery and local listeners.
func (p RoutingTopology) LoopGuard() *netutil.LoopGuard { return p.Routing.LoopGuard() }

// BeginKRBAttempt records a Kerberos endpoint attempt for routing health.
func (p RoutingTopology) BeginKRBAttempt(domain, endpoint string) (func(error), bool) {
	router := p.Routing.GetDomainRouter(domain)
	host := endpoint
	if address, port, err := net.SplitHostPort(endpoint); err == nil && port == strconv.Itoa(serviceport.Kerberos) {
		host = address
	}
	attempt, ok := router.BeginAttempt(strings.ToLower(host), dcrouter.DCRoleKRB)
	return func(err error) { router.FinishAttempt(attempt, err) }, ok
}

func (t topology) beginKRBAttempt(domain, endpoint string) (func(error), bool) {
	if health, ok := t.provider.(interface {
		BeginKRBAttempt(string, string) (func(error), bool)
	}); ok {
		return health.BeginKRBAttempt(domain, endpoint)
	}
	return func(error) {}, true
}

// KRBServersForDomain returns discovered Kerberos endpoints for domain.
func (p RoutingTopology) KRBServersForDomain(domain string) []string {
	return p.Routing.GetKRBServersForDomain(domain)
}

// KnownDomains returns domains represented in the discovered topology.
func (p RoutingTopology) KnownDomains() []string {
	return p.Routing.GetKnownDomains()
}

func (t topology) servers(domain string) []string {
	if t.provider == nil {
		return nil
	}
	return t.provider.KRBServersForDomain(domain)
}

func (t topology) domains() []string {
	if t.provider == nil {
		return nil
	}
	return t.provider.KnownDomains()
}
