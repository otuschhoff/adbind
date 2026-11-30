// Package discovery adapts domain names for domain controller discovery.
package discovery

import (
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
)

// EnsureDomainDiscovered normalizes a DNS domain and triggers discovery.
// An empty normalized domain is a no-op.
func EnsureDomainDiscovered(routing *dcrouter.Owner, dnsDomain string, resolver *dns.CachingResolver) error {
	return ensureDomainDiscovered(dnsDomain, func(domain string) error {
		return routing.DiscoverDomain(domain, resolver)
	})
}

func ensureDomainDiscovered(dnsDomain string, discover func(string) error) error {
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(dnsDomain)), ".")
	if domain == "" {
		return nil
	}
	if err := discover(domain); err != nil {
		// Callers already supply domain context. Preserve the router's diagnostic text.
		return fmt.Errorf("%w", err)
	}
	return nil
}
