// Package discovery adapts domain names for domain controller discovery.
package discovery

import (
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
)

// EnsureDomainDiscovered normalizes a DNS domain and triggers discovery.
// An empty normalized domain is a no-op.
func EnsureDomainDiscovered(dnsDomain string) error {
	return ensureDomainDiscovered(dnsDomain, dcrouter.DiscoverDomain)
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
