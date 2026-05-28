package discovery

import (
	"strings"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
)

// EnsureDomainDiscovered normalizes a DNS domain and triggers dcrouter discovery.
func EnsureDomainDiscovered(dnsDomain string) error {
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(dnsDomain)), ".")
	if domain == "" {
		return nil
	}
	return dcrouter.DiscoverDomain(domain)
}
