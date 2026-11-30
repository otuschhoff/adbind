package dns

import "github.com/otuschhoff/adbind/pkg/logging"

// TopologyDNSProvider exposes domain DNS servers to a resolver.
// Providers must support concurrent reads and may optionally implement HealthProvider.
type TopologyDNSProvider interface {
	Domains() []string
	DNSServers(domain string) []string
}

// HealthProvider records DNS attempt admission and outcomes.
type HealthProvider interface {
	BeginDNSAttempt(query, server string) (func(error), bool)
}

func (r *CachingResolver) beginDNSAttempt(query, server string) (func(error), bool) {
	if provider, ok := r.topology.(HealthProvider); ok {
		return provider.BeginDNSAttempt(query, server)
	}
	return func(error) {}, true
}

// LoadOSDNSServers reads the platform resolver configuration.
func LoadOSDNSServers(appLogger *logging.Logger) []string {
	return loadOSDNSServers(appLogger)
}
