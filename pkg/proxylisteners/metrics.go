package proxylisteners

import "github.com/otuschhoff/adbind/pkg/ldapproxy"

// The backend's aggregate counters contain no account names, queries or keys.
type LDAPMetrics = ldapproxy.Metrics

func (s *Service) LDAPMetrics() *LDAPMetrics {
	if s.metrics != nil {
		return s.metrics()
	}
	return s.backend.Metrics()
}
