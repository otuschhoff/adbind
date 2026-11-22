package proxylisteners

import "github.com/otuschhoff/adbind/pkg/ldapproxy"

// LDAPMetrics contains aggregate LDAP backend counters without account, query, or key data.
type LDAPMetrics = ldapproxy.Metrics

// LDAPMetrics returns the currently registered aggregate LDAP metrics.
func (s *Service) LDAPMetrics() *LDAPMetrics {
	if s.metrics != nil {
		return s.metrics()
	}
	return s.backend.Metrics()
}
