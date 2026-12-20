package proxylisteners

import "github.com/otuschhoff/adbind/pkg/ldapproxy"

// LDAPMetrics contains aggregate LDAP backend counters without account, query, or key data.
type LDAPMetrics = ldapproxy.Metrics

// LDAPMetrics returns the currently registered aggregate LDAP metrics.
func (s *Service) LDAPMetrics() *LDAPMetrics {
	if s == nil {
		return nil
	}
	if s.metrics != nil {
		return s.metrics()
	}
	if s.backend == nil {
		return nil
	}
	return s.backend.Metrics()
}
