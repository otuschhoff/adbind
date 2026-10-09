package proxylisteners

import "github.com/otuschhoff/adbind/pkg/ldapproxy"

// The backend's aggregate counters contain no account names, queries or keys.
type LDAPMetrics struct {
	Reads       ldapproxy.ReadStats       `json:"reads"`
	Cache       ldapproxy.CacheStats      `json:"query_cache"`
	Auth        ldapproxy.AuthStats       `json:"authentication"`
	Credentials ldapproxy.CredentialStats `json:"credential_cache"`
}

func (s *Service) LDAPMetrics() *LDAPMetrics {
	if s.backend == nil {
		return nil
	}
	return &LDAPMetrics{Reads: s.backend.Snapshot(), Cache: s.backend.CacheSnapshot(),
		Auth: s.backend.AuthSnapshot(), Credentials: s.backend.CredentialSnapshot()}
}
