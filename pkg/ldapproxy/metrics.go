package ldapproxy

// Metrics combines all observable LDAP proxy backend counters.
type Metrics struct {
	Reads       ReadStats       `json:"reads"`
	Cache       CacheStats      `json:"query_cache"`
	Auth        AuthStats       `json:"authentication"`
	Credentials CredentialStats `json:"credential_cache"`
}

// Metrics returns a snapshot of backend health and cache counters.
func (b *Backend) Metrics() *Metrics {
	if b == nil {
		return nil
	}
	return &Metrics{
		Reads: b.Snapshot(), Cache: b.CacheSnapshot(),
		Auth: b.AuthSnapshot(), Credentials: b.CredentialSnapshot(),
	}
}
