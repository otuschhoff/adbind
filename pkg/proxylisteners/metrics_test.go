package proxylisteners

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapproxy"
)

func TestLDAPMetricsUseRealBackendAggregatesAndOmitDisabledBackend(t *testing.T) {
	if (&Service{}).LDAPMetrics() != nil {
		t.Fatal("disabled LDAP published fabricated counters")
	}
	account, err := domain.New(domain.Config{
		DNSDomain: "metrics.example.test", KerberosKeytab: "not-opened.keytab",
		KerberosPrincipal: "METRICS$@METRICS.EXAMPLE.TEST", ExternalInfrastructure: true, LDAPProxyReads: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := account.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	backend, err := ldapproxy.NewBackendWithCachePolicy(account, ldapcache.CurrentPolicy())
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	metrics := (&Service{backend: backend}).LDAPMetrics()
	if metrics == nil || metrics.Reads != backend.Snapshot() || metrics.Cache != backend.CacheSnapshot() ||
		metrics.Credentials != backend.CredentialSnapshot() || metrics.Auth.Started != backend.AuthSnapshot().Started {
		t.Fatal("backend metrics not transferred", metrics)
	}
	body, err := json.Marshal(metrics)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"reads"`, `"query_cache"`, `"authentication"`, `"credential_cache"`} {
		if !strings.Contains(string(body), field) {
			t.Fatal("missing stable aggregate category", field)
		}
	}
	for _, secret := range []string{"METRICS$", "not-opened.keytab", "metrics.example.test"} {
		if strings.Contains(string(body), secret) {
			t.Fatal("aggregate counters leaked identity or input paths")
		}
	}
}
