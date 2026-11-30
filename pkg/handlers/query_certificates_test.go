package handlers

import (
	"testing"

	"github.com/otuschhoff/adbind/internal/testcert"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/identityquery"
)

func TestProductionCertificateProviderDistinguishesDisabledFromOffline(t *testing.T) {
	owner, err := domain.New(nil, domain.Config{DNSDomain: "example.test", KerberosKeytab: "unused", KerberosPrincipal: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	defer closeHandlerFixture(t, owner.Close)
	der := testcert.DER(t, 0)
	for _, enabled := range []bool{false, true} {
		cfg := &config.Config{Domain: config.DomainConfig{DNSDomain: "example.test"}, IdentityQueries: &config.IdentityQueriesConfig{
			Certificates: config.QueryDatabaseConfig{Enabled: enabled, Schema: "ad-usercertificate-exact", BaseDN: "OU=CertificateUsers,DC=example,DC=test"},
		}}
		service, err := NewDomainIdentityQueries(nil, owner, cfg)
		if err != nil {
			t.Fatal(err)
		}
		want := identityquery.Unsupported
		if enabled {
			want = identityquery.Unavailable
		}
		if _, err := service.CertificateUsers(t.Context(), der); identityquery.CodeOf(err) != want {
			t.Fatal("production certificate provider disappeared or outage became absence", enabled, err)
		}
		service.Retire()
		cfg.IdentityQueries.Certificates.Schema = "guessed"
		if _, err := NewDomainIdentityQueries(nil, owner, cfg); err == nil {
			t.Fatal("invalid certificate policy accepted")
		}
	}
}
