package handlers

import (
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/identityquery"
)

func TestProductionSubIDProviderDistinguishesDisabledFromOffline(t *testing.T) {
	owner, err := domain.New(nil, domain.Config{DNSDomain: "example.test", KerberosKeytab: "unused", KerberosPrincipal: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	defer closeHandlerFixture(t, owner.Close)
	for _, enabled := range []bool{false, true} {
		cfg := &config.Config{Domain: config.DomainConfig{DNSDomain: "example.test"}, IdentityQueries: &config.IdentityQueriesConfig{
			SubIDs: config.QueryDatabaseConfig{Enabled: enabled, Schema: "ipa-subid-ad", BaseDN: "OU=SubIDs,DC=example,DC=test"},
		}}
		service, err := NewDomainIdentityQueries(nil, owner, cfg)
		if err != nil {
			t.Fatal(err)
		}
		want := identityquery.Unsupported
		if enabled {
			want = identityquery.Unavailable
		}
		if _, err := service.SubIDRanges(t.Context(), "alice"); identityquery.CodeOf(err) != want {
			t.Fatal("production provider disappeared or outage became absence", enabled, err)
		}
		service.Retire()
		cfg.IdentityQueries.SubIDs.Schema = "guessed"
		if _, err := NewDomainIdentityQueries(nil, owner, cfg); err == nil {
			t.Fatal("invalid source policy accepted")
		}
	}
}
