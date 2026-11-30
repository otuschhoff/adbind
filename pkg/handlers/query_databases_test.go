package handlers

import (
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/identityquery"
)

func TestProductionDatabaseProvidersDistinguishUnconfiguredFromOffline(t *testing.T) {
	owner, err := domain.New(nil, domain.Config{DNSDomain: "example.test", KerberosKeytab: "unused", KerberosPrincipal: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	defer closeHandlerFixture(t, owner.Close)
	for _, enabled := range []bool{false, true} {
		policy := config.QueryDatabaseConfig{Enabled: enabled, Schema: "rfc2307-ad", BaseDN: "OU=DB,DC=example,DC=test"}
		cfg := &config.Config{Domain: config.DomainConfig{DNSDomain: "example.test"}, IdentityQueries: &config.IdentityQueriesConfig{Services: policy, Hosts: policy, Networks: policy}}
		service, err := NewDomainIdentityQueries(nil, owner, cfg)
		if err != nil {
			t.Fatal(err)
		}
		want := identityquery.Unsupported
		if enabled {
			want = identityquery.Unavailable
		}
		if _, err := service.ServiceByName(t.Context(), "svc", "tcp"); identityquery.CodeOf(err) != want {
			t.Fatal(enabled, err)
		}
		if _, err := service.HostByName(t.Context(), "host"); identityquery.CodeOf(err) != want {
			t.Fatal(enabled, err)
		}
		if _, err := service.NetworkByName(t.Context(), "net"); identityquery.CodeOf(err) != want {
			t.Fatal(enabled, err)
		}
		service.Retire()
	}
}
