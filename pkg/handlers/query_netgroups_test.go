package handlers

import (
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/identityquery"
)

func TestProductionNetgroupBoundaryDoesNotInventOrCacheAnUnconfiguredProvider(t *testing.T) {
	owner, err := domain.New(nil, domain.Config{DNSDomain: "example.test", KerberosKeytab: "unused", KerberosPrincipal: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	defer closeHandlerFixture(t, owner.Close)
	for _, enabled := range []bool{false, true} {
		cfg := &config.Config{Domain: config.DomainConfig{DNSDomain: "example.test"}, IdentityQueries: &config.IdentityQueriesConfig{
			Netgroups: config.QueryNetgroupsConfig{Enabled: enabled, Schema: "rfc2307", BaseDN: "OU=Netgroups,DC=example,DC=test"},
		}}
		service, err := NewDomainIdentityQueries(nil, owner, cfg)
		if err != nil {
			t.Fatal(err)
		}
		want := identityquery.Unsupported
		if enabled {
			want = identityquery.Unavailable
		}
		if got, err := service.Netgroup(t.Context(), "root"); got != nil || identityquery.CodeOf(err) != want {
			t.Fatal("production netgroup provider silently invented success/absence", enabled, got, err)
		}
		service.Retire()
	}
}
