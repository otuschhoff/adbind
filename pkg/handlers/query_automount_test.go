package handlers

import (
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/identityquery"
)

func TestProductionAutomountProviderIndependentOfSynchronization(t *testing.T) {
	owner, err := domain.New(nil, domain.Config{DNSDomain: "example.test", KerberosKeytab: "unused", KerberosPrincipal: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	defer closeHandlerFixture(t, owner.Close)
	for _, enabled := range []bool{false, true} {
		cfg := &config.Config{Domain: config.DomainConfig{DNSDomain: "example.test"}, IdentityQueries: &config.IdentityQueriesConfig{
			Automount: config.QueryAutomountConfig{Enabled: enabled, Schema: "rfc2307bis", BaseDN: "OU=Maps,DC=example,DC=test", MasterMap: "auto.master"},
		}}
		service, err := NewDomainIdentityQueries(nil, owner, cfg)
		if err != nil {
			t.Fatal(err)
		}
		want := identityquery.Unsupported
		if enabled {
			want = identityquery.Unavailable
		}
		if _, err := service.AutomountByName(t.Context(), "auto.home", "alice"); identityquery.CodeOf(err) != want {
			t.Fatal(enabled, err)
		}
		if cfg.AutomountSyncEnabled() || cfg.LinuxLDAPProxyEnabled() {
			t.Fatal("query enabled host publication or proxy")
		}
		service.Retire()
	}
}
