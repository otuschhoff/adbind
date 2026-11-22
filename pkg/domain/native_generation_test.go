package domain

import (
	"context"
	"net/netip"
	"testing"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
)

func TestNativeGenerationReconnectPreservesConfiguredLDAPEndpoint(t *testing.T) {
	d, err := newFailoverDomain()
	if err != nil {
		t.Fatal(err)
	}
	defer closeDomainFixture(t, d)
	cfg := d.cfg
	cfg.LDAPServer, cfg.LDAPProxyReads = "ldaps://dc.test:1636", true
	var endpoint string
	d.newLDAPClient = func(_ context.Context, options ldapclient.Config) (*ldapclient.ADClient, error) {
		endpoint = options.Server
		if !options.ProxySearch {
			t.Error("generation lost proxy read policy")
		}
		return &ldapclient.ADClient{}, nil
	}
	d.connectLDAPDCContext(t.Context(), cfg, AdDC{FQDN: "dc.test", IPs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}})
	if endpoint != cfg.LDAPServer {
		t.Fatal("custom protected endpoint lost on reconnect", endpoint)
	}
	d.connectLDAPDCContext(t.Context(), cfg, AdDC{FQDN: "different.test", IPs: []netip.Addr{netip.MustParseAddr("127.0.0.2")}})
	if endpoint != "ldap://different.test:389" {
		t.Fatal("custom endpoint incorrectly applied to another controller", endpoint)
	}
}

func TestNativeGenerationStoppedRoutesCannotReportHealthy(t *testing.T) {
	d, err := newFailoverDomain()
	if err != nil {
		t.Fatal(err)
	}
	defer closeDomainFixture(t, d)
	d.setState(StateStopped)
	for _, role := range []dcrouter.DCRole{dcrouter.DCRoleDNS, dcrouter.DCRoleKRB, dcrouter.DCRoleLDAP} {
		if health := d.ProxyRuntimeHealth(role); health.Status != dcrouter.HealthStopped {
			t.Fatal("disposed native generation retained route readiness", health)
		}
	}
}
