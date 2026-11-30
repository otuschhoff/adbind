package domain

import (
	"net/netip"
	"testing"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
)

func TestStableSortAdDCs_LocalSiteFirst(t *testing.T) {
	dcs := []AdDC{
		{FQDN: "b.example.com", LocalSite: false},
		{FQDN: "a.example.com", LocalSite: true},
		{FQDN: "c.example.com", LocalSite: false},
	}

	stableSortAdDCs(dcs)

	if dcs[0].FQDN != "a.example.com" || !dcs[0].LocalSite {
		t.Fatalf("expected local-site DC first, got %+v", dcs[0])
	}
	if dcs[1].FQDN != "b.example.com" {
		t.Fatalf("expected deterministic FQDN ordering for non-local DCs, got %+v", dcs[1])
	}
	if dcs[2].FQDN != "c.example.com" {
		t.Fatalf("expected deterministic FQDN ordering for non-local DCs, got %+v", dcs[2])
	}
}

func TestToAdDC_LocalSiteAndCopy(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.3")
	raw := dcrouter.DC{FQDN: "dc1.example.com", IPs: []netip.Addr{ip}, Roles: dcrouter.DCRoleLDAP | dcrouter.DCRoleKRB}

	converted := toAdDC(raw, "DC1.EXAMPLE.COM")
	if !converted.LocalSite {
		t.Fatalf("expected LocalSite=true for matching fqdn")
	}
	if len(converted.IPs) != 1 || converted.IPs[0] != ip {
		t.Fatalf("unexpected IPs in converted dc: %+v", converted.IPs)
	}

	raw.IPs[0] = netip.MustParseAddr("203.0.113.4")
	if converted.IPs[0] != ip {
		t.Fatalf("expected toAdDC to copy IPs slice")
	}
}

func TestDomainRouterAccessor(t *testing.T) {
	d, err := New(nil, Config{
		DNSDomain:         "example.com",
		KerberosKeytab:    "/tmp/test.keytab",
		KerberosPrincipal: "host/example.com@EXAMPLE.COM",
	})
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	if d.Router() == nil {
		t.Fatalf("expected Router() to return non-nil router")
	}
}
