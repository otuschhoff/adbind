package discovery_test

import (
	"net/netip"
	"testing"

	"github.com/otuschhoff/adbind/ad/discovery"
)

func TestInventoryEventCloneIsolatesSlices(t *testing.T) {
	t.Parallel()

	ep := discovery.Endpoint{
		FQDN:      "dc01.example.test",
		Port:      389,
		Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.1")},
	}
	src := discovery.InventoryEvent{
		Domain:     "example.test",
		Published:  true,
		Advertised: []discovery.Endpoint{ep},
		Current:    discovery.ServiceInventory{Candidates: []discovery.Endpoint{ep}},
		Retired:    []discovery.Endpoint{ep},
	}
	cp := src.Clone()
	src.Advertised[0].Addresses[0] = netip.MustParseAddr("192.0.2.99")
	src.Current.Candidates[0].FQDN = "mutated.example.test"
	src.Retired[0].Port = 636

	if cp.Advertised[0].Addresses[0] != netip.MustParseAddr("192.0.2.1") ||
		cp.Current.Candidates[0].FQDN != "dc01.example.test" ||
		cp.Retired[0].Port != 389 {
		t.Fatalf("Clone aliased source slices: %+v", cp)
	}
}
