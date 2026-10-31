package dnsad

import (
	"net/netip"
	"testing"

	addns "github.com/otuschhoff/adbind/ad/dns/ad"
)

func TestAdapterBorrowsNoIOOwner(t *testing.T) {
	if _, err := New(nil); err == nil {
		t.Fatal("nil owner accepted")
	}
	owner, err := addns.New(addns.Options{Domain: "example.test", RecursionProbeZone: "external.test",
		Bootstrap: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")}})
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := New(owner)
	if err != nil {
		t.Fatal(err)
	}
	resolver.Invalidate("dc.example.test")
	if snapshot := owner.Snapshot(); snapshot.ActiveOperations != 0 || !snapshot.Topology.LastAttempt.IsZero() {
		t.Fatal("constructor/invalidation performed I/O", snapshot)
	}
	if err := owner.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.LookupHost(t.Context(), "dc.example.test"); err == nil {
		t.Fatal("borrowed close hidden")
	}
	if _, _, err := resolver.LookupSRV(t.Context(), "_ldap._tcp.dc._msdcs.example.test"); err == nil {
		t.Fatal("borrowed close hidden")
	}
	if _, err := resolver.Refresh(t.Context()); err == nil {
		t.Fatal("borrowed close hidden")
	}
}
