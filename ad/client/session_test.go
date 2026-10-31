package client

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/ldapclient"
)

func TestSessionSelectionRetiresChangedAddressesOnly(t *testing.T) {
	options, _ := borrowedOptions(t)
	owner, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := discovery.Endpoint{FQDN: "dc.example.test", Port: 389, Role: discovery.RoleLDAP, Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}
	if err := owner.selectSession(t.Context(), endpoint); err != nil {
		t.Fatal(err)
	}
	original := owner.session
	endpoint.Health.Revision++
	if err := owner.selectSession(t.Context(), endpoint); err != nil || owner.session != original {
		t.Fatal("health-only update replaced session", err)
	}
	endpoint.Addresses = []netip.Addr{netip.MustParseAddr("192.0.2.2")}
	if err := owner.selectSession(t.Context(), endpoint); err != nil || owner.session == original {
		t.Fatal("address replacement retained old session", err)
	}
	if _, err := original.Search(t.Context(), nil); !errors.Is(err, ldapclient.ErrClosed) {
		t.Fatal("old session remained open", err)
	}
	if err := owner.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
}
