package adclient

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/ldap/v3"
)

var _ interface{ DiscoveryInventory() discovery.Inventory } = (*Client)(nil)

func adOptions(t *testing.T) ADOptions {
	t.Helper()
	return ADOptions{
		DNS: addns.Options{
			Domain: "example.test", RecursionProbeZone: "external.test",
			Bootstrap: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")}, DNS: dns.Options{
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					t.Error("constructor/validation performed DNS I/O")
					return nil, errors.New("unused dialer")
				},
			},
		},
		Credentials: kerberos.Options{Keytab: filepath.Join(t.TempDir(), "missing.keytab"), Principal: "mailer@EXAMPLE.TEST", Realm: "EXAMPLE.TEST"},
		Protection:  "gss_seal",
	}
}

func TestADConstructorOwnsOneNoIOComposition(t *testing.T) {
	options := adOptions(t)
	owner, err := NewAD(options)
	if err != nil {
		t.Fatal(err)
	}
	inventory := owner.DiscoveryInventory()
	if inventory.Closed || inventory.LDAP.Discovered || inventory.Kerberos.Discovered ||
		inventory.Domain != "example.test" || len(inventory.LDAP.Candidates)+len(inventory.Kerberos.Candidates) != 0 {
		t.Fatal("snapshot performed lazy discovery or manufactured DNS candidates", inventory)
	}
	dnsClient, err := owner.DNS()
	if err != nil || dnsClient.Snapshot().ActiveOperations != 0 || dnsClient.Snapshot().Closed || owner.Credentials() != owner.options.Credentials {
		t.Fatal("unexpected ownership", err)
	}
	if err := owner.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !owner.DiscoveryInventory().Closed {
		t.Fatal("final inventory not available after Close")
	}
	if !dnsClient.Snapshot().Closed {
		t.Fatal("owned DNS not closed")
	}
	if _, err := owner.Credentials().Acquire(t.Context()); !errors.Is(err, kerberos.ErrClosed) {
		t.Fatal(err)
	}
	if _, err := owner.options.Locator.Locate(t.Context(), discovery.Request{}); !errors.Is(err, discovery.ErrClosed) {
		t.Fatal(err)
	}
	if _, err := owner.Search(t.Context(), nil); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	if _, err := owner.Users().FindBySAM(t.Context(), "alice"); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	if _, err := owner.Groups().FindBySAM(t.Context(), "admins"); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	if _, err := owner.Refresh(t.Context()); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	var missing context.Context
	if _, err := owner.Refresh(missing); err == nil {
		t.Fatal("nil refresh context accepted")
	}
}

func TestADConstructorRejectsCompetingPathsAndRollsBack(t *testing.T) {
	for _, edit := range []func(*ADOptions){
		func(options *ADOptions) { options.Discovery.Domain = "other.test" },
		func(options *ADOptions) { options.Discovery.DNSServers = []string{"192.0.2.1:53"} },
		func(options *ADOptions) { options.Discovery.Resolver = &refusingResolver{} },
		func(options *ADOptions) { options.Discovery.CacheMaxEntries = -1 },
		func(options *ADOptions) { options.Discovery.CacheMaxBytes = 1 },
		func(options *ADOptions) { options.Credentials.Keytab = "relative" },
		func(options *ADOptions) { options.Credentials.Principal = "mailer@OTHER.TEST" },
		func(options *ADOptions) { options.Credentials.KDCProvider = kerberos.KDCProviderFunc(nil) },
		func(options *ADOptions) { options.Credentials.DialContext = (&net.Dialer{}).DialContext },
		func(options *ADOptions) { options.BaseDN = "invalid" },
		func(options *ADOptions) { options.Protection = "tls" },
		func(options *ADOptions) {
			options.DNSSummary = func(dns.SummaryEvent) {}
			options.DNS.DNS.Summary = options.DNSSummary
		},
	} {
		options := adOptions(t)
		edit(&options)
		if owner, err := NewAD(options); owner != nil || err == nil {
			t.Fatal("invalid composition accepted")
		}
	}
}

func TestADConstructorDiscoversBootstrapAndDefaultsRealmWithoutIO(t *testing.T) {
	options := adOptions(t)
	options.Discovery.CacheMaxEntries, options.Discovery.CacheMaxBytes = 16, 4096
	options.DNS.Bootstrap = nil
	options.Credentials.Principal, options.Credentials.Realm = "", ""
	owner, err := NewAD(options)
	if err != nil {
		t.Fatal(err)
	}

	if owner.options.Realm != "EXAMPLE.TEST" {
		t.Fatal("omitted credential realm did not use AD DNS domain", owner.options.Realm)
	}
	if err := owner.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestADPasswordConstructorDefaultsRealmWithoutIO(t *testing.T) {
	options := adOptions(t)
	options.Credentials = kerberos.Options{Source: kerberos.SourcePassword, Principal: "alice", Password: "synthetic password"}
	owner, err := NewAD(options)
	if err != nil {
		t.Fatal(err)
	}
	if owner.options.Realm != "EXAMPLE.TEST" || owner.Credentials() != owner.options.Credentials {
		t.Fatal("password credentials were not composed with the LDAP binder")
	}
	if err := owner.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Credentials().Acquire(t.Context()); !errors.Is(err, kerberos.ErrClosed) {
		t.Fatal("owned password credentials not closed", err)
	}
}

func TestRawSearchValidationAndBorrowedOwners(t *testing.T) {
	options, resolver := borrowedOptions(t)
	owner, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.DNS(); err == nil {
		t.Fatal("legacy DNS path silently switched")
	}
	var nilControl *ldap.ControlManageDsaIT
	for _, request := range []*ldap.SearchRequest{nil, {Controls: []ldap.Control{nil}}, {Controls: []ldap.Control{nilControl}}, {Controls: []ldap.Control{ldap.NewControlPaging(1)}}} {
		if rows, err := owner.Search(t.Context(), request); rows != nil || err == nil || resolver.calls.Load() != 0 {
			t.Fatal("invalid request performed discovery", rows, err)
		}
	}
	if rows, err := owner.Search(t.Context(), &ldap.SearchRequest{}); rows != nil || !errors.Is(err, resolver.cause) {
		t.Fatal("outage became empty search success", rows, err)
	}
	if err := owner.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Credentials().Acquire(t.Context()); errors.Is(err, kerberos.ErrClosed) {
		t.Fatal("borrowed credentials closed", err)
	}
}
