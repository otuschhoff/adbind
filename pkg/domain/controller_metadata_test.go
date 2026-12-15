package domain

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/ldap/v3"
)

func TestNativeMetadataUsesProtectedRequestScopedFacts(t *testing.T) {
	for _, mode := range []string{"native", "mixed", "missing-capability", "wrong-owner", "wrong-dn", "invalid-mode", "missing-mode", "wrong-class", "denied", "duplicate"} {
		t.Run(mode, func(t *testing.T) {
			const base = "DC=testdomain,DC=local"
			fixture := ldaptest.Start(nil, t, "dc.testdomain.local", func(packet *ber.Packet) []byte {
				if packet.Children[1].Tag == ldap.ApplicationBindRequest {
					return ldaptest.Result(packet, ldap.ApplicationBindResponse, 0)
				}
				if mode == "denied" {
					return ldaptest.Result(packet, ldap.ApplicationSearchResultDone, ldap.LDAPResultInsufficientAccessRights)
				}
				dn, ok := packet.Children[1].Children[0].Value.(string)
				if !ok {
					t.Error("metadata search has a non-string base DN")
					return nil
				}
				attrs := map[string][]string{
					"defaultNamingContext": {base}, "rootDomainNamingContext": {base},
					"supportedCapabilities": {"1.2.840.113556.1.4.800"}, "dnsHostName": {"dc.testdomain.local"},
					"serverName": {"CN=dc,CN=Servers,CN=Fixture-Site,CN=Sites,CN=Configuration," + base},
				}
				if mode == "wrong-owner" {
					attrs["defaultNamingContext"] = []string{"DC=other,DC=local"}
				}
				if mode == "missing-capability" {
					delete(attrs, "supportedCapabilities")
				}
				if dn != "" {
					attrs = map[string][]string{
						"objectClass": {"domainDNS"}, "nTMixedDomain": {"0"},
						"objectGUID": {strings.Repeat("g", 16)},
					}
					switch mode {
					case "mixed":
						attrs["nTMixedDomain"] = []string{"1"}
					case "invalid-mode":
						attrs["nTMixedDomain"] = []string{"2"}
					case "missing-mode":
						delete(attrs, "nTMixedDomain")
					case "wrong-class":
						attrs["objectClass"] = []string{"container"}
					}
				}
				entry := ldap.NewEntry(dn, attrs)
				if mode == "wrong-dn" {
					entry.DN = "DC=foreign,DC=local"
				}
				if mode == "duplicate" {
					return ldaptest.Search(packet, entry, entry)
				}
				return ldaptest.Search(packet, entry)
			})
			client, err := ldapclient.NewADClientContext(t.Context(), nil, ldapclient.Config{
				Server: fixture.URL, Trust: fixture.Trust, Dialer: fixture, BaseDN: base,
				Isolated: true, AllowAnonymousRootBind: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			d, err := newFailoverDomain()
			if err != nil {
				t.Fatal(err)
			}
			defer closeDomainFixture(t, d)
			d.dcClients["dc.testdomain.local"] = client
			d.router.SeedProtectedLDAP(dcrouter.DC{FQDN: "dc.testdomain.local", IPs: []netip.Addr{netip.MustParseAddr("192.0.2.10")}})
			good := mode == "native" || mode == "mixed"
			properties, err := d.WithContext(t.Context()).GetQueryDomainProperties()
			if (err == nil) != good || good && (!properties.ActiveDirectory || properties.NativeMode != (mode == "native")) {
				t.Fatal("domain flags were fabricated or provider errors hidden", properties, err)
			}
			if good {
				info, err := d.WithContext(t.Context()).GetQueryController()
				if err != nil || info.Hostname != "dc.testdomain.local" || info.Domain != "testdomain.local" ||
					info.Forest != "testdomain.local" || info.ServerSite != "Fixture-Site" || info.Address.String() != "192.0.2.10" {
					t.Fatal("protected controller facts lost ownership", info, err)
				}
				cancelled, cancel := context.WithCancel(t.Context())
				cancel()
				if _, err := d.WithContext(cancelled).GetQueryController(); !errors.Is(err, context.Canceled) {
					t.Fatal("metadata ignored request cancellation", err)
				}
			}
			if fixture.PlainOperations.Load() != 0 {
				t.Fatal("native metadata escaped protected LDAP")
			}
		})
	}
}

func TestNativeMetadataStrictDNSAndSiteDNs(t *testing.T) {
	for _, raw := range []string{"", "CN=example,DC=test", "DC=example+CN=other,DC=test", "malformed"} {
		if _, err := queryDNSFromDN(raw); err == nil {
			t.Fatal("invalid forest naming context accepted", raw)
		}
	}
	for _, raw := range []string{"", "CN=dc,CN=Servers", "CN=dc,CN=Other,CN=Site,CN=Sites", "CN=dc,CN=Servers,CN=Site,CN=Other"} {
		if _, err := queryServerSite(raw); err == nil {
			t.Fatal("invalid server site DN accepted", raw)
		}
	}
}
