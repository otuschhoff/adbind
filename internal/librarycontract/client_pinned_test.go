package librarycontract

import (
	"net/netip"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/ldap/v3"
)

func TestSDKPinnedCredentialOwnerUsesExactProtectedEndpoint(t *testing.T) {
	t.Parallel()
	for _, protection := range []string{"tls", "gss_seal"} {
		t.Run(protection, func(t *testing.T) {
			options, _ := combinedFixture(t)
			options.Protection = protection
			options.ReadProfile = adclient.ReadProfile{
				PageSize: 1, MaxEntries: 2000, MaxAttributes: 200,
				MaxValues: 10000, OperationTimeout: 30 * time.Second,
			}
			parent, err := adclient.NewKeytab(options)
			if err != nil {
				t.Fatal(err)
			}
			cleanupCombined(t, parent.Close)
			resolver, ok := options.Discovery.Resolver.(combinedResolver)
			if !ok {
				t.Fatal("unexpected fixture resolver")
			}
			client, err := parent.Pin(adclient.PinOptions{Endpoint: adclient.Endpoint{
				Hostname: resolver.hostname(), Port: resolver.ldapPort, Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
			}})
			if err != nil {
				t.Fatal(err)
			}
			cleanupCombined(t, client.Close)
			if client.ReadProfile() != parent.ReadProfile() || client.ReadProfile().OperationTimeout != 30*time.Second ||
				client.ReadProfile().MaxEntries != 2000 || client.ReadProfile().MaxAttributes != 200 {
				t.Fatal("owned constructor or pinned borrower dropped the selected read profile")
			}
			if client.Credentials() != parent.Credentials() {
				t.Fatal("pin synthesized or broadened credential ownership")
			}
			root := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 2, 0, false,
				"(objectClass=*)", []string{"defaultNamingContext"}, nil)
			for range 2 {
				rows, receipt, err := client.SearchWithProvenance(t.Context(), root, adclient.SearchOptions{})
				if err != nil || len(rows) != 1 || receipt.Source != adclient.EndpointExplicit ||
					receipt.Endpoint.Hostname != resolver.hostname() || receipt.Endpoint.Port != resolver.ldapPort ||
					receipt.ConnectionID != 1 || parent.DiscoveryInventory().LDAP.Discovered {
					t.Fatal("SDK credential pin lost endpoint or entered LDAP discovery", rows, receipt, err)
				}
				if base, err := directory.SingleValue(&rows[0], "defaultNamingContext"); err != nil || base != "DC=example,DC=test" {
					t.Fatal("protected RootDSE metadata lost", base, err)
				}
			}
		})
	}
}
