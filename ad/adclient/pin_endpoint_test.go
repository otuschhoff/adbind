package adclient_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/adtest"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

func TestPinEndpointVerification(t *testing.T) {
	t.Parallel()

	srv := adtest.New(t, adtest.Options{
		DNSNames: []string{"dc01.example.test"},
		StartTLS: true,
		RootDSE: ptrEntry(adtest.NewEntry("", map[string][]string{
			schema.RootDSEDefaultNamingContext:       {"DC=example,DC=test"},
			schema.RootDSEConfigurationNamingContext: {"CN=Configuration,DC=example,DC=test"},
			schema.RootDSEDNSHostName:                {"dc01.example.test"},
		})),
	})

	validity, cancel := context.WithCancel(t.Context())
	defer cancel()
	auth, err := adtest.NewAuthenticator(validity, "alice@EXAMPLE.TEST", "EXAMPLE.TEST")
	if err != nil {
		t.Fatal(err)
	}

	ep := adclient.Endpoint{
		Hostname:  "dc01.example.test",
		Port:      389,
		Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
	}
	baseClient, err := adclient.New(adclient.Options{
		Endpoint:       &ep,
		Authentication: auth,
		Realm:          "EXAMPLE.TEST",
		BaseDN:         "DC=example,DC=test",
		Trust:          srv.Trust(),
		Protection:     "tls",
		DialContext:    srv.DialContext,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = baseClient.Close(t.Context()) }()

	// Successful verified pin with EnableMutations.
	pinned, meta, err := baseClient.PinEndpoint(t.Context(), ep, auth, adclient.PinEndpointOptions{
		EnableMutations: true,
		ExpectedBaseDN:  "DC=example,DC=test",
	})
	if err != nil {
		t.Fatalf("PinEndpoint valid: %v", err)
	}
	defer func() { _ = pinned.Close(t.Context()) }()
	if meta.DNSHostName != "dc01.example.test" || meta.DefaultNamingContext != "DC=example,DC=test" {
		t.Fatalf("unexpected verified RootDSE: %+v", meta)
	}
	if pinned.DirectoryMutator() == nil {
		t.Fatal("DirectoryMutator returned nil")
	}

	// Wrong expected BaseDN fails verification and closes the pinned client.
	if _, _, err := baseClient.PinEndpoint(t.Context(), ep, auth, adclient.PinEndpointOptions{
		ExpectedBaseDN: "DC=other,DC=test",
	}); !errors.Is(err, adclient.ErrIdentityMismatch) {
		t.Fatalf("wrong BaseDN err = %v, want ErrIdentityMismatch", err)
	}
}

func ptrEntry(e adldap.Entry) *adldap.Entry { return &e }
