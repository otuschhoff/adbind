package adclient_test

import (
	"context"
	"net"
	"testing"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/adtest"
	"github.com/otuschhoff/adbind/ad/discovery"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

type staticMailboxResolver struct {
	host string
	port uint16
	ip   string
}

func (r staticMailboxResolver) LookupHost(_ context.Context, _ string) ([]string, error) {
	return []string{r.ip}, nil
}

func (r staticMailboxResolver) LookupSRV(_ context.Context, _ string) (string, []*net.SRV, error) {
	return "", []*net.SRV{{Target: r.host + ".", Port: r.port, Priority: 0, Weight: 100}}, nil
}

func TestADClientLookupCanonicalMailboxOrdinaryAndRaced(t *testing.T) {
	t.Parallel()

	srv := adtest.New(t, adtest.Options{
		DNSNames: []string{"dc01.example.test"},
		StartTLS: true,
		SearchHandler: func(_ context.Context, q adtest.SearchQuery) adtest.SearchReply {
			if q.BaseDN == "" && q.Scope == adldap.ScopeBaseObject {
				return adtest.SearchReply{
					Entries: []adldap.Entry{adtest.NewEntry("", map[string][]string{
						schema.RootDSEDefaultNamingContext: {"DC=example,DC=test"},
						schema.RootDSEDNSHostName:          {"dc01.example.test"},
					})},
				}
			}
			return adtest.SearchReply{
				Entries: []adldap.Entry{adtest.NewEntry("CN=Alice,DC=example,DC=test", map[string][]string{
					"mail":                 {"alice@example.test"},
					"proxyAddresses":       {"SMTP:alice@example.test"},
					schema.AttrObjectClass: {"top", "user"},
				})},
			}
		},
	})

	locator, err := discovery.New(discovery.Options{
		Domain:   "example.test",
		Resolver: staticMailboxResolver{host: "dc01.example.test", port: 389, ip: "127.0.0.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = locator.Close(t.Context()) }()

	auth, err := adtest.NewAuthenticator(t.Context(), "alice@EXAMPLE.TEST", "EXAMPLE.TEST")
	if err != nil {
		t.Fatal(err)
	}
	client, err := adclient.New(adclient.Options{
		Locator:        locator,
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
	defer func() { _ = client.Close(t.Context()) }()

	// Ordinary lookup (raceCandidates == 0).
	ordinary, err := client.LookupCanonicalMailbox(t.Context(), "alice@EXAMPLE.TEST", "EXAMPLE.TEST", 0)
	if err != nil || ordinary.Address != "alice@example.test" || ordinary.IsComputer {
		t.Fatalf("ordinary LookupCanonicalMailbox = (%+v, %v)", ordinary, err)
	}

	// Raced lookup (raceCandidates == 2).
	raced, err := client.LookupCanonicalMailbox(t.Context(), "alice@EXAMPLE.TEST", "EXAMPLE.TEST", 2)
	if err != nil || raced.Address != "alice@example.test" || raced.IsComputer {
		t.Fatalf("raced LookupCanonicalMailbox = (%+v, %v)", raced, err)
	}

	// Negative raceCandidates rejected.
	if _, err := client.LookupCanonicalMailbox(t.Context(), "alice@EXAMPLE.TEST", "EXAMPLE.TEST", -1); err == nil {
		t.Fatal("expected error for negative raceCandidates")
	}

	// LookupHost on non-NewAD client returns explicit error.
	if _, err := client.LookupHost(t.Context(), "dc01.example.test"); err == nil {
		t.Fatal("expected LookupHost to fail on non-NewAD client")
	}
}
