package adtest_test

import (
	"context"
	"net"
	"testing"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/adtest"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/discovery"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	ldapwire "github.com/otuschhoff/ldap/v3"
)

type staticStartTLSResolver struct {
	host string
	port uint16
	ip   string
}

func (r staticStartTLSResolver) LookupHost(_ context.Context, _ string) ([]string, error) {
	return []string{r.ip}, nil
}

func (r staticStartTLSResolver) LookupSRV(_ context.Context, _ string) (string, []*net.SRV, error) {
	return "", []*net.SRV{{Target: r.host + ".", Port: r.port, Priority: 0, Weight: 100}}, nil
}

func TestServerStartTLSEndToEndWithADClientDiscoveryAndRace(t *testing.T) {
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
				Entries: []adldap.Entry{adtest.NewEntry("CN=Bob,DC=example,DC=test", map[string][]string{
					schema.AttrSAMAccountName: {"bob"},
					"mail":                    {"bob@example.test"},
				})},
			}
		},
	})

	locator, err := discovery.New(discovery.Options{
		Domain:   "example.test",
		Resolver: staticStartTLSResolver{host: "dc01.example.test", port: 389, ip: "127.0.0.1"},
	})
	if err != nil {
		t.Fatalf("discovery.New: %v", err)
	}
	defer func() { _ = locator.Close(t.Context()) }()

	auth, err := adtest.NewAuthenticator(t.Context(), "alice@EXAMPLE.TEST", "EXAMPLE.TEST")
	if err != nil {
		t.Fatalf("adtest.NewAuthenticator: %v", err)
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
		t.Fatalf("adclient.New: %v", err)
	}
	defer func() { _ = client.Close(t.Context()) }()

	// Direct discovered read over StartTLS.
	entries, err := client.Search(t.Context(), ldapwire.NewSearchRequest(
		"DC=example,DC=test",
		ldapwire.ScopeWholeSubtree,
		ldapwire.NeverDerefAliases,
		0, 0, false,
		"(sAMAccountName=bob)",
		[]string{schema.AttrSAMAccountName, "mail"},
		nil,
	))
	if err != nil || len(entries) != 1 || entries[0].DN != "CN=Bob,DC=example,DC=test" {
		t.Fatalf("discovered StartTLS Search = (%+v, %v)", entries, err)
	}

	// Single-use race lane over StartTLS.
	var racedEntries []adldap.Entry
	err = client.WithSingleUseRace(t.Context(), adclient.RaceOptions{}, func(ctx context.Context, racer *adclient.RaceClient) error {
		var raceErr error
		racedEntries, raceErr = racer.Search(ctx, ldapwire.NewSearchRequest(
			"DC=example,DC=test",
			ldapwire.ScopeWholeSubtree,
			ldapwire.NeverDerefAliases,
			0, 0, false,
			"(sAMAccountName=bob)",
			[]string{schema.AttrSAMAccountName},
			nil,
		))
		return raceErr
	})
	if err != nil || len(racedEntries) != 1 || racedEntries[0].DN != "CN=Bob,DC=example,DC=test" {
		t.Fatalf("WithSingleUseRace over StartTLS = (%+v, %v)", racedEntries, err)
	}

	// RootDSE via adldap directly over ldap:// + StartTLS.
	direct, err := adldap.New(adldap.Options{
		Endpoint: "ldap://dc01.example.test:389",
		Trust:    srv.Trust(),
		Binder:   adtest.NewBinder("EXAMPLE.TEST"),
		Dialer:   srv,
	})
	if err != nil {
		t.Fatalf("adldap.New StartTLS: %v", err)
	}
	defer func() { _ = direct.Close(t.Context()) }()
	meta, err := directory.ReadRootDSEQuery(t.Context(), direct)
	if err != nil || meta.DNSHostName != "dc01.example.test" {
		t.Fatalf("ReadRootDSEQuery over StartTLS = (%+v, %v)", meta, err)
	}
}

func TestServerStartTLSRejectsPreStartTLSAndDuplicateStartTLS(t *testing.T) {
	t.Parallel()

	srv := adtest.New(t, adtest.Options{
		DNSNames: []string{"dc01.example.test"},
		StartTLS: true,
	})

	// 1. Pre-StartTLS Search must be rejected with LDAPResultConfidentialityRequired.
	raw1, err := srv.DialContext(t.Context(), "tcp", "127.0.0.1:389")
	if err != nil {
		t.Fatalf("dial 1: %v", err)
	}
	c1 := ldapwire.NewConn(raw1, false)
	c1.Start()
	defer func() { _ = c1.Close() }()
	_, searchErr := c1.Search(ldapwire.NewSearchRequest("", ldapwire.ScopeBaseObject, ldapwire.NeverDerefAliases, 0, 0, false, "(objectClass=*)", nil, nil))
	if !ldapwire.IsErrorWithCode(searchErr, ldapwire.LDAPResultConfidentialityRequired) {
		t.Fatalf("expected ConfidentialityRequired for pre-StartTLS search, got %v", searchErr)
	}

	// 2. Pre-StartTLS Bind must be rejected with LDAPResultConfidentialityRequired.
	raw2, err := srv.DialContext(t.Context(), "tcp", "127.0.0.1:389")
	if err != nil {
		t.Fatalf("dial 2: %v", err)
	}
	c2 := ldapwire.NewConn(raw2, false)
	c2.Start()
	defer func() { _ = c2.Close() }()
	bindErr := c2.UnauthenticatedBind("")
	if !ldapwire.IsErrorWithCode(bindErr, ldapwire.LDAPResultConfidentialityRequired) {
		t.Fatalf("expected ConfidentialityRequired for pre-StartTLS bind, got %v", bindErr)
	}

	// 3. Duplicate StartTLS on an already-upgraded connection must be rejected.
	raw3, err := srv.DialContext(t.Context(), "tcp", "127.0.0.1:389")
	if err != nil {
		t.Fatalf("dial 3: %v", err)
	}
	c3 := ldapwire.NewConn(raw3, false)
	c3.Start()
	defer func() { _ = c3.Close() }()
	tlsCfg, err := srv.Trust().TLSConfig("dc01.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if startErr := c3.StartTLS(tlsCfg); startErr != nil {
		t.Fatalf("first StartTLS failed: %v", startErr)
	}
	_, dupErr := c3.Extended(ldapwire.NewExtendedRequest("1.3.6.1.4.1.1466.20037", nil))
	if !ldapwire.IsErrorWithCode(dupErr, ldapwire.LDAPResultOperationsError) {
		t.Fatalf("expected OperationsError for duplicate StartTLS, got %v", dupErr)
	}
}
