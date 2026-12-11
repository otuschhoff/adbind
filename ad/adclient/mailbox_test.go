package adclient_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/adtest"
	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/kerberos"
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

	// DiagnoseDNS ignores non-DNS errors even on non-NewAD clients.
	if err := client.DiagnoseDNS(t.Context(), errors.New("unrelated failure")); err != nil {
		t.Fatalf("DiagnoseDNS(unrelated) = %v, want nil", err)
	}
	if err := client.DiagnoseDNS(t.Context(), &addns.ResolutionError{}); err == nil {
		t.Fatal("expected DiagnoseDNS(ResolutionError) to fail on non-NewAD client")
	}
	var nilClient *adclient.Client
	if err := nilClient.DiagnoseDNS(t.Context(), &addns.ResolutionError{}); err == nil {
		t.Fatal("expected DiagnoseDNS(ResolutionError) to fail on nil client")
	}
}

func TestADClientDiagnoseDNS(t *testing.T) {
	t.Parallel()

	var diagCalls int
	owner, err := adclient.NewAD(adclient.ADOptions{
		DNS: addns.Options{
			Domain:             "example.test",
			RecursionProbeZone: "external.test",
			Bootstrap:          []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")},
			BootstrapMethods:   []addns.BootstrapMethod{addns.BootstrapExplicit},
			Diagnostics: addns.DiagnosticOptions{
				Enabled: true,
				Observe: func(addns.DiagnosticResult) {
					diagCalls++
				},
			},
			DNS: dns.Options{
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					return nil, errors.New("simulated unreachable DNS")
				},
			},
		},
		Credentials: kerberos.Options{
			Keytab:    filepath.Join(t.TempDir(), "missing.keytab"),
			Principal: "mailer@EXAMPLE.TEST",
			Realm:     "EXAMPLE.TEST",
		},
		Protection: "gss_seal",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(t.Context()) }()

	// Non-DNS error is a no-op.
	if err := owner.DiagnoseDNS(t.Context(), errors.New("unrelated")); err != nil {
		t.Fatalf("DiagnoseDNS(unrelated) = %v, want nil", err)
	}
	if diagCalls != 0 {
		t.Fatalf("expected 0 Diagnose calls for non-DNS error, got %d", diagCalls)
	}

	// Wrapped *addns.ResolutionError delegates to owned addns.Client.Diagnose.
	wrapped := fmt.Errorf("lookup failed: %w", &addns.ResolutionError{})
	var nilCtx context.Context
	if err := owner.DiagnoseDNS(nilCtx, wrapped); err == nil {
		t.Fatal("expected DiagnoseDNS with nil context to fail")
	}
	if err := owner.DiagnoseDNS(t.Context(), wrapped); err != nil {
		t.Fatalf("DiagnoseDNS(wrapped) = %v", err)
	}
	if diagCalls != 1 {
		t.Fatalf("expected 1 Diagnose call, got %d", diagCalls)
	}
}
