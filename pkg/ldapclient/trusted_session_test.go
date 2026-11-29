package ldapclient

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/dns"
)

func TestTrustedSessionMetadataOwnership(t *testing.T) {
	contractHostTrust(t)
	parent := contractReadClient(t, func(packet *ber.Packet) []byte { return contractReadResponse(t, packet) })
	for _, sites := range []bool{false, true} {
		for _, scenario := range []string{"success", "busy", "empty", "cancel", "pre-cancel", "closed", "second-search"} {
			if !sites && scenario == "second-search" {
				continue
			}
			name := "guid"
			if sites {
				name = "sites"
			}
			t.Run(name+"/"+scenario, func(t *testing.T) {
				var calls atomic.Int32
				entered := make(chan struct{}, 1)
				owned := contractReadClient(t, func(packet *ber.Packet) []byte {
					call := calls.Add(1)
					switch scenario {
					case "busy":
						return ldaptest.Result(packet, ldap.ApplicationSearchResultDone, ldap.LDAPResultBusy)
					case "empty":
						return ldaptest.Search(packet)
					case "cancel":
						entered <- struct{}{}
						return nil
					case "second-search":
						if call == 2 {
							return ldaptest.Result(packet, ldap.ApplicationSearchResultDone, ldap.LDAPResultBusy)
						}
					}
					return contractReadResponse(t, packet)
				})
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if scenario == "pre-cancel" {
					cancel()
				}
				if scenario == "closed" {
					owned.Close()
				}
				searcher := newPersistentSearcher(owned.conn, owned.serverHost, false, nil, owned.cacheWriter)
				searcher.ctx = ctx
				session := &trustedDomainSession{searcher: searcher, baseDN: contractBaseDN}
				done := make(chan error, 1)
				go func() {
					if sites {
						values, err := session.sites()
						if err != nil && values != nil {
							t.Error("failed sites read returned partial output")
						}
						if scenario == "success" && (len(values) != 1 || values[0] != "Fixture-Site") {
							t.Errorf("trusted sites = %v", values)
						}
						done <- err
						return
					}
					value, err := session.domainGUID()
					if err != nil && value != "" {
						t.Error("failed GUID read returned a value")
					}
					if scenario == "success" && value != "00000000-0000-0000-0000-000000000000" {
						t.Errorf("trusted GUID = %q", value)
					}
					done <- err
				}()
				if scenario == "cancel" {
					select {
					case <-entered:
					case <-time.After(time.Second):
						t.Fatal("trusted read did not reach transport")
					}
					cancel()
				}
				var err error
				select {
				case err = <-done:
				case <-time.After(time.Second):
					t.Fatal("trusted read failed to drain")
				}
				switch scenario {
				case "success":
					if err != nil {
						t.Fatal(err)
					}
				case "cancel", "pre-cancel":
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("trusted cancellation lost: %v", err)
					}
				case "busy", "second-search":
					if !ldap.IsErrorWithCode(err, ldap.LDAPResultBusy) {
						t.Fatalf("trusted search cause lost: %v", err)
					}
				default:
					if err == nil {
						t.Fatal("invalid trusted read succeeded")
					}
				}
				if !owned.conn.IsClosing() || (scenario == "pre-cancel" && calls.Load() != 0) {
					t.Fatal("trusted read retained ownership or ignored cancellation")
				}
				if _, err := parent.WithContext(t.Context()).Search(contractRequest()); err != nil || parent.conn.IsClosing() {
					t.Fatalf("trusted cleanup closed parent session: %v", err)
				}
			})
		}
	}
}

func TestTrustedSessionRoutingCancellationAndTransport(t *testing.T) {
	contractHostTrust(t)
	domain := "phase9-trusted.invalid"
	dcrouter.GetDomainRouter(domain).SeedProtectedLDAP(dcrouter.DC{FQDN: "dc.phase9-trusted.invalid"})
	cause := errors.New("trusted transport unavailable")
	var dials atomic.Int32
	client := &ADClient{
		dnsDomain: "joined.invalid", kerberosKeytab: "unused", kerberosPrincipal: "MACHINE$@JOINED.INVALID",
		dialer: dialFunc(func(_ context.Context, network, address string) (net.Conn, error) {
			dials.Add(1)
			if network != "tcp" || address != "dc.phase9-trusted.invalid:389" {
				t.Errorf("trusted endpoint = %q %q", network, address)
			}
			return nil, cause
		}),
	}
	if dc, err := client.waitForTrustedLDAPDC(" PHASE9-TRUSTED.INVALID. "); err != nil || dc.FQDN != "dc.phase9-trusted.invalid" {
		t.Fatalf("trusted routing = %+v %v", dc, err)
	}
	if session, err := client.openTrustedDomainSession(domain); session != nil || !errors.Is(err, cause) || dials.Load() != 1 {
		t.Fatalf("trusted dial cause/lifetime = %+v %v dials=%d", session, err, dials.Load())
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	client.ctx = ctx
	if dc, err := client.waitForTrustedLDAPDC(domain); dc.FQDN != "" || !errors.Is(err, context.Canceled) {
		t.Fatalf("cached route bypassed cancellation: %+v %v", dc, err)
	}
	if value, err := client.GetTrustedDomainGUID(domain); value != "" || !errors.Is(err, context.Canceled) {
		t.Fatalf("trusted GUID ignored cancellation: %q %v", value, err)
	}
	if values, err := client.GetTrustedDomainSites(domain); values != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("trusted sites ignored cancellation: %v %v", values, err)
	}
	if dials.Load() != 1 {
		t.Fatal("cancelled trusted session dialed")
	}
	for _, target := range []string{"", " "} {
		if session, err := client.openTrustedDomainSession(target); session != nil || err == nil {
			t.Fatal("empty trusted domain accepted")
		}
	}
}

func TestTrustedSessionMissingRouteDeadline(t *testing.T) {
	if dns.IsResolverInitialized() {
		t.Fatal("offline trusted-wait fixture must not use a host DNS resolver")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	client := &ADClient{ctx: ctx}
	dc, err := client.waitForTrustedLDAPDC("phase9-no-route.invalid")
	if dc.FQDN != "" || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("trusted wait lost deadline or invented a DC: %+v %v", dc, err)
	}
}
