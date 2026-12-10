package adtest_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adtest"
	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

func TestServerEndToEndRootDSEControlsReferralsAndDelay(t *testing.T) {
	t.Parallel()

	var delay time.Duration
	var returnReferral bool
	srv := adtest.New(t, adtest.Options{
		DNSNames: []string{"dc01.example.test"},
		SearchHandler: func(_ context.Context, q adtest.SearchQuery) adtest.SearchReply {
			if q.BaseDN == "" && q.Scope == adldap.ScopeBaseObject {
				return adtest.SearchReply{
					Entries: []adldap.Entry{adtest.NewEntry("", map[string][]string{
						schema.RootDSEDefaultNamingContext: {"DC=example,DC=test"},
						schema.RootDSEDNSHostName:          {"dc01.example.test"},
					})},
				}
			}
			if returnReferral {
				return adtest.SearchReply{
					Referrals: []string{"ldap://other.example.test/DC=other,DC=test"},
				}
			}
			return adtest.SearchReply{
				Delay: delay,
				Entries: []adldap.Entry{adtest.NewEntry("CN=Alice,DC=example,DC=test", map[string][]string{
					schema.AttrSAMAccountName: {"alice"},
					"mail":                    {"alice@example.test"},
				})},
			}
		},
	})

	client, err := adldap.New(adldap.Options{
		Endpoint: "ldaps://dc01.example.test:636",
		Trust:    srv.Trust(),
		Binder:   adtest.NewBinder("EXAMPLE.TEST"),
		Dialer:   srv,
	})
	if err != nil {
		t.Fatalf("adldap.New: %v", err)
	}
	defer func() { _ = client.Close(t.Context()) }()

	// RootDSE via go-ldap-free directory.ReadRootDSEQuery.
	meta, err := directory.ReadRootDSEQuery(t.Context(), client)
	if err != nil || meta.DefaultNamingContext != "DC=example,DC=test" || meta.DNSHostName != "dc01.example.test" {
		t.Fatalf("ReadRootDSEQuery = (%+v, %v)", meta, err)
	}

	// Custom search with ShowDeleted control inspected on server.
	rows, err := client.Query(t.Context(), adldap.SearchRequest{
		BaseDN:     "DC=example,DC=test",
		Scope:      adldap.ScopeWholeSubtree,
		Filter:     "(sAMAccountName=alice)",
		Attributes: []string{schema.AttrSAMAccountName, "mail"},
		Controls:   []adldap.SearchControl{adldap.ShowDeletedControl()},
	})
	if err != nil || len(rows) != 1 || rows[0].DN != "CN=Alice,DC=example,DC=test" {
		t.Fatalf("Query = (%+v, %v)", rows, err)
	}

	reqs := srv.Requests()
	if len(reqs) != 2 || reqs[1].Filter != "(sAMAccountName=alice)" {
		t.Fatalf("recorded requests = %+v", reqs)
	}
	foundShowDeleted := false
	for _, c := range reqs[1].Controls {
		if c.OID == adldap.ControlOIDShowDeleted && c.Criticality {
			foundShowDeleted = true
		}
	}
	if !foundShowDeleted {
		t.Fatalf("ShowDeleted control not observed on server: %+v", reqs[1].Controls)
	}
	if srv.BindCount() < 1 || srv.ConnectionCount() < 1 {
		t.Fatalf("expected bind/conn counts >= 1, got bind=%d conn=%d", srv.BindCount(), srv.ConnectionCount())
	}

	// Referral rejection.
	returnReferral = true
	if _, err := client.Query(t.Context(), adldap.SearchRequest{
		BaseDN: "DC=example,DC=test",
		Scope:  adldap.ScopeWholeSubtree,
		Filter: "(objectClass=*)",
	}); !errors.Is(err, adldap.ErrReferralRejected) {
		t.Fatalf("referral err = %v, want ErrReferralRejected", err)
	}
	returnReferral = false

	// TCP Listen() works too.
	addr := srv.Listen()
	if addr == "" || len(srv.CACertPEM()) == 0 {
		t.Fatalf("unexpected Listen/CACertPEM: addr=%q pemLen=%d", addr, len(srv.CACertPEM()))
	}
}
