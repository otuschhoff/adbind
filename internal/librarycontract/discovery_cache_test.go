package librarycontract

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/addns"
	dnsdiscovery "github.com/otuschhoff/adbind/ad/discovery/addns"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/ldap/v3"
)

func TestSDKADCompositionDiscoveryCacheMeasuredWireWork(t *testing.T) {
	t.Parallel()
	for _, cached := range []bool{false, true} {
		name := "v0.5.0-style-cache-free-control"
		if cached {
			name = "NewAD"
		}
		t.Run(name, func(t *testing.T) {
			legacy, _ := combinedFixture(t)
			resolver, ok := legacy.Discovery.Resolver.(combinedResolver)
			if !ok {
				t.Fatalf("unexpected discovery fixture resolver %T", legacy.Discovery.Resolver)
			}
			var mu sync.Mutex
			questions := make(map[dnsmessage.Type]int)
			server := combinedDNSRepliesWithPolicy(t, func() combinedResolver { return resolver }, false, false,
				func(question dnsmessage.Question, _ *dnsmessage.Message) bool {
					mu.Lock()
					questions[question.Type]++
					mu.Unlock()
					return false
				})
			bootstrap := netip.MustParseAddrPort(server)
			var dials, attempts, summaries atomic.Int32
			var starts, ends atomic.Int32
			var dnsQuestions atomic.Int32
			hooks := observe.Hooks{Trace: func(_ context.Context, event observe.TraceEvent) {
				if event.Phase == observe.TraceStarted {
					starts.Add(1)
				} else {
					ends.Add(1)
					if event.Kind == observe.ExchangeTrace && event.Protocol == "dns" {
						attempts.Add(1)
					}
					if event.Operation == "dns_question" {
						dnsQuestions.Add(1)
					}
				}
			}}
			dnsOptions := addns.Options{
				Domain: "example.test", QualificationPolicy: addns.QualificationOptimistic, MinSpacing: time.Nanosecond,
				Bootstrap: []netip.AddrPort{bootstrap}, BootstrapMethods: []addns.BootstrapMethod{addns.BootstrapExplicit},
				DNS: dns.Options{
					Hooks:   hooks,
					Summary: func(dns.SummaryEvent) { summaries.Add(1) },
					DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
						if address != server && address != "127.0.0.1:53" {
							return nil, errors.New("unqualified fixture DNS route")
						}
						dials.Add(1)
						return (&net.Dialer{}).DialContext(ctx, network, server)
					},
				},
			}
			var owner *adclient.Client
			var err error
			if cached {
				// Leaf traces also forward to the parent exactly once.
				dnsOptions.DNS.Hooks = observe.Hooks{}
				owner, err = adclient.NewAD(adclient.ADOptions{
					DNS:         dnsOptions,
					Credentials: kerberos.Options{Keytab: legacy.Keytab, Principal: legacy.Principal, Realm: legacy.Realm},
					Trust:       legacy.Trust, Protection: "tls", Hooks: hooks,
				})
			} else {
				// Same synthetic AD DNS and credentials, but the original
				// cache-free borrowed adapter/discovery composition.
				dnsOwner, createErr := addns.New(dnsOptions)
				if createErr != nil {
					t.Fatal(createErr)
				}
				cleanupCombined(t, dnsOwner.Close)
				adapter, createErr := dnsdiscovery.New(dnsOwner)
				if createErr != nil {
					t.Fatal(createErr)
				}
				legacy.Discovery.Resolver, legacy.Hooks, legacy.Protection = adapter, hooks, "tls"
				owner, err = adclient.NewKeytab(legacy)
			}
			if err != nil {
				t.Fatal(err)
			}
			cleanupCombined(t, owner.Close)
			if dials.Load() != 0 || owner.DiscoveryInventory().LDAP.Discovered {
				t.Fatal("construction/inventory performed network work")
			}
			root := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 2, 0, false,
				"(objectClass=*)", []string{"defaultNamingContext"}, nil)
			if rows, err := owner.Search(t.Context(), root); err != nil || len(rows) != 1 {
				t.Fatal(rows, err)
			}
			rootCount := dials.Load()
			inventory := owner.DiscoveryInventory()
			for range 3 {
				user, err := owner.Users().FindBySAM(t.Context(), "primary")
				if err != nil {
					t.Fatal(err)
				}
				if mail, err := user.CanonicalMail(); err != nil || mail != "Primary@example.test" {
					t.Fatal(mail, err)
				}
			}
			afterReads := dials.Load()
			wantRoot, wantReads := int32(14), int32(23)
			if cached {
				wantRoot, wantReads = 9, 9
			}
			if rootCount != wantRoot || afterReads != wantReads {
				t.Fatal("measured exchange regression", rootCount, afterReads, "want", wantRoot, wantReads)
			}
			if cached && afterReads != rootCount || !cached && afterReads <= rootCount {
				t.Fatal("repeated authenticated reads did not exercise expected caching", rootCount, afterReads)
			}
			if cached && (owner.DiscoveryInventory().LDAP.Generation != inventory.LDAP.Generation ||
				owner.DiscoveryInventory().Kerberos.Generation != inventory.Kerberos.Generation) {
				t.Fatal("cache hits fabricated topology generations")
			}
			if cached {
				dnsOwner, err := owner.DNS()
				if err != nil {
					t.Fatal(err)
				}
				for range 2 {
					if _, err := dnsOwner.LookupHost(t.Context(), resolver.hostname()); err != nil {
						t.Fatal(err)
					}
				}
				if dials.Load() != afterReads+4 {
					t.Fatal("discovery caching leaked into direct application DNS API")
				}
			}
			directCount := dials.Load() - afterReads
			if cached {
				if _, err := owner.Refresh(t.Context()); err != nil {
					t.Fatal("explicit refresh failed", err)
				}
				refreshedCount := dials.Load()
				if refreshedCount <= afterReads+directCount {
					t.Fatal("explicit refresh reused old discovery")
				}
				if _, err := owner.Users().FindBySAM(t.Context(), "primary"); err != nil || dials.Load() != refreshedCount {
					t.Fatal("composed refresh invalidated its sibling role or failed to reuse fresh data", err)
				}
			}
			if err := owner.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			if starts.Load() != ends.Load() || dials.Load() != attempts.Load() || dials.Load() != summaries.Load() {
				t.Fatal("unpaired operations, duplicated forwarding or fictitious wire work",
					starts.Load(), ends.Load(), dials.Load(), attempts.Load(), summaries.Load())
			}
			mu.Lock()
			defer mu.Unlock()
			t.Logf("synthetic DNS exchanges: first RootDSE=%d; after three canonical-user reads=%d; additional direct DNS=%d; SRV=%d A=%d AAAA=%d NS=%d SOA=%d; logical questions=%d",
				rootCount, afterReads, directCount, questions[dnsmessage.TypeSRV], questions[dnsmessage.TypeA],
				questions[dnsmessage.TypeAAAA], questions[dnsmessage.TypeNS], questions[dnsmessage.TypeSOA], dnsQuestions.Load())
		})
	}
}
