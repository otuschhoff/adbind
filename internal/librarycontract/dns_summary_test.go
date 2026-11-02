package librarycontract

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/observe"
	"golang.org/x/net/dns/dnsmessage"
)

func TestSDKADCompositionDNSSummariesCoverAllOwnedPathsOnce(t *testing.T) {
	for _, surface := range []string{"parent", "leaf", "namespace-parent", "namespace-leaf", "optimistic-parent", "optimistic-leaf"} {
		t.Run(surface, func(t *testing.T) {
			legacy, machine := combinedFixture(t)
			resolver, ok := legacy.Discovery.Resolver.(combinedResolver)
			if !ok {
				t.Fatal("unexpected fixture resolver")
			}
			namespaceOnly := strings.HasPrefix(surface, "namespace-")
			optimistic := strings.HasPrefix(surface, "optimistic-")
			server := combinedDNSRepliesWithRecursion(t, func() combinedResolver { return resolver }, false, !namespaceOnly && !optimistic)
			bootstrap, err := netip.ParseAddrPort(server)
			if err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			var events []dns.SummaryEvent
			var dials, attempts, exchanges atomic.Int32
			hook := func(event dns.SummaryEvent) {
				mu.Lock()
				defer mu.Unlock()
				events = append(events, event)
			}
			options := adclient.ADOptions{DNS: addns.Options{
				Domain: "example.test", RecursionProbeZone: "external.test",
				Bootstrap: []netip.AddrPort{bootstrap}, BootstrapMethods: []addns.BootstrapMethod{addns.BootstrapExplicit},
				DNS: dns.Options{
					DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
						dials.Add(1)
						if address != server && address != "127.0.0.1:53" {
							return nil, errors.New("synthetic unqualified DNS endpoint")
						}
						return (&net.Dialer{}).DialContext(ctx, network, server)
					},
					Observe: func(event dns.Event) {
						if event.Stage == "attempt" || event.Stage == "probe_attempt" {
							attempts.Add(1)
						}
					},
				}},
				Credentials: kerberos.Options{Keytab: legacy.Keytab, Principal: legacy.Principal, Realm: legacy.Realm},
				Trust:       legacy.Trust, Protection: "tls",
				Hooks: observe.Hooks{Exchange: func(_ context.Context, event observe.ExchangeEvent) {
					if event.Protocol == "dns" {
						exchanges.Add(1)
					}
				}}}
			if namespaceOnly {
				options.DNS.QualificationPolicy = addns.QualificationNamespaceOnly
				options.DNS.RecursionProbeZone = ""
			}
			if optimistic {
				options.DNS.QualificationPolicy = addns.QualificationOptimistic
				options.DNS.RecursionProbeZone = ""
			}
			if strings.HasSuffix(surface, "parent") {
				options.DNSSummary = hook
			} else {
				options.DNS.DNS.Summary = hook
			}
			owner, err := adclient.NewAD(options)
			if err != nil {
				t.Fatal(err)
			}
			cleanupCombined(t, owner.Close)
			options.DNSSummary, options.DNS.DNS.Summary = nil, nil
			options.DNS.QualificationPolicy = "changed-after-construction"
			user, err := owner.Users().FindBySAM(t.Context(), "primary")
			if err != nil {
				t.Fatal(err)
			}
			if value, err := user.CanonicalMail(); err != nil || value != "Primary@example.test" {
				t.Fatal(value, err)
			}
			dnsOwner, err := owner.DNS()
			if err != nil {
				t.Fatal(err)
			}
			if result, err := dnsOwner.LookupHost(t.Context(), resolver.hostname()); err != nil || len(result.Addresses) != 1 {
				t.Fatal("application/relay DNS path", result, err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err := dnsOwner.Query(ctx, "canceled.example.test", dnsmessage.TypeA); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			if err := owner.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			defer mu.Unlock()
			purposes := make(map[dns.SummaryPurpose]bool)
			questions := make(map[uint64]bool)
			var total int
			var ldapSRV, kdcSRV, canceled bool
			for _, event := range events {
				if event.QuestionID == 0 || event.LookupID == 0 || questions[event.QuestionID] {
					t.Fatal("duplicate completion/correlation", event)
				}
				questions[event.QuestionID], purposes[event.Purpose] = true, true
				total += event.Attempts
				ldapSRV = ldapSRV || event.Purpose == dns.PurposeDiscovery && strings.HasPrefix(event.Name, "_ldap.") && event.Type == dnsmessage.TypeSRV
				kdcSRV = kdcSRV || event.Purpose == dns.PurposeDiscovery && strings.HasPrefix(event.Name, "_kerberos.") && event.Type == dnsmessage.TypeSRV
				if event.Name == "canceled.example.test." {
					canceled = event.Outcome == dns.SummaryCanceled && event.Attempts == 0
					continue
				}
				if event.ServersQueried != 1 || event.Attempts != 1 || !event.Winner.Server.IsValid() ||
					event.Winner.Address != server || event.Winner.Transport != "udp" {
					t.Fatal("owned DNS attribution/counts lost", event, server)
				}
			}
			for _, purpose := range []dns.SummaryPurpose{dns.PurposeBootstrap, dns.PurposeDiscovery, dns.PurposeQualification, dns.PurposeRecursion, dns.PurposeApplication} {
				if (namespaceOnly || optimistic) && purpose == dns.PurposeRecursion {
					if purposes[purpose] {
						t.Fatal("namespace-only fabricated recursion work")
					}
					continue
				}
				if !purposes[purpose] {
					t.Fatal("opaque DNS composition path", purpose)
				}
			}
			if total != int(dials.Load()) || attempts.Load() != dials.Load() || exchanges.Load() != dials.Load() ||
				!ldapSRV || !kdcSRV || !canceled || machine.ASRequests.Load() != 1 || machine.TLSMachines.Load() != 1 {
				t.Fatal("summaries lost work, duplicated forwarding or changed existing hooks/session", total, dials.Load(), attempts.Load(), exchanges.Load(), ldapSRV, kdcSRV, canceled)
			}
		})
	}
}
