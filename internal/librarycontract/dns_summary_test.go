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

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/observe"
)

func TestSDKADCompositionDNSSummariesCoverAllOwnedPathsOnce(t *testing.T) {
	t.Parallel()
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
			var traces, leafTraces []observe.TraceEvent
			var inventories []discovery.InventoryEvent
			var dials, attempts, exchanges atomic.Int32
			hook := func(event dns.SummaryEvent) {
				mu.Lock()
				defer mu.Unlock()
				events = append(events, event)
			}
			traceHook := func(_ context.Context, event observe.TraceEvent) {
				mu.Lock()
				defer mu.Unlock()
				traces = append(traces, event)
			}
			leafHook := func(_ context.Context, event observe.TraceEvent) {
				mu.Lock()
				defer mu.Unlock()
				leafTraces = append(leafTraces, event)
			}
			options := adclient.ADOptions{
				DNS: addns.Options{
					Domain: "example.test", RecursionProbeZone: "external.test",
					QualificationPolicy: addns.QualificationNamespaceAndRecursion,
					Bootstrap:           []netip.AddrPort{bootstrap}, BootstrapMethods: []addns.BootstrapMethod{addns.BootstrapExplicit},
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
					},
				},
				Credentials: kerberos.Options{Keytab: legacy.Keytab, Principal: legacy.Principal, Realm: legacy.Realm},
				Trust:       legacy.Trust, Protection: "tls",
				Hooks: observe.Hooks{Trace: traceHook, Exchange: func(_ context.Context, event observe.ExchangeEvent) {
					if event.Protocol == "dns" {
						exchanges.Add(1)
					}
				}},
			}
			options.DNS.DNS.Hooks.Trace = leafHook
			options.Credentials.Hooks.Trace = leafHook
			options.Discovery.Hooks.Trace = leafHook
			options.Discovery.Inventory = func(event discovery.InventoryEvent) {
				mu.Lock()
				defer mu.Unlock()
				inventories = append(inventories, event)
			}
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
			before := owner.DiscoveryInventory()
			if before.LDAP.Discovered || before.Kerberos.Discovered || dials.Load() != 0 || len(inventories) != 0 {
				t.Fatal("snapshot performed discovery", before)
			}
			options.DNSSummary, options.DNS.DNS.Summary = nil, nil
			options.DNS.QualificationPolicy = "changed-after-construction"
			user, err := owner.Users().FindBySAM(t.Context(), "primary")
			if err != nil {
				t.Fatal(err)
			}
			if value, mailErr := user.CanonicalMail(); mailErr != nil || value != "Primary@example.test" {
				t.Fatal(value, mailErr)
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
			dialsBefore := dials.Load()
			wireBefore := machine.ASRequests.Load()
			inventory := owner.DiscoveryInventory()
			if !inventory.LDAP.Discovered || !inventory.Kerberos.Discovered ||
				len(inventory.LDAP.Candidates) != 1 || len(inventory.Kerberos.Candidates) != 1 ||
				dials.Load() != dialsBefore || machine.ASRequests.Load() != wireBefore {
				t.Fatal("observed-only inventory lost service data or caused work", inventory)
			}
			inventory.LDAP.Candidates[0].Addresses[0] = netip.MustParseAddr("203.0.113.1")
			if owner.DiscoveryInventory().LDAP.Candidates[0].Addresses[0].String() == "203.0.113.1" {
				t.Fatal("adclient returned borrowed address slices")
			}
			if err := owner.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			defer mu.Unlock()
			starts, ends := make(map[observe.ScopeID]observe.TraceEvent), make(map[observe.ScopeID]observe.TraceEvent)
			stages := make(map[string]bool)
			var dnsAttempts, ldapConnections, ldapResponses, ldapBinds, ldapStartTLS, kdcResponses int
			for _, event := range traces {
				if event.ID == 0 {
					t.Fatal("uncorrelated event", event)
				}
				target := starts
				if event.Phase == observe.TraceCompleted {
					target = ends
					stages[event.Operation] = true
					switch {
					case event.Kind == observe.ExchangeTrace && event.Protocol == "dns":
						dnsAttempts++
					case event.Kind == observe.ConnectionTrace && event.Protocol == "ldap":
						ldapConnections++
					case event.Kind == observe.ExchangeTrace && event.Protocol == "ldap" && event.Response:
						switch event.Operation {
						case "search":
							ldapResponses++
						case "bind":
							ldapBinds++
						case "start_tls":
							ldapStartTLS++
						}
					case event.Kind == observe.ExchangeTrace && event.Protocol == "kerberos" && event.Response:
						kdcResponses++
					}
				}
				if _, exists := target[event.ID]; exists {
					t.Fatal("duplicate parent/leaf forwarding", event)
				}
				target[event.ID] = event
			}
			for id, event := range starts {
				end, exists := ends[id]
				if !exists || event.ParentID != end.ParentID || event.Kind != end.Kind || end.Duration < 0 {
					t.Fatal("unpaired scope", event, end)
				}
				if event.ParentID != 0 {
					parent, exists := ends[event.ParentID]
					if !exists || parent.Duration < end.Duration {
						t.Fatal("nested operation outside parent boundary", event, end, parent)
					}
				}
			}
			seenLeaf := make(map[observe.ScopeID]bool)
			for _, event := range leafTraces {
				if event.Phase != observe.TraceCompleted {
					continue
				}
				if seenLeaf[event.ID] || ends[event.ID].Scope != event.Scope {
					t.Fatal("leaf forwarding lost or duplicated scope", event)
				}
				seenLeaf[event.ID] = true
			}
			for _, stage := range []string{
				"ad_find_unique", "discovery.locate", "discovery.producer", "credential_acquire",
				"service_ticket", "ldap_connect", "ldap_tls", "ldap_bind", "ldap_search", "dns_lookup_host", "dns_question", "dns_topology",
			} {
				if !stages[stage] {
					t.Fatal("missing useful stage timing", stage)
				}
			}
			if dnsAttempts != int(dials.Load()) || ldapConnections != 1 || ldapResponses != 2 || ldapBinds != 3 || ldapStartTLS != 1 || kdcResponses != 2 {
				t.Fatal("protocol attempts counted election or unattempted services", dnsAttempts, dials.Load(), ldapConnections, ldapResponses, ldapBinds, ldapStartTLS, kdcResponses)
			}
			if len(inventories) < 4 {
				t.Fatal("discovery advertisements/publications missing", inventories)
			}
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
				if event.Attempts > 0 && (event.Scope.ID == 0 || ends[event.Scope.ID].ID == 0) {
					t.Fatal("DNS summary cannot correlate with step timings", event)
				}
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
