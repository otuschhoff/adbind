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
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/observe"
)

func TestSDKADCompositionExplicitDNSDiagnosticForwarding(t *testing.T) {
	t.Parallel()
	for _, surface := range []string{"parent", "leaf"} {
		t.Run(surface, func(t *testing.T) {
			legacy, _ := combinedFixture(t)
			resolver, ok := legacy.Discovery.Resolver.(combinedResolver)
			if !ok {
				t.Fatal("unexpected fixture resolver")
			}
			server := combinedDNSRepliesWithPolicy(t, func() combinedResolver { return resolver }, false, false,
				func(question dnsmessage.Question, response *dnsmessage.Message) bool {
					name := question.Name.String()
					if name == "failed.external.test." {
						response.RCode = dnsmessage.RCodeRefused
						return true
					}
					if strings.HasSuffix(name, ".probe.external.test.") {
						response.Authoritative, response.RecursionAvailable = false, true
						response.Answers = []dnsmessage.Resource{{
							Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30},
							Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 70}},
						}}
						return true
					}
					return false
				})
			bootstrap, err := netip.ParseAddrPort(server)
			if err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			var summaries []dns.SummaryEvent
			var diagnosticResults []addns.DiagnosticResult
			var dials, attempts, exchanges atomic.Int32
			summary := func(event dns.SummaryEvent) {
				mu.Lock()
				defer mu.Unlock()
				summaries = append(summaries, event)
			}
			options := adclient.ADOptions{
				DNS: addns.Options{
					Domain: "example.test", Bootstrap: []netip.AddrPort{bootstrap},
					QualificationPolicy: addns.QualificationOptimistic, RecursionProbeZone: "probe.external.test",
					Diagnostics: addns.DiagnosticOptions{Enabled: true, Observe: func(result addns.DiagnosticResult) {
						mu.Lock()
						defer mu.Unlock()
						diagnosticResults = append(diagnosticResults, result)
					}},
					DNS: dns.Options{
						DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
							dials.Add(1)
							if address != server && address != "127.0.0.1:53" {
								return nil, errors.New("unqualified fixture resolver")
							}
							return (&net.Dialer{}).DialContext(ctx, network, server)
						},
						Observe: func(event dns.Event) {
							if event.Stage == "attempt" || event.Stage == "probe_attempt" || event.Stage == "diagnostic_attempt" {
								attempts.Add(1)
							}
						},
					},
				},
				Credentials: kerberos.Options{Keytab: legacy.Keytab, Principal: legacy.Principal, Realm: legacy.Realm},
				Trust:       legacy.Trust, Protection: "tls",
				Hooks: observe.Hooks{Exchange: func(_ context.Context, event observe.ExchangeEvent) {
					if event.Protocol == "dns" {
						exchanges.Add(1)
					}
				}},
			}
			if surface == "parent" {
				options.DNSSummary = summary
			} else {
				options.DNS.DNS.Summary = summary
			}
			owner, err := adclient.NewAD(options)
			if err != nil {
				t.Fatal(err)
			}
			cleanupCombined(t, owner.Close)
			options.DNS.Diagnostics.Observe = nil
			options.DNS.Diagnostics.Enabled = false
			if _, searchErr := owner.Users().FindBySAM(t.Context(), "primary"); searchErr != nil {
				t.Fatal(searchErr)
			}
			dnsOwner, err := owner.DNS()
			if err != nil {
				t.Fatal(err)
			}
			_, original := dnsOwner.LookupHost(t.Context(), "failed.external.test")
			var failure *addns.ResolutionError
			if !errors.As(original, &failure) || !errors.Is(original, addns.ErrUnavailable) {
				t.Fatal(original)
			}
			before := dials.Load()
			mu.Lock()
			for _, event := range summaries {
				if event.Purpose == dns.PurposeRecursion || event.Purpose == dns.PurposeDiagnostic {
					t.Fatal("automatic probe", event)
				}
			}
			mu.Unlock()
			report := dnsOwner.Diagnose(t.Context(), original)
			if !report.Ran || report.Outcome != addns.DiagnosticAnswered || report.Attempts != 1 ||
				report.Address != server || report.Transport != "udp" || report.Original.Address != server ||
				report.Original.Kind != addns.FailureRefused || dials.Load() != before+1 {
				t.Fatal("combined diagnostic lost actual attribution", report)
			}
			if err := owner.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			defer mu.Unlock()
			var total, probes, failedAttempts int
			ids := make(map[uint64]bool)
			failedFamilies := make(map[dnsmessage.Type]bool)
			for _, event := range summaries {
				if ids[event.QuestionID] {
					t.Fatal("duplicate completion", event)
				}
				ids[event.QuestionID] = true
				total += event.Attempts
				if event.Name == "failed.external.test." {
					if event.Outcome != dns.SummaryFailed || event.Attempts != 1 ||
						(event.Type != dnsmessage.TypeA && event.Type != dnsmessage.TypeAAAA) || failedFamilies[event.Type] ||
						event.Winner.Server.IsValid() || len(event.Responses) != 0 {
						t.Fatal("invalid or duplicate failed-family observation", event)
					}
					failedFamilies[event.Type] = true
					failedAttempts += event.Attempts
				}
				if event.Purpose == dns.PurposeDiagnostic {
					probes++
					if event.LookupID != report.LookupID || event.QuestionID != report.QuestionID ||
						event.Winner.Address != server || event.Attempts != 1 {
						t.Fatal(event, report)
					}
				}
			}
			if probes != 1 || len(diagnosticResults) != 1 || len(failedFamilies) != 2 || failedAttempts != 2 ||
				total != int(dials.Load()) || attempts.Load() != dials.Load() ||
				int(exchanges.Load()) != total-failedAttempts {
				t.Fatal("lost/duplicated owned observations", probes, len(diagnosticResults), total, dials.Load(), attempts.Load(), exchanges.Load(), failedFamilies)
			}
		})
	}
}
