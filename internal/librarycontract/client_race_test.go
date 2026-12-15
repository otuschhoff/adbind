package librarycontract

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/ldap/v3"
)

func racingRoot() *ldap.SearchRequest {
	return ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 2, 0, false,
		"(objectClass=*)", []string{"defaultNamingContext"}, nil)
}

func TestSDKRacingNewADReusesOwnedCredentialsDiscoveryAndSessions(t *testing.T) {
	t.Parallel()
	for _, protection := range []string{"tls", "gss_seal"} {
		for _, mode := range []adclient.RaceMode{adclient.RaceSingleUse, adclient.RacePooled} {
			t.Run(protection+"/"+map[adclient.RaceMode]string{adclient.RaceSingleUse: "once", adclient.RacePooled: "pool"}[mode], func(t *testing.T) {
				var dnsExchanges atomic.Int32
				var mu sync.Mutex
				var traces []observe.TraceEvent
				owner, machine := scopedADFixtureWithPartialDNS(t, protection, nil, observe.Hooks{
					Exchange: func(_ context.Context, event observe.ExchangeEvent) {
						if event.Protocol == "dns" {
							dnsExchanges.Add(1)
						}
					},
					Trace: func(_ context.Context, event observe.TraceEvent) {
						mu.Lock()
						defer mu.Unlock()
						traces = append(traces, event)
					},
				}, false)
				racer, err := owner.WithRacing(adclient.RaceOptions{Mode: mode, MaxCandidates: 2})
				if err != nil {
					t.Fatal(err)
				}
				if machine.ASRequests.Load() != 0 || dnsExchanges.Load() != 0 || owner.DiscoveryInventory().LDAP.Discovered {
					t.Fatal("racing constructor performed wire work")
				}
				var first adclient.ConnectionID
				for round := range 2 {
					rows, receipt, err := racer.SearchWithProvenance(t.Context(), racingRoot(), adclient.SearchOptions{})
					if err != nil || len(rows) != 1 || receipt.ConnectionID == 0 {
						t.Fatal(rows, receipt, err)
					}
					switch {
					case round == 0:
						first = receipt.ConnectionID
						receipt.Endpoint.Addresses[0] = receipt.Endpoint.Addresses[0].Next()
					case mode == adclient.RacePooled && receipt.ConnectionID != first:
						t.Fatal("healthy idle lane was not reused")
					case mode == adclient.RaceSingleUse && receipt.ConnectionID == first:
						t.Fatal("single-use lane retained a socket")
					}
				}
				for range 2 {
					user, err := racer.WithSearchOptions(adclient.SearchOptions{SingleNamingContext: true}).Users().FindBySAM(t.Context(), "primary")
					if err != nil {
						t.Fatal(err)
					}
					if mail, err := user.CanonicalMail(); err != nil || mail != "Primary@example.test" {
						t.Fatal(mail, err)
					}
				}
				if machine.ASRequests.Load() != 1 {
					t.Fatal("racing duplicated credential acquisition", machine.ASRequests.Load())
				}
				before := dnsExchanges.Load()
				if _, err := racer.Search(t.Context(), racingRoot()); err != nil || dnsExchanges.Load() != before {
					t.Fatal("racing bypassed composed discovery cache", err, before, dnsExchanges.Load())
				}
				t.Logf("NewAD %s: initial DNS exchanges=%d; repeated fresh read adds %d", protection, before, dnsExchanges.Load()-before)
				if err := owner.Close(t.Context()); err != nil {
					t.Fatal(err)
				}
				if _, err := racer.Search(t.Context(), racingRoot()); !errors.Is(err, adclient.ErrClosed) {
					t.Fatal("parent Close did not close racer", err)
				}
				if _, err := owner.Credentials().Acquire(t.Context()); !errors.Is(err, kerberos.ErrClosed) {
					t.Fatal("parent Close did not retire owned credentials", err)
				}
				mu.Lock()
				defer mu.Unlock()
				starts := make(map[observe.ScopeID]observe.TraceEvent)
				ends := make(map[observe.ScopeID]observe.TraceEvent)
				for _, event := range traces {
					target := starts
					if event.Phase == observe.TraceCompleted {
						target = ends
					}
					if _, duplicate := target[event.ID]; duplicate {
						t.Fatal("parent/leaf trace double forwarding", event)
					}
					target[event.ID] = event
				}
				candidates := 0
				for id, start := range starts {
					end, ok := ends[id]
					if !ok || start.Scope != end.Scope || end.Duration < 0 {
						t.Fatal("unpaired race/leaf scope", start, end)
					}
					if start.Operation == "ad_race_candidate" {
						candidates++
						if starts[start.ParentID].Operation != "ad_race_search" && starts[start.ParentID].Operation != "ad_race_find_unique" {
							t.Fatal("candidate scope lost aggregate parent", start)
						}
					}
				}
				if candidates != 5 || len(starts) != len(ends) {
					t.Fatal("candidate timing missing or duplicated", candidates, len(starts), len(ends))
				}
			})
		}
	}
}
