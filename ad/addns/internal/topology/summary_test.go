package topology

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/dns"
)

func TestProbeSummaryOutcomesAndRealClock(t *testing.T) {
	for _, test := range []struct {
		name    string
		code    dnsmessage.RCode
		outcome dns.SummaryOutcome
	}{
		{"empty.probe.example.test", dnsmessage.RCodeSuccess, dns.SummaryNoData},
		{"missing.probe.example.test", dnsmessage.RCodeNameError, dns.SummaryNotFound},
		{"failed.probe.example.test", dnsmessage.RCodeServerFailure, dns.SummaryFailed},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := newTestWorld(t)
			w.bad[test.name] = test.code
			w.hook = func(ctx context.Context, _ testQuestion) error {
				select {
				case <-time.After(20 * time.Millisecond):
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			var events []dns.SummaryEvent
			owner := testOwner(t, w, func(options *Options) {
				options.DNS.Summary = func(event dns.SummaryEvent) { events = append(events, event) }
			})
			message, err := owner.exchange(t.Context(), testBootstrap, test.name, dnsmessage.TypeA, dns.PurposeRecursion)
			if err != nil || message.RCode != test.code {
				t.Fatal(message, err)
			}
			if len(events) != 1 {
				t.Fatal(events)
			}
			event := events[0]
			if event.Outcome != test.outcome || event.Purpose != dns.PurposeRecursion || event.Name != test.name+"." ||
				event.Winner.Server != testBootstrap || event.Winner.Address != "pipe" || event.Winner.Transport != "udp" ||
				event.Winner.RCode != test.code || event.ServersQueried != 1 || event.Attempts != 1 ||
				event.Duration <= 0 || event.LookupID == 0 || event.QuestionID == 0 || len(event.Responses) != 1 {
				t.Fatal("wire outcome/real duration lost with fixed policy clock", event)
			}
		})
	}
}

func TestProbeSummaryRejectedBudgetAndCanceledWireExactlyOnce(t *testing.T) {
	w := newTestWorld(t)
	started := make(chan struct{})
	w.hook = func(ctx context.Context, _ testQuestion) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	}
	var mu sync.Mutex
	var events []dns.SummaryEvent
	owner := testOwner(t, w, func(options *Options) {
		options.DNS.Summary = func(event dns.SummaryEvent) {
			mu.Lock()
			defer mu.Unlock()
			events = append(events, event)
		}
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := owner.exchange(ctx, netip.MustParseAddrPort("192.0.2.1:53"), "example.test", dnsmessage.TypeSOA, dns.PurposeQualification)
		done <- err
	}()
	testWait(t, started, "probe wire start")
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("probe did not drain")
	}
	if _, err := owner.exchange(ctx, testBootstrap, "canceled.example.test", dnsmessage.TypeSOA, dns.PurposeQualification); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	deadline, expire := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer expire()
	if _, err := owner.exchange(deadline, testBootstrap, "expired.example.test", dnsmessage.TypeA, dns.PurposeRecursion); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) != 3 || events[0].Outcome != dns.SummaryCanceled || events[1].Outcome != dns.SummaryCanceled ||
		events[2].Outcome != dns.SummaryDeadline || events[0].Attempts != 1 || events[0].ServersQueried != 1 ||
		events[1].Attempts != 0 || events[2].Attempts != 0 {
		t.Fatal("canceled/rejected probes missing or duplicated", events)
	}
	for _, event := range events {
		if event.Winner.Server.IsValid() || len(event.Responses) != 0 {
			t.Fatal("failed probe fabricated a response", event)
		}
	}
}
