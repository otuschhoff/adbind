package kerberos

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/observe"
)

func TestKerberosExchangeReportsASAndTGSButNotCacheHits(t *testing.T) {
	var events []observe.ExchangeEvent
	var mu sync.Mutex
	var traces []observe.TraceEvent
	owner, peer := passwordFixture(t)
	dial := owner.options.DialContext
	owner.options.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		// Preserve positive timing assertions even on coarse native Windows clocks.
		time.Sleep(20 * time.Millisecond)
		return dial(ctx, network, address)
	}
	owner.options.Hooks.Exchange = func(_ context.Context, event observe.ExchangeEvent) { events = append(events, event) }
	owner.options.Hooks.Trace = func(_ context.Context, event observe.TraceEvent) {
		mu.Lock()
		defer mu.Unlock()
		traces = append(traces, event)
	}
	lease, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	if _, ticketErr := lease.ServiceTicket(t.Context(), "ldap/dc.example.test"); ticketErr != nil {
		t.Fatal(ticketErr)
	}
	if len(events) != 3 || events[0].Request != "AS-REQ" || events[1].Request != "AS-REQ" || events[2].Request != "TGS-REQ" {
		t.Fatal("password challenge or service request attribution lost", events)
	}
	for _, event := range events {
		if event.Protocol != "kerberos" || event.Server != "dc.example.test:88" || event.Address != "pipe" ||
			event.Transport != "udp" || event.Outcome != observe.Success || event.Duration <= 0 {
			t.Fatal("Kerberos server attribution lost", event)
		}
	}
	before := peer.requests.Load()
	again, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	again.Release()
	if _, err := lease.ServiceTicket(t.Context(), "ldap/dc.example.test"); err != nil || len(events) != 3 || peer.requests.Load() != before {
		t.Fatal("cache hit invented a Kerberos exchange", events, err)
	}
	mu.Lock()
	defer mu.Unlock()
	var attempts, acquisitions, tickets int
	for _, event := range traces {
		if event.Phase != observe.TraceCompleted {
			continue
		}
		if event.Kind == observe.ExchangeTrace {
			attempts++
			if !event.Response || event.Outcome != observe.Success || event.Protocol != "kerberos" ||
				event.Address != "pipe" || event.ParentID == 0 {
				t.Fatal("KDC wire evidence/correlation lost", event)
			}
		}
		if event.Kind == observe.OperationTrace && event.Operation == "credential_acquire" {
			acquisitions++
		}
		if event.Kind == observe.OperationTrace && event.Operation == "service_ticket" {
			tickets++
		}
	}
	if attempts != 3 || acquisitions != 2 || tickets != 2 {
		t.Fatal("wire attempts confused with cache-hit operation timing", attempts, acquisitions, tickets)
	}
}
