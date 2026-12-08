package dns_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/observe"
)

type summaryLog struct {
	mu     sync.Mutex
	events []dns.SummaryEvent
}

type traceLog struct {
	mu     sync.Mutex
	events []observe.TraceEvent
}

func (log *traceLog) record(_ context.Context, event observe.TraceEvent) {
	log.mu.Lock()
	defer log.mu.Unlock()
	log.events = append(log.events, event)
}

func (log *traceLog) snapshot() []observe.TraceEvent {
	log.mu.Lock()
	defer log.mu.Unlock()
	return append([]observe.TraceEvent(nil), log.events...)
}

func (log *summaryLog) record(event dns.SummaryEvent) {
	log.mu.Lock()
	defer log.mu.Unlock()
	log.events = append(log.events, event)
}

func (log *summaryLog) snapshot() []dns.SummaryEvent {
	log.mu.Lock()
	defer log.mu.Unlock()
	return append([]dns.SummaryEvent(nil), log.events...)
}

func TestSummaryCountsStartedLoserAndFallbackAfterDrain(t *testing.T) {
	loserStarted, loserFinishing, drain := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var release sync.Once
	t.Cleanup(func() { release.Do(func() { close(drain) }) })
	f := newWireFixture(t, func(ctx context.Context, request wireRequest) ([]byte, error) {
		if request.Server == serverOne {
			close(loserStarted)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		select {
		case <-loserStarted:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if request.Network == "udp" {
			message := reply(request)
			message.Truncated = true
			return pack(t, message), nil
		}
		return positive(t, request), nil
	})
	summaries := make(chan dns.SummaryEvent, 2)
	var exchanges []observe.ExchangeEvent
	var traces traceLog
	client := fixtureClient(t, f, func(options *dns.Options) {
		options.Servers = []netip.AddrPort{serverOne, serverTwo, serverThree}
		options.ConcurrentServers = 2
		options.Summary = func(event dns.SummaryEvent) { summaries <- event }
		options.Hooks.Exchange = func(_ context.Context, event observe.ExchangeEvent) { exchanges = append(exchanges, event) }
		options.Hooks.Trace = traces.record
		options.Observe = func(event dns.Event) {
			if event.Stage == "attempt" && event.Server == serverOne {
				close(loserFinishing)
				<-drain
			}
		}
	})
	started := time.Now()
	done := startAQuery(t.Context(), client, "race.example.test")
	waitSignal(t, loserFinishing, "canceled losing attempt")
	select {
	case event := <-summaries:
		t.Fatal("completion escaped before existing loser drain", event)
	default:
	}
	heldAt := time.Now()
	time.Sleep(20 * time.Millisecond)
	held := time.Since(heldAt)
	release.Do(func() { close(drain) })
	if result := finishQuery(t, done); result.err != nil {
		t.Fatal(result.err)
	}
	event := <-summaries
	if event.Name != "race.example.test." || event.Type != dnsmessage.TypeA || event.Operation != "query" ||
		event.Purpose != dns.PurposeApplication || event.Outcome != dns.SummaryAnswered ||
		event.ServersQueried != 2 || event.Attempts != 3 || f.calls.Load() != 3 ||
		event.Winner.Server != serverTwo || event.Winner.Address != "pipe" || event.Winner.Transport != "tcp" ||
		len(event.Responses) != 1 || event.LookupID == 0 || event.QuestionID == 0 || event.Duration <= 0 ||
		event.Duration > time.Since(started) || event.Duration < held {
		t.Fatal("incorrect completed race summary", event)
	}
	if len(exchanges) != 1 || exchanges[0].Server != serverTwo.String() || exchanges[0].Transport != "tcp" {
		t.Fatal("existing exchange election changed", exchanges)
	}
	if len(summaries) != 0 {
		t.Fatal("duplicate completion")
	}
	var starts, completes, responses, canceled int
	for _, trace := range traces.snapshot() {
		if trace.Kind != observe.ExchangeTrace {
			continue
		}
		if trace.Protocol != "dns" || trace.ParentID != event.Scope.ID || trace.Server == serverThree.String() {
			t.Fatal("wrong question correlation or unscheduled endpoint", trace, event.Scope)
		}
		if trace.Phase == observe.TraceStarted {
			starts++
			continue
		}
		completes++
		if trace.Response {
			responses++
		}
		if trace.Outcome == observe.Canceled && !trace.Response {
			canceled++
		}
	}
	if starts != 3 || completes != 3 || responses != 2 || canceled != 1 || event.Scope.ID == 0 {
		t.Fatal("attempt counts confused election, fallback or canceled loser", traces.snapshot())
	}
}

func TestSummaryEarlyWinnerAndRepeatedQuestions(t *testing.T) {
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		if request.Network == "udp" {
			message := reply(request)
			message.Truncated = true
			return pack(t, message), nil
		}
		return positive(t, request), nil
	})
	var log summaryLog
	var traces traceLog
	client := fixtureClient(t, f, func(options *dns.Options) {
		options.Servers = []netip.AddrPort{serverOne, serverTwo, serverThree}
		options.ConcurrentServers = 1
		options.Summary = log.record
		options.Hooks.Trace = traces.record
	})
	for range 2 {
		if _, err := client.Query(t.Context(), "early.example.test", dnsmessage.TypeSRV); err != nil {
			t.Fatal(err)
		}
	}
	events := log.snapshot()
	if len(events) != 2 || f.calls.Load() != 4 {
		t.Fatal("missing/duplicate completion or unscheduled candidates counted", events, f.calls.Load())
	}
	for _, event := range events {
		if event.ServersQueried != 1 || event.Attempts != 2 || event.Winner.Server != serverOne || event.Winner.Transport != "tcp" {
			t.Fatal(event)
		}
	}
	if events[0].LookupID == events[1].LookupID || events[0].QuestionID == events[1].QuestionID {
		t.Fatal("independent repeated questions shared correlation")
	}
	events[0].Responses[0].Address = "consumer-owned"
	if _, err := client.Query(t.Context(), "early.example.test", dnsmessage.TypeSRV); err != nil {
		t.Fatal(err)
	}
	if log.snapshot()[2].Winner.Address != "pipe" {
		t.Fatal("retained snapshot mutation changed owner state")
	}
}

func TestSummaryNegativeConsensusAndFailures(t *testing.T) {
	for _, test := range []struct {
		name    string
		code    dnsmessage.RCode
		wantErr error
		outcome dns.SummaryOutcome
	}{
		{"nxdomain", dnsmessage.RCodeNameError, dns.ErrNotFound, dns.SummaryNotFound},
		{"nodata", dnsmessage.RCodeSuccess, dns.ErrNoData, dns.SummaryNoData},
		{"servfail", dnsmessage.RCodeServerFailure, dns.ErrUnavailable, dns.SummaryFailed},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
				return negative(t, request, test.code, true), nil
			})
			var log summaryLog
			var traces traceLog
			client := fixtureClient(t, f, func(options *dns.Options) {
				options.Servers = []netip.AddrPort{serverOne, serverTwo}
				options.Summary = log.record
				options.Hooks.Trace = traces.record
			})
			if _, err := client.Query(t.Context(), "absent.example.test", dnsmessage.TypeA); !errors.Is(err, test.wantErr) {
				t.Fatal(err)
			}
			events := log.snapshot()
			if len(events) != 1 {
				t.Fatal(events)
			}
			event := events[0]
			if event.Outcome != test.outcome || event.ServersQueried != 2 || event.Attempts != 2 || event.Winner.Server.IsValid() {
				t.Fatal(event)
			}
			if test.outcome == dns.SummaryFailed {
				if len(event.Responses) != 0 {
					t.Fatal("unelected refusal exposed as winner", event)
				}
				requireNegativeReplyTraces(t, traces.snapshot())
			} else if len(event.Responses) != 2 || event.Responses[0].Server == event.Responses[1].Server ||
				event.Responses[0].RCode != test.code || event.Responses[0].Address != "pipe" {
				t.Fatal("negative contributors lost", event)
			}
		})
	}
}

func requireNegativeReplyTraces(t *testing.T, traces []observe.TraceEvent) {
	t.Helper()
	var responses int
	for _, trace := range traces {
		if trace.Kind != observe.ExchangeTrace || trace.Phase != observe.TraceCompleted {
			continue
		}
		if !trace.Response || trace.Outcome != observe.Success || trace.Address != "pipe" {
			t.Fatal("negative/error DNS reply confused with failed transport", trace)
		}
		responses++
	}
	if responses != 2 {
		t.Fatal("responses counted more than once", responses)
	}
}

func TestSummaryTransportFailureCancellationAndDeadline(t *testing.T) {
	for _, mode := range []string{"dial_failure", "malformed", "canceled", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			f := newWireFixture(t, func(ctx context.Context, _ wireRequest) ([]byte, error) {
				if mode == "malformed" {
					return []byte{0}, nil
				}
				<-ctx.Done()
				return nil, ctx.Err()
			})
			var log summaryLog
			var traces traceLog
			client := fixtureClient(t, f, func(options *dns.Options) {
				options.Summary = log.record
				options.Hooks.Trace = traces.record
				if mode == "deadline" {
					options.Timeout = 50 * time.Millisecond
				}
				if mode == "dial_failure" {
					options.DialContext = func(context.Context, string, string) (net.Conn, error) {
						return nil, errors.New("synthetic connection failure")
					}
				}
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := startAQuery(ctx, client, "failure.example.test")
			want := dns.SummaryFailed
			switch mode {
			case "canceled":
				nextRequest(t, f)
				cancel()
				want = dns.SummaryCanceled
			case "deadline":
				want = dns.SummaryDeadline
			}
			if result := finishQuery(t, done); result.err == nil {
				t.Fatal("failure returned success")
			}
			events := log.snapshot()
			if len(events) != 1 || events[0].Outcome != want || events[0].ServersQueried != 1 ||
				events[0].Attempts != 1 || events[0].Winner.Server.IsValid() || len(events[0].Responses) != 0 {
				t.Fatal("failed work missing or elected", events)
			}
			var attempts int
			expected := observe.Failed
			switch mode {
			case "canceled":
				expected = observe.Canceled
			case "deadline":
				expected = observe.Deadline
			}
			for _, event := range traces.snapshot() {
				if event.Kind == observe.ExchangeTrace && event.Phase == observe.TraceCompleted {
					attempts++
					if event.Outcome != expected || event.Response || event.Server != serverOne.String() ||
						event.ParentID != events[0].Scope.ID {
						t.Fatal("DNS attempt failure/correlation lost", event, events)
					}
				}
			}
			if attempts != 1 {
				t.Fatal("DNS failed attempt omitted or counted twice", traces.snapshot())
			}
		})
	}
}

func TestSummaryRejectedAdmissionAndCapacity(t *testing.T) {
	f := newWireFixture(t, func(ctx context.Context, _ wireRequest) ([]byte, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	var log summaryLog
	client := fixtureClient(t, f, func(options *dns.Options) {
		options.MaxOperations = 1
		options.Summary = log.record
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := startAQuery(ctx, client, "busy.example.test")
	nextRequest(t, f)
	if _, err := client.Query(t.Context(), "capacity.example.test", dnsmessage.TypeA); !errors.Is(err, dns.ErrCapacity) {
		t.Fatal(err)
	}
	cancel()
	if result := finishQuery(t, done); !errors.Is(result.err, context.Canceled) {
		t.Fatal(result.err)
	}
	if _, err := client.LookupHost(ctx, "canceled.example.test"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := client.LookupSRV(t.Context(), "bad..example.test"); !errors.Is(err, dns.ErrInvalidOptions) {
		t.Fatal(err)
	}
	expired, expire := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer expire()
	if _, err := client.Query(expired, "expired.example.test", dnsmessage.TypeA); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if err := client.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Query(t.Context(), "closed.example.test", dnsmessage.TypeA); !errors.Is(err, dns.ErrClosed) {
		t.Fatal(err)
	}
	events := log.snapshot()
	if len(events) != 6 || f.calls.Load() != 1 {
		t.Fatal("rejected admission was silent or started work", events, f.calls.Load())
	}
	for i, event := range events {
		if i == 1 {
			continue
		}
		if event.ServersQueried != 0 || event.Attempts != 0 || event.Winner.Server.IsValid() {
			t.Fatal("rejected work claimed network attempts", event)
		}
	}
	if events[0].Outcome != dns.SummaryFailed || events[1].Outcome != dns.SummaryCanceled ||
		events[2].Outcome != dns.SummaryCanceled || events[4].Outcome != dns.SummaryDeadline {
		t.Fatal(events)
	}
}

func TestSummaryConcurrentHostAliasesShareOnlyTheirLookupID(t *testing.T) {
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		question := request.Message.Questions[0]
		if !strings.HasPrefix(question.Name.String(), "target.") {
			message := reply(request)
			message.Answers = []dnsmessage.Resource{resource(question.Name.String(), dnsmessage.TypeCNAME,
				&dnsmessage.CNAMEResource{CNAME: name("target." + question.Name.String())})}
			return pack(t, message), nil
		}
		return positive(t, request), nil
	})
	var log summaryLog
	var traces traceLog
	client := fixtureClient(t, f, func(options *dns.Options) {
		options.Summary = log.record
		options.Hooks.Trace = traces.record
	})
	var workers sync.WaitGroup
	for _, host := range []string{"one.example.test", "two.example.test"} {
		workers.Go(func() {
			result, err := client.LookupHost(t.Context(), host)
			if err != nil || len(result.Addresses) != 2 || result.Canonical != "target."+host+"." {
				t.Error(result, err)
			}
		})
	}
	workers.Wait()
	events := log.snapshot()
	scopes := make(map[observe.ScopeID]observe.TraceEvent)
	for _, event := range traces.snapshot() {
		if event.Phase == observe.TraceCompleted {
			scopes[event.ID] = event
		}
	}
	lookups := make(map[uint64][]dns.SummaryEvent)
	questions := make(map[uint64]bool)
	for _, event := range events {
		lookups[event.LookupID] = append(lookups[event.LookupID], event)
		if questions[event.QuestionID] || event.QuestionID == 0 || event.Outcome != dns.SummaryAnswered ||
			event.Operation != "lookup_host" || event.ServersQueried != 1 || event.Attempts != 1 {
			t.Fatal("duplicate or misattributed question", event)
		}
		questions[event.QuestionID] = true
	}
	if len(events) != 8 || len(lookups) != 2 || f.calls.Load() != 8 {
		t.Fatal("A/AAAA or wire aliases missing", events)
	}
	for _, group := range lookups {
		host := strings.TrimPrefix(group[0].Name, "target.")
		parent := scopes[group[0].Scope.ID].ParentID
		seen := make(map[string]bool)
		for _, event := range group {
			scope := scopes[event.Scope.ID]
			if event.Scope.ID == 0 || scope.Operation != "dns_question" ||
				scope.ParentID != parent || scopes[parent].Operation != "dns_lookup_host" {
				t.Fatal("concurrent question timing lost its logical lookup", event, scope)
			}
			if strings.TrimPrefix(event.Name, "target.") != host {
				t.Fatal("concurrent same-type lookups mixed", group)
			}
			seen[event.Name+"/"+event.Type.String()] = true
		}
		if len(group) != 4 || len(seen) != 4 {
			t.Fatal("missing child correlation", group)
		}
	}
}

func TestSummaryContextPropagatesContext(t *testing.T) {
	t.Parallel()
	type ctxKey struct{}
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		return positive(t, request), nil
	})
	var gotValue any
	var gotEvents []dns.SummaryEvent
	client := fixtureClient(t, f, func(options *dns.Options) {
		options.Servers = []netip.AddrPort{serverOne}
		options.SummaryContext = func(ctx context.Context, event dns.SummaryEvent) {
			gotValue = ctx.Value(ctxKey{})
			gotEvents = append(gotEvents, event)
		}
	})

	ctx := context.WithValue(t.Context(), ctxKey{}, "trace-corr-42")
	if _, err := client.Query(ctx, "host.example.test", dnsmessage.TypeA); err != nil {
		t.Fatal(err)
	}
	if gotValue != "trace-corr-42" || len(gotEvents) != 1 || gotEvents[0].Outcome != dns.SummaryAnswered {
		t.Fatalf("SummaryContext did not propagate context: value=%v events=%+v", gotValue, gotEvents)
	}

	// Setting both Summary and SummaryContext must be rejected.
	if _, err := dns.New(dns.Options{
		Servers:        []netip.AddrPort{serverOne},
		Summary:        func(dns.SummaryEvent) {},
		SummaryContext: func(context.Context, dns.SummaryEvent) {},
	}); !errors.Is(err, dns.ErrInvalidOptions) {
		t.Fatalf("expected ErrInvalidOptions when both Summary and SummaryContext are set, got %v", err)
	}
}
