package dns_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/observe"
)

func TestExchangePreservesNegativeReplyThroughTCPFallback(t *testing.T) {
	t.Parallel()
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		if request.Network == "udp" {
			message := reply(request)
			message.Truncated = true
			return pack(t, message), nil
		}
		return negative(t, request, dnsmessage.RCodeNameError, true), nil
	})
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	question := dnsmessage.Question{
		Name: name("missing.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
	}
	const address = "192.0.2.53"
	message, err := dns.Exchange(ctx, address, question, f.dial)
	if err != nil {
		t.Fatal(err)
	}
	if message == nil || message.RCode != dnsmessage.RCodeNameError || len(message.Authorities) != 1 {
		t.Fatalf("exchange = %+v; want raw NXDOMAIN with SOA", message)
	}
	if ttl := dns.AnswerTTL(message, 20*time.Second); ttl != 20*time.Second {
		t.Fatalf("negative TTL = %s, want 20s", ttl)
	}
	udp, tcp := nextRequest(t, f), nextRequest(t, f)
	if udp.Network != "udp" || tcp.Network != "tcp" || udp.Server != tcp.Server || udp.Server.String() != address+":53" {
		t.Fatalf("exchange changed endpoints: UDP=%+v TCP=%+v", udp, tcp)
	}
}

func TestDNSExchangeIdentifiesElectedServerAndTCPFallback(t *testing.T) {
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		// A successful exchange must span a native Windows clock tick.
		time.Sleep(20 * time.Millisecond)
		if request.Server == serverOne {
			return nil, errors.New("synthetic failed resolver")
		}
		if request.Network == "udp" {
			message := reply(request)
			message.Truncated = true
			return pack(t, message), nil
		}
		return positive(t, request), nil
	})
	var events []observe.ExchangeEvent
	var attempts atomic.Int32
	client := fixtureClient(t, f, func(options *dns.Options) {
		options.Servers = append(options.Servers, serverTwo)
		options.Hooks.Exchange = func(_ context.Context, event observe.ExchangeEvent) { events = append(events, event) }
		options.Observe = func(event dns.Event) {
			if event.Stage == "attempt" {
				attempts.Add(1)
			}
		}
	})
	for range 2 {
		result, err := client.Query(t.Context(), "private-query.example.test", dnsmessage.TypeA)
		if err != nil || result.Metadata.Answers[0].Server != serverTwo {
			t.Fatal("wrong DNS winner", result, err)
		}
	}
	if f.calls.Load() < 4 || attempts.Load() < 2 || len(events) != 2 {
		t.Fatal("cache-free DNS responses or existing attempt hook lost", attempts.Load(), events)
	}
	for _, event := range events {
		if event.Protocol != "dns" || event.Request != dnsmessage.TypeA.String() || event.Server != serverTwo.String() ||
			event.Address != "pipe" || event.Transport != "tcp" || event.Outcome != observe.Success || event.Duration <= 0 {
			t.Fatal("DNS winner/fallback metadata lost", event)
		}
	}
}

func TestDNSExchangeConsensusNegativesAreActualContributors(t *testing.T) {
	f := newWireFixture(t, func(_ context.Context, request wireRequest) ([]byte, error) {
		return negative(t, request, dnsmessage.RCodeSuccess, true), nil
	})
	var events []observe.ExchangeEvent
	client := fixtureClient(t, f, func(options *dns.Options) {
		options.Servers = append(options.Servers, serverTwo)
		options.Hooks.Exchange = func(_ context.Context, event observe.ExchangeEvent) { events = append(events, event) }
	})
	if _, err := client.Query(t.Context(), "private-query.example.test", dnsmessage.TypeAAAA); !errors.Is(err, dns.ErrNoData) {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].Server == events[1].Server {
		t.Fatal("DNS negative contributors lost", events)
	}
	for _, event := range events {
		if event.Outcome != observe.Success || event.Request != dnsmessage.TypeAAAA.String() || event.Transport != "udp" {
			t.Fatal("valid DNS negative mislabeled as transport failure", event)
		}
	}
}
