package dnsclient

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/observe"
)

func TestLegacyDNSExchangeAttributesAliasWireRequestsButNotCacheHits(t *testing.T) {
	var workers sync.WaitGroup
	var calls atomic.Int32
	var events []observe.ExchangeEvent
	cache := NewCache(nil, CacheOptions{})
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := cache.Close(ctx); err != nil {
			t.Error(err)
		}
		workers.Wait()
	})
	resolver := &Resolver{
		Cache: cache, Plan: func(string) ([]string, []string) { return []string{"192.0.2.53"}, nil },
		Hooks: observe.Hooks{Exchange: func(_ context.Context, event observe.ExchangeEvent) { events = append(events, event) }},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			left, right := net.Pipe()
			workers.Go(func() {
				defer func() { _ = right.Close() }()
				buffer := make([]byte, 4096)
				count, err := right.Read(buffer)
				if err != nil {
					t.Error(err)
					return
				}
				var request dnsmessage.Message
				if unpackErr := request.Unpack(buffer[:count]); unpackErr != nil {
					t.Error(unpackErr)
					return
				}
				calls.Add(1)
				question := request.Questions[0]
				response := dnsmessage.Message{
					Header:    dnsmessage.Header{ID: request.ID, Response: true, RecursionAvailable: true},
					Questions: request.Questions,
				}
				header := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}
				if question.Name.String() == "private.example.test." {
					response.Answers = []dnsmessage.Resource{{
						Header: header,
						Body:   &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("target.example.test.")},
					}}
				} else {
					response.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}}}
				}
				body, err := response.Pack()
				if err != nil {
					t.Error(err)
					return
				}
				if _, err := right.Write(body); err != nil {
					t.Error(err)
				}
			})
			return left, nil
		},
	}
	for range 2 {
		if _, err := resolver.ResolveName(t.Context(), "private.example.test", dnsmessage.TypeA); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 2 || len(events) != 2 {
		t.Fatal("alias requests or cached-response attribution incorrect", calls.Load(), events)
	}
	for _, event := range events {
		if event.Protocol != "dns" || event.Server != "192.0.2.53:53" || event.Request != dnsmessage.TypeA.String() ||
			event.Address != "pipe" || event.Transport != "udp" || event.Outcome != observe.Success {
			t.Fatal("legacy alias responder lost", event)
		}
	}
}
