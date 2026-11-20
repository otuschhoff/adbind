package dnsclient

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func adoptionDial(t *testing.T, reply func(context.Context, string, dnsmessage.Question) (*dnsmessage.Message, error)) (Dial, *atomic.Int32) {
	t.Helper()
	var workers sync.WaitGroup
	var calls atomic.Int32
	t.Cleanup(workers.Wait)
	return func(ctx context.Context, network, server string) (net.Conn, error) {
		if network != "udp" {
			return nil, errors.New("unexpected adoption fixture transport")
		}
		calls.Add(1)
		client, peer := net.Pipe()
		workers.Go(func() {
			defer func() {
				if err := peer.Close(); err != nil {
					t.Error(err)
				}
			}()
			packet := make([]byte, 4096)
			length, err := peer.Read(packet)
			if err != nil {
				if ctx.Err() == nil {
					t.Error(err)
				}
				return
			}
			var query dnsmessage.Message
			if unpackErr := query.Unpack(packet[:length]); unpackErr != nil {
				t.Error(unpackErr)
				return
			}
			message, err := reply(ctx, server, query.Questions[0])
			if err != nil {
				if ctx.Err() == nil {
					t.Error(err)
				}
				return
			}
			message.ID, message.Response = query.ID, true
			message.Questions = query.Questions
			packet, err = message.Pack()
			if err != nil {
				t.Error(err)
				return
			}
			if _, err := peer.Write(packet); err != nil && ctx.Err() == nil {
				t.Error(err)
			}
		})
		return client, nil
	}, &calls
}

func adoptionA(question dnsmessage.Question) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA, TTL: 60},
		Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 99}},
	}
}

func adoptionResolver(t *testing.T, dial Dial, servers ...string) *Resolver {
	t.Helper()
	cache := NewCache(nil, CacheOptions{})
	t.Cleanup(func() {
		if err := cache.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return &Resolver{
		Cache: cache, Dial: dial, NegativeTTL: time.Minute,
		Plan: func(string) ([]string, []string) { return servers, nil },
	}
}

func TestD4LegacyPartialHostAndNonRecursiveDataPolicy(t *testing.T) {
	dial, calls := adoptionDial(t, func(_ context.Context, _ string, question dnsmessage.Question) (*dnsmessage.Message, error) {
		message := &dnsmessage.Message{}
		if question.Type == dnsmessage.TypeA {
			message.Answers = []dnsmessage.Resource{adoptionA(question)}
		} else {
			message.RCode = dnsmessage.RCodeServerFailure
		}
		return message, nil
	})
	resolver := adoptionResolver(t, dial, "192.0.2.53")
	for range 2 {
		addresses, err := resolver.LookupHost(t.Context(), "host.example.test")
		if err != nil || len(addresses) != 1 || addresses[0] != "192.0.2.99" {
			t.Fatalf("legacy partial-family/nonrecursive policy changed: %v %v", addresses, err)
		}
	}
	if calls.Load() != 3 {
		t.Fatalf("positive A must remain cached; SERVFAIL AAAA must retry: %d calls", calls.Load())
	}
}

func TestD4LegacyFirstNegativeReplyAndLoserDrain(t *testing.T) {
	started := make(chan struct{})
	drained := make(chan struct{})
	dial, _ := adoptionDial(t, func(ctx context.Context, server string, _ dnsmessage.Question) (*dnsmessage.Message, error) {
		if server == "192.0.2.2:53" {
			close(started)
			<-ctx.Done()
			close(drained)
			return nil, ctx.Err()
		}
		select {
		case <-started:
			return &dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeNameError}}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	resolver := adoptionResolver(t, dial, "192.0.2.1", "192.0.2.2")
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	message, err := resolver.ResolveName(ctx, "missing.example.test", dnsmessage.TypeA)
	if err != nil || message == nil || message.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("legacy first valid negative reply policy changed: %+v %v", message, err)
	}
	select {
	case <-drained:
	case <-ctx.Done():
		t.Fatal("legacy loser did not drain")
	}
	if !NegativeCacheable(ResponseError(message)) {
		t.Fatal("legacy absence error policy changed")
	}
	if _, found := resolver.Cache.Get(Key("missing.example.test", dnsmessage.TypeA), time.Minute); found {
		t.Fatal("unproved negative must not enter the wire cache")
	}
}

func TestD4LegacyDuplicateAliasRemainsAnError(t *testing.T) {
	dial, _ := adoptionDial(t, func(_ context.Context, _ string, question dnsmessage.Question) (*dnsmessage.Message, error) {
		target, err := dnsmessage.NewName("target.example.test.")
		if err != nil {
			return nil, err
		}

		alias := dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET},
			Body:   &dnsmessage.CNAMEResource{CNAME: target},
		}
		return &dnsmessage.Message{Answers: []dnsmessage.Resource{alias, alias}}, nil
	})
	resolver := adoptionResolver(t, dial, "192.0.2.53")
	_, err := resolver.ResolveName(t.Context(), "alias.example.test", dnsmessage.TypeA)
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) || !dnsErr.IsTemporary || dnsErr.Err != "ambiguous CNAME" {
		t.Fatalf("legacy duplicate-alias policy changed: %v", err)
	}
}

func TestD4ReadyFallbackNotStarvedByPreferredBacklog(t *testing.T) {
	dial, _ := adoptionDial(t, func(ctx context.Context, server string, question dnsmessage.Question) (*dnsmessage.Message, error) {
		if server == "192.0.2.100:53" {
			return &dnsmessage.Message{Answers: []dnsmessage.Resource{adoptionA(question)}}, nil
		}
		if server == "192.0.2.1:53" {
			timer := time.NewTimer(40 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-timer.C:
				return &dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeServerFailure}}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	resolver := adoptionResolver(t, dial)
	resolver.Fallback = 10 * time.Millisecond
	resolver.Plan = func(string) ([]string, []string) {
		return []string{
			"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4",
			"192.0.2.5", "192.0.2.6", "192.0.2.7", "192.0.2.8",
		}, []string{"192.0.2.100"}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	message, err := resolver.ResolveName(ctx, "host.example.test", dnsmessage.TypeA)
	if err != nil || message == nil || len(message.Answers) != 1 {
		t.Fatalf("ready fallback must race at the next free slot, not wait behind preferred backlog: %+v %v", message, err)
	}
}
