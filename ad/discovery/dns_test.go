package discovery

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func fixtureDNSDial(t *testing.T, domain string, address [4]byte) (func(context.Context, string, string) (net.Conn, error), *atomic.Int32) {
	t.Helper()
	var workers sync.WaitGroup
	var requests atomic.Int32
	t.Cleanup(workers.Wait)
	return func(ctx context.Context, network, server string) (net.Conn, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if server != "192.0.2.53:53" {
			return nil, syscall.ECONNREFUSED
		}
		if network != "udp" {
			return nil, errors.New("unexpected TCP in fixture")
		}
		requests.Add(1)
		client, peer := net.Pipe()
		workers.Go(func() {
			defer func() { _ = peer.Close() }()
			body := make([]byte, 4096)
			length, readErr := peer.Read(body)
			if readErr != nil {
				t.Error(readErr)
				return
			}
			var query dnsmessage.Message
			if err := query.Unpack(body[:length]); err != nil {
				t.Error(err)
				return
			}
			question := query.Questions[0]
			response := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true}, Questions: query.Questions}
			header := dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: dnsmessage.ClassINET, TTL: 60}
			switch question.Type { //nolint:exhaustive // This fixture rejects every type outside its three expected queries.
			case dnsmessage.TypeSRV:
				if !strings.HasSuffix(question.Name.String(), "."+domain+".") {
					t.Error("cross-domain DNS lookup", question.Name)
				}
				target, err := dnsmessage.NewName("dc." + domain + ".")
				if err != nil {
					t.Error(err)
					return
				}
				response.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.SRVResource{Target: target, Port: 1389, Priority: 7, Weight: 9}}}
			case dnsmessage.TypeA:
				response.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AResource{A: address}}}
			case dnsmessage.TypeAAAA:
				response.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::1").As16()}}}
			default:
				t.Error("unexpected question type", question.Type)
				return
			}
			packet, err := response.Pack()
			if err != nil {
				t.Error(err)
				return
			}
			if _, err := peer.Write(packet); err != nil {
				t.Error(err)
			}
		})
		return client, nil
	}, &requests
}

func TestOwnedDNSCacheFallbackRefreshAndIndependentOwners(t *testing.T) {
	firstDial, firstCalls := fixtureDNSDial(t, "first.test", [4]byte{192, 0, 2, 1})
	secondDial, secondCalls := fixtureDNSDial(t, "second.test", [4]byte{192, 0, 2, 2})
	servers := []string{"192.0.2.54"}
	first := fixtureLocator(t, Options{Domain: "first.test", DNSServers: servers, FallbackDNSServers: []string{"192.0.2.53"}, DialContext: firstDial})
	servers[0] = "203.0.113.53"
	second := fixtureLocator(t, Options{Domain: "second.test", DNSServers: []string{"192.0.2.53"}, DialContext: secondDial})
	for _, locator := range []*Locator{first, second} {
		result, err := locator.Locate(t.Context(), Request{})
		if err != nil || len(result.Candidates) != 1 || result.Candidates[0].Port != 1389 || result.Candidates[0].Priority != 7 || result.Candidates[0].Weight != 9 {
			t.Fatalf("owned DNS: %+v %v", result, err)
		}
		if _, err := locator.Locate(t.Context(), Request{}); err != nil {
			t.Fatal("cached lookup", err)
		}
	}
	if firstCalls.Load() != 3 || secondCalls.Load() != 3 {
		t.Fatal("cache missing or owners shared cache", firstCalls.Load(), secondCalls.Load())
	}
	if _, err := first.Locate(t.Context(), Request{Refresh: true}); err != nil || firstCalls.Load() != 6 {
		t.Fatal("refresh did not invalidate SRV/A/AAAA", err, firstCalls.Load())
	}
	if err := first.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := second.Locate(t.Context(), Request{Refresh: true}); err != nil || secondCalls.Load() != 6 {
		t.Fatal("closing one owner affected another", err, secondCalls.Load())
	}
}
