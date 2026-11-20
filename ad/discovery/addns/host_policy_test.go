package addns

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/dns"
)

func TestDiscoveryPoliciesSurviveAdapterAndCache(t *testing.T) {
	for _, cached := range []bool{false, true} {
		t.Run(strconv.FormatBool(cached), func(t *testing.T) {
			policies := dns.HostPolicies{Discovery: dns.HostPolicy{Preference: dns.PreferIPv6, OnMalformed: dns.RejectPartial}}
			f, owner, resolver := newCacheFixtureWithPolicies(t, 0, policies)
			if !cached {
				var err error
				resolver, err = New(owner)
				if err != nil {
					t.Fatal(err)
				}
			}
			f.setHook(func(_ context.Context, q cacheQuestion, response *dnsmessage.Message) error {
				if q.kind == dnsmessage.TypeAAAA && q.server != "192.0.2.200:53" {
					response.Answers = []dnsmessage.Resource{{
						Header: dnsmessage.ResourceHeader{Name: response.Questions[0].Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::53").As16()},
					}}
				}
				return nil
			})
			result, err := owner.LookupHost(t.Context(), "dc.example.test")
			if err != nil || len(result.Addresses) != 2 || !result.Addresses[0].Is4() {
				t.Fatal("discovery preference leaked into application", result, err)
			}
			for range 2 {
				addresses, lookupErr := resolver.LookupHost(t.Context(), "dc.example.test")
				if lookupErr != nil || len(addresses) != 2 || addresses[0] != "2001:db8::53" {
					t.Fatal("adapter/cache lost discovery preference", addresses, lookupErr)
				}
			}
			locator := cachedLocator(t, resolver, "", nil)
			discovered, err := locator.Locate(t.Context(), discovery.Request{})
			if err != nil || len(discovered.Candidates) == 0 || !discovered.Candidates[0].Addresses[0].Is6() {
				t.Fatal("discovery reordered preferred dial addresses", discovered, err)
			}
			f.setHook(func(_ context.Context, q cacheQuestion, response *dnsmessage.Message) error {
				if q.kind == dnsmessage.TypeAAAA && q.server != "192.0.2.200:53" {
					response.Answers, response.Authorities = nil, nil
				}
				return nil
			})
			resolver.Invalidate("dc.example.test")
			result, err = owner.LookupHost(t.Context(), "dc.example.test")
			if err != nil || len(result.Addresses) != 1 || len(result.Issues) == 0 {
				t.Fatal("discovery rejection leaked into application", result, err)
			}
			if addresses, err := resolver.LookupHost(t.Context(), "dc.example.test"); !errors.Is(err, dns.ErrMalformed) || len(addresses) != 0 {
				t.Fatal("adapter/cache ignored discovery rejection", addresses, err)
			}
		})
	}
}
