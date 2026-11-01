package ldap

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	ldapwire "github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/ad/internal/testldap"
	"github.com/otuschhoff/adbind/ad/observe"
)

// Ensure fixture exchanges span a Windows clock tick without changing production timing.
const exchangeClockTickDelay = 20 * time.Millisecond

func TestLDAPExchangeReportsEveryPageAndReusedSessionPeer(t *testing.T) {
	var calls atomic.Int32
	var events []observe.ExchangeEvent
	client, peer := fixtureClient(t, func(request *ber.Packet) ([][]byte, error) {
		time.Sleep(exchangeClockTickDelay)
		id, err := testldap.RequestID(request)
		if err != nil {
			return nil, err
		}
		cookie := ""
		if calls.Add(1)%2 == 1 {
			cookie = "next"
		}
		return [][]byte{testldap.Entry(id, "CN=private,DC=example,DC=test", map[string][]string{"mail": {"private@example.test"}}),
			testldap.Done(id, 0, page(cookie))}, nil
	}, func(options *Options) {
		options.Hooks.Exchange = func(_ context.Context, event observe.ExchangeEvent) { events = append(events, event) }
	})
	address := peer.Listen()
	client.options.Dialer = &exchangeDialer{address: address}
	for range 2 {
		if _, err := client.Search(t.Context(), query()); err != nil {
			t.Fatal(err)
		}
	}
	if len(events) != 5 || events[0].Request != "connect" || calls.Load() != 4 {
		t.Fatal("LDAP connection/page attribution lost", events)
	}
	for index, event := range events {
		if event.Protocol != "ldap" || event.Server != "dc.example.test:636" || event.Address != address ||
			event.Transport != "tcp" || event.Outcome != observe.Success || event.Duration <= 0 ||
			index > 0 && event.Request != "search" {
			t.Fatal("LDAP did not retain the actual peer across session reuse", event)
		}
	}
}

type exchangeDialer struct{ address string }

func TestLDAPFailedSearchRetainsServerAttribution(t *testing.T) {
	var events []observe.ExchangeEvent
	client, _ := fixtureClient(t, func(request *ber.Packet) ([][]byte, error) {
		id, err := testldap.RequestID(request)
		if err != nil {
			return nil, err
		}
		return [][]byte{testldap.Done(id, ldapwire.LDAPResultUnavailable, nil)}, nil
	}, func(options *Options) {
		options.Hooks.Exchange = func(_ context.Context, event observe.ExchangeEvent) { events = append(events, event) }
	})
	if _, err := client.Search(t.Context(), query()); !ldapwire.IsErrorWithCode(err, ldapwire.LDAPResultUnavailable) {
		t.Fatal("LDAP failure lost", err)
	}
	if len(events) != 2 || events[1].Request != "search" || events[1].Outcome != observe.Failed ||
		events[1].Server != "dc.example.test:636" || events[1].Address != "pipe" {
		t.Fatal("failed LDAP request lost its peer before disconnect", events)
	}
}

func (dialer *exchangeDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	time.Sleep(exchangeClockTickDelay)
	return (&net.Dialer{}).DialContext(ctx, network, dialer.address)
}
